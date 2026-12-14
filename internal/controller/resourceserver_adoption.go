package controller

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/authorization"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type resourceServerAdoptionState struct {
	model      keycloak.AuthorizationModel
	snapshot   *keycloak.AuthorizationAdoptionSnapshot
	references string
}

func readResourceServerAdoption(ctx context.Context, kube client.Client, reader client.Reader, kc *keycloak.Client, obj *api.HankoResourceServer) (*resourceServerAdoptionState, error) {
	if resourceServerHasDelegation(obj) {
		return nil, authorization.DelegationUnsupported()
	}
	var app api.HankoApplication
	if err := reader.Get(ctx, client.ObjectKey{Namespace: obj.Namespace, Name: obj.Spec.ApplicationRef}, &app); err != nil {
		return nil, err
	}
	if app.UID == "" || !app.DeletionTimestamp.IsZero() || app.Spec.RealmRef != obj.Spec.RealmRef {
		return nil, errAdoptionIdentity
	}
	references := &contractReferenceReader{Client: kube, Reader: reader}
	resolver := &HankoResourceServerReconciler{Client: references, APIReader: reader, Pool: keycloak.NewPool(kc)}
	resolver.organizationResolver = &organizationGrantResolver{reader: reader, provider: authorization.NewKeycloakDriver(kc), namespace: obj.Namespace, realm: obj.Spec.RealmRef}
	declaration := obj.DeepCopy()
	declaration.Spec.Mode = ModeObserve // Resolve references without granting realm authority.
	model, err := resolver.resolveAuthorizationModel(ctx, declaration)
	if err != nil {
		return nil, err
	}
	native, err := authorization.KeycloakAdoptionModel(model, string(obj.UID))
	if err != nil {
		return nil, err
	}
	snapshot, err := kc.ReadAuthorizationAdoption(ctx, native, string(app.UID))
	if err != nil {
		return nil, err
	}
	if !acquisitionCurrentTarget(ctx, reader, &app, false) {
		return nil, errAdoptionIdentity
	}
	return &resourceServerAdoptionState{native, snapshot, string(references.digest())}, nil
}

func resourceServerCandidate(obj *api.HankoResourceServer, provider adoption.ProviderIdentity, state *resourceServerAdoptionState) *api.AdoptionCandidateStatus {
	target := adoption.TargetIdentity{Kind: "HankoResourceServer", Namespace: obj.Namespace, Name: obj.Name, UID: string(obj.UID), Generation: obj.Generation, ImportRef: obj.Labels[importedByLabel], TenantRef: obj.Labels[tenantScopeLabelKey]}
	observation := adoption.Observation{Complete: true}
	clientID := state.snapshot.Client.Application.ID
	add := func(domain, id, name, field string, value adoption.Value) {
		observation.Facts = append(observation.Facts, inventoryFact(domain, id, name, field, value))
		provider.ObjectIDs = append(provider.ObjectIDs, id)
	}
	add(rsDomainResourceServer, clientID, obj.Spec.Audience, "owner", textValue("unmarked"))
	add(rsDomainResourceServer, clientID, obj.Spec.Audience, "runtimeBindings", setValue([]string{state.references, "applicationUID/" + state.snapshot.ApplicationUID}))
	scopeNames, resourceNames, policyNames := map[string]string{}, map[string]string{}, map[string]string{}
	for _, scope := range state.snapshot.Graph.Scopes {
		scopeNames[scope.ID] = scope.Name
	}
	for _, resource := range state.snapshot.Graph.Resources {
		resourceNames[resource.ID] = resource.Name
	}
	for _, policy := range state.snapshot.Graph.Policies {
		policyNames[policy.ID] = policy.Name
	}
	for _, scope := range state.snapshot.Graph.Scopes {
		add("authorization-scope", scope.ID, scope.Name, "description", textValue(scope.DisplayName))
	}
	for _, resource := range state.snapshot.Graph.Resources {
		ids := []string{}
		for _, scope := range resource.Scopes {
			ids = append(ids, scope.ID)
		}
		add(rsDomainResource, resource.ID, resource.Name, "name", textValue(resource.DisplayName))
		add(rsDomainResource, resource.ID, resource.Name, "scopes", setValue(namedAuthorizationRefs(ids, scopeNames)))
		add(rsDomainResource, resource.ID, resource.Name, "uris", setValue(resource.URIs))
		add(rsDomainResource, resource.ID, resource.Name, "type", textValue(resource.Type))
	}
	for _, policy := range state.snapshot.Graph.Policies {
		principals := []string{}
		for _, role := range policy.Roles {
			principals = append(principals, "role/"+role.ID+"/required="+boolText(role.Required))
		}
		for _, id := range policy.Clients {
			principals = append(principals, "client/"+id)
		}
		for _, group := range policy.Groups {
			principals = append(principals, rsGroupPrefix+group.ID+rsDescendantsInfix+boolText(group.ExtendChildren))
		}
		add(rsDomainPolicy, policy.ID, policy.Name, "principals", setValue(principals))
		add(rsDomainPolicy, policy.ID, policy.Name, "policies", setValue(policy.AssociatedPolicies))
		add(rsDomainPolicy, policy.ID, policy.Name, "logic", textValue(policy.Logic))
		add(rsDomainPolicy, policy.ID, policy.Name, "decisionStrategy", textValue(policy.DecisionStrategy))
		add(rsDomainPolicy, policy.ID, policy.Name, "type", textValue(policy.Type))
	}
	for _, permission := range state.snapshot.Graph.Permissions {
		add(rsDomainPermission, permission.ID, permission.Name, "type", textValue(permission.Type))
		add(rsDomainPermission, permission.ID, permission.Name, "logic", textValue(permission.Logic))
		add(rsDomainPermission, permission.ID, permission.Name, "decisionStrategy", textValue(permission.DecisionStrategy))
		add(rsDomainPermission, permission.ID, permission.Name, "scopes", setValue(namedAuthorizationRefs(permission.Scopes, scopeNames)))
		add(rsDomainPermission, permission.ID, permission.Name, "resources", setValue(namedAuthorizationRefs(permission.Resources, resourceNames)))
		add(rsDomainPermission, permission.ID, permission.Name, "policies", setValue(namedAuthorizationRefs(permission.Policies, policyNames)))
	}
	desired := resourceServerDesiredFacts(obj, state)
	return candidateStatus(adoption.Build(target, provider, observation, desired))
}

func namedAuthorizationRefs(ids []string, names map[string]string) []string {
	values := []string{}
	for _, id := range ids {
		if name, ok := names[id]; ok {
			values = append(values, name)
		} else {
			values = append(values, "unresolved/"+id)
		}
	}
	return values
}

// resourceServerFactSet accumulates the desired facts of one resource server.
type resourceServerFactSet struct {
	id    string
	facts []adoption.Fact
}

func (s *resourceServerFactSet) add(domain, name, identity, field string, value adoption.Value) {
	if identity == "" {
		identity = s.id
	}
	s.facts = append(s.facts, inventoryFact(domain, identity, name, field, value))
}

func (s *resourceServerFactSet) addResource(resource keycloak.AuthorizationResource, resourceID string) {
	s.add(rsDomainResource, resource.Name, resourceID, "name", textValue(resource.DisplayName))
	s.add(rsDomainResource, resource.Name, resourceID, "scopes", setValue(resource.Scopes))
	s.add(rsDomainResource, resource.Name, resourceID, "uris", setValue(resource.URIs))
	s.add(rsDomainResource, resource.Name, resourceID, "type", textValue(resource.Type))
}

func (s *resourceServerFactSet) addPermission(permission keycloak.AuthorizationPermission, permissionID string) {
	s.add(rsDomainPermission, permission.Name, permissionID, "type", textValue("scope"))
	s.add(rsDomainPermission, permission.Name, permissionID, "logic", textValue("POSITIVE"))
	s.add(rsDomainPermission, permission.Name, permissionID, "decisionStrategy", textValue("AFFIRMATIVE"))
	s.add(rsDomainPermission, permission.Name, permissionID, "scopes", setValue(permission.Scopes))
	s.add(rsDomainPermission, permission.Name, permissionID, "resources", setValue(permission.Resources))
	principals := []string{}
	for _, p := range permission.Principals {
		principals = append(principals, p.Kind+"/"+p.Ref)
		for _, g := range p.Groups {
			principals = append(principals, rsGroupPrefix+g.ID+rsDescendantsInfix+boolText(g.ExtendChildren))
		}
	}
	s.add(rsDomainPermission, permission.Name, permissionID, "principals", setValue(principals))
}

func (s *resourceServerFactSet) addDesiredPolicy(policy keycloak.InventoryAuthorizationPolicy) {
	principals := []string{}
	for _, role := range policy.Roles {
		principals = append(principals, "role/"+role.ID+"/required="+boolText(role.Required))
	}
	for _, id := range policy.Clients {
		principals = append(principals, "client/"+id)
	}
	for _, group := range policy.Groups {
		principals = append(principals, rsGroupPrefix+group.ID+rsDescendantsInfix+boolText(group.ExtendChildren))
	}
	s.add(rsDomainDesiredPolicy, policy.Name, s.id, "principals", setValue(principals))
	s.add(rsDomainDesiredPolicy, policy.Name, s.id, "type", textValue(policy.Type))
	s.add(rsDomainDesiredPolicy, policy.Name, s.id, "logic", textValue(policy.Logic))
	s.add(rsDomainDesiredPolicy, policy.Name, s.id, "decisionStrategy", textValue(policy.DecisionStrategy))
}

func resourceServerDesiredFacts(obj *api.HankoResourceServer, state *resourceServerAdoptionState) []adoption.Fact {
	id := state.snapshot.Client.Application.ID
	set := &resourceServerFactSet{id: id, facts: []adoption.Fact{}}
	set.add(rsDomainResourceServer, obj.Spec.Audience, id, "mode", textValue(obj.Spec.Mode))
	set.add(rsDomainResourceServer, obj.Spec.Audience, id, "importLatch", flagValue(isImported(obj.Labels)))
	set.add(rsDomainResourceServer, obj.Spec.Audience, id, "realmRef", textValue(obj.Spec.RealmRef))
	set.add(rsDomainResourceServer, obj.Spec.Audience, id, "name", textValue(obj.Spec.DisplayName))
	for _, scope := range state.model.Scopes {
		set.add("authorization-scope", scope.Name, authorizationRefID(state.snapshot.Selected.Scopes, scope.Name), "description", textValue(scope.Description))
	}
	for _, resource := range state.model.Resources {
		set.addResource(resource, authorizationRefID(state.snapshot.Selected.Resources, resource.Name))
	}
	for _, permission := range state.model.Permissions {
		set.addPermission(permission, authorizationRefID(state.snapshot.Selected.Permissions, permission.Name))
	}
	for _, policy := range state.snapshot.DesiredPolicies {
		set.addDesiredPolicy(policy)
	}
	return set.facts
}

func authorizationRefID(refs []keycloak.AuthorizationManagedReference, name string) string {
	for _, ref := range refs {
		if ref.Name == name {
			return ref.ID
		}
	}
	return ""
}

// acquisitionOutcome carries the terminal return values of an acquisition phase.
type acquisitionOutcome struct {
	handled bool
	result  ctrl.Result
	err     error
}

func (o *acquisitionOutcome) values() (bool, ctrl.Result, error) {
	return o.handled, o.result, o.err
}

// resourceServerAcquisition holds the state of one adoption run.
type resourceServerAcquisition struct {
	r        *HankoResourceServerReconciler
	reader   client.Reader
	current  *api.HankoResourceServer
	approval adoption.Approval
	writer   *keycloak.Client
	observer *keycloak.Client
	before   *resourceServerAdoptionState
	proof    adoption.Receipt
}

func (a *resourceServerAcquisition) outcome(ctx context.Context, candidate *api.AdoptionCandidateStatus, state, reason string) *acquisitionOutcome {
	handled, result, err := adoptionResult(ctx, a.r.Client, a.current, candidate, a.approval, state, reason)
	return &acquisitionOutcome{handled: handled, result: result, err: err}
}

func (a *resourceServerAcquisition) result(ctx context.Context, candidate *api.AdoptionCandidateStatus, state, reason string) (bool, ctrl.Result, error) {
	return a.outcome(ctx, candidate, state, reason).values()
}

func (r *HankoResourceServerReconciler) reconcileResourceServerAcquisition(ctx context.Context, cached *api.HankoResourceServer, writer *keycloak.Client) (bool, ctrl.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	reader := r.authorityReader()
	current := &api.HankoResourceServer{}
	if err := reader.Get(ctx, client.ObjectKeyFromObject(cached), current); err != nil {
		return true, ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if current.UID != cached.UID || !acquisitionMetadataEqual(current, cached) {
		return true, ctrl.Result{RequeueAfter: requeueImmediately}, nil
	}
	if !current.DeletionTimestamp.IsZero() {
		return false, ctrl.Result{}, nil
	}
	approval, err := adoption.ParseApproval(current.Annotations)
	if err != nil {
		return adoptionResult(ctx, r.Client, current, nil, approval, "Conflict", "AdoptionApprovalRequired")
	}
	run := &resourceServerAcquisition{r: r, reader: reader, current: current, approval: approval, writer: writer}
	if out := run.checkProtectedApplication(ctx); out != nil {
		return out.values()
	}
	if targetAdoptionMode(current) == ModeManage {
		return r.resourceServerManageGate(ctx, current, writer, approval)
	}
	if !approval.Requested {
		return false, ctrl.Result{}, nil
	}
	return run.acquire(ctx)
}

// checkProtectedApplication refuses to adopt through a protected backing client.
func (a *resourceServerAcquisition) checkProtectedApplication(ctx context.Context) *acquisitionOutcome {
	if a.writer == nil || (targetAdoptionMode(a.current) != ModeManage && !a.approval.Requested) {
		return nil
	}
	var app api.HankoApplication
	if err := a.reader.Get(ctx, client.ObjectKey{Namespace: a.current.Namespace, Name: a.current.Spec.ApplicationRef}, &app); err != nil {
		return &acquisitionOutcome{handled: true, err: err}
	}
	if a.r.protectedBackingApplication(a.current, &app, a.writer) {
		return a.outcome(ctx, nil, "Conflict", "ProtectedClient")
	}
	return nil
}

// acquire observes the provider, checks ownership and marks the adoption.
func (a *resourceServerAcquisition) acquire(ctx context.Context) (bool, ctrl.Result, error) {
	if out := a.observe(ctx); out != nil {
		return out.values()
	}
	existing, candidate, out := a.checkReceipt(ctx)
	if out != nil {
		return out.values()
	}
	if existing != nil {
		return a.result(ctx, candidate, "Verified", "AdoptionVerified")
	}
	return a.markAndVerify(ctx, candidate)
}

// observe resolves the source and reads the provider state before any write.
func (a *resourceServerAcquisition) observe(ctx context.Context) *acquisitionOutcome {
	source, err := resolveAdoptionSource(ctx, a.reader, a.current)
	if err != nil {
		return a.outcome(ctx, nil, "Conflict", "AdoptionIdentityChanged")
	}
	observer, err := buildKCClientForInstance(ctx, a.reader, source, false)
	if err != nil || a.writer == nil {
		return a.outcome(ctx, nil, "Conflict", "AdoptionIncomplete")
	}
	a.observer = observer
	observer.RestrictToInventory()
	a.before, err = readResourceServerAdoption(ctx, a.r.Client, a.reader, observer, a.current)
	if err != nil {
		return a.outcome(ctx, nil, "Conflict", "AdoptionUnsupported")
	}
	a.proof = adoption.Receipt{ContractVersion: adoption.Version, TargetKind: "HankoResourceServer", TargetUID: string(a.current.UID), CandidateHash: a.approval.CandidateHash}
	return nil
}

// checkReceipt compares the provider receipt with the proof and validates the
// approved candidate.
func (a *resourceServerAcquisition) checkReceipt(ctx context.Context) (*adoption.Receipt, *api.AdoptionCandidateStatus, *acquisitionOutcome) {
	existing, objects, err := a.observer.AuthorizationAdoptionReceipt(ctx, a.current.Spec.RealmRef, a.before.snapshot.Client.Application.ID, string(a.current.UID))
	if err != nil {
		return nil, nil, a.outcome(ctx, nil, "Conflict", "AdoptionOwnershipConflict")
	}
	if existing == nil && objects.ResourceServerID != "" {
		return nil, nil, a.outcome(ctx, nil, "Verified", "AlreadyOwned")
	}
	if existing != nil && !reflect.DeepEqual(*existing, a.proof) {
		return nil, nil, a.outcome(ctx, nil, "Conflict", "AdoptionOwnershipConflict")
	}
	candidate := readTargetCandidate(ctx, a.r.Client, a.reader, a.current, true)
	if reason := adoptionCandidateFailure(candidate, a.approval); reason != "" {
		return nil, nil, a.outcome(ctx, candidate, "Conflict", reason)
	}
	return existing, candidate, nil
}

// markAndVerify re-reads the provider through the writer, writes the adoption
// mark and verifies the result through the observer.
func (a *resourceServerAcquisition) markAndVerify(ctx context.Context, candidate *api.AdoptionCandidateStatus) (bool, ctrl.Result, error) {
	fresh, err := readResourceServerAdoption(ctx, a.r.Client, a.reader, a.writer, a.current)
	origin, originErr := adoptionEndpointOrigin(a.writer.BaseURL())
	if err != nil || originErr != nil || origin != candidate.ProviderIdentity.Origin || !a.before.snapshot.SameSemantics(fresh.snapshot) || a.before.references != fresh.references || !acquisitionTargetUnchanged(ctx, a.reader, a.current) {
		return a.result(ctx, candidate, "Conflict", "AdoptionIdentityChanged")
	}
	candidate = readTargetCandidate(ctx, a.r.Client, a.reader, a.current, true)
	if reason := adoptionCandidateFailure(candidate, a.approval); reason != "" {
		return a.result(ctx, candidate, "Conflict", reason)
	}
	_ = a.writer.MarkAuthorizationAdoption(ctx, fresh.model, fresh.snapshot, a.proof)
	return a.verifyMarked(ctx, candidate)
}

// verifyMarked confirms the provider carries the receipt and an unchanged
// authorization model.
func (a *resourceServerAcquisition) verifyMarked(ctx context.Context, candidate *api.AdoptionCandidateStatus) (bool, ctrl.Result, error) {
	after, err := readResourceServerAdoption(ctx, a.r.Client, a.reader, a.observer, a.current)
	if err != nil || !a.before.snapshot.SameSemantics(after.snapshot) || a.before.references != after.references || !acquisitionTargetUnchanged(ctx, a.reader, a.current) {
		return a.result(ctx, candidate, "Partial", "AdoptionPartial")
	}
	existing, objects, err := a.observer.AuthorizationAdoptionReceipt(ctx, a.current.Spec.RealmRef, after.snapshot.Client.Application.ID, string(a.current.UID))
	if err != nil || existing == nil || !reflect.DeepEqual(*existing, a.proof) || !sameSelectedAuthorization(objects, after.snapshot.Selected) {
		return a.result(ctx, candidate, "Partial", "AdoptionPartial")
	}
	verified := readTargetCandidate(ctx, a.r.Client, a.reader, a.current, true)
	if reason := adoptionCandidateFailure(verified, a.approval); reason != "" {
		return a.result(ctx, verified, "Partial", "AdoptionPartial")
	}
	return a.result(ctx, verified, "Verified", "AdoptionVerified")
}

func sameSelectedAuthorization(a, b keycloak.AuthorizationManagedObjects) bool {
	canonical := func(objects keycloak.AuthorizationManagedObjects) keycloak.AuthorizationManagedObjects {
		for _, refs := range []*[]keycloak.AuthorizationManagedReference{&objects.Scopes, &objects.Resources, &objects.Policies, &objects.Permissions} {
			*refs = slices.Clone(*refs)
			slices.SortFunc(*refs, func(a, b keycloak.AuthorizationManagedReference) int { return strings.Compare(a.Name, b.Name) })
		}
		return objects
	}
	a, b = canonical(a), canonical(b)
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return string(left) == string(right)
}

func (r *HankoResourceServerReconciler) resourceServerManageGate(ctx context.Context, obj *api.HankoResourceServer, kc *keycloak.Client, approval adoption.Approval) (bool, ctrl.Result, error) {
	if kc == nil {
		return false, ctrl.Result{}, nil
	}
	var app api.HankoApplication
	if err := r.authorityReader().Get(ctx, client.ObjectKey{Namespace: obj.Namespace, Name: obj.Spec.ApplicationRef}, &app); err != nil {
		return true, ctrl.Result{}, err
	}
	native, err := kc.GetApplication(ctx, obj.Spec.RealmRef, app.Spec.ClientID)
	if err != nil {
		return true, ctrl.Result{}, err
	}
	if native == nil {
		if approval.Requested {
			return adoptionResult(ctx, r.Client, obj, nil, approval, "Conflict", "AdoptionIncomplete")
		}
		return false, ctrl.Result{}, nil
	}
	proof, _, err := kc.AuthorizationAdoptionReceipt(ctx, obj.Spec.RealmRef, native.ID, string(obj.UID))
	if err != nil {
		return adoptionResult(ctx, r.Client, obj, nil, approval, "Conflict", "AdoptionOwnershipConflict")
	}
	if proof == nil {
		return false, ctrl.Result{}, nil
	}
	if obj.Spec.Mode != ModeManage || isImported(obj.Labels) {
		return adoptionResult(ctx, r.Client, obj, nil, approval, "Conflict", "ExplicitManageRequired")
	}
	if !keycloak.ApplicationOwned(native, string(app.UID)) || !acquisitionTargetUnchanged(ctx, r.authorityReader(), obj) {
		return adoptionResult(ctx, r.Client, obj, nil, approval, "Conflict", "AdoptionIdentityChanged")
	}
	if _, err := readResourceServerAdoption(ctx, r.Client, r.authorityReader(), kc, obj); err != nil {
		return adoptionResult(ctx, r.Client, obj, nil, approval, "Conflict", "ManagePreservationUnqualified")
	}
	return false, ctrl.Result{}, nil
}
