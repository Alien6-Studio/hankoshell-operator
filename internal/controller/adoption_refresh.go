package controller

import (
	"context"
	"errors"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// refreshTargetCandidate resolves the current explicit source or import latch.
// It cannot acquire provider ownership and never uses the writer pool.
func refreshTargetCandidate(ctx context.Context, kube client.Client, reader client.Reader, object client.Object) *api.AdoptionCandidateStatus {
	return readTargetCandidate(ctx, kube, reader, object, false)
}

func readTargetCandidate(ctx context.Context, kube client.Client, reader client.Reader, object client.Object, normalizeAcquisition bool) *api.AdoptionCandidateStatus {
	if reader == nil {
		reader = kube
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	current, ok := object.DeepCopyObject().(client.Object)
	if !ok {
		return incompleteTargetCandidate(object)
	}
	if reader.Get(ctx, client.ObjectKeyFromObject(object), current) != nil || current.GetUID() != object.GetUID() {
		return incompleteTargetCandidate(object)
	}
	object = current
	source, err := resolveAdoptionSource(ctx, reader, object)
	if errors.Is(err, errNoAdoptionSource) {
		return nil
	}
	if err != nil {
		return incompleteTargetCandidate(object)
	}
	read := &candidateRead{kube: kube, reader: reader, object: object, source: source, normalize: normalizeAcquisition, importName: object.GetLabels()[importedByLabel]}
	read.target = adoption.TargetIdentity{Namespace: object.GetNamespace(), Name: object.GetName(), UID: string(object.GetUID()), Generation: object.GetGeneration(), ImportRef: read.importName, TenantRef: object.GetLabels()["hanko.sh/tenant"]}
	read.describe(ctx)
	return read.build(ctx)
}

// candidateRead carries the state of one current-target candidate read.
type candidateRead struct {
	kube       client.Client
	reader     client.Reader
	object     client.Object
	source     *api.HankoKeycloakInstance
	normalize  bool
	importName string
	target     adoption.TargetIdentity
	realmName  string
	clientID   string
	kind       string
	kc         *keycloak.Client
	realm      *keycloak.Realm
	provider   adoption.ProviderIdentity
}

// describe resolves the provider coordinates of the target kind.
func (c *candidateRead) describe(ctx context.Context) {
	switch o := c.object.(type) {
	case *api.HankoApplication:
		c.target.Kind = "HankoApplication"
		c.realmName = o.Spec.RealmRef
		c.clientID = o.Spec.ClientID
		c.kind = "application"
	case *api.HankoServiceAccount:
		c.target.Kind = "HankoServiceAccount"
		c.realmName = o.Spec.RealmRef
		c.clientID = o.Spec.ClientID
		c.kind = adoptionKindServiceAccount
	case *api.HankoRole:
		c.target.Kind = "HankoRole"
		c.realmName = o.Spec.RealmRef
		c.clientID = o.Spec.Name
		c.kind = "role"
	case *api.HankoResourceServer:
		c.target.Kind = "HankoResourceServer"
		c.realmName = o.Spec.RealmRef
		var app api.HankoApplication
		if c.reader.Get(ctx, types.NamespacedName{Namespace: o.Namespace, Name: o.Spec.ApplicationRef}, &app) == nil && app.Spec.RealmRef == o.Spec.RealmRef {
			c.clientID = app.Spec.ClientID
		}
		c.kind = "resource-server"
	case *api.HankoOrganization:
		c.target.Kind = "HankoOrganization"
		c.realmName = o.Spec.RealmRef
		c.kind = "organization"
	}
}

func (c *candidateRead) failed() *api.AdoptionCandidateStatus {
	return candidateStatus(adoption.Build(c.target, adoption.ProviderIdentity{}, adoption.Observation{Complete: false, Findings: []adoption.Finding{{Code: "current_inventory_unreadable", Domain: c.kind, Message: "current target, sourceRef identity or bounded provider observation could not be verified", Blocking: true}}}, nil))
}

func (c *candidateRead) build(ctx context.Context) *api.AdoptionCandidateStatus {
	kc, err := buildKCClientForInstance(ctx, c.reader, c.source, false)
	if err != nil {
		return c.failed()
	}
	kc.RestrictToInventory()
	realm, err := kc.GetRealm(ctx, c.realmName)
	if err != nil {
		return c.failed()
	}
	p, err := adoptionSourceIdentity(ctx, c.reader, c.source, kc, realm.ID)
	if err != nil {
		return c.failed()
	}
	c.kc, c.realm, c.provider = kc, realm, p
	switch o := c.object.(type) {
	case *api.HankoOrganization:
		return c.organization(ctx, o)
	case *api.HankoResourceServer:
		return c.resourceServer(ctx, o)
	}
	return c.inventoryItem(ctx)
}

// identityVerified re-verifies the provider identity and that the target did
// not change while the provider was observed.
func (c *candidateRead) identityVerified(ctx context.Context) bool {
	identity := &realmAdoptionInventory{provider: c.provider, complete: true}
	(&HankoImportReconciler{Client: c.kube, APIReader: c.reader}).verifyInventoryIdentity(ctx, identity, c.source, c.kc, *c.realm)
	return identity.complete && acquisitionTargetUnchanged(ctx, c.reader, c.object)
}

func (c *candidateRead) organization(ctx context.Context, org *api.HankoOrganization) *api.AdoptionCandidateStatus {
	candidate := readOrganizationCandidate(ctx, c.reader, c.kc, org, c.provider, c.normalize)
	if !c.identityVerified(ctx) {
		return c.failed()
	}
	return candidate
}

func (c *candidateRead) resourceServer(ctx context.Context, server *api.HankoResourceServer) *api.AdoptionCandidateStatus {
	state, err := readResourceServerAdoption(ctx, c.kube, c.reader, c.kc, server)
	if err != nil {
		return c.failed()
	}
	if !c.identityVerified(ctx) {
		return c.failed()
	}
	return resourceServerCandidate(server, c.provider, state)
}

// discover reads the single target into the inventory and reports whether the
// provider object could be read.
func (c *candidateRead) discover(ctx context.Context, reconciler *HankoImportReconciler, inventory *realmAdoptionInventory) bool {
	switch c.kind {
	case "application", adoptionKindServiceAccount:
		got, err := c.kc.ReadClientOwnership(ctx, c.realmName, c.clientID)
		if err != nil || got == nil {
			return false
		}
		inventory.clients = []keycloak.InventoryClient{{Application: got.Application, AuthorizationServicesEnabled: got.AuthorizationEnabled(), UnqualifiedNative: !got.QualifiedLeaf()}}
		reconciler.discoverClientInventory(ctx, c.kc, inventory, c.realmName, false)
	case "role":
		got, err := c.kc.GetRealmRole(ctx, c.realmName, c.clientID)
		if err != nil || got == nil {
			return false
		}
		inventory.roles = []keycloak.RealmRole{*got}
		reconciler.discoverInventoryRoles(ctx, c.kc, inventory, c.realmName)
	case "resource-server":
		got, err := c.kc.GetApplication(ctx, c.realmName, c.clientID)
		if err != nil || got == nil {
			return false
		}
		reconciler.discoverInventoryAuthorization(ctx, c.kc, inventory, c.realmName, keycloak.InventoryClient{Application: *got})
	}
	return true
}

func (c *candidateRead) inventoryItem(ctx context.Context) *api.AdoptionCandidateStatus {
	reconciler := &HankoImportReconciler{Client: c.kube, APIReader: c.reader}
	inventory := &realmAdoptionInventory{provider: c.provider, complete: true}
	if !c.discover(ctx, reconciler, inventory) {
		return c.failed()
	}
	reconciler.verifyInventoryIdentity(ctx, inventory, c.source, c.kc, *c.realm)
	operation := api.HankoImport{}
	operation.Namespace = c.object.GetNamespace()
	operation.Name = c.importName
	for _, item := range inventory.items {
		if c.kind == "application" && item.kind == adoptionKindServiceAccount {
			relabelInventoryItemApplication(item)
		}
		if item.kind != c.kind {
			continue
		}
		return c.itemCandidate(ctx, reconciler, &operation, inventory, item)
	}
	return c.failed()
}

func relabelInventoryItemApplication(item *adoptionInventoryItem) {
	item.kind = "application"
	for i := range item.observation.Facts {
		if item.observation.Facts[i].Domain == adoptionKindServiceAccount {
			item.observation.Facts[i].Domain = "application"
		}
	}
}

func (c *candidateRead) itemCandidate(ctx context.Context, reconciler *HankoImportReconciler, operation *api.HankoImport, inventory *realmAdoptionInventory, item *adoptionInventoryItem) *api.AdoptionCandidateStatus {
	if c.normalize {
		item.ownerID = ""
	}
	current, desired := reconciler.currentInventoryTarget(ctx, operation, item, c.object)
	if current.UID != c.target.UID || current.ImportRef != c.importName {
		return c.failed()
	}
	if c.normalize {
		for i, f := range item.observation.Facts {
			if f.Identity == item.id && f.Field == "owner" {
				item.observation.Facts[i].Value = textValue("unmarked")
				item.observation.Facts[i].Classification = adoption.Supported
			}
		}
	}
	p := c.provider
	p.ObjectIDs = item.ids
	item.observation.Complete = item.observation.Complete && inventory.complete
	item.observation.Findings = append(item.observation.Findings, inventory.findings...)
	return candidateStatus(adoption.Build(current, p, item.observation, desired))
}
