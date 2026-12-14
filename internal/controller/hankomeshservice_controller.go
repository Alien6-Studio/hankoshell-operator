package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/workloadbinding"
)

// HankoMeshServiceReconciler resolves mutable names to the immutable
// Kubernetes and Hanko identity material consumed by a policy compiler.
//
// +kubebuilder:rbac:groups=hanko.sh,resources=hankomeshservices,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=hanko.sh,resources=hankomeshservices/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoresourceservers;hankoserviceaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=services;serviceaccounts;pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get
type HankoMeshServiceReconciler struct {
	client.Client
	APIReader     client.Reader
	WorkloadTrust *HankoWorkloadTrustReconciler
	// NodeReader deliberately bypasses controller-runtime's shared cache. A
	// cached Get lazily starts a cluster-wide Node informer and therefore needs
	// list/watch; the API reader preserves the reviewed nodes/get-only boundary.
	NodeReader client.Reader
	// EgressReader performs exact cross-namespace Service Gets without starting
	// an unrestricted informer. Helm grants it get-only Roles in reviewed
	// namespaces.
	EgressReader client.Reader
}

func (r *HankoMeshServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var meshService hankoshv1alpha1.HankoMeshService
	if err := r.Get(ctx, req.NamespacedName, &meshService); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	resolved, err := r.resolve(ctx, &meshService)
	if err != nil {
		return ctrl.Result{RequeueAfter: requeueOnError}, r.statusError(ctx, &meshService, err)
	}
	return r.statusReady(ctx, &meshService, resolved)
}

type resolvedMeshService struct {
	tenantID                  string
	clusterID                 string
	workloadID                string
	audience                  string
	realm                     string
	serviceUID                string
	workloadServiceAccountUID string
	workloadBindingRevision   string
	selectorSHA256            string
	enforcementMode           string
	receiverNodeUIDs          []string
	ports                     []hankoshv1alpha1.MeshServicePort
	egress                    []hankoshv1alpha1.ResolvedMeshServiceEgress
}

// resolve binds the registration to immutable Kubernetes identities. Every
// phase fails closed: any missing, stale, ambiguous or mismatching source
// aborts resolution instead of producing a partial result.
func (r *HankoMeshServiceReconciler) resolve(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService) (resolvedMeshService, error) {
	tenant, err := r.resolveMeshTenant(ctx, registration)
	if err != nil {
		return resolvedMeshService{}, err
	}
	identity, bindingRevision, err := r.resolveMeshIdentity(ctx, registration)
	if err != nil {
		return resolvedMeshService{}, err
	}
	resourceServer, err := r.resolveMeshResourceServer(ctx, registration, tenant, identity)
	if err != nil {
		return resolvedMeshService{}, err
	}
	service, ports, err := r.resolveMeshService(ctx, registration)
	if err != nil {
		return resolvedMeshService{}, err
	}
	enforcementMode, err := resolveMeshEnforcementMode(registration)
	if err != nil {
		return resolvedMeshService{}, err
	}
	resolvedEgress, err := r.resolveEgress(ctx, registration)
	if err != nil {
		return resolvedMeshService{}, err
	}
	workloadAccount, err := r.resolveMeshWorkloadAccount(ctx, registration, identity)
	if err != nil {
		return resolvedMeshService{}, err
	}
	receiverNodeUIDs, err := r.resolveMeshReceiverNodes(ctx, registration, service, workloadAccount)
	if err != nil {
		return resolvedMeshService{}, err
	}

	return resolvedMeshService{
		tenantID:                  tenant.Status.TenantID,
		clusterID:                 tenant.Status.ClusterID,
		workloadID:                identity.Spec.ClientID,
		audience:                  resourceServer.Spec.Audience,
		realm:                     identity.Spec.RealmRef,
		serviceUID:                string(service.UID),
		workloadServiceAccountUID: string(workloadAccount.UID),
		workloadBindingRevision:   bindingRevision,
		selectorSHA256:            hashServiceSelector(service.Spec.Selector),
		enforcementMode:           enforcementMode,
		receiverNodeUIDs:          receiverNodeUIDs,
		ports:                     ports,
		egress:                    resolvedEgress,
	}, nil
}

// resolveEgress validates each reviewed egress reference independently and
// fails closed on the first duplicate, unreadable or non-exact Service.
func (r *HankoMeshServiceReconciler) resolveEgress(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService) ([]hankoshv1alpha1.ResolvedMeshServiceEgress, error) {
	if len(registration.Spec.Egress) > 64 {
		return nil, errors.New("mesh service contains more than 64 reviewed egress Services")
	}
	resolved := make([]hankoshv1alpha1.ResolvedMeshServiceEgress, 0, len(registration.Spec.Egress))
	seen := make(map[string]struct{}, len(registration.Spec.Egress))
	for _, requested := range registration.Spec.Egress {
		key := requested.Namespace + "\x00" + requested.ServiceRef
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("duplicate reviewed egress Service %s/%s", requested.Namespace, requested.ServiceRef)
		}
		seen[key] = struct{}{}
		egress, err := r.resolveEgressService(ctx, registration, requested)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, egress)
	}
	sortResolvedEgress(resolved)
	return resolved, nil
}

func podReady(pod *corev1.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func validateMeshTenantOwnership(tenant *hankoshv1alpha1.HankoTenant, identity *hankoshv1alpha1.HankoServiceAccount, resourceServer *hankoshv1alpha1.HankoResourceServer) error {
	mode := tenant.Spec.IsolationMode
	if mode == "" {
		mode = "realm"
	}
	if mode == "realm" {
		if tenant.Spec.RealmRef == "" || identity.Spec.RealmRef != tenant.Spec.RealmRef || resourceServer.Spec.RealmRef != tenant.Spec.RealmRef {
			return fmt.Errorf("mesh identities do not belong to tenant realm %q", tenant.Spec.RealmRef)
		}
		return nil
	}
	if mode != "keycloak" && mode != "cluster" {
		return fmt.Errorf("tenant has unsupported isolation mode %q", mode)
	}
	for kind, labels := range map[string]map[string]string{
		"Hanko identity": identity.Labels, "Hanko resource server": resourceServer.Labels,
	} {
		if labels["hanko.sh/tenant"] != tenant.Name {
			return fmt.Errorf("%s is not bound to tenant %q", kind, tenant.Name)
		}
	}
	return nil
}

// resolveMeshPorts rejects every ambiguous mapping: out-of-range, unsupported
// protocol, duplicate or not exposed by the Kubernetes Service.
func resolveMeshPorts(requested []hankoshv1alpha1.MeshServicePort, available []corev1.ServicePort) ([]hankoshv1alpha1.MeshServicePort, error) {
	if len(requested) == 0 || len(requested) > 64 {
		return nil, errors.New("registered service requires between 1 and 64 exact ports")
	}
	seen := make(map[hankoshv1alpha1.MeshServicePort]struct{}, len(requested))
	resolved := append([]hankoshv1alpha1.MeshServicePort(nil), requested...)
	for _, port := range requested {
		if err := validateMeshPort(port, available, seen); err != nil {
			return nil, err
		}
	}
	sort.Slice(resolved, func(left, right int) bool {
		if resolved[left].Protocol == resolved[right].Protocol {
			return resolved[left].Port < resolved[right].Port
		}
		return resolved[left].Protocol < resolved[right].Protocol
	})
	return resolved, nil
}

func hashServiceSelector(selector map[string]string) string {
	keys := make([]string, 0, len(selector))
	for key := range selector {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		_, _ = hash.Write([]byte(key))
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(selector[key]))
		_, _ = hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func validateResolvedMeshIdentifier(label, value string) error {
	valid := len(value) > 0 && len(value) <= 255 && isASCIIAlphaNumeric(value[0])
	for index := 0; valid && index < len(value); index++ {
		character := value[index]
		valid = isASCIIAlphaNumeric(character) || character == '.' || character == '_' || character == ':' || character == '/' || character == '-'
	}
	if !valid || value == "*" {
		return fmt.Errorf("resolved %s is invalid for mesh policy", label)
	}
	return nil
}

func validateResolvedAudience(value string) error {
	valid := len(value) > 0 && len(value) <= 2048
	for index := 0; valid && index < len(value); index++ {
		character := value[index]
		valid = character >= 0x21 && character <= 0x7e && character != '*' && character != '\\'
	}
	if !valid {
		return errors.New("resolved resource-server audience is invalid for mesh policy")
	}
	return nil
}

func isASCIIAlphaNumeric(value byte) bool {
	return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || (value >= '0' && value <= '9')
}

func (r *HankoMeshServiceReconciler) statusError(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, reconcileErr error) error {
	patch := client.MergeFrom(registration.DeepCopy())
	registration.Status.Phase = "Error"
	registration.Status.ObservedGeneration = registration.Generation
	registration.Status.TenantID = ""
	registration.Status.ClusterID = ""
	registration.Status.WorkloadID = ""
	registration.Status.Audience = ""
	registration.Status.Realm = ""
	registration.Status.ServiceUID = ""
	registration.Status.WorkloadServiceAccountUID = ""
	registration.Status.SelectorSHA256 = ""
	registration.Status.EnforcementMode = ""
	registration.Status.ReceiverNodeUIDs = []string{}
	registration.Status.ResolvedPorts = nil
	registration.Status.ResolvedEgress = nil
	registration.Status.LastResolved = nil
	setCondition(&registration.Status.Conditions, "Attested", metav1.ConditionFalse, "InvalidBinding", reconcileErr.Error())
	if err := r.Status().Patch(ctx, registration, patch); err != nil {
		return errors.Join(reconcileErr, err)
	}
	return reconcileErr
}

func (r *HankoMeshServiceReconciler) statusReady(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, resolved resolvedMeshService) (ctrl.Result, error) {
	if r.APIReader != nil {
		var identity hankoshv1alpha1.HankoServiceAccount
		if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: registration.Namespace, Name: registration.Spec.IdentityRef}, &identity); err != nil {
			return ctrl.Result{RequeueAfter: workloadBindingPoll}, r.statusError(ctx, registration, workloadbinding.Failure("StaleSource"))
		}
		if (resolved.workloadBindingRevision != "") != workloadbinding.KubernetesMode(&identity) {
			return ctrl.Result{RequeueAfter: workloadBindingPoll}, r.statusError(ctx, registration, workloadbinding.Failure("StaleSource"))
		}
		if workloadbinding.KubernetesMode(&identity) {
			s, err := r.WorkloadTrust.requireActiveWorkloadBinding(ctx, &identity)
			if err != nil || s.plan.Revision() != resolved.workloadBindingRevision || s.account.Spec.ClientID != resolved.workloadID || s.workloadUID != resolved.workloadServiceAccountUID || identity.Spec.Authentication.Kubernetes.Workload.Namespace != registration.Namespace || identity.Spec.Authentication.Kubernetes.Workload.ServiceAccountRef != registration.Spec.WorkloadServiceAccountRef {
				return ctrl.Result{RequeueAfter: workloadBindingPoll}, r.statusError(ctx, registration, workloadbinding.Failure("StaleSource"))
			}
		}
	}
	patch := client.MergeFrom(registration.DeepCopy())
	now := metav1.Now()
	registration.Status.Phase = "Ready"
	registration.Status.ObservedGeneration = registration.Generation
	registration.Status.TenantID = resolved.tenantID
	registration.Status.ClusterID = resolved.clusterID
	registration.Status.WorkloadID = resolved.workloadID
	registration.Status.Audience = resolved.audience
	registration.Status.Realm = resolved.realm
	registration.Status.ServiceUID = resolved.serviceUID
	registration.Status.WorkloadServiceAccountUID = resolved.workloadServiceAccountUID
	registration.Status.SelectorSHA256 = resolved.selectorSHA256
	registration.Status.EnforcementMode = resolved.enforcementMode
	registration.Status.ReceiverNodeUIDs = append([]string{}, resolved.receiverNodeUIDs...)
	registration.Status.ResolvedPorts = resolved.ports
	registration.Status.ResolvedEgress = resolved.egress
	registration.Status.LastResolved = &now
	setCondition(&registration.Status.Conditions, "Attested", metav1.ConditionTrue, "ReferencesResolved", "Hanko and Kubernetes identities resolve to one explicit workload binding")
	if err := r.Status().Patch(ctx, registration, patch); err != nil {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("HankoMeshService binding resolved", "name", registration.Name, "workloadID", resolved.workloadID, "audience", resolved.audience)
	return ctrl.Result{RequeueAfter: workloadBindingPoll}, nil
}

func (r *HankoMeshServiceReconciler) enqueueNamespaceRegistrations(ctx context.Context, object client.Object) []reconcile.Request {
	var registrations hankoshv1alpha1.HankoMeshServiceList
	if err := r.List(ctx, &registrations, client.InNamespace(object.GetNamespace())); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(registrations.Items))
	for index := range registrations.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{
			Name: registrations.Items[index].Name, Namespace: registrations.Items[index].Namespace,
		}})
	}
	return requests
}

func (r *HankoMeshServiceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		r.APIReader = mgr.GetAPIReader()
	}
	requeueNamespace := handler.EnqueueRequestsFromMapFunc(r.enqueueNamespaceRegistrations)
	return ctrl.NewControllerManagedBy(mgr).
		For(&hankoshv1alpha1.HankoMeshService{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&hankoshv1alpha1.HankoServiceAccount{}, requeueNamespace).
		Watches(&hankoshv1alpha1.HankoResourceServer{}, requeueNamespace).
		Watches(&hankoshv1alpha1.HankoTenant{}, requeueNamespace).
		Watches(&corev1.Service{}, requeueNamespace).
		Watches(&corev1.ServiceAccount{}, requeueNamespace).
		Watches(&corev1.Pod{}, requeueNamespace).
		Complete(observeReconciler("HankoMeshService", r))
}
