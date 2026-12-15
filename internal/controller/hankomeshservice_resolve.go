package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/workloadbinding"
)

// meshNamespaced addresses an object in the registration namespace.
func meshNamespaced(registration *hankoshv1alpha1.HankoMeshService, name string) types.NamespacedName {
	return types.NamespacedName{Name: name, Namespace: registration.Namespace}
}

// resolveMeshTenant requires a Synced Hub identity for the current tenant generation.
func (r *HankoMeshServiceReconciler) resolveMeshTenant(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService) (*hankoshv1alpha1.HankoTenant, error) {
	var tenant hankoshv1alpha1.HankoTenant
	if err := r.Get(ctx, meshNamespaced(registration, registration.Spec.TenantRef), &tenant); err != nil {
		return nil, fmt.Errorf("resolve Hanko tenant %q: %w", registration.Spec.TenantRef, err)
	}
	if tenant.Status.Phase != "Synced" || tenant.Status.ObservedGeneration != tenant.Generation || tenant.Status.TenantID == "" || tenant.Status.ClusterID == "" {
		return nil, fmt.Errorf("hanko tenant %q has no Synced Hub identity for generation %d", tenant.Name, tenant.Generation)
	}
	return &tenant, nil
}

// resolveMeshIdentity reads the workload identity, re-validating the active
// workload binding in Kubernetes mode, and returns the binding revision.
func (r *HankoMeshServiceReconciler) resolveMeshIdentity(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService) (*hankoshv1alpha1.HankoServiceAccount, string, error) {
	var identity hankoshv1alpha1.HankoServiceAccount
	identityReader := client.Reader(r.Client)
	if r.APIReader != nil {
		identityReader = r.APIReader
	}
	if err := identityReader.Get(ctx, meshNamespaced(registration, registration.Spec.IdentityRef), &identity); err != nil {
		return nil, "", fmt.Errorf("resolve Hanko identity %q: %w", registration.Spec.IdentityRef, err)
	}
	bindingRevision := ""
	if workloadbinding.KubernetesMode(&identity) {
		revision, err := r.requireMeshWorkloadBinding(ctx, registration, &identity)
		if err != nil {
			return nil, "", err
		}
		bindingRevision = revision
	}
	if identity.Status.Phase != "Ready" || identity.Status.ObservedGeneration != identity.Generation {
		return nil, "", fmt.Errorf("hanko identity %q has no Ready status for generation %d", identity.Name, identity.Generation)
	}
	if err := validateResolvedMeshIdentifier("workload ID", identity.Spec.ClientID); err != nil {
		return nil, "", err
	}
	return &identity, bindingRevision, nil
}

// requireMeshWorkloadBinding refreshes the identity through the direct reader,
// requires an active workload binding and rejects any workload mismatch.
func (r *HankoMeshServiceReconciler) requireMeshWorkloadBinding(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, identity *hankoshv1alpha1.HankoServiceAccount) (string, error) {
	if r.APIReader == nil || r.APIReader.Get(ctx, meshNamespaced(registration, registration.Spec.IdentityRef), identity) != nil {
		return "", workloadbinding.Failure("StaleSource")
	}
	binding, err := r.WorkloadTrust.requireActiveWorkloadBinding(ctx, identity)
	if err != nil {
		return "", err
	}
	w := identity.Spec.Authentication.Kubernetes.Workload
	if w.Namespace != registration.Namespace || w.ServiceAccountRef != registration.Spec.WorkloadServiceAccountRef {
		return "", workloadbinding.Failure("MeshWorkloadMismatch")
	}
	return binding.plan.Revision(), nil
}

// resolveMeshResourceServer requires a Ready resource server in the identity
// realm that belongs to the tenant and carries a valid audience.
func (r *HankoMeshServiceReconciler) resolveMeshResourceServer(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, tenant *hankoshv1alpha1.HankoTenant, identity *hankoshv1alpha1.HankoServiceAccount) (*hankoshv1alpha1.HankoResourceServer, error) {
	var resourceServer hankoshv1alpha1.HankoResourceServer
	if err := r.Get(ctx, meshNamespaced(registration, registration.Spec.ResourceServerRef), &resourceServer); err != nil {
		return nil, fmt.Errorf("resolve Hanko resource server %q: %w", registration.Spec.ResourceServerRef, err)
	}
	if resourceServer.Status.Phase != "Ready" || resourceServer.Status.ObservedGeneration != resourceServer.Generation {
		return nil, fmt.Errorf("hanko resource server %q has no Ready status for generation %d", resourceServer.Name, resourceServer.Generation)
	}
	if identity.Spec.RealmRef != resourceServer.Spec.RealmRef {
		return nil, fmt.Errorf("hanko identity and resource server belong to different realms %q and %q", identity.Spec.RealmRef, resourceServer.Spec.RealmRef)
	}
	if err := validateMeshTenantOwnership(tenant, identity, &resourceServer); err != nil {
		return nil, err
	}
	if err := validateResolvedAudience(resourceServer.Spec.Audience); err != nil {
		return nil, err
	}
	return &resourceServer, nil
}

// resolveMeshService requires an addressable Service with a pod selector and
// resolves the registered ports against it.
func (r *HankoMeshServiceReconciler) resolveMeshService(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService) (*corev1.Service, []hankoshv1alpha1.MeshServicePort, error) {
	var service corev1.Service
	if err := r.Get(ctx, meshNamespaced(registration, registration.Spec.ServiceRef), &service); err != nil {
		return nil, nil, fmt.Errorf("resolve Kubernetes Service %q: %w", registration.Spec.ServiceRef, err)
	}
	if service.UID == "" {
		return nil, nil, fmt.Errorf("kubernetes Service %q has no immutable UID", service.Name)
	}
	if service.Spec.Type == corev1.ServiceTypeExternalName {
		return nil, nil, errors.New("externalName Services cannot be registered for Continuum transport")
	}
	if len(service.Spec.Selector) == 0 {
		return nil, nil, errors.New("registered Kubernetes Service requires a non-empty pod selector")
	}
	ports, err := resolveMeshPorts(registration.Spec.Ports, service.Spec.Ports)
	if err != nil {
		return nil, nil, err
	}
	return &service, ports, nil
}

// resolveMeshEnforcementMode defaults to bidirectional and rejects unknown
// modes and caller egress on modes that cannot declare it.
func resolveMeshEnforcementMode(registration *hankoshv1alpha1.HankoMeshService) (string, error) {
	enforcementMode := registration.Spec.EnforcementMode
	if enforcementMode == "" {
		enforcementMode = "bidirectional"
	}
	if enforcementMode != "bidirectional" && enforcementMode != "ingressOnly" && enforcementMode != "egressOnly" && enforcementMode != "auditOnly" {
		return "", fmt.Errorf("unsupported enforcement mode %q", enforcementMode)
	}
	if (enforcementMode == "ingressOnly" || enforcementMode == "auditOnly") && len(registration.Spec.Egress) != 0 {
		return "", fmt.Errorf("%s mesh service cannot declare caller egress", enforcementMode)
	}
	return enforcementMode, nil
}

// resolveMeshWorkloadAccount reads the workload ServiceAccount (through the
// direct reader in Kubernetes mode) and requires an immutable, expected UID.
func (r *HankoMeshServiceReconciler) resolveMeshWorkloadAccount(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, identity *hankoshv1alpha1.HankoServiceAccount) (*corev1.ServiceAccount, error) {
	var workloadAccount corev1.ServiceAccount
	reader := client.Reader(r.Client)
	if workloadbinding.KubernetesMode(identity) {
		reader = r.APIReader
	}
	if err := reader.Get(ctx, meshNamespaced(registration, registration.Spec.WorkloadServiceAccountRef), &workloadAccount); err != nil {
		return nil, fmt.Errorf("resolve Kubernetes ServiceAccount %q: %w", registration.Spec.WorkloadServiceAccountRef, err)
	}
	if workloadbinding.KubernetesMode(identity) && string(workloadAccount.UID) != identity.Spec.Authentication.Kubernetes.Workload.ExpectedUID {
		return nil, workloadbinding.Failure("WorkloadUIDMismatch")
	}
	if workloadAccount.UID == "" {
		return nil, fmt.Errorf("kubernetes ServiceAccount %q has no immutable UID", workloadAccount.Name)
	}
	return &workloadAccount, nil
}

// resolveMeshReceiverNodes returns the sorted immutable UIDs of the Nodes
// hosting Ready pods selected by the Service.
func (r *HankoMeshServiceReconciler) resolveMeshReceiverNodes(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, service *corev1.Service, workloadAccount *corev1.ServiceAccount) ([]string, error) {
	var selectedPods corev1.PodList
	if err := r.List(ctx, &selectedPods, client.InNamespace(registration.Namespace), client.MatchingLabels(service.Spec.Selector)); err != nil {
		return nil, fmt.Errorf("list pods selected by Kubernetes Service %q: %w", service.Name, err)
	}
	receiverNodeNames, err := meshReceiverNodeNames(selectedPods.Items, workloadAccount.Name)
	if err != nil {
		return nil, err
	}
	nodeNames := make([]string, 0, len(receiverNodeNames))
	for nodeName := range receiverNodeNames {
		nodeNames = append(nodeNames, nodeName)
	}
	sort.Strings(nodeNames)
	return r.resolveMeshNodeUIDs(ctx, nodeNames)
}

// meshReceiverNodeNames collects the Nodes of Ready selected pods. Every live
// pod must use the workload ServiceAccount and no pod may use hostNetwork.
func meshReceiverNodeNames(pods []corev1.Pod, workloadAccountName string) (map[string]struct{}, error) {
	receiverNodeNames := make(map[string]struct{})
	for index := range pods {
		nodeName, ready, err := meshReceiverNodeName(&pods[index], workloadAccountName)
		if err != nil {
			return nil, err
		}
		if ready {
			receiverNodeNames[nodeName] = struct{}{}
		}
	}
	if len(receiverNodeNames) > 256 {
		return nil, errors.New("registered Service spans more than 256 Ready receiver nodes")
	}
	return receiverNodeNames, nil
}

// meshReceiverNodeName validates one selected pod. ready is false for
// terminal or not-yet-Ready pods, which contribute no receiver Node.
func meshReceiverNodeName(pod *corev1.Pod, workloadAccountName string) (nodeName string, ready bool, err error) {
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return "", false, nil
	}
	if pod.Spec.HostNetwork {
		return "", false, fmt.Errorf("selected pod %q uses hostNetwork and cannot receive a workload mesh identity", pod.Name)
	}
	accountName := pod.Spec.ServiceAccountName
	if accountName == "" {
		accountName = "default"
	}
	if accountName != workloadAccountName {
		return "", false, fmt.Errorf("selected pod %q uses Kubernetes ServiceAccount %q instead of %q", pod.Name, accountName, workloadAccountName)
	}
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning || !podReady(pod) {
		return "", false, nil
	}
	if pod.UID == "" {
		return "", false, fmt.Errorf("selected Ready pod %q has no immutable UID", pod.Name)
	}
	if pod.Spec.NodeName == "" {
		return "", false, fmt.Errorf("selected Ready pod %q is not assigned to a node", pod.Name)
	}
	return pod.Spec.NodeName, true, nil
}

// resolveMeshNodeUIDs reads each Node directly and requires unique, immutable UIDs.
func (r *HankoMeshServiceReconciler) resolveMeshNodeUIDs(ctx context.Context, nodeNames []string) ([]string, error) {
	receiverNodeUIDs := make([]string, 0, len(nodeNames))
	seenNodeUIDs := make(map[string]struct{}, len(nodeNames))
	for _, nodeName := range nodeNames {
		var node corev1.Node
		if r.NodeReader == nil {
			return nil, errors.New("direct Kubernetes Node reader is not configured")
		}
		if err := r.NodeReader.Get(ctx, types.NamespacedName{Name: nodeName}, &node); err != nil {
			return nil, fmt.Errorf("resolve Kubernetes Node %q: %w", nodeName, err)
		}
		if node.UID == "" {
			return nil, fmt.Errorf("kubernetes Node %q has no immutable UID", nodeName)
		}
		uid := string(node.UID)
		if _, duplicate := seenNodeUIDs[uid]; duplicate {
			return nil, errors.New("selected receiver Nodes have a duplicate immutable UID")
		}
		seenNodeUIDs[uid] = struct{}{}
		receiverNodeUIDs = append(receiverNodeUIDs, uid)
	}
	sort.Strings(receiverNodeUIDs)
	return receiverNodeUIDs, nil
}

// resolveEgressService resolves one reviewed egress Service. Cross-namespace
// references require the direct reader and every Service needs an exact ClusterIP.
func (r *HankoMeshServiceReconciler) resolveEgressService(ctx context.Context, registration *hankoshv1alpha1.HankoMeshService, requested hankoshv1alpha1.MeshServiceEgress) (hankoshv1alpha1.ResolvedMeshServiceEgress, error) {
	reader := client.Reader(r.Client)
	if requested.Namespace != registration.Namespace {
		if r.EgressReader == nil {
			return hankoshv1alpha1.ResolvedMeshServiceEgress{}, errors.New("direct Kubernetes egress Service reader is not configured")
		}
		reader = r.EgressReader
	}
	var service corev1.Service
	if err := reader.Get(ctx, types.NamespacedName{Namespace: requested.Namespace, Name: requested.ServiceRef}, &service); err != nil {
		return hankoshv1alpha1.ResolvedMeshServiceEgress{}, fmt.Errorf("resolve reviewed egress Service %s/%s: %w", requested.Namespace, requested.ServiceRef, err)
	}
	if service.UID == "" {
		return hankoshv1alpha1.ResolvedMeshServiceEgress{}, fmt.Errorf("reviewed egress Service %s/%s has no immutable UID", requested.Namespace, requested.ServiceRef)
	}
	if service.Spec.Type == corev1.ServiceTypeExternalName || service.Spec.ClusterIP == corev1.ClusterIPNone || service.Spec.ClusterIP == "" {
		return hankoshv1alpha1.ResolvedMeshServiceEgress{}, fmt.Errorf("reviewed egress Service %s/%s requires an exact ClusterIP", requested.Namespace, requested.ServiceRef)
	}
	ports, err := resolveMeshPorts(requested.Ports, service.Spec.Ports)
	if err != nil {
		return hankoshv1alpha1.ResolvedMeshServiceEgress{}, fmt.Errorf("resolve reviewed egress Service %s/%s: %w", requested.Namespace, requested.ServiceRef, err)
	}
	return hankoshv1alpha1.ResolvedMeshServiceEgress{
		Namespace: requested.Namespace, ServiceName: requested.ServiceRef,
		ServiceUID: string(service.UID), Ports: ports,
	}, nil
}

func sortResolvedEgress(resolved []hankoshv1alpha1.ResolvedMeshServiceEgress) {
	sort.Slice(resolved, func(left, right int) bool {
		if resolved[left].Namespace != resolved[right].Namespace {
			return resolved[left].Namespace < resolved[right].Namespace
		}
		return resolved[left].ServiceName < resolved[right].ServiceName
	})
}

// validateMeshPort checks one registered port: range, protocol, uniqueness and
// exposure by the Kubernetes Service. It records the port in seen.
func validateMeshPort(port hankoshv1alpha1.MeshServicePort, available []corev1.ServicePort, seen map[hankoshv1alpha1.MeshServicePort]struct{}) error {
	if port.Port < 1 || port.Port > 65535 || (port.Protocol != "TCP" && port.Protocol != "UDP") {
		return fmt.Errorf("invalid registered port %s/%d", port.Protocol, port.Port)
	}
	if _, exists := seen[port]; exists {
		return fmt.Errorf("duplicate registered port %s/%d", port.Protocol, port.Port)
	}
	seen[port] = struct{}{}
	if !slices.ContainsFunc(available, func(servicePort corev1.ServicePort) bool {
		protocol := servicePort.Protocol
		if protocol == "" {
			protocol = corev1.ProtocolTCP
		}
		return string(protocol) == port.Protocol && servicePort.Port == port.Port
	}) {
		return fmt.Errorf("registered port %s/%d is not exposed by the Kubernetes Service", port.Protocol, port.Port)
	}
	return nil
}
