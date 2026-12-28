package controller

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hankoshv1alpha1 "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
)

const issuerDriftCheckInterval = 5 * time.Minute

// HankoIssuerReconciler validates declarative public issuers and publishes the
// canonical host in their status. The hankoShell API chart renders the
// host-to-realm registry from the validated declarations and is its only
// writer: this controller never touches a Deployment.
//
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoissuers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=hanko.sh,resources=hankoissuers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=hanko.sh,resources=hankorealms,verbs=get;list;watch
type HankoIssuerReconciler struct {
	client.Client
}

func (r *HankoIssuerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var issuer hankoshv1alpha1.HankoIssuer
	if err := r.Get(ctx, req.NamespacedName, &issuer); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	canonicalHost, validationErr, reconcileErr := r.validateIssuer(ctx, &issuer)
	if reconcileErr != nil {
		return ctrl.Result{RequeueAfter: requeueOnError}, reconcileErr
	}

	if validationErr != nil {
		if err := r.patchIssuerStatus(ctx, &issuer, "Error", "", "InvalidIssuer", validationErr.Error()); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: issuerDriftCheckInterval}, nil
	}

	if err := r.patchIssuerStatus(ctx, &issuer, "Ready", canonicalHost, "Configured", "public issuer host-to-realm binding is valid; the API release publishes it"); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: issuerDriftCheckInterval}, nil
}

func (r *HankoIssuerReconciler) validateIssuer(ctx context.Context, issuer *hankoshv1alpha1.HankoIssuer) (string, error, error) {
	canonicalHost, validationErr := normalizeIssuerHost(issuer.Spec.Host)
	if validationErr != nil {
		return canonicalHost, validationErr, nil
	}
	var realm hankoshv1alpha1.HankoRealm
	if err := r.Get(ctx, types.NamespacedName{Name: issuer.Spec.RealmRef, Namespace: issuer.Namespace}, &realm); err != nil {
		if apierrors.IsNotFound(err) {
			return canonicalHost, fmt.Errorf("referenced HankoRealm %q does not exist", issuer.Spec.RealmRef), nil
		}
		return canonicalHost, nil, err
	}
	return canonicalHost, nil, nil
}

func (r *HankoIssuerReconciler) patchIssuerStatus(ctx context.Context, issuer *hankoshv1alpha1.HankoIssuer, phase, host, reason, message string) error {
	patch := client.MergeFrom(issuer.DeepCopy())
	issuer.Status.Phase = phase
	issuer.Status.ConfiguredHost = host
	now := metav1.Now()
	issuer.Status.LastReconciled = &now
	conditionStatus := metav1.ConditionFalse
	if phase == "Ready" {
		conditionStatus = metav1.ConditionTrue
	}
	setCondition(&issuer.Status.Conditions, "Allowlisted", conditionStatus, reason, message)
	return r.Status().Patch(ctx, issuer, patch)
}

func normalizeIssuerHost(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, " \t\r\n,/@?#\\*") {
		return "", fmt.Errorf("host must be one exact authority without scheme, path, wildcard, or forwarding list")
	}
	if err := validateASCIIHost(raw); err != nil {
		return "", err
	}
	u, err := url.Parse("https://" + raw)
	if err != nil || u.Host != raw || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid issuer host %q", raw)
	}
	hostname := strings.ToLower(u.Hostname())
	if strings.HasSuffix(hostname, ".") {
		return "", fmt.Errorf("host must not have a trailing dot")
	}
	if err := validateDNSHostname(hostname); err != nil {
		return "", err
	}
	return normalizedHostPort(hostname, u.Port())
}

func validateASCIIHost(raw string) error {
	for _, character := range raw {
		if character > 127 {
			return fmt.Errorf("host must contain ASCII characters only")
		}
	}
	return nil
}

func validateDNSHostname(hostname string) error {
	if net.ParseIP(hostname) != nil || hostname == "localhost" {
		return nil
	}
	for _, label := range strings.Split(hostname, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid DNS hostname %q", hostname)
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return fmt.Errorf("invalid DNS hostname %q", hostname)
			}
		}
	}
	return nil
}

func normalizedHostPort(hostname, port string) (string, error) {
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid issuer port %q", port)
		}
		return net.JoinHostPort(hostname, port), nil
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]", nil
	}
	return hostname, nil
}

func (r *HankoIssuerReconciler) requestsForRealm(ctx context.Context, obj client.Object) []reconcile.Request {
	realm, ok := obj.(*hankoshv1alpha1.HankoRealm)
	if !ok {
		return nil
	}
	return r.issuerRequestsInNamespace(ctx, realm.Namespace, realm.Name)
}

func (r *HankoIssuerReconciler) issuerRequestsInNamespace(ctx context.Context, namespace, realmName string) []reconcile.Request {
	var issuers hankoshv1alpha1.HankoIssuerList
	if err := r.List(ctx, &issuers, client.InNamespace(namespace)); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(issuers.Items))
	for i := range issuers.Items {
		if issuers.Items[i].Spec.RealmRef != realmName {
			continue
		}
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{
			Name: issuers.Items[i].Name, Namespace: issuers.Items[i].Namespace,
		}})
	}
	return requests
}

// SetupWithManager registers the issuer and realm watches.
func (r *HankoIssuerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&hankoshv1alpha1.HankoIssuer{}, builder.WithPredicates(generationOrReconcileRequestChanged())).
		Watches(&hankoshv1alpha1.HankoRealm{}, handler.EnqueueRequestsFromMapFunc(r.requestsForRealm)).
		Complete(observeReconciler("HankoIssuer", r))
}
