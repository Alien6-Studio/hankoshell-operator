package controller

import (
	"context"
	"time"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/observability"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const operationalInventoryLimit = 1000

// OperationalInventory makes at most three namespace-scoped, limited API reads
// every 30 seconds on the elected replica. It never reads Secrets or retains CRs.
type OperationalInventory struct {
	reader    client.Reader
	namespace string
}

func NewOperationalInventory(reader client.Reader, namespace string) *OperationalInventory {
	return &OperationalInventory{reader: reader, namespace: namespace}
}
func (*OperationalInventory) NeedLeaderElection() bool { return true }
func (i *OperationalInventory) Start(ctx context.Context) error {
	defer observability.Default.Inventory(false, nil, nil, nil)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		i.sample(ctx, time.Now())
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// listInventory lists every kind within the inventory limit. It reports false
// when a list fails or is truncated.
func (i *OperationalInventory) listInventory(ctx context.Context, lists ...client.ObjectList) bool {
	opts := []client.ListOption{client.InNamespace(i.namespace), client.Limit(operationalInventoryLimit)}
	for _, list := range lists {
		if err := i.reader.List(ctx, list, opts...); err != nil || list.GetContinue() != "" {
			return false
		}
	}
	return true
}

// instancePhaseState maps an instance phase to its inventory state.
func instancePhaseState(phase string) string {
	switch phase {
	case "Ready":
		return "ready"
	case "Degraded", "Error":
		return "degraded"
	}
	return "pending"
}

// recordRotation counts the rotation state of one object and tracks the
// longest overdue delay per kind.
func recordRotation(rotations map[string]map[string]int, overdue map[string]float64, now time.Time, kind string, enabled bool, next *metav1.Time, conditions []metav1.Condition) {
	if !enabled {
		return
	}
	if rotations[kind] == nil {
		rotations[kind] = map[string]int{}
	}
	state := "scheduled"
	if next != nil && now.After(next.Time) {
		state = "overdue"
		overdue[kind] = max(overdue[kind], now.Sub(next.Time).Seconds())
	}
	if rotationConditionFailed(conditions) {
		state = "failed"
	}
	rotations[kind][state]++
}

// rotationConditionFailed reports whether a condition records a failed rotation.
func rotationConditionFailed(conditions []metav1.Condition) bool {
	for _, condition := range conditions {
		if condition.Status == metav1.ConditionFalse && (condition.Type == "CredentialRotationReady" || condition.Reason == "SecretRotationFailed" || condition.Reason == "SecretRotationRecoveryRequired" || condition.Reason == "RotationFailed") {
			return true
		}
	}
	return false
}

func (i *OperationalInventory) sample(parent context.Context, now time.Time) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	instances := &api.HankoKeycloakInstanceList{}
	apps := &api.HankoApplicationList{}
	accounts := &api.HankoServiceAccountList{}
	if !i.listInventory(ctx, instances, apps, accounts) {
		observability.Default.Inventory(false, nil, nil, nil)
		return
	}
	// Defend against readers ignoring Limit without processing a partial snapshot.
	if len(instances.Items) > operationalInventoryLimit || len(apps.Items) > operationalInventoryLimit || len(accounts.Items) > operationalInventoryLimit {
		observability.Default.Inventory(false, nil, nil, nil)
		return
	}
	states := map[string]int{}
	rotations := map[string]map[string]int{}
	overdue := map[string]float64{}
	rotation := func(kind string, enabled bool, next *metav1.Time, conditions []metav1.Condition) {
		recordRotation(rotations, overdue, now, kind, enabled, next, conditions)
	}
	for index := range instances.Items {
		item := &instances.Items[index]
		states[instancePhaseState(item.Status.Phase)]++
		rotation("HankoKeycloakInstance", item.Spec.RotateAdminCredentials, item.Status.NextCredentialRotation, item.Status.Conditions)
	}
	for index := range apps.Items {
		item := &apps.Items[index]
		rotation("HankoApplication", item.Spec.SecretRotationPolicy != nil && item.Spec.SecretRotationPolicy.Enabled, item.Status.NextRotation, item.Status.Conditions)
	}
	for index := range accounts.Items {
		item := &accounts.Items[index]
		rotation("HankoServiceAccount", item.Spec.SecretRotationPolicy != nil && item.Spec.SecretRotationPolicy.Enabled, item.Status.NextRotation, item.Status.Conditions)
	}
	observability.Default.Inventory(true, states, rotations, overdue)
}
