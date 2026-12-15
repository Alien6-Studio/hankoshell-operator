package controller

import (
	"context"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func cloneOperationFixture() (*api.HankoOperation, *api.HankoKeycloakInstance) {
	op, instance := operationRecoveryFixture()
	op.Spec.Type, op.Spec.DBSwitch = api.OperationClone, nil
	op.Spec.Clone = &api.CloneSpec{TargetName: "copy"}
	op.Status.IntentHash = operationIntentHash(op)
	op.Status.Steps = initSteps(op.Spec.Type)
	return op, instance
}

func TestOperationCloneValidationTarget(t *testing.T) {
	ctx := context.Background()
	now := metav1.Now()
	r := &HankoOperationReconciler{Client: operationChildTestClient(t)}

	op, instance := cloneOperationFixture()
	op.Status.Steps = nil
	step := &api.OperationStep{Name: "Validation"}
	if _, _, err := r.advanceValidationStep(ctx, op, instance, step, &now); err != nil || step.Status != "Failed" || step.Message != "missing target identity checkpoint" {
		t.Fatalf("missing checkpoint = %+v, %v", step, err)
	}

	op, instance = cloneOperationFixture()
	for i := range op.Status.Steps {
		if op.Status.Steps[i].Name == "CreateTarget" {
			op.Status.Steps[i].ChildUID = "vanished"
		}
	}
	step = &api.OperationStep{Name: "Validation"}
	if _, _, err := r.advanceValidationStep(ctx, op, instance, step, &now); err != nil || step.Status != "Failed" {
		t.Fatalf("vanished target = %+v, %v", step, err)
	}

	op.Status.IntentHash = ""
	step = &api.OperationStep{Name: "Validation"}
	if _, _, err := r.advanceValidationStep(ctx, op, instance, step, &now); err == nil {
		t.Fatal("target read without identity checkpoint accepted")
	}
}

func TestOperationImportStepRefusals(t *testing.T) {
	ctx := context.Background()
	now := metav1.Now()
	r := &HankoOperationReconciler{Client: operationChildTestClient(t)}

	op, _ := cloneOperationFixture()
	op.Spec.Clone = nil
	step := &api.OperationStep{Name: "Import"}
	if _, _, err := r.advanceImportStep(ctx, op, step, &now); err != nil || step.Message != "missing clone specification" {
		t.Fatalf("missing clone = %+v, %v", step, err)
	}

	op, _ = cloneOperationFixture()
	step = &api.OperationStep{Name: "Import", ChildUID: "vanished"}
	if _, _, err := r.advanceImportStep(ctx, op, step, &now); err != nil || step.Status != "Failed" {
		t.Fatalf("vanished import = %+v, %v", step, err)
	}

	op.Status.IntentHash = ""
	step = &api.OperationStep{Name: "Import"}
	if _, _, err := r.advanceImportStep(ctx, op, step, &now); err == nil {
		t.Fatal("import without identity checkpoint accepted")
	}
}
