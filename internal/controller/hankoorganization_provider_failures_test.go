package controller

import (
	"context"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func storedCleanupOrganization(t *testing.T) (*HankoOrganizationReconciler, *api.HankoOrganization, client.Patch) {
	t.Helper()
	org := cleanupOrganization()
	org.Spec.Name = "Acme"
	r := &HankoOrganizationReconciler{Client: controllerTestClient(controllerTestScheme(t), org)}
	current := &api.HankoOrganization{}
	if err := r.Get(context.Background(), client.ObjectKeyFromObject(org), current); err != nil {
		t.Fatal(err)
	}
	return r, current, client.MergeFrom(current.DeepCopy())
}

func TestMapOrganizationRolesFailures(t *testing.T) {
	ctx := context.Background()
	kc := cleanupProvider(t, map[string]string{})
	r, org, patch := storedCleanupOrganization(t)
	if handled, _, err := r.mapOrganizationRoles(ctx, org, kc, patch, "group-1"); handled || err != nil {
		t.Fatalf("no roles = %v, %v", handled, err)
	}
	org.Spec.Roles = []string{"reader"}
	if handled, result, err := r.mapOrganizationRoles(ctx, org, kc, patch, "group-1"); !handled || err == nil || result.RequeueAfter != requeueOnError || conditionReason(org.Status.Conditions, "Synced") != "RolesFailed" {
		t.Fatalf("realm roles = %v, %+v, %v", handled, result, err)
	}
	r, org, patch = storedCleanupOrganization(t)
	org.Spec.ClientRoles = []api.OrganizationClientRoles{{Client: "app", Roles: []string{"editor"}}}
	if handled, _, err := r.mapOrganizationRoles(ctx, org, kc, patch, "group-1"); !handled || err == nil || conditionReason(org.Status.Conditions, "Synced") != "ClientRolesFailed" {
		t.Fatalf("client roles = %v, %v", handled, err)
	}
}

func TestEnsureRootOrganizationsEnabled(t *testing.T) {
	ctx := context.Background()
	org := cleanupOrganization()
	if err := ensureRootOrganizationsEnabled(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme": `{"organizationsEnabled":true}`}), true); err != nil {
		t.Fatalf("enabled foreign realm = %v", err)
	}
	if err := ensureRootOrganizationsEnabled(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme": `{"organizationsEnabled":false}`}), true); err == nil {
		t.Fatal("disabled foreign realm accepted")
	}
	if err := ensureRootOrganizationsEnabled(ctx, org, cleanupProvider(t, map[string]string{}), false); err == nil {
		t.Fatal("unreadable owned realm accepted")
	}
}

func TestReconcileOrganizationRootFailure(t *testing.T) {
	ctx := context.Background()
	r, org, patch := storedCleanupOrganization(t)
	_, handled, result, err := r.reconcileOrganizationRoot(ctx, org, cleanupProvider(t, map[string]string{}), patch)
	if !handled || err == nil || result.RequeueAfter != requeueOnError || conditionReason(org.Status.Conditions, "Organization") != "OrganizationFailed" {
		t.Fatalf("root = %v, %+v, %v", handled, result, err)
	}
}

func TestGuardProtectedOrganizationGroupLookups(t *testing.T) {
	ctx := context.Background()
	r, org, patch := storedCleanupOrganization(t)
	if handled, _, _ := r.guardProtectedOrganizationGroup(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme/organizations": "!"}), patch, "", nil); !handled {
		t.Fatal("unreadable organization alias accepted")
	}
	r, org, patch = storedCleanupOrganization(t)
	if handled, _, _ := r.guardProtectedOrganizationGroup(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme/organizations": `[{"id":"other","alias":"acme"}]`, "/admin/realms/acme/organizations/other": `{"id":"other","alias":"acme"}`}), patch, "", organizationGroupOwnershipAttributes(org)); !handled {
		t.Fatal("foreign organization alias accepted")
	}
	r, org, patch = storedCleanupOrganization(t)
	org.Spec.ParentRef = "parent"
	if handled, _, err := r.guardProtectedOrganizationGroup(ctx, org, cleanupProvider(t, map[string]string{}), patch, "/parent", nil); handled || err != nil {
		t.Fatalf("absent group = %v, %v", handled, err)
	}
	if handled, _, _ := r.guardProtectedOrganizationGroup(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme/group-by-path/parent/Acme": "!"}), patch, "/parent", nil); !handled {
		t.Fatal("unreadable group accepted")
	}
}
