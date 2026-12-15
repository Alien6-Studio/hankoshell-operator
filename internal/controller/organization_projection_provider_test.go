package controller

import (
	"context"
	"errors"
	"testing"
)

const ownedOrganizationBody = `{"id":"org-1","alias":"acme","attributes":{"hanko.sh/organization-name":["acme"],"hanko.sh/organization-namespace":["auth"],"hanko.sh/organization-uid":["org-uid"]}}`

func TestDiscoverRootOrganizationReference(t *testing.T) {
	ctx := context.Background()
	org := cleanupOrganization()
	org.Status.OrgID, org.Spec.Name = "", "Acme"
	owner := organizationGroupOwnershipAttributes(org)
	if err := discoverRootOrganizationReference(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme/organizations": "!"}), owner); err == nil {
		t.Fatal("unreadable organizations accepted")
	}
	if err := discoverRootOrganizationReference(ctx, org, cleanupProvider(t, map[string]string{"/admin/realms/acme/organizations": `[]`}), owner); err != nil || org.Status.OrgID != "" {
		t.Fatalf("absent organization = %q, %v", org.Status.OrgID, err)
	}
	listed := map[string]string{"/admin/realms/acme/organizations": `[{"id":"org-1","alias":"acme"}]`, cleanupOrgPath: `{"id":"org-1","alias":"acme","attributes":{"hanko.sh/organization-uid":["other"]}}`}
	if err := discoverRootOrganizationReference(ctx, org, cleanupProvider(t, listed), owner); !errors.Is(err, errRootOrganizationOwnership) {
		t.Fatalf("foreign organization = %v", err)
	}
	listed[cleanupOrgPath] = ownedOrganizationBody
	if err := discoverRootOrganizationReference(ctx, org, cleanupProvider(t, listed), owner); err != nil || org.Status.OrgID != "org-1" {
		t.Fatalf("owned organization = %q, %v", org.Status.OrgID, err)
	}
}

func TestDeleteOwnedNativeOrganizationRefusals(t *testing.T) {
	ctx := context.Background()
	r, org, _ := storedCleanupOrganization(t)
	owner := organizationGroupOwnershipAttributes(org)
	if err := r.deleteOwnedNativeOrganization(ctx, org, cleanupProvider(t, map[string]string{}), owner); err != nil {
		t.Fatalf("absent organization = %v", err)
	}
	if err := r.deleteOwnedNativeOrganization(ctx, org, cleanupProvider(t, map[string]string{cleanupOrgPath: "!"}), owner); err == nil {
		t.Fatal("unreadable organization accepted")
	}
	if err := r.deleteOwnedNativeOrganization(ctx, org, cleanupProvider(t, map[string]string{cleanupOrgPath: `{"id":"org-1"}`}), owner); !errors.Is(err, errRootOrganizationOwnership) {
		t.Fatalf("foreign organization = %v", err)
	}
	if err := r.deleteOwnedNativeOrganization(ctx, org, cleanupProvider(t, map[string]string{cleanupOrgPath: ownedOrganizationBody}), owner); err == nil {
		t.Fatal("surviving organization accepted")
	}
}

func TestDiscoverOrganizationGroupReference(t *testing.T) {
	ctx := context.Background()
	r, org, _ := storedCleanupOrganization(t)
	owner := organizationGroupOwnershipAttributes(org)
	groupPath := "/admin/realms/acme/group-by-path/Acme"
	if err := r.discoverOrganizationGroupReference(ctx, org, cleanupProvider(t, map[string]string{groupPath: "!"}), owner); err == nil {
		t.Fatal("unreadable group accepted")
	}
	if err := r.discoverOrganizationGroupReference(ctx, org, cleanupProvider(t, map[string]string{groupPath: `{"id":"g1","path":"/Acme"}`}), owner); !errors.Is(err, errOrganizationGroupOwnership) {
		t.Fatalf("foreign group = %v", err)
	}
	if err := r.discoverOrganizationGroupReference(ctx, org, cleanupProvider(t, map[string]string{}), owner); err != nil {
		t.Fatalf("absent group = %v", err)
	}
	org.Spec.ParentRef = "missing"
	if err := r.discoverOrganizationGroupReference(ctx, org, cleanupProvider(t, map[string]string{}), owner); err == nil {
		t.Fatal("missing parent accepted")
	}
}
