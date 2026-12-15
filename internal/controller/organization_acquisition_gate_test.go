package controller

import (
	"context"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const gateOrganizationsPath = "/admin/realms/acme/organizations"

func TestOrganizationAcquisitionHelpers(t *testing.T) {
	if state, reason := organizationRejectionOutcome(true, "x"); state != "Partial" || reason != "AdoptionPartial" {
		t.Fatalf("partial = %s/%s", state, reason)
	}
	if state, reason := organizationRejectionOutcome(false, "x"); state != "Conflict" || reason != "x" {
		t.Fatalf("conflict = %s/%s", state, reason)
	}
	snapshot := &keycloak.OrganizationOwnershipSnapshot{Organization: &keycloak.Organization{Attributes: map[string][]string{"k": {"native"}}}}
	snapshot.Group.Attributes = map[string][]string{"k": {"group"}}
	if organizationCheckpointAttributes(snapshot, true)["k"][0] != "native" || organizationCheckpointAttributes(snapshot, false)["k"][0] != "group" {
		t.Fatal("checkpoint attributes")
	}
}

func TestOrganizationRootGate(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		routes   map[string]string
		imported bool
		handled  bool
	}{
		{"unreadable organizations", map[string]string{gateOrganizationsPath: "!"}, false, true},
		{"feature absent on a hanko realm", map[string]string{}, false, false},
		{"feature absent on an imported realm", map[string]string{}, true, true},
		{"no native organization", map[string]string{gateOrganizationsPath: `[]`}, false, false},
		{"foreign native organization", map[string]string{gateOrganizationsPath: `[{"id":"org-1","alias":"acme"}]`, cleanupOrgPath: `{"id":"org-1","alias":"acme"}`}, false, true},
		{"adopted native organization", map[string]string{gateOrganizationsPath: `[{"id":"org-1","alias":"acme"}]`, cleanupOrgPath: `{"id":"org-1","alias":"acme","attributes":{"` + adoption.ReceiptKey + `":["r"]}}`}, false, true},
		{"owned native organization", map[string]string{gateOrganizationsPath: `[{"id":"org-1","alias":"acme"}]`, cleanupOrgPath: ownedOrganizationBody}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, org, _ := storedCleanupOrganization(t)
			if tc.imported {
				realm := &api.HankoRealm{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "auth", Labels: map[string]string{importedByLabel: "x"}}}
				if err := r.Create(ctx, realm); err != nil {
					t.Fatal(err)
				}
			}
			gate := r.organizationRootGate(ctx, org, cleanupProvider(t, tc.routes), adoption.Approval{})
			if (gate != nil && gate.handled) != tc.handled {
				t.Fatalf("gate = %+v", gate)
			}
		})
	}
}

func TestOrganizationManageGateRejectsBrokenAncestry(t *testing.T) {
	ctx := context.Background()
	r, org, _ := storedCleanupOrganization(t)
	org.Spec.ParentRef = "missing"
	if handled, _, _ := r.organizationManageGate(ctx, org, cleanupProvider(t, map[string]string{}), adoption.Approval{}); !handled {
		t.Fatal("broken ancestry accepted")
	}
}
