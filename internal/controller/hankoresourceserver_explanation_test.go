package controller

import (
	"context"
	"errors"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/authorization"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// provenanceDriver echoes organization groups until failAfter reads and can
// return a different role provenance on its confirming read.
type provenanceDriver struct {
	explanationOnlyDriver
	groupReads, failAfter, roleReads int
	unstableRoles                    bool
}

func (d *provenanceDriver) ReadOrganizationGroup(_ context.Context, _ string, g authorization.OrganizationGroup) (authorization.OrganizationGroup, error) {
	d.groupReads++
	if d.failAfter != 0 && d.groupReads > d.failAfter {
		return authorization.OrganizationGroup{}, errors.New("unreadable")
	}
	return g, nil
}

func (d *provenanceDriver) ReadRoleProvenance(context.Context, string, []authorization.VerifiedOrganization, []authorization.RoleDeclaration) ([]authorization.RoleBinding, []authorization.Finding) {
	d.roleReads++
	if d.unstableRoles && d.roleReads > 1 {
		return nil, []authorization.Finding{authorization.ExplanationFinding("ProvenanceReadUnavailable")}
	}
	return []authorization.RoleBinding{}, nil
}

func explanationOrganization() *api.HankoOrganization {
	org := &api.HankoOrganization{ObjectMeta: metav1.ObjectMeta{Name: "team", Namespace: "auth", UID: "team-uid", Generation: 1},
		Spec: api.HankoOrganizationSpec{RealmRef: "realm", Name: "Team"}}
	org.Status.ObservedGeneration, org.Status.GroupID, org.Status.GroupPath = 1, "g1", "/Team"
	org.Status.Conditions = []metav1.Condition{{Type: "Synced", Status: metav1.ConditionTrue, ObservedGeneration: 1}}
	return org
}

func explanationServer() *api.HankoResourceServer {
	obj := rsaTarget()
	obj.Spec.Permissions = []api.AuthorizationPermission{{Name: "read", Principals: []api.AuthorizationPrincipal{
		{Kind: "realm_role", Ref: "reader"}, {Kind: "organization", Ref: "team", IncludeDescendants: true}}}}
	return obj
}

func TestExplanationEvidenceVerifiesOrganizationsAndRoles(t *testing.T) {
	ctx := context.Background()
	realm := &api.HankoRealm{ObjectMeta: metav1.ObjectMeta{Name: "realm", Namespace: "auth"}, Spec: api.HankoRealmSpec{Roles: []api.RealmRole{{Name: "reader", Composites: []string{"viewer"}}}}}
	role := &api.HankoRole{ObjectMeta: metav1.ObjectMeta{Name: "editor", Namespace: "auth"}, Spec: api.HankoRoleSpec{RealmRef: "realm", Name: "editor", Composites: []string{"reader", "viewer"}}}
	r := &HankoResourceServerReconciler{Client: controllerTestClient(controllerTestScheme(t), explanationOrganization(), realm, role)}
	evidence := r.explanationEvidence(ctx, explanationServer(), &provenanceDriver{}, nil)
	if !evidence.Complete || len(evidence.Organizations) != 1 || evidence.Roles == nil {
		t.Fatalf("current provenance = %+v", evidence)
	}
	if evidence := r.explanationEvidence(ctx, explanationServer(), &provenanceDriver{unstableRoles: true}, nil); evidence.Complete || evidence.Roles != nil {
		t.Fatalf("unstable roles = %+v", evidence)
	}
	if evidence := r.explanationEvidence(ctx, explanationServer(), &provenanceDriver{failAfter: 1}, nil); evidence.Complete || evidence.Roles != nil {
		t.Fatalf("stale group = %+v", evidence)
	}
	if evidence := r.explanationEvidence(ctx, explanationServer(), &provenanceDriver{failAfter: -1}, nil); evidence.Complete {
		t.Fatalf("unreadable group = %+v", evidence)
	}
}

func TestExplanationEvidenceWithoutRealmDeclarations(t *testing.T) {
	r := &HankoResourceServerReconciler{Client: controllerTestClient(controllerTestScheme(t), explanationOrganization())}
	if evidence := r.explanationEvidence(context.Background(), explanationServer(), &provenanceDriver{}, nil); evidence.Complete || evidence.Roles != nil {
		t.Fatalf("missing realm = %+v", evidence)
	}
}
