package controller

import (
	"context"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/authorization"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	missingClientsPath = "/admin/realms/acme/clients"
	missingClientPath  = missingClientsPath + "/client-uuid"
)

func TestResourceServerDeletionReleasesOnlyAProvenAbsentClient(t *testing.T) {
	for name, tc := range map[string]struct {
		withApplication bool
		recorded        string
		routes          map[string]string
		released        bool
	}{
		"application and client gone":         {recorded: "client-uuid", released: true},
		"application gone, client remains":    {recorded: "client-uuid", routes: map[string]string{missingClientPath: `{"id":"client-uuid"}`}},
		"application gone, client unreadable": {recorded: "client-uuid", routes: map[string]string{missingClientPath: "!"}},
		"application gone, nothing recorded":  {},
		"client gone":                         {withApplication: true, recorded: "client-uuid", routes: map[string]string{missingClientsPath: `[]`}, released: true},
		"client never recorded and gone":      {withApplication: true, routes: map[string]string{missingClientsPath: `[]`}, released: true},
		"client renamed":                      {withApplication: true, recorded: "client-uuid", routes: map[string]string{missingClientsPath: `[]`, missingClientPath: `{"id":"client-uuid"}`}},
		"client lookup fails":                 {withApplication: true, recorded: "client-uuid", routes: map[string]string{missingClientsPath: "!"}},
	} {
		t.Run(name, func(t *testing.T) {
			obj, objects := validResourceServerObjects(ModeManage)
			obj.Finalizers = []string{resourceServerFinalizerName}
			obj.DeletionTimestamp = &metav1.Time{Time: metav1.Now().Time}
			obj.Status.ProviderResourceServerID = tc.recorded
			if !tc.withApplication {
				objects = append(objects[:1:1], objects[2:]...)
			}
			driver := &recordingAuthorizationDriver{capabilities: supportedAuthorizationCapabilities()}
			backend := resourceServerClient(t, objects...)
			reconciler := &HankoResourceServerReconciler{
				Client: backend, Scheme: resourceServerScheme(t), Pool: keycloak.NewPool(cleanupProvider(t, tc.routes)),
				DriverFactory: func(string, map[string]string) authorization.Driver { return driver },
			}
			_, _ = reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
			var got api.HankoResourceServer
			err := backend.Get(context.Background(), client.ObjectKeyFromObject(obj), &got)
			if released := apierrors.IsNotFound(err); released != tc.released {
				t.Fatalf("released = %t (err %v), want %t; conditions %+v", released, err, tc.released, got.Status.Conditions)
			}
			if len(driver.deleted) != 0 {
				t.Fatalf("provider cleanup ran without a proven client: %+v", driver.deleted)
			}
		})
	}
}

func TestMissingClientRoleHoldsReconciliationButNotDeletion(t *testing.T) {
	org := cleanupOrganization()
	org.Spec.ClientRoles = []api.OrganizationClientRoles{{Client: "retired", Roles: []string{"reader"}}}
	absent := cleanupProvider(t, map[string]string{missingClientsPath: `[]`})
	if err := validateOrganizationEffectiveAuthorityRoles(context.Background(), org, "acme", absent); err == nil {
		t.Fatal("a live organization accepted a role of a missing client")
	}
	now := metav1.Now()
	org.DeletionTimestamp = &now
	if err := validateOrganizationEffectiveAuthorityRoles(context.Background(), org, "acme", absent); err != nil {
		t.Fatalf("missing client held the deletion: %v", err)
	}
	unreadable := cleanupProvider(t, map[string]string{missingClientsPath: "!"})
	if err := validateOrganizationEffectiveAuthorityRoles(context.Background(), org, "acme", unreadable); err == nil {
		t.Fatal("an unreadable client was treated as missing")
	}
}
