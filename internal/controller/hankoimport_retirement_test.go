package controller

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
)

const retirementRealm = "/admin/realms/shared"

// retirementProvider serves fixed documents and applies deletions to them.
type retirementProvider struct {
	mu      sync.Mutex
	routes  map[string]string
	deleted []string
	body    string
}

func newRetirementProvider(t *testing.T) (*retirementProvider, string) {
	t.Helper()
	p := &retirementProvider{routes: map[string]string{
		retirementRealm:                                `{"id":"realm-1","realm":"shared"}`,
		retirementRealm + "/clients":                   `[]`,
		retirementRealm + "/roles":                     `[{"id":"r-1","name":"LEGACY"},{"id":"r-2","name":"PARENT","composite":true}]`,
		retirementRealm + "/roles/PARENT/composites":   `[]`,
		retirementRealm + "/roles/LEGACY":              `{"id":"r-1","name":"LEGACY"}`,
		retirementRealm + "/roles/LEGACY/users":        `[]`,
		retirementRealm + "/roles/LEGACY/groups":       `[]`,
		retirementRealm + "/group-by-path/old":         `{"id":"g-1","name":"old","path":"/old"}`,
		retirementRealm + "/group-by-path/old/team":    `{"id":"g-2","name":"team","path":"/old/team"}`,
		retirementRealm + "/groups/g-1":                `{"id":"g-1","name":"old","path":"/old"}`,
		retirementRealm + "/groups/g-2":                `{"id":"g-2","name":"team","path":"/old/team"}`,
		retirementRealm + "/groups/g-1/role-mappings":  `{}`,
		retirementRealm + "/groups/g-2/role-mappings":  `{}`,
		retirementRealm + "/groups/g-1/children":       `[]`,
		retirementRealm + "/groups/g-2/children":       `[]`,
		retirementRealm + "/groups/g-1/members":        `[]`,
		retirementRealm + "/groups/g-2/members":        `[]`,
		"/realms/master/protocol/openid-connect/token": `{"access_token":"fixture-token","expires_in":300}`,
	}}
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	return p, server.URL
}

func (p *retirementProvider) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := req.URL.Path
	body, found := p.routes[path]
	switch {
	case body == "!":
		w.WriteHeader(http.StatusInternalServerError)
	case !found:
		w.WriteHeader(http.StatusNotFound)
	case req.Method == http.MethodDelete:
		sent, _ := io.ReadAll(req.Body)
		p.body = string(sent)
		p.deleted = append(p.deleted, strings.TrimPrefix(path, retirementRealm))
		delete(p.routes, path)
		w.WriteHeader(http.StatusNoContent)
	default:
		_, _ = w.Write([]byte(body))
	}
}

func retirementOperation(entry api.RealmRetirement) *api.HankoImport {
	return &api.HankoImport{
		ObjectMeta: metav1.ObjectMeta{Name: "cleanup", Namespace: "test"},
		Spec:       api.HankoImportSpec{SourceRef: "source", Retire: []api.RealmRetirement{entry}},
	}
}

func reconcileRetirementOnce(t *testing.T, url string, op *api.HankoImport, objects ...client.Object) (ctrl.Result, *HankoImportReconciler) {
	t.Helper()
	kube := fake.NewClientBuilder().WithScheme(controllerTestScheme(t)).WithStatusSubresource(op).WithObjects(append(objects, op)...).
		WithInterceptorFuncs(namespacedListsOnly).Build()
	provisionImportTestSource(t, kube, op, url)
	r := &HankoImportReconciler{Client: kube, APIReader: kube}
	return retirementReconcile(t, r, op), r
}

// namespacedListsOnly refuses what the chart does not grant: cluster-wide lists.
var namespacedListsOnly = interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
	options := (&client.ListOptions{}).ApplyOptions(opts)
	if options.Namespace == "" {
		return apierrors.NewForbidden(schema.GroupResource{Group: "hanko.sh"}, "", errors.New("cluster-wide list"))
	}
	return c.List(ctx, list, opts...)
}}

func TestRetirementStopsWhenDeclarationsCannotBeRead(t *testing.T) {
	provider, url := newRetirementProvider(t)
	op := retirementOperation(api.RealmRetirement{Realm: "shared", RealmRoles: []string{"LEGACY"}, Groups: []string{"/old"}})
	kube := fake.NewClientBuilder().WithScheme(controllerTestScheme(t)).WithStatusSubresource(op).WithObjects(op).
		WithInterceptorFuncs(interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("no rights")
		}}).Build()
	provisionImportTestSource(t, kube, op, url)
	result := retirementReconcile(t, &HankoImportReconciler{Client: kube, APIReader: kube}, op)
	condition := meta.FindStatusCondition(op.Status.Conditions, retirementReady)
	if condition == nil || condition.Reason != "DeclarationsUnavailable" || result.RequeueAfter != requeueOnError {
		t.Fatalf("the refusal is not reported: %+v", op.Status)
	}
	if len(provider.deleted) != 0 || len(op.Status.Retirements) != 2 {
		t.Fatalf("deleted %v, status %+v", provider.deleted, op.Status.Retirements)
	}
}

func retirementReconcile(t *testing.T, r *HankoImportReconciler, op *api.HankoImport) ctrl.Result {
	t.Helper()
	key := client.ObjectKeyFromObject(op)
	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Get(context.Background(), key, op); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRetirementDeletesOnlyNamedUnusedObjects(t *testing.T) {
	provider, url := newRetirementProvider(t)
	op := retirementOperation(api.RealmRetirement{Realm: "shared", RealmRoles: []string{"LEGACY", "GONE"}, Groups: []string{"/old", "/old/team"}})
	result, r := reconcileRetirementOnce(t, url, op)
	if want := []string{"/groups/g-2", "/groups/g-1", "/roles/LEGACY"}; !slices.Equal(provider.deleted, want) {
		t.Fatalf("deleted %v, want children, parents, then roles %v", provider.deleted, want)
	}
	if op.Status.Phase != "Done" || result.RequeueAfter != 0 || !meta.IsStatusConditionTrue(op.Status.Conditions, retirementReady) {
		t.Fatalf("retirement did not complete: %+v", op.Status)
	}
	states := map[string]string{}
	for _, item := range op.Status.Retirements {
		states[item.Name] = item.State
		if (item.State == retirementRetired) != (item.RetiredAt != nil) {
			t.Fatalf("inconsistent deletion time: %+v", item)
		}
	}
	if states["LEGACY"] != retirementRetired || states["GONE"] != retirementAbsent || states["/old"] != retirementRetired {
		t.Fatalf("states %v", states)
	}
	retirementReconcile(t, r, op)
	if len(provider.deleted) != 3 {
		t.Fatal("a completed operation ran again")
	}
}

const (
	oldGroupGrants = `{"realmMappings":[{"id":"r-1","name":"LEGACY"}]}`
	oldGroup       = `{"id":"g-1","path":"/old"}`
	teamGroup      = `{"id":"g-2","path":"/old/team"}`
)

func TestRetirementRemovesRoleFromGroup(t *testing.T) {
	provider, url := newRetirementProvider(t)
	provider.routes[retirementRealm+"/groups/g-1/role-mappings"] = oldGroupGrants
	provider.routes[retirementRealm+"/groups/g-1/role-mappings/realm"] = "[]"
	op := retirementOperation(api.RealmRetirement{Realm: "shared", GroupRoles: []api.GroupRoleRetirement{
		{Group: "/old", RealmRole: "LEGACY"}, {Group: "/old/team", RealmRole: "LEGACY"}, {Group: "/gone", RealmRole: "LEGACY"},
	}})
	reconcileRetirementOnce(t, url, op)
	if want := []string{"/groups/g-1/role-mappings/realm"}; !slices.Equal(provider.deleted, want) {
		t.Fatalf("deleted %v, want only the grant %v", provider.deleted, want)
	}
	if want := `[{"id":"r-1","name":"LEGACY"}]`; !strings.Contains(provider.body, want) {
		t.Fatalf("removed %s, want %s", provider.body, want)
	}
	var states []string
	for _, item := range op.Status.Retirements {
		states = append(states, item.Group+" "+item.State)
	}
	if want := []string{"/old Retired", "/old/team Absent", "/gone Absent"}; !slices.Equal(states, want) || op.Status.Phase != "Done" {
		t.Fatalf("states %v, want %v", states, want)
	}
}

func TestRetirementDryRunReportsTheRealOutcome(t *testing.T) {
	grant := []api.GroupRoleRetirement{{Group: "/old", RealmRole: "LEGACY"}}
	for name, test := range map[string]struct {
		entry   api.RealmRetirement
		granted string
		reason  string
		message string
	}{
		"group retired too": {api.RealmRetirement{Groups: []string{"/old", "/old/team"}}, "[" + oldGroup + "," + teamGroup + "]", "", ""},
		"grant retired too": {api.RealmRetirement{GroupRoles: grant}, "[" + oldGroup + "]", "", ""},
		"other group":       {api.RealmRetirement{GroupRoles: grant}, "[" + oldGroup + "," + teamGroup + "]", "GroupsRemain", "1 group(s) still grant this role: /old/team"},
	} {
		t.Run(name, func(t *testing.T) {
			provider, url := newRetirementProvider(t)
			provider.routes[retirementRealm+"/groups/g-1/role-mappings"] = oldGroupGrants
			provider.routes[retirementRealm+"/groups/g-1/children"] = "[" + teamGroup + "]"
			provider.routes[retirementRealm+"/roles/LEGACY/groups"] = test.granted
			test.entry.Realm, test.entry.RealmRoles = "shared", []string{"LEGACY"}
			op := retirementOperation(test.entry)
			op.Spec.DryRun = true
			reconcileRetirementOnce(t, url, op)
			last := op.Status.Retirements[len(op.Status.Retirements)-1]
			if last.Kind != retirementRole || last.Reason != test.reason || test.message != "" && last.Message != test.message {
				t.Fatalf("role: %+v", last)
			}
			for _, item := range op.Status.Retirements[:len(op.Status.Retirements)-1] {
				if item.State != retirementEligible {
					t.Fatalf("not eligible: %+v", item)
				}
			}
			if len(provider.deleted) != 0 {
				t.Fatalf("dry run deleted %v", provider.deleted)
			}
		})
	}
}

func TestRemainingGroupsFitTheStatus(t *testing.T) {
	target := api.RetirementStatus{Realm: "shared", Kind: retirementRole, Name: "LEGACY"}
	if blockedByGroups(&target, "GroupsRemain", "group(s)", nil, false) {
		t.Fatal("blocked without a group")
	}
	if !blockedByGroups(&target, "GroupsRemain", "group(s)", nil, true) || !target.HoldersTruncated {
		t.Fatalf("a partial list was treated as complete: %+v", target)
	}
	blockedByGroups(&target, "GroupsRemain", "group(s)", slices.Repeat([]string{"/équipe"}, 100), false)
	if length := len([]rune(target.Message)); length != maxRetirementMessage {
		t.Fatalf("message has %d characters", length)
	}
}

func TestRetirementDryRunDeletesNothing(t *testing.T) {
	provider, url := newRetirementProvider(t)
	provider.routes[retirementRealm+"/groups/g-1/members"] = `[{"id":"private-user"}]`
	op := retirementOperation(api.RealmRetirement{Realm: "shared", RealmRoles: []string{"LEGACY"}, Groups: []string{"/old", "/old/team"}})
	op.Spec.DryRun = true
	reconcileRetirementOnce(t, url, op)
	if len(provider.deleted) != 0 || op.Status.Phase != "Done" {
		t.Fatalf("dry run deleted %v, status %+v", provider.deleted, op.Status)
	}
	var states []string
	for _, item := range op.Status.Retirements {
		states = append(states, item.State)
	}
	if !slices.Equal(states, []string{retirementEligible, retirementBlocked, retirementEligible}) {
		t.Fatalf("states %v", states)
	}
}

func TestRetirementBlocksWhatIsStillUsed(t *testing.T) {
	role := api.RealmRetirement{Realm: "shared", RealmRoles: []string{"LEGACY"}}
	group := api.RealmRetirement{Realm: "shared", Groups: []string{"/old"}}
	manyUsers := "[" + strings.TrimSuffix(strings.Repeat(`{"id":"private-user"},`, 101), ",") + "]"
	clientDocument := `{"id":"c-1","clientId":"app","protocol":"openid-connect"}`
	for name, test := range map[string]struct {
		entry   api.RealmRetirement
		routes  map[string]string
		reason  string
		holders int
	}{
		"users":       {role, map[string]string{"/roles/LEGACY/users": manyUsers}, "UsersRemain", 100},
		"groups":      {role, map[string]string{"/roles/LEGACY/groups": `[{"id":"g-1"}]`}, "GroupsRemain", 1},
		"realm roles": {role, map[string]string{"/roles/PARENT/composites": `[{"id":"r-1","name":"LEGACY"}]`}, "CompositeRemain", 1},
		"client roles": {role, map[string]string{
			"/clients": "[" + clientDocument + "]", "/clients/c-1": clientDocument,
			"/clients/c-1/roles":                  `[{"id":"cr-1","name":"admin","composite":true}]`,
			"/clients/c-1/roles/admin/composites": `[{"id":"r-1","name":"LEGACY"}]`,
		}, "CompositeRemain", 1},
		"grant of a platform role": {api.RealmRetirement{Realm: "shared", GroupRoles: []api.GroupRoleRetirement{{Group: "/old", RealmRole: "HANKO_FLEET_ADMIN"}}}, nil, "ProtectedRole", 0},
		"grant of a platform group": {
			api.RealmRetirement{Realm: "shared", GroupRoles: []api.GroupRoleRetirement{{Group: "/old", RealmRole: "LEGACY"}}},
			map[string]string{"/groups/g-1/role-mappings": `{"realmMappings":[{"id":"r-3","name":"HANKO_PLATFORM_ADMIN"}]}`}, "ProtectedRole", 0,
		},
		"other role":     {role, map[string]string{"/roles/LEGACY": `{"id":"r-9","name":"legacy"}`}, "IdentityMismatch", 0},
		"members":        {group, map[string]string{"/groups/g-1/members": `[{"id":"private-user"}]`}, "UsersRemain", 1},
		"subgroups":      {group, map[string]string{"/groups/g-1/children": `[{"id":"g-2","path":"/old/team"}]`}, "SubgroupsRemain", 1},
		"platform grant": {group, map[string]string{"/groups/g-1/role-mappings": `{"realmMappings":[{"id":"r-3","name":"HANKO_PLATFORM_ADMIN"}]}`}, "ProtectedRole", 0},
		"other group":    {group, map[string]string{"/group-by-path/old": `{"id":"g-1","path":"/Old"}`}, "IdentityMismatch", 0},
		"master":         {api.RealmRetirement{Realm: "master", RealmRoles: []string{"admin"}}, nil, "ProtectedRealm", 0},
		"platform role":  {api.RealmRetirement{Realm: "shared", RealmRoles: []string{"HANKO_FLEET_ADMIN"}}, nil, "ProtectedRole", 0},
		"default role":   {api.RealmRetirement{Realm: "shared", RealmRoles: []string{"default-roles-shared"}}, nil, "ProtectedRole", 0},
		"unknown realm":  {api.RealmRetirement{Realm: "shraed", RealmRoles: []string{"LEGACY"}}, nil, "RealmNotFound", 0},
	} {
		t.Run(name, func(t *testing.T) {
			provider, url := newRetirementProvider(t)
			for path, body := range test.routes {
				provider.routes[retirementRealm+path] = body
			}
			op := retirementOperation(test.entry)
			result, _ := reconcileRetirementOnce(t, url, op)
			got := op.Status.Retirements[0]
			if got.State != retirementBlocked || got.Reason != test.reason || got.Holders != test.holders || got.HoldersTruncated != (test.holders == 100) {
				t.Fatalf("result %+v", got)
			}
			if strings.Contains(got.Message, "private-user") {
				t.Fatal("status exposes a user")
			}
			if len(provider.deleted) != 0 || op.Status.Phase != "Applying" || result.RequeueAfter == 0 {
				t.Fatalf("blocked retirement deleted %v or stopped: %+v", provider.deleted, op.Status)
			}
		})
	}
}

func TestRetirementKeepsDeclaredObjects(t *testing.T) {
	object := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "test"} }
	for name, declaring := range map[string]client.Object{
		"role":         &api.HankoRole{ObjectMeta: object("r"), Spec: api.HankoRoleSpec{RealmRef: "shared", Name: "LEGACY"}},
		"composite":    &api.HankoRole{ObjectMeta: object("r"), Spec: api.HankoRoleSpec{RealmRef: "shared", Name: "X", Composites: []string{"LEGACY"}}},
		"realm":        &api.HankoRealm{ObjectMeta: object("shared"), Spec: api.HankoRealmSpec{Roles: []api.RealmRole{{Name: "LEGACY"}}}},
		"broker":       &api.HankoRealm{ObjectMeta: object("shared"), Spec: api.HankoRealmSpec{IdentityProviders: []api.RealmIdentityProvider{{Mappers: []api.RealmIdentityProviderMapper{{Config: map[string]string{"role": "LEGACY"}}}}}}},
		"scope":        &api.HankoApplication{ObjectMeta: object("a"), Spec: api.HankoApplicationSpec{RealmRef: "shared", RealmRoleScopes: []string{"LEGACY"}}},
		"mapping":      &api.HankoApplication{ObjectMeta: object("a"), Spec: api.HankoApplicationSpec{RealmRef: "shared", IdentityMappings: []api.ApplicationIdentityMapping{{Target: api.ApplicationIdentityMappingTarget{RealmRole: "LEGACY"}}}}},
		"organization": &api.HankoOrganization{ObjectMeta: object("o"), Spec: api.HankoOrganizationSpec{RealmRef: "shared", Roles: []string{"LEGACY"}}},
	} {
		t.Run(name, func(t *testing.T) {
			provider, url := newRetirementProvider(t)
			op := retirementOperation(api.RealmRetirement{Realm: "shared", RealmRoles: []string{"LEGACY"}})
			reconcileRetirementOnce(t, url, op, declaring)
			if got := op.Status.Retirements[0]; got.Reason != "StillDeclared" || len(provider.deleted) != 0 {
				t.Fatalf("declared role was not kept: %+v", got)
			}
		})
	}
	t.Run("organization group", func(t *testing.T) {
		provider, url := newRetirementProvider(t)
		provider.routes[retirementRealm+"/groups/g-1"] = `{"id":"g-1","path":"/old","attributes":{"hanko.sh/organization-uid":["org-uid"]}}`
		owner := &api.HankoOrganization{ObjectMeta: object("o")}
		owner.UID = types.UID("org-uid")
		op := retirementOperation(api.RealmRetirement{Realm: "shared", Groups: []string{"/old"}})
		reconcileRetirementOnce(t, url, op, owner)
		if got := op.Status.Retirements[0]; got.Reason != "StillDeclared" || len(provider.deleted) != 0 {
			t.Fatalf("owned group was not kept: %+v", got)
		}
	})
}

func TestRetirementReleasesRoleBeingDeletedAndResumes(t *testing.T) {
	provider, url := newRetirementProvider(t)
	provider.routes[retirementRealm+"/roles/LEGACY/users"] = "!"
	now := metav1.Now()
	stuck := &api.HankoRole{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "test", DeletionTimestamp: &now, Finalizers: []string{"hanko.sh/fixture"}},
		Spec:       api.HankoRoleSpec{RealmRef: "shared", Name: "LEGACY"},
	}
	op := retirementOperation(api.RealmRetirement{Realm: "shared", RealmRoles: []string{"LEGACY"}, Groups: []string{"/old"}})
	result, r := reconcileRetirementOnce(t, url, op, stuck)
	condition := meta.FindStatusCondition(op.Status.Conditions, retirementReady)
	if condition == nil || condition.Reason != "ProviderUnavailable" || result.RequeueAfter != requeueOnError || op.Status.Retirements[0].State != retirementRetired {
		t.Fatalf("partial progress was lost: %+v", op.Status)
	}
	provider.routes[retirementRealm+"/roles/LEGACY/users"] = `[]`
	retirementReconcile(t, r, op)
	if op.Status.Phase != "Done" || !slices.Equal(provider.deleted, []string{"/groups/g-1", "/roles/LEGACY"}) {
		t.Fatalf("retirement did not resume: %v %+v", provider.deleted, op.Status)
	}
}
