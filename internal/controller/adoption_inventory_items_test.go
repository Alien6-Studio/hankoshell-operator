package controller

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
)

func TestInventoryItemFailedRead(t *testing.T) {
	item := newInventoryItem("client", "realm", "id", "app")
	item.failedRead("client_read_failed", errors.New("boom"))
	if item.observation.Complete || item.observation.Truncated || !slices.Contains(desiredFindings(item), "client_read_failed") {
		t.Fatalf("plain failure = %+v", item.observation)
	}
	item.failedRead("client_read_failed", fmt.Errorf("wrapped: %w", keycloak.ErrAuthorizationReadLimit))
	if !item.observation.Truncated {
		t.Fatal("bounded read not marked truncated")
	}
	item.failedRead("client_read_failed", errors.New("later"))
	if !item.observation.Truncated {
		t.Fatal("truncation forgotten")
	}
}

func TestInventoryLimitAndOwnershipClass(t *testing.T) {
	inventory := &realmAdoptionInventory{limit: 1, complete: true}
	incomplete := newInventoryItem("client", "realm", "a", "a")
	incomplete.observation.Complete = false
	inventory.add(incomplete)
	if inventory.complete || inventory.truncated || len(inventory.items) != 1 {
		t.Fatalf("first add = %+v", inventory)
	}
	inventory.add(newInventoryItem("client", "realm", "b", "b"))
	if !inventory.truncated || len(inventory.items) != 1 {
		t.Fatalf("limit not enforced: %+v", inventory)
	}
	if (&realmAdoptionInventory{}).full() {
		t.Fatal("unbounded inventory reported full")
	}
	if ownershipAttributesClass(map[string][]string{"hanko.sh/owner-uid": {"x"}}) != "marked" || ownershipAttributesClass(map[string][]string{"other": {"x"}}) != "unmarked" {
		t.Fatal("ownership attribute class")
	}
}

func TestObserveAuthorizationObjects(t *testing.T) {
	item := newInventoryItem("resource-server", "realm", "rs", "api")
	observeAuthorizationResource(item, keycloak.InventoryAuthorizationResource{ID: "r1", Name: "docs", URIs: []string{"/docs"}, Type: "doc", Scopes: []keycloak.InventoryAuthorizationScope{{ID: "s1"}}})
	policy := rsaPolicy(t, `{"id":"p1","name":"readers","type":"role","roles":[{"id":"role-1","required":true}],"clients":["c1"],"groups":[{"id":"g1","extendChildren":true}],"config":{"code":"x"}}`)
	policy.Incomplete = true
	observeAuthorizationPolicy(item, policy)
	if !slices.Equal(item.ids, []string{"rs", "r1", "p1"}) {
		t.Fatalf("ids = %v", item.ids)
	}
	facts := desiredFields(item.observation.Facts)
	if !slices.Equal(facts[adoptionDomainAuthzResource+"/docs/scopes"].Value.Set, []string{"s1"}) {
		t.Fatalf("resource facts = %+v", facts)
	}
	principals := facts[adoptionDomainAuthzPolicy+"/readers/principals"]
	if principals.Classification != adoption.Preserved || !slices.Contains(principals.Value.Set, "role/role-1/required=true") || !slices.Contains(principals.Value.Set, "group/g1/descendants=true") || !slices.Contains(principals.Value.Set, "client/c1") {
		t.Fatalf("principals = %+v", principals)
	}
	if item.observation.Complete || !slices.Contains(desiredFindings(item), "authorization_policy_incomplete") {
		t.Fatalf("incomplete policy accepted: %+v", item.observation)
	}
	if _, ok := facts["resource-server/api/nativePresence"]; !ok {
		t.Fatalf("opaque configuration not recorded: %+v", facts)
	}
}

func TestFinalizeInventorySummaries(t *testing.T) {
	coverage := &api.ImportCoverage{Complete: true}
	summaries := finalizeInventorySummaries(coverage, []api.ImportInventoryReference{{Realm: "b", Kind: "client", ProviderID: "1"}, {Realm: "a", Kind: "role", ProviderID: "2"}})
	if summaries[0].Realm != "a" || !coverage.Complete || coverage.Truncated || !strings.HasPrefix(coverage.ObservationHash, "sha256:") {
		t.Fatalf("summaries = %+v, coverage = %+v", summaries, coverage)
	}
	coverage = &api.ImportCoverage{Complete: true, InventoryCount: adoption.MaxInventory + 1}
	many := make([]api.ImportInventoryReference, 200)
	for i := range many {
		many[i] = api.ImportInventoryReference{Realm: "r", Kind: "client", ProviderID: fmt.Sprintf("%03d", i)}
	}
	if summaries = finalizeInventorySummaries(coverage, many); len(summaries) != 128 || coverage.Complete || !coverage.Truncated {
		t.Fatalf("bounded summaries = %d, %+v", len(summaries), coverage)
	}
	coverage = &api.ImportCoverage{Complete: true}
	large := make([]api.ImportInventoryReference, 100)
	for i := range large {
		large[i] = api.ImportInventoryReference{Realm: strings.Repeat("r", 255), Kind: strings.Repeat("k", 64), ProviderID: fmt.Sprintf("%03d", i) + strings.Repeat("p", 3000)}
	}
	if summaries = finalizeInventorySummaries(coverage, large); len(summaries) >= 100 || !coverage.Truncated {
		t.Fatalf("byte-bounded summaries = %d, %+v", len(summaries), coverage)
	}
}

func TestInventoryClosureWalkLimits(t *testing.T) {
	walk := &inventoryClosureWalk{}
	root := inventoryQueuedRole{role: keycloak.RealmRole{ID: "root"}}
	if !walk.enqueueChildren(root, []keycloak.RealmRole{{ID: "c1", Name: "child", ContainerID: "realm"}}) || !slices.Equal(walk.direct, []string{"child"}) || len(walk.queue) != 1 {
		t.Fatalf("walk = %+v", walk)
	}
	if walk.enqueueChildren(walk.queue[0], []keycloak.RealmRole{{Name: "anonymous"}}) {
		t.Fatal("anonymous child accepted")
	}
	walk = &inventoryClosureWalk{edges: adoption.MaxEdges}
	if walk.enqueueChildren(root, []keycloak.RealmRole{{ID: "c1"}}) {
		t.Fatal("edge limit ignored")
	}
}
