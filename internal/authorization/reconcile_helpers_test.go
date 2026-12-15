package authorization

import (
	"errors"
	"strings"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/iamcontract"
)

func TestStorageValid(t *testing.T) {
	if !storageValid(strings.Repeat("a", 255)) || storageValid(strings.Repeat("a", 256)) || storageValid("\xff") {
		t.Fatal("storage bounds")
	}
}

func TestResourceStorageValid(t *testing.T) {
	if !resourceStorageValid(Resource{Name: "n", URIs: []string{"/a"}}) {
		t.Fatal("valid resource rejected")
	}
	for _, uri := range []string{"", "bad\x01", strings.Repeat("a", 256)} {
		if resourceStorageValid(Resource{Name: "n", URIs: []string{uri}}) {
			t.Fatalf("uri %q must be rejected", uri)
		}
	}
	if resourceStorageValid(Resource{Name: strings.Repeat("a", 256)}) {
		t.Fatal("long name must be rejected")
	}
}

func TestValidatePrincipals(t *testing.T) {
	bad := [][]Principal{
		{{Kind: "realm_role"}},
		{{Kind: "realm_role", Ref: "a"}, {Kind: "realm_role", Ref: "a"}},
		{{Kind: "realm_role", Ref: "a", IncludeDescendants: true}},
	}
	for _, principals := range bad {
		if err := validatePrincipals(principals); !errors.Is(err, iamcontract.ErrRejected) {
			t.Fatalf("expected rejection for %v, got %v", principals, err)
		}
	}
	if err := validatePrincipals([]Principal{{Kind: "organization", Ref: "a", IncludeDescendants: true}, {Kind: "realm_role", Ref: "a"}}); err != nil {
		t.Fatal(err)
	}
}
