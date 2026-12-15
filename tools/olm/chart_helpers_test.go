package main

import (
	"errors"
	"io"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func TestNextChartObject(t *testing.T) {
	decoder := yaml.NewYAMLOrJSONDecoder(strings.NewReader("---\n---\nkind: Deployment\n"), 1024)
	var kinds []string
	for {
		object, err := nextChartObject(decoder)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if object == nil {
			continue
		}
		kinds = append(kinds, object.GetKind())
	}
	if len(kinds) != 1 || kinds[0] != "Deployment" {
		t.Fatalf("unexpected kinds %v", kinds)
	}
}

func TestMutatesDeployments(t *testing.T) {
	if !mutatesDeployments(rbacv1.PolicyRule{Resources: []string{"deployments"}, Verbs: []string{"patch"}}) {
		t.Fatal("patch on deployments must be flagged")
	}
	if mutatesDeployments(rbacv1.PolicyRule{Resources: []string{"deployments"}, Verbs: []string{"get"}}) {
		t.Fatal("read-only access must not be flagged")
	}
	if mutatesDeployments(rbacv1.PolicyRule{Resources: []string{"pods"}, Verbs: []string{"delete"}}) {
		t.Fatal("other resources must not be flagged")
	}
}

func TestWithoutDeploymentName(t *testing.T) {
	got := withoutDeploymentName([]string{deploymentName, "other"})
	if len(got) != 1 || got[0] != "other" {
		t.Fatalf("unexpected %v", got)
	}
	if got := withoutDeploymentName(nil); got == nil || len(got) != 0 {
		t.Fatalf("expected empty non-nil slice, got %#v", got)
	}
}
