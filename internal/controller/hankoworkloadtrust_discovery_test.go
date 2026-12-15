package controller

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alien6-Studio/hankoshell-operator/internal/workloadtrust"
	"k8s.io/client-go/rest"
)

func TestReadWorkloadClusterDocument(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(`{"issuer":"https://cluster.example.test"}`))
		case "/invalid":
			_, _ = w.Write([]byte(`{"issuer":`))
		case "/large":
			_, _ = w.Write([]byte(`"` + strings.Repeat("x", workloadtrust.PublicDocumentLimit) + `"`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	ctx := context.Background()
	var document workloadtrust.DiscoveryDocument
	if err := readWorkloadClusterDocument(ctx, server.Client(), server.URL+"/ok", &document); err != nil || document.Issuer != "https://cluster.example.test" {
		t.Fatalf("document = %+v, %v", document, err)
	}
	for _, path := range []string{"/invalid", "/large", "/missing", "/\x00"} {
		if err := readWorkloadClusterDocument(ctx, server.Client(), server.URL+path, &document); err == nil {
			t.Errorf("%q accepted", path)
		}
	}
	if err := readWorkloadClusterDocument(ctx, server.Client(), "http://127.0.0.1:1/ok", &document); err == nil {
		t.Fatal("unreachable origin accepted")
	}
}

func TestCurrentWorkloadDiscoveryRefusals(t *testing.T) {
	documents := map[string]string{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := documents[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	r := &HankoWorkloadTrustReconciler{ClusterConfig: &rest.Config{Host: server.URL, TLSClientConfig: rest.TLSClientConfig{CAData: ca}}}
	intent := workloadtrust.Intent{Issuer: "https://cluster.example.test"}
	ctx := context.Background()
	discover := func() string {
		_, err := r.currentWorkloadDiscovery(ctx, intent)
		return trustReason(err)
	}
	if reason := discover(); reason != "DiscoverySourceMismatch" {
		t.Fatalf("missing discovery = %s", reason)
	}
	documents["/.well-known/openid-configuration"] = `{"issuer":"https://other.example.test","jwks_uri":"https://cluster.example.test/jwks"}`
	if reason := discover(); reason != "DiscoverySourceMismatch" {
		t.Fatalf("foreign issuer = %s", reason)
	}
	documents["/.well-known/openid-configuration"] = `{"issuer":"https://cluster.example.test","jwks_uri":"https://cluster.example.test/jwks"}`
	if reason := discover(); reason != "DiscoverySourceMismatch" {
		t.Fatalf("missing keys = %s", reason)
	}
	documents["/openid/v1/jwks"] = `{"keys":"invalid"}`
	if reason := discover(); reason != "DiscoverySourceMismatch" {
		t.Fatalf("invalid keys = %s", reason)
	}
	documents["/openid/v1/jwks"] = `{"keys":[{"kty":"RSA","kid":"public-key","n":"AQAB","e":"AQAB"}]}`
	if reason := discover(); reason != "DiscoverySourceMismatch" {
		t.Fatalf("unreachable public discovery = %s", reason)
	}
	r.ClusterConfig = &rest.Config{Host: "http://cluster.example.test"}
	if reason := discover(); reason != "AnchorMismatch" {
		t.Fatalf("insecure origin = %s", reason)
	}
}
