package controller

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"testing"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/authentik"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func experimentalInputApp() *api.HankoApplication {
	return &api.HankoApplication{ObjectMeta: metav1.ObjectMeta{Name: "spa", Namespace: "auth", UID: "app-uid"}, Spec: api.HankoApplicationSpec{RealmRef: "portable", ClientID: "spa"}}
}

func experimentalInputConnection() authentik.Connection {
	id := "00000000-0000-4000-8000-000000000001"
	return authentik.Connection{SchemaVersion: 1, Provider: "authentik", Version: authentik.Version, Endpoint: "https://authentik.example.test", Realm: "portable", TokenSecret: "token", AuthorizationFlow: id, InvalidationFlow: id, SigningKey: id, ScopeMappings: []string{id}}
}

func TestReadExperimentalConnectionRefusals(t *testing.T) {
	ctx := context.Background()
	valid, _ := json.Marshal(experimentalInputConnection())
	for name, tc := range map[string]struct {
		data map[string]string
		ok   bool
	}{
		"valid":       {map[string]string{"connection.json": string(valid)}, true},
		"extra key":   {map[string]string{"connection.json": string(valid), "other": "x"}, false},
		"invalid":     {map[string]string{"connection.json": `{"schemaVersion":2}`}, false},
		"not json":    {map[string]string{"connection.json": "{"}, false},
		"missing map": {nil, false},
	} {
		objects := []corev1.ConfigMap{}
		if tc.data != nil {
			objects = append(objects, corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "conn", Namespace: "auth"}, Data: tc.data})
		}
		kube := controllerTestClient(controllerTestScheme(t))
		for i := range objects {
			if err := kube.Create(ctx, &objects[i]); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := readExperimentalConnection(ctx, kube, experimentalInputApp(), "conn")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestExperimentalCAVersions(t *testing.T) {
	ctx := context.Background()
	config := experimentalInputConnection()
	if versions, err := experimentalCAVersions(ctx, controllerTestClient(controllerTestScheme(t)), experimentalInputApp(), config, &tls.Config{}, []string{"a"}); err != nil || len(versions) != 1 {
		t.Fatalf("no CA = %v, %v", versions, err)
	}
	config.CASecret = "ca"
	if _, err := experimentalCAVersions(ctx, controllerTestClient(controllerTestScheme(t)), experimentalInputApp(), config, &tls.Config{}, nil); err == nil {
		t.Fatal("missing CA accepted")
	}
	garbage := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ca", Namespace: "auth"}, Data: map[string][]byte{"ca.crt": []byte("not a certificate")}}
	if _, err := experimentalCAVersions(ctx, controllerTestClient(controllerTestScheme(t), garbage), experimentalInputApp(), config, &tls.Config{}, nil); !errors.Is(err, authentik.ErrUnsupported) {
		t.Fatalf("unparsable CA err = %v", err)
	}
}

func TestExperimentalJournalAndDriver(t *testing.T) {
	app := experimentalInputApp()
	connection := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{UID: "conn-uid"}}
	config := experimentalInputConnection()
	journal, err := experimentalJournal(app, connection, config, "conn")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(journal)
	app.Annotations = map[string]string{providerJournalAnnotation: string(raw)}
	if _, err := experimentalJournal(app, connection, config, "conn"); err != nil {
		t.Fatalf("matching journal err = %v", err)
	}
	app.Annotations[providerJournalAnnotation] = `{"version":2}`
	if _, err := experimentalJournal(app, connection, config, "conn"); !errors.Is(err, authentik.ErrConflict) {
		t.Fatalf("foreign journal err = %v", err)
	}
	if driver, err := newExperimentalDriver(config, "token", &tls.Config{MinVersion: tls.VersionTLS13}); err != nil || driver == nil {
		t.Fatalf("driver = %v, %v", driver, err)
	}
	config.Endpoint = "http://insecure.example.test"
	if _, err := newExperimentalDriver(config, "token", &tls.Config{}); err == nil {
		t.Fatal("insecure endpoint accepted")
	}
}

func TestDeleteExperimentalApplicationRefusals(t *testing.T) {
	ctx := context.Background()
	app := experimentalInputApp()
	r := &HankoApplicationReconciler{Client: controllerTestClient(controllerTestScheme(t), app)}
	if result, err := r.deleteExperimentalApplication(ctx, &experimentalApplication{app: app}, true); err != nil || result.RequeueAfter != 0 {
		t.Fatalf("no finalizer = %+v, %v", result, err)
	}
}
