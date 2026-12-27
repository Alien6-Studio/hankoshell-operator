package keycloak

import (
	"context"
	"maps"
	"testing"
)

const smtpRealmPath = "/admin/realms/acme"

func smtpFixture(t *testing.T, stored map[string]any) (*storedRealmServer, func(step string, server *SMTPServer, writes int) map[string]any) {
	t.Helper()
	realm := map[string]any{"realm": "acme"}
	if stored != nil {
		realm[smtpServerField] = stored
	}
	fixture, client := newStoredRealmServer(t, map[string]map[string]any{smtpRealmPath: realm})
	return fixture, func(step string, server *SMTPServer, writes int) map[string]any {
		t.Helper()
		if err := client.UpdateRealm(context.Background(), "acme", RealmSpec{SMTP: server}); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		fixture.expectWrites(t, step, writes)
		settings, _ := fixture.stored[smtpRealmPath][smtpServerField].(map[string]any)
		return settings
	}
}

// maskStored replaces a stored credential the way Keycloak does on read.
func (fixture *storedRealmServer) maskStored(field string) {
	settings := maps.Clone(fixture.stored[smtpRealmPath][smtpServerField].(map[string]any))
	settings[field] = maskedSecret
	fixture.stored[smtpRealmPath][smtpServerField] = settings
}

func expectSMTP(t *testing.T, settings map[string]any, want map[string]string) {
	t.Helper()
	for key, value := range want {
		got, _ := settings[key].(string)
		if got != value {
			t.Fatalf("%s = %q, want %q in %v", key, got, value, settings)
		}
	}
}

func TestRealmSMTPPasswordIsWrittenOnlyWhenItChanges(t *testing.T) {
	fixture, apply := smtpFixture(t, map[string]any{"host": "old.example", "connectionTimeout": "5000"})
	server := SMTPServer{Host: "mail.example", Port: 587, StartTLS: true, From: "iam@example.com", Username: "mailer", Password: "first"}

	expectSMTP(t, apply("first write", &server, 1), map[string]string{
		"host": "mail.example", "port": "587", "starttls": "true", "ssl": "false", "from": "iam@example.com",
		"auth": "true", "authType": "basic", "user": "mailer", smtpPasswordField: "first", "connectionTimeout": "5000",
	})
	fixture.maskStored(smtpPasswordField)
	server.SecretApplied = true
	apply("converged", &server, 0)

	server.Password, server.SecretApplied = "second", false
	expectSMTP(t, apply("rotated credential", &server, 1), map[string]string{smtpPasswordField: "second"})

	fixture.maskStored(smtpPasswordField)
	server.SecretApplied, server.Host = true, "relay.example"
	expectSMTP(t, apply("changed host", &server, 1), map[string]string{"host": "relay.example", smtpPasswordField: "second"})

	open := SMTPServer{Host: "relay.example", Port: 25, From: "iam@example.com"}
	settings := apply("authentication removed", &open, 1)
	expectSMTP(t, settings, map[string]string{"auth": "false", "user": "", smtpPasswordField: "", "authType": "", "connectionTimeout": "5000"})
	apply("converged without authentication", &open, 0)
	apply("no longer declared", nil, 0)
}

func TestRealmSMTPOAuth2ReplacesPassword(t *testing.T) {
	fixture, apply := smtpFixture(t, map[string]any{"auth": "true", "authType": "basic", smtpPasswordField: maskedSecret})
	server := SMTPServer{
		Host: "mail.example", Port: 465, ImplicitTLS: true, From: "iam@example.com", Username: "mailer",
		OAuth2: &SMTPOAuth2{TokenURL: "https://login.example/token", ClientID: "mail", Scope: "send", ClientSecret: "client-secret"},
	}
	settings := apply("first write", &server, 1)
	expectSMTP(t, settings, map[string]string{
		"ssl": "true", "starttls": "false", "authType": "token", "authTokenUrl": "https://login.example/token",
		"authTokenClientId": "mail", "authTokenScope": "send", smtpClientSecretField: "client-secret", smtpPasswordField: "",
	})
	fixture.maskStored(smtpClientSecretField)
	server.SecretApplied = true
	apply("converged", &server, 0)
}

func TestRealmSMTPVaultExpressionConverges(t *testing.T) {
	_, apply := smtpFixture(t, nil)
	server := SMTPServer{Host: "mail.example", Port: 587, StartTLS: true, From: "iam@example.com", Username: "mailer", Password: VaultExpression("smtp")}
	expectSMTP(t, apply("first write", &server, 1), map[string]string{smtpPasswordField: "${vault.smtp}"})
	apply("converged", &server, 0)
}
