package keycloak

import (
	"maps"
	"strconv"
)

const (
	smtpServerField       = "smtpServer"
	smtpPasswordField     = "password"
	smtpClientSecretField = "authTokenClientSecret"
)

// SMTPServer is the declared mail server of a realm.
type SMTPServer struct {
	Host         string
	Port         int32
	StartTLS     bool
	ImplicitTLS  bool
	From         string
	FromName     string
	ReplyTo      string
	ReplyToName  string
	EnvelopeFrom string

	// Username is empty when the server does not require authentication.
	Username string
	// Password is the credential or a Keycloak vault expression.
	Password string
	// OAuth2 replaces Password with an access token.
	OAuth2 *SMTPOAuth2

	// SecretApplied reports that this credential was already sent. Keycloak masks
	// it on read, so a changed value cannot be detected from the realm.
	SecretApplied bool
}

// SMTPOAuth2 holds the client-credentials settings.
type SMTPOAuth2 struct {
	TokenURL, ClientID, Scope string
	// ClientSecret is the credential or a Keycloak vault expression.
	ClientSecret string
}

func (s RealmSpec) smtpSecretApplied() bool {
	return s.SMTP != nil && s.SMTP.SecretApplied
}

// VaultExpression refers to an entry of the vault configured in Keycloak.
func VaultExpression(key string) string {
	return "${vault." + key + "}"
}

// representation names every managed setting. An empty value removes it.
func (s SMTPServer) representation() map[string]string {
	settings := map[string]string{
		"host": s.Host, "port": strconv.Itoa(int(s.Port)),
		"starttls": strconv.FormatBool(s.StartTLS), "ssl": strconv.FormatBool(s.ImplicitTLS),
		"from": s.From, "fromDisplayName": s.FromName,
		"replyTo": s.ReplyTo, "replyToDisplayName": s.ReplyToName, "envelopeFrom": s.EnvelopeFrom,
		"auth": strconv.FormatBool(s.Username != ""), "authType": "", "user": s.Username,
		smtpPasswordField: "", "authTokenUrl": "", "authTokenClientId": "", "authTokenScope": "", smtpClientSecretField: "",
	}
	switch {
	case s.Username == "":
	case s.OAuth2 != nil:
		settings["authType"] = "token"
		settings["authTokenUrl"] = s.OAuth2.TokenURL
		settings["authTokenClientId"] = s.OAuth2.ClientID
		settings["authTokenScope"] = s.OAuth2.Scope
		settings[smtpClientSecretField] = s.OAuth2.ClientSecret
	default:
		settings["authType"] = "basic"
		settings[smtpPasswordField] = s.Password
	}
	return settings
}

// comparableSMTP accepts a masked credential that was already sent.
func comparableSMTP(current, desired map[string]any, applied bool) map[string]any {
	comparable := maps.Clone(desired)
	for _, field := range []string{smtpPasswordField, smtpClientSecretField} {
		if applied && desired[field] != "" && current[field] == maskedSecret {
			comparable[field] = maskedSecret
		}
	}
	return comparable
}

// mergeSMTP keeps the settings the operator does not declare, because Keycloak
// replaces the whole map.
func mergeSMTP(current, desired map[string]any) map[string]any {
	merged := maps.Clone(current)
	if merged == nil {
		merged = map[string]any{}
	}
	maps.Copy(merged, desired)
	maps.DeleteFunc(merged, func(_ string, value any) bool { return value == nil || value == "" })
	return merged
}
