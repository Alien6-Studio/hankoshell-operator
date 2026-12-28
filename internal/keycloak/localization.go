package keycloak

// Localization holds the languages of a realm.
type Localization struct {
	Enabled          bool
	SupportedLocales []string
	DefaultLocale    string
}

// apply adds the declared languages to a realm payload. A locale left empty is
// not sent, so that switching languages off keeps the previous selection.
func (l *Localization) apply(payload map[string]any) {
	if l == nil {
		return
	}
	payload["internationalizationEnabled"] = l.Enabled
	if len(l.SupportedLocales) > 0 {
		payload["supportedLocales"] = l.SupportedLocales
	}
	if l.DefaultLocale != "" {
		payload["defaultLocale"] = l.DefaultLocale
	}
}
