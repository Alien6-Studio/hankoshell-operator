package keycloak

// Provider identifiers and attribute names reused across the Keycloak adapter.
const (
	audienceMapperType       = "oidc-audience-mapper"
	userAttributeMapperType  = "oidc-usermodel-attribute-mapper"
	realmRoleMapperType      = "oidc-usermodel-realm-role-mapper"
	tokenExchangeAttribute   = "standard.token.exchange.enabled"
	federatedJWTMethod       = "federated-jwt"
	clientSecretMethod       = "client-secret"
	jwtIssuerAttribute       = "jwt.credential.issuer"
	jwtSubjectAttribute      = "jwt.credential.sub"
	usersPathSegment         = "/users/"
	adoptionReceiptAttribute = "hanko.sh/adoption-receipt"
)
