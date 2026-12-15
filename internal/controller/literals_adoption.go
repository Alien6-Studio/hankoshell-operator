package controller

// Literals shared by the adoption, import, application and organization
// reconcilers. They are the wire values exchanged with Keycloak and the
// adoption evidence model, so they must never change.
const (
	// Adoption evidence domains and item kinds.
	adoptionKindServiceAccount     = "service-account"
	adoptionDomainProtocolMapper   = "protocol-mapper"
	adoptionDomainAuthzResource    = "authorization-resource"
	adoptionDomainAuthzPolicy      = "authorization-policy"
	adoptionDomainAuthzPermission  = "authorization-permission"
	adoptionFieldMapperFlags       = "mapperFlags"
	adoptionFieldMapperClaim       = "mapperClaim"
	adoptionFieldClaimSource       = "claimSource"
	keycloakProtocolOIDC           = "openid-connect"
	keycloakAttrPostLogoutRedirect = "post.logout.redirect.uris"
	keycloakAttrPKCEMethod         = "pkce.code.challenge.method"
	keycloakMapperAccessTokenClaim = "access.token.claim"
	keycloakMapperIDTokenClaim     = "id.token.claim"
	keycloakMapperUserInfoClaim    = "userinfo.token.claim"
	keycloakMapperIntrospectClaim  = "introspection.token.claim"
)
