package controller

// Literals shared by the resource reconcilers.
const (
	// saAuthenticatorFederatedJWT is the native client authenticator type of a
	// workload-federated service account.
	saAuthenticatorFederatedJWT = "federated-jwt"
)

// Literals shared by the fleet, theme, tenant and workload trust reconcilers.
const (
	// tenantScopeLabelKey labels an object with the tenant that owns it.
	tenantScopeLabelKey = "hanko.sh/tenant"
	// fleetTrustKey and fleetRolloutKey are the keys of the local fleet trust ConfigMap.
	fleetTrustKey   = "trust.json"
	fleetRolloutKey = "rollout.json"
	// themeShell runs the theme build and install scripts.
	themeShell = "/bin/sh"
	// themeProjectFile is the compressed project key of the theme input ConfigMap.
	themeProjectFile = "project.json.gz"
	// workloadTrustDomain is the adoption fact domain of a workload trust.
	workloadTrustDomain = "workload-trust"
)

// Adoption fact domains and principal fragments of the resource server.
const (
	rsDomainResourceServer = "resource-server"
	rsDomainResource       = "authorization-resource"
	rsDomainPolicy         = "authorization-policy"
	rsDomainPermission     = "authorization-permission"
	rsDomainDesiredPolicy  = "authorization-desired-policy"
	rsGroupPrefix          = "group/"
	rsDescendantsInfix     = "/descendants="
)
