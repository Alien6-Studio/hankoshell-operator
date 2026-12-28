package keycloak

import (
	"fmt"
	"github.com/Alien6-Studio/hankoshell-operator/internal/observability"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AdminOperation is the reviewed permission contract, not a replacement for
// Keycloak authorization. Permission describes full reads/writes; Keycloak may
// return a reduced representation to an identity without full read authority.
type AdminOperation struct {
	Capability string
	Methods    string
	Path       string
	Permission string
}

const (
	methodsGetPost          = "GET,POST"
	methodsGetPut           = "GET,PUT"
	methodsPutDelete        = "PUT,DELETE"
	methodsGetPutDelete     = "GET,PUT,DELETE"
	methodsGetPostDelete    = "GET,POST,DELETE"
	pathAdminRealms         = "/admin/realms"
	pathAdminRealm          = "/admin/realms/{realm}"
	permViewManageRealm     = "view-realm / manage-realm"
	permViewManageClients   = "view-clients / manage-clients"
	permViewOrManageClients = "view-clients or manage-clients"
	permManageClients       = "manage-clients"
	permViewManageUsers     = "view-users / manage-users"
	opRealmRoles            = "realm-roles"
	opClientRoles           = "client-roles"
	opOAuthClientScopes     = "oauth-client-scopes"
	opIdentityProviders     = "identity-providers"
	opGroupRoles            = "group-roles"
	opBoundedDelegation     = "bounded-delegation"
	permViewManageAuthz     = "view-authorization / manage-authorization or manage-clients"
	permViewOrManageAuthz   = "view-authorization or manage-authorization or manage-clients"
)

var adminOperations = []AdminOperation{
	{"discovery", "GET", "/admin/serverinfo", "any administrative role; version visibility is version-dependent"},
	{"realms", "GET", pathAdminRealms, "view-realm (each target; filtered representations)"},
	{"realm-creation", "POST", pathAdminRealms, "master realm role create-realm; native creator grants"},
	{"realms", "GET", pathAdminRealm, "view-realm or manage-realm"},
	{"realms", methodsPutDelete, pathAdminRealm, "manage-realm"},
	{"sessions", "POST", "/admin/realms/{realm}/logout-all", "manage-users"},
	{"realm-policy", methodsGetPut, "/admin/realms/{realm}/authentication/required-actions/CONFIGURE_TOTP", permViewManageRealm},
	{"events", methodsGetPut, "/admin/realms/{realm}/events/config", "view-events or manage-events / manage-events"},
	{opRealmRoles, methodsGetPost, "/admin/realms/{realm}/roles", permViewManageRealm},
	{opRealmRoles, methodsGetPutDelete, "/admin/realms/{realm}/roles/{role}", permViewManageRealm},
	{opRealmRoles, methodsGetPost, "/admin/realms/{realm}/roles/{role}/composites", permViewManageRealm},
	{opRealmRoles, "GET", "/admin/realms/{realm}/roles/{role}/composites/realm", "view-realm or manage-realm"},
	{"role-cleanup-members", "GET", roleUsersPath, "view-realm and view-users; retirement count only, max=101"},
	{"role-cleanup-members", "GET", roleGroupsPath, "view-realm and view-users; retirement count only, max=101"},
	{"clients", methodsGetPost, "/admin/realms/{realm}/clients", permViewManageClients},
	{"clients", methodsGetPutDelete, "/admin/realms/{realm}/clients/{client}", permViewManageClients},
	{"credentials", "GET", "/admin/realms/{realm}/clients/{client}/client-secret", "26.8.2+: manage-clients; 26.7.5: view-clients also exposes secrets"},
	{"credentials", "POST", "/admin/realms/{realm}/clients/{client}/client-secret", permManageClients},
	{opClientRoles, methodsGetPost, "/admin/realms/{realm}/clients/{client}/roles", permViewManageClients},
	{opClientRoles, methodsGetPutDelete, "/admin/realms/{realm}/clients/{client}/roles/{role}", permViewManageClients},
	{opClientRoles, "GET", "/admin/realms/{realm}/clients/{client}/roles/{role}/composites", "view-clients"},
	{"client-scopes", methodsGetPostDelete, "/admin/realms/{realm}/clients/{client}/scope-mappings/realm", "view-clients / manage-clients and permission to map the realm role"},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/default-default-client-scopes", permViewOrManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/default-optional-client-scopes", permViewOrManageClients},
	{opOAuthClientScopes, "POST", "/admin/realms/{realm}/client-scopes", permManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/client-scopes/{scope}/protocol-mappers/models", permViewOrManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/client-scopes/{scope}/scope-mappings", permViewOrManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/client-scopes", permViewOrManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/client-scopes/{scope}", permViewOrManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/clients/{client}/default-client-scopes", permViewOrManageClients},
	{opOAuthClientScopes, "GET", "/admin/realms/{realm}/clients/{client}/optional-client-scopes", permViewOrManageClients},
	{opOAuthClientScopes, methodsPutDelete, "/admin/realms/{realm}/clients/{client}/default-client-scopes/{scope}", permManageClients},
	{opOAuthClientScopes, methodsPutDelete, "/admin/realms/{realm}/clients/{client}/optional-client-scopes/{scope}", permManageClients},
	{"protocol-mappers", methodsGetPost, "/admin/realms/{realm}/clients/{client}/protocol-mappers/models", "view-clients / manage-clients; 26.8.2+ writes: also manage-realm or a realm-delegated mapper type"},
	{"protocol-mappers", methodsPutDelete, "/admin/realms/{realm}/clients/{client}/protocol-mappers/models/{mapper}", "manage-clients; 26.8.2+: also manage-realm or a realm-delegated mapper type"},
	{opIdentityProviders, methodsGetPost, "/admin/realms/{realm}/identity-provider/instances", "view-identity-providers / manage-identity-providers"},
	{opIdentityProviders, "GET", "/admin/realms/{realm}/identity-provider/instances/{alias}", "view-identity-providers or manage-identity-providers"},
	{"workload-trust-flow", "GET", "/admin/realms/{realm}/authentication/flows", "view-realm"},
	{"workload-trust-flow", "GET", "/admin/realms/{realm}/authentication/flows/{alias}/executions", "view-realm"},
	{opIdentityProviders, methodsPutDelete, "/admin/realms/{realm}/identity-provider/instances/{alias}", "manage-identity-providers"},
	{"identity-provider-cleanup-users", "GET", realmUsersPath, "view-users or manage-users; removal count for one idpAlias only, max=101"},
	{"identity-provider-mappers", methodsGetPost, "/admin/realms/{realm}/identity-provider/instances/{alias}/mappers", "view-identity-providers / manage-identity-providers"},
	{"identity-provider-mappers", methodsPutDelete, "/admin/realms/{realm}/identity-provider/instances/{alias}/mappers/{mapper}", "manage-identity-providers"},
	{"groups", "GET", "/admin/realms/{realm}/group-by-path/{path...}", "view-users or manage-users"},
	{"groups", methodsGetPost, "/admin/realms/{realm}/groups", permViewManageUsers},
	{"groups", methodsGetPutDelete, "/admin/realms/{realm}/groups/{group}", permViewManageUsers},
	{"group-cleanup-members", "GET", "/admin/realms/{realm}/groups/{group}/members", "view-users or manage-users; cleanup count only, max=1 or max=101"},
	{"groups", methodsGetPost, "/admin/realms/{realm}/groups/{group}/children", permViewManageUsers},
	{opGroupRoles, "GET", "/admin/realms/{realm}/groups/{group}/role-mappings", "view-users"},
	{opGroupRoles, methodsGetPostDelete, "/admin/realms/{realm}/groups/{group}/role-mappings/realm", "view-users / manage-users and permission to map the realm role"},
	{opGroupRoles, methodsGetPost, "/admin/realms/{realm}/groups/{group}/role-mappings/clients/{client}", "view-users / manage-users and permission to map the client role"},
	{"organizations", methodsGetPost, "/admin/realms/{realm}/organizations", "view-organizations / manage-organizations or manage-realm"},
	{"organizations", methodsGetPutDelete, "/admin/realms/{realm}/organizations/{organization}", "view-organizations / manage-organizations or manage-realm"},
	{"organization-cleanup-members", "GET", "/admin/realms/{realm}/organizations/{organization}/members", "view-organizations or manage-organizations; cleanup existence only, max=1"},
	{"organization-idps", methodsGetPost, "/admin/realms/{realm}/organizations/{organization}/identity-providers", "view-organizations / manage-organizations (or manage-realm) and manage-identity-providers"},
	{"organization-idps", "DELETE", "/admin/realms/{realm}/organizations/{organization}/identity-providers/{alias}", "manage-organizations (or manage-realm) and manage-identity-providers"},
	{"authorization", methodsGetPost, "/admin/realms/{realm}/clients/{client}/authz/resource-server/scope", permViewManageAuthz},
	{"authorization", methodsGetPutDelete, "/admin/realms/{realm}/clients/{client}/authz/resource-server/scope/{object}", permViewManageAuthz},
	{"authorization", methodsGetPost, "/admin/realms/{realm}/clients/{client}/authz/resource-server/resource", permViewManageAuthz},
	{"authorization", methodsGetPutDelete, "/admin/realms/{realm}/clients/{client}/authz/resource-server/resource/{object}", permViewManageAuthz},
	{"authorization", "GET", "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/{object}/associatedPolicies", permViewOrManageAuthz},
	{"authorization", "GET", "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy", permViewOrManageAuthz},
	{"authorization", methodsGetPost, "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/role", permViewManageAuthz},
	{"authorization", methodsGetPost, "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/client", permViewManageAuthz},
	{"organization-authorization", methodsGetPost, "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/group", "view-authorization / manage-authorization or manage-clients; strict group resolution additionally requires view-users"},
	{"organization-authorization", methodsGetPut, "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/group/{object}", permViewManageAuthz},
	{"authorization", methodsGetPut, "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/role/{object}", permViewManageAuthz},
	{"authorization", methodsGetPut, "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/client/{object}", permViewManageAuthz},
	{"authorization", "DELETE", "/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/{object}", "manage-authorization or manage-clients"},
	{"authorization", "GET", "/admin/realms/{realm}/clients/{client}/authz/resource-server/permission", permViewOrManageAuthz},
	{"authorization", methodsGetPost, "/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/scope", permViewManageAuthz},
	{"authorization", methodsGetPut, "/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/scope/{object}", permViewManageAuthz},
	{"authorization-native-dependencies", "GET", "/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/resource", permViewOrManageAuthz},
	{"authorization", "DELETE", "/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/{object}", "manage-authorization or manage-clients"},
	{opBoundedDelegation, "GET", "/admin/realms/{realm}/clients/{client}/service-account-user", "view-clients and view-users; UID-verified software client only"},
	{opBoundedDelegation, "GET", "/admin/realms/{realm}/users/{user}/role-mappings/realm/composite", "view-users; verified software service-account ID only"},
	{opBoundedDelegation, "GET", "/admin/realms/{realm}/users/{user}/groups", "view-users; verified software service-account ID only, max=129"},
	{"service-account-roles", methodsGetPostDelete, "/admin/realms/{realm}/users/{user}/role-mappings/realm", "view-users / manage-users and permission to map the realm role; service account of the owned m2m client only"},
}

// AdminOperations returns an independent copy for documentation and regression
// checks. A new route/method must be reviewed here before it can reach Keycloak.
func AdminOperations() []AdminOperation {
	return append([]AdminOperation(nil), adminOperations...)
}

// Redirects must not execute a method/route outside the reviewed gateway or
// forward credentials. Configure the canonical Keycloak URL instead.
func rejectKeycloakRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func matchAdminPath(pattern, path string) bool {
	want, actual := strings.Split(pattern, "/"), strings.Split(path, "/")
	// A role or group named ".." must never address its parent resource.
	if slices.Contains(actual, ".") || slices.Contains(actual, "..") {
		return false
	}
	for i, segment := range want {
		if i >= len(actual) || actual[i] == "" && segment != "" {
			return false
		}
		if segment == "{path...}" {
			return !slices.Contains(actual[i:], "")
		}
		if !matchAdminSegment(segment, actual[i]) {
			return false
		}
	}
	return len(want) == len(actual)
}

func matchAdminSegment(segment, actual string) bool {
	if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
		return true
	}
	return actual == segment
}

func (c *Client) do(req *http.Request) (*http.Response, error) {
	limit, err := c.responseBudget(req)
	if err != nil {
		return nil, err
	}
	guarded, err := c.mutationGuardRequired(req)
	if err != nil {
		return nil, err
	}
	if guarded {
		releaseGuard, err := c.requests.acquireGuard(req.Context())
		if err != nil {
			return nil, err
		}
		defer releaseGuard()
	}
	release, err := c.admitRequest(req)
	if err != nil {
		return nil, err
	}
	defer release()
	started := time.Now()
	response, err := c.httpClient.Do(req)
	if err != nil {
		observability.Default.Provider("keycloak", req.Method, 0, err, time.Since(started))
		return nil, safeTransportError(err)
	}
	c.requests.observe(response)
	// Callers receive only a complete bounded buffer, never the network stream.
	// Validate even bodies ignored by success/Location handlers before returning.
	buffered, readErr := boundedKeycloakResponse(response, limit)
	observability.Default.Provider("keycloak", req.Method, response.StatusCode, readErr, time.Since(started))
	return buffered, readErr
}

func validateScopedUserRoute(req *http.Request, path string) error {
	if granted, err := validateServiceAccountGrant(req, path); granted || err != nil {
		return err
	}
	return validateBoundedDelegationRead(req, path)
}

func (c *Client) responseBudget(req *http.Request) (int64, error) {
	if c.endpointError != nil {
		return 0, c.endpointError
	}
	if err := ValidateEndpoint(c.baseURL, c.allowInsecureHTTP); err != nil {
		return 0, err
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return 0, fmt.Errorf("invalid Keycloak base URL: %w", err)
	}
	prefix := strings.TrimRight(base.EscapedPath(), "/")
	path, found := strings.CutPrefix(req.URL.EscapedPath(), prefix)
	if !found || req.URL.Scheme != base.Scheme || req.URL.Host != base.Host || req.URL.User != nil {
		return 0, fmt.Errorf("keycloak operation outside configured endpoint")
	}
	if err := validateScopedUserRoute(req, path); err != nil {
		return 0, err
	}
	if isBootstrapTokenRequest(req.Method, path) {
		return maxKeycloakCredentialResponseBytes, nil
	}
	if c.dependentRealm != "" {
		return c.dependentResponseBudget(req, path)
	}

	// Public protocol documents: no administrative authority and no token.
	if isPublicProtocolDocument(req.Method, path) {
		return publicProtocolResponseBudget(req)
	}
	if err := validateHolderRead(path, req.URL.Query()); err != nil {
		return 0, err
	}
	return c.adminResponseBudget(req.Method, path)
}

func publicProtocolResponseBudget(req *http.Request) (int64, error) {
	if req.Header.Get(authorizationHeader) != "" {
		return 0, fmt.Errorf("protocol metadata must not carry administrative credentials")
	}
	return maxKeycloakAdminResponseBytes, nil
}

func (c *Client) dependentResponseBudget(req *http.Request, path string) (int64, error) {
	base := adminRealmsPath + url.PathEscape(c.dependentRealm) + "/clients"
	id, exact := strings.CutPrefix(path, base+"/")
	if req.Method != http.MethodGet || path != base && (!exact || !workloadNativeID.MatchString(id)) || req.URL.Fragment != "" || req.URL.ForceQuery {
		return 0, fmt.Errorf("operation outside target-realm dependent metadata read contract")
	}
	for key, values := range req.URL.Query() {
		if path != base || key != "first" && key != "max" || len(values) != 1 {
			return 0, fmt.Errorf("unqualified dependent metadata query")
		}
		if !boundedDependentQuery(key, values[0]) {
			return 0, fmt.Errorf("unbounded dependent metadata query")
		}
	}
	return maxKeycloakAdminResponseBytes, nil
}

func boundedDependentQuery(key, value string) bool {
	n, err := strconv.Atoi(value)
	if err != nil || strconv.Itoa(n) != value || n < 0 {
		return false
	}
	if key == "first" {
		return n <= MaxAuthorizationCollectionObjects
	}
	return key == "max" && n >= 1 && n <= authorizationPageSize
}

const (
	realmUsersPath = "/admin/realms/{realm}/users"
	roleUsersPath  = "/admin/realms/{realm}/roles/{role}/users"
	roleGroupsPath = "/admin/realms/{realm}/roles/{role}/groups"
)

// cleanupMembershipPath matches every route that lists the holders of an object.
func cleanupMembershipPath(path string) bool {
	for _, route := range []string{
		"/admin/realms/{realm}/groups/{group}/members",
		"/admin/realms/{realm}/organizations/{organization}/members",
		roleUsersPath, roleGroupsPath,
	} {
		if matchAdminPath(route, path) {
			return true
		}
	}
	return false
}

func validateHolderRead(path string, query url.Values) error {
	if matchAdminPath(realmUsersPath, path) {
		return validateLinkedUsersQuery(query)
	}
	if cleanupMembershipPath(path) {
		return validateCleanupMembershipQuery(query)
	}
	return nil
}

// validateLinkedUsersQuery admits the user list only to count the accounts
// linked to one identity provider, never to browse people.
func validateLinkedUsersQuery(query url.Values) error {
	if alias := query["idpAlias"]; len(alias) != 1 || strings.TrimSpace(alias[0]) == "" {
		return fmt.Errorf("user reads require one identity provider alias")
	}
	query.Del("idpAlias")
	return validateCleanupMembershipQuery(query)
}

func validateCleanupMembershipQuery(query url.Values) error {
	limit := query["max"]
	bounded := slices.Equal(limit, []string{"1"}) || slices.Equal(limit, []string{strconv.Itoa(MaxReportedHolders + 1)})
	if !slices.Equal(query["first"], []string{"0"}) || !bounded {
		return fmt.Errorf("membership reads require bounded cleanup existence queries")
	}
	for key, values := range query {
		if key != "first" && key != "max" && (key != "briefRepresentation" || len(values) != 1 || values[0] != "true") {
			return fmt.Errorf("membership reads are cleanup existence only")
		}
	}
	return nil
}

func (c *Client) adminResponseBudget(method, path string) (int64, error) {
	for _, operation := range adminOperations {
		if matchAdminPath(operation.Path, path) && strings.Contains(","+operation.Methods+",", ","+method+",") {
			if c.inventoryOnly && (method != http.MethodGet || !inventoryOperation(operation.Path)) {
				return 0, fmt.Errorf("operation is outside the read-only inventory contract")
			}
			if operation.Capability == "credentials" {
				return maxKeycloakCredentialResponseBytes, nil
			}
			return maxKeycloakAdminResponseBytes, nil
		}
	}
	return 0, fmt.Errorf("unclassified Keycloak operation: %s %s; update the permission contract", method, path)
}

// This separate read contract cannot grow merely because an existing broad
// capability gains a new Admin route. User/member/credential routes stay absent.
func inventoryOperation(path string) bool {
	switch path {
	case "/admin/realms", "/admin/realms/{realm}",
		"/admin/realms/{realm}/roles", "/admin/realms/{realm}/roles/{role}",
		"/admin/realms/{realm}/roles/{role}/composites", "/admin/realms/{realm}/roles/{role}/composites/realm",
		"/admin/realms/{realm}/clients", "/admin/realms/{realm}/clients/{client}",
		"/admin/realms/{realm}/clients/{client}/roles", "/admin/realms/{realm}/clients/{client}/roles/{role}",
		"/admin/realms/{realm}/clients/{client}/roles/{role}/composites",
		"/admin/realms/{realm}/clients/{client}/scope-mappings/realm",
		"/admin/realms/{realm}/clients/{client}/protocol-mappers/models",
		"/admin/realms/{realm}/identity-provider/instances", "/admin/realms/{realm}/identity-provider/instances/{alias}/mappers",
		"/admin/realms/{realm}/groups", "/admin/realms/{realm}/groups/{group}/children", "/admin/realms/{realm}/groups/{group}/role-mappings",
		"/admin/realms/{realm}/groups/{group}", "/admin/realms/{realm}/group-by-path/{path...}",
		"/admin/realms/{realm}/organizations", "/admin/realms/{realm}/organizations/{organization}", "/admin/realms/{realm}/organizations/{organization}/identity-providers",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/scope",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/resource",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/{object}/associatedPolicies",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/role",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/client",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/group",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/permission",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/scope/{object}",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/resource/{object}",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/group/{object}",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/role/{object}",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/policy/client/{object}",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/scope/{object}",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/resource",
		"/admin/realms/{realm}/clients/{client}/authz/resource-server/permission/scope":
		return true
	default:
		return false
	}
}

func isPublicProtocolDocument(method, path string) bool {
	return method == http.MethodGet && (matchAdminPath("/realms/{realm}/.well-known/openid-configuration", path) || matchAdminPath("/realms/{realm}/protocol/saml/descriptor", path) || matchAdminPath("/realms/{realm}/bounded-delegation", path) || matchAdminPath("/realms/{realm}/bounded-delegation/task-context", path))
}

func isBootstrapTokenRequest(method, path string) bool {
	return method == http.MethodPost && path == "/realms/master/protocol/openid-connect/token"
}
