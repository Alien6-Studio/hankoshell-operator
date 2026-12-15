package controller

import (
	"context"
	"net/url"
	"reflect"
	"slices"
	"strings"

	api "github.com/Alien6-Studio/hankoshell-operator/api/v1alpha1"
	"github.com/Alien6-Studio/hankoshell-operator/internal/adoption"
	"github.com/Alien6-Studio/hankoshell-operator/internal/applications"
	"github.com/Alien6-Studio/hankoshell-operator/internal/keycloak"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func observeClientAttributes(item *adoptionInventoryItem, c keycloak.InventoryClient) {
	native, credential := false, false
	for key, value := range c.Attributes {
		if observePreservedClientAttribute(item, key, value) {
			continue
		}
		attrNative, attrCredential := classifyClientAttribute(item, key, value)
		native = native || attrNative
		credential = credential || attrCredential
	}
	if native {
		item.native("nativePresence", "undeclared native client attributes present", true)
	}
	item.credential(credential)
}

// observePreservedClientAttribute records provider defaults and qualified
// native locales as preserved evidence and reports whether it did so.
func observePreservedClientAttribute(item *adoptionInventoryItem, key, value string) bool {
	var field string
	switch {
	case adoption.KeycloakDefault(key, value):
		field = "keycloakDefault." + key
	case keycloak.QualifiedNativeLocale(key, []string{value}):
		field = "nativeLocale"
	default:
		return false
	}
	f := inventoryFact(item.kind, item.id, item.name, field, textValue(value))
	f.Classification, f.RoundTrip = adoption.Preserved, adoption.PreservedNative
	item.observation.Facts = append(item.observation.Facts, f)
	return true
}

// classifyClientAttribute records the supported attributes as facts and
// reports whether the attribute is native-only or credential-bearing.
func classifyClientAttribute(item *adoptionInventoryItem, key, value string) (native, credential bool) {
	switch key {
	case "jwt.credential.issuer", "jwt.credential.sub":
		unqualified := !keycloak.QualifiedClientAttribute(key, value)
		return unqualified, unqualified
	case "hanko.sh/application-owner", "hanko.sh/client-owner-kind", "hanko.sh/client-owner-uid", "hanko.sh/adoption-receipt", "hanko.app", "hanko.service", "hanko.sh/resource-server-ownership", "client.secret.creation.time":
		return false, false
	case keycloakAttrPostLogoutRedirect:
		if urls := strings.Split(value, "##"); safeInventoryURLs(urls) {
			item.fact("postLogoutURIs", setValue(urls))
			return false, false
		}
		return true, true
	case keycloakAttrPKCEMethod:
		if value == "S256" || value == "plain" {
			item.fact("attributes", setValue([]string{key + "=" + value}))
			return false, false
		}
		return true, false
	case "saml.assertion.signature":
		item.fact("signedAssertions", flagValue(value == "true"))
		return false, false
	case "saml.server.signature":
		item.fact("signedResponses", flagValue(value == "true"))
		return false, false
	case "saml_name_id_format":
		return classifySAMLNameIDAttribute(item, value)
	case "saml_assertion_consumer_url_post":
		if safeSAMLACS(value) {
			item.fact("acs", setValue([]string{value}))
			return false, false
		}
		return true, true
	case "saml.signing.certificate", "saml.encryption.certificate", "saml.signing.private.key":
		return true, true
	case "saml.artifact.binding.identifier": // generated identifier, ignored by qualified POST-only mapping
		return false, false
	}
	return classifySAMLFlagAttribute(key, value), false
}

func classifySAMLNameIDAttribute(item *adoptionInventoryItem, value string) (native, credential bool) {
	if value == "username" {
		value = "unspecified"
	}
	if slices.Contains([]string{"persistent", "transient", "email", "unspecified"}, value) {
		item.fact("nameID", textValue(value))
		return false, false
	}
	return true, false
}

// classifySAMLFlagAttribute reports whether a SAML attribute differs from the
// value assumed by the qualified mapping. Unknown attributes are native.
func classifySAMLFlagAttribute(key, value string) bool {
	switch key {
	case "saml.client.signature", "saml.encrypt", "saml.artifact.binding", "saml.allow.ecp.flow":
		return value != "false"
	case "saml.signature.algorithm":
		return value != "RSA_SHA256"
	case "saml.force.post.binding", "saml_force_name_id_format", "saml.authnstatement":
		return value != "true"
	case "saml_signature_canonicalization_method":
		return value != "http://www.w3.org/2001/10/xml-exc-c14n#"
	}
	return true
}

func observeInventoryMappers(item *adoptionInventoryItem, mappers []keycloak.ProtocolMapper) {
	for _, mapper := range mappers {
		item.ids = append(item.ids, mapper.ID)
		if owner := mapper.Config[applications.OwnerAttribute]; owner != "" {
			if item.mapperOwners == nil {
				item.mapperOwners = map[string]string{}
			}
			item.mapperOwners[mapper.ID] = owner
			marker := inventoryFact(adoptionDomainProtocolMapper, mapper.ID, mapper.Name, "owner", textValue("application-marked"))
			marker.Classification = adoption.Conflicting
			item.observation.Facts = append(item.observation.Facts, marker)
		}

		f := inventoryFact(adoptionDomainProtocolMapper, mapper.ID, mapper.Name, "mapperType", textValue(mapper.ProtocolMapper))
		switch mapper.ProtocolMapper {
		case "oidc-usermodel-attribute-mapper", "oidc-usermodel-realm-role-mapper":
			if claim, ok := importedTokenClaim(mapper); !ok {
				f.Classification = adoption.Preserved
				f.RoundTrip = adoption.PreservedNative
				item.finding("mapper_mapping_unsupported", "protocol mapper configuration is not qualified for lossless representation", true)
			} else {
				item.observation.Facts = append(item.observation.Facts, mapperClaimFacts(mapper.ID, mapper.Name, claim)...)
			}
		default:
			f.Classification = adoption.Preserved
			f.RoundTrip = adoption.PreservedNative
			item.finding("native_mapper_preserved", "unknown or native protocol mappers remain read-only evidence; lossless acquisition is unqualified", true)
		}
		item.observation.Facts = append(item.observation.Facts, f)
	}
}

// mapperClaimFacts returns the claim, flag and source facts of one mapper.
func mapperClaimFacts(id, name string, claim api.ApplicationTokenClaim) []adoption.Fact {
	return []adoption.Fact{
		inventoryFact(adoptionDomainProtocolMapper, id, name, adoptionFieldMapperClaim, textValue(claim.Claim)),
		inventoryFact(adoptionDomainProtocolMapper, id, name, adoptionFieldMapperFlags, setValue([]string{"access=" + boolDefault(claim.AddToAccessToken), "id=" + boolDefault(claim.AddToIDToken), "userinfo=" + boolDefault(claim.AddToUserInfo), "introspection=" + boolDefault(claim.AddToIntrospection), "json=" + claim.JSONType})),
		inventoryFact(adoptionDomainProtocolMapper, id, name, adoptionFieldClaimSource, setValue([]string{"attribute=" + claim.UserAttribute, "realmRoles=" + boolText(claim.RealmRoles), "prefix=" + claim.RealmRolePrefix, "multivalued=" + boolText(claim.Multivalued)})),
	}
}

// importedMapperConfigKeys lists the mapper configuration keys that the typed
// token claim projection can represent losslessly.
var importedMapperConfigKeys = map[string]bool{"claim.name": true, "user.attribute": true, keycloakMapperAccessTokenClaim: true, keycloakMapperIDTokenClaim: true, keycloakMapperUserInfoClaim: true, "jsonType.label": true, "multivalued": true, "usermodel.realmRoleMapping.rolePrefix": true, keycloakMapperIntrospectClaim: true, "hanko.sh/application-owner": true}

func importedTokenClaim(mapper keycloak.ProtocolMapper) (api.ApplicationTokenClaim, bool) {
	claim := api.ApplicationTokenClaim{Name: importResourceName("", mapper.Name), KeycloakName: mapper.Name, Claim: mapper.Config["claim.name"], JSONType: mapper.Config["jsonType.label"]}
	for k := range mapper.Config {
		if !importedMapperConfigKeys[k] {
			return claim, false
		}
	}
	if !applyImportedClaimSource(&claim, mapper) {
		return claim, false
	}
	claim.AddToAccessToken = boolPointer(mapper.Config[keycloakMapperAccessTokenClaim] == "true")
	claim.AddToIDToken = boolPointer(mapper.Config[keycloakMapperIDTokenClaim] == "true")
	claim.AddToUserInfo = boolPointer(mapper.Config[keycloakMapperUserInfoClaim] == "true")
	claim.AddToIntrospection = boolPointer(mapper.Config[keycloakMapperIntrospectClaim] == "true")
	claim.Multivalued = mapper.Config["multivalued"] == "true"
	if claim.JSONType == "" {
		claim.JSONType = "String"
	}
	if len(claim.Name) > 255 || len(claim.Claim) > 255 || len(claim.UserAttribute) > 255 {
		return claim, false
	}
	if !slices.Contains([]string{"String", "long", "int", "boolean", "JSON"}, claim.JSONType) {
		return claim, false
	}
	if !importedMapperFlagsBoolean(mapper.Config) {
		return claim, false
	}
	return claim, claim.Claim != ""
}

// applyImportedClaimSource records where the claim value comes from and
// reports whether the mapper type is representable.
func applyImportedClaimSource(claim *api.ApplicationTokenClaim, mapper keycloak.ProtocolMapper) bool {
	switch mapper.ProtocolMapper {
	case "oidc-usermodel-attribute-mapper":
		claim.UserAttribute = mapper.Config["user.attribute"]
		return claim.UserAttribute != ""
	case "oidc-usermodel-realm-role-mapper":
		claim.RealmRoles = true
		return mapper.Config["usermodel.realmRoleMapping.rolePrefix"] == ""
	}
	return false
}

func importedMapperFlagsBoolean(config map[string]string) bool {
	for _, key := range []string{keycloakMapperAccessTokenClaim, keycloakMapperIDTokenClaim, keycloakMapperUserInfoClaim, keycloakMapperIntrospectClaim, "multivalued"} {
		if value := config[key]; value != "" && value != "true" && value != "false" {
			return false
		}
	}
	return true
}

func importedApplicationSpec(realm string, c keycloak.InventoryClient, roles []keycloak.RealmRole, mappers []keycloak.ProtocolMapper) (api.HankoApplicationSpec, bool) {
	spec := api.HankoApplicationSpec{RealmRef: realm, ClientID: c.ClientID, Type: "web", Protocol: "oidc", Mode: ModeObserve, RedirectURIs: c.RedirectURIs}
	if c.Protocol != "saml" && !applyImportedWebOrigins(&spec, c) {
		return spec, false
	}
	if !safeInventoryURLs(c.RedirectURIs) || !safeInventoryURLs(strings.Split(c.Attributes[keycloakAttrPostLogoutRedirect], "##")) {
		return spec, false
	}
	if c.PublicClient {
		spec.Type = "spa"
	}
	if c.ServiceAccountsEnabled {
		spec.Type = "m2m"
	}
	applyImportedRolesAndClaims(&spec, c, roles, mappers)
	if c.Protocol == "saml" {
		return spec, applyImportedSAML(&spec, c)
	}
	if c.Protocol != keycloakProtocolOIDC && c.Protocol != "" {
		return spec, false
	}
	return spec, true
}

func applyImportedWebOrigins(spec *api.HankoApplicationSpec, c keycloak.InventoryClient) bool {
	if !applications.ValidWebOrigins(c.WebOrigins) {
		return false
	}
	origins := slices.Clone(c.WebOrigins)
	if origins == nil {
		origins = []string{}
	}
	spec.WebOrigins = &origins
	return true
}

func applyImportedRolesAndClaims(spec *api.HankoApplicationSpec, c keycloak.InventoryClient, roles []keycloak.RealmRole, mappers []keycloak.ProtocolMapper) {
	for _, r := range roles {
		spec.Roles = append(spec.Roles, api.ApplicationRole{Name: r.Name, Description: r.Description})
	}
	slices.SortFunc(spec.Roles, func(a, b api.ApplicationRole) int { return strings.Compare(a.Name, b.Name) })
	if value := c.Attributes[keycloakAttrPostLogoutRedirect]; value != "" {
		spec.PostLogoutRedirectURIs = strings.Split(value, "##")
	}
	if c.Attributes[keycloakAttrPKCEMethod] == "S256" || c.Attributes[keycloakAttrPKCEMethod] == "plain" {
		spec.Attributes = map[string]string{keycloakAttrPKCEMethod: c.Attributes[keycloakAttrPKCEMethod]}
	}
	for _, mapper := range mappers {
		if claim, ok := importedTokenClaim(mapper); ok {
			spec.TokenClaims = append(spec.TokenClaims, claim)
		}
	}
	slices.SortFunc(spec.TokenClaims, func(a, b api.ApplicationTokenClaim) int { return strings.Compare(a.Name, b.Name) })
}

// applyImportedSAML rewrites the spec for a SAML client and reports whether
// the client is representable by the typed SAML projection.
func applyImportedSAML(spec *api.HankoApplicationSpec, c keycloak.InventoryClient) bool {
	spec.Protocol = "saml"
	spec.Type = ""
	spec.RedirectURIs = nil
	spec.PostLogoutRedirectURIs = nil
	spec.Attributes = nil
	spec.TokenClaims = nil
	nameID := c.Attributes["saml_name_id_format"]
	if nameID == "username" {
		nameID = "unspecified"
	}
	switch nameID {
	case "persistent", "transient", "email", "unspecified":
	default:
		return false
	}
	acs := c.RedirectURIs
	if len(acs) == 0 && c.Attributes["saml_assertion_consumer_url_post"] != "" {
		acs = []string{c.Attributes["saml_assertion_consumer_url_post"]}
	}
	spec.SAML = &api.ApplicationSAML{AssertionConsumerServices: acs, RequireSignedAssertions: boolPointer(true), NameIDFormat: nameID}
	if len(acs) == 0 || len(acs) > 8 || c.Attributes["saml.server.signature"] != "true" || c.Attributes["saml.assertion.signature"] != "true" {
		return false
	}
	return !slices.ContainsFunc(acs, func(endpoint string) bool { return !safeSAMLACS(endpoint) })
}
func safeSAMLACS(value string) bool { // same qualified URL contract as the adapter
	return len(value) <= adoption.MaxTextBytes && applications.ValidACS(value)
}
func (r *HankoImportReconciler) currentInventoryTarget(ctx context.Context, operation *api.HankoImport, item *adoptionInventoryItem, expected ...client.Object) (adoption.TargetIdentity, []adoption.Fact) {
	target := adoption.TargetIdentity{Namespace: operation.Namespace, Name: importResourceName(item.realm, item.name)}
	obj := r.findInventoryTargetObject(ctx, operation.Namespace, item, &target, expected)
	if obj == nil {
		return target, nil
	}
	// Get again using the direct reader: cached list/status cannot supply an UID or spec.
	if err := r.importReader().Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		item.failed("target_read_failed")
		return target, nil
	}
	if len(expected) == 1 && (item.kind == "application" || item.kind == adoptionKindServiceAccount) &&
		(obj.GetUID() != expected[0].GetUID() || !inventoryClientMatches(obj, item)) {
		item.failed("target_identity_changed")
		return target, nil
	}
	target.Name = obj.GetName()
	target.UID = string(obj.GetUID())
	target.Generation = obj.GetGeneration()
	target.ImportRef = obj.GetLabels()[importedByLabel]
	target.TenantRef = obj.GetLabels()["hanko.sh/tenant"]
	markInventoryOwnerFacts(item, target)
	markInventoryMapperOwnerFacts(item, target)
	desired := desiredInventoryFacts(item, obj)
	return target, desired
}

// findInventoryTargetObject resolves the single Kubernetes object that
// represents the inventory item. It returns nil, after recording a failure on
// the item where applicable, when no usable object exists.
func (r *HankoImportReconciler) findInventoryTargetObject(ctx context.Context, namespace string, item *adoptionInventoryItem, target *adoption.TargetIdentity, expected []client.Object) client.Object {
	switch item.kind {
	case "application":
		if len(expected) == 1 {
			return r.explicitInventoryTarget(ctx, namespace, item, target, expected[0])
		}
		return r.findApplicationInventoryTarget(ctx, namespace, item, target)
	case adoptionKindServiceAccount:
		if len(expected) == 1 {
			return r.explicitInventoryTarget(ctx, namespace, item, target, expected[0])
		}
		return r.findServiceAccountInventoryTarget(ctx, namespace, item, target)
	case "role":
		return r.findRoleInventoryTarget(ctx, namespace, item, target)
	case "resource-server":
		return r.findResourceServerInventoryTarget(ctx, namespace, item, target)
	}
	return nil
}

func (r *HankoImportReconciler) explicitInventoryTarget(ctx context.Context, namespace string, item *adoptionInventoryItem, target *adoption.TargetIdentity, expected client.Object) client.Object {
	obj := r.explicitClientInventoryTarget(ctx, namespace, item, expected)
	target.Kind = adoptionTargetKind(expected)
	return obj
}

func (r *HankoImportReconciler) listInventoryTargets(ctx context.Context, namespace string, item *adoptionInventoryItem, list client.ObjectList) bool {
	if r.importReader().List(ctx, list, client.InNamespace(namespace)) != nil {
		item.failed("target_read_failed")
		return false
	}
	return true
}

// firstInventoryMatch returns the first item accepted by match and whether a
// second item was accepted as well.
func firstInventoryMatch[T any, PT interface {
	*T
	client.Object
}](items []T, match func(PT) bool) (client.Object, bool) {
	var found client.Object
	for i := range items {
		o := PT(&items[i])
		if !match(o) {
			continue
		}
		if found != nil {
			return found, true
		}
		found = o
	}
	return found, false
}

func (r *HankoImportReconciler) findApplicationInventoryTarget(ctx context.Context, namespace string, item *adoptionInventoryItem, target *adoption.TargetIdentity) client.Object {
	var list api.HankoApplicationList
	if !r.listInventoryTargets(ctx, namespace, item, &list) {
		return nil
	}
	obj, ambiguous := firstInventoryMatch(list.Items, func(o *api.HankoApplication) bool {
		return o.Spec.RealmRef == item.realm && o.Spec.ClientID == item.name
	})
	if ambiguous {
		item.failed("target_ambiguous")
		return nil
	}
	target.Kind = "HankoApplication"
	return obj
}

func (r *HankoImportReconciler) findServiceAccountInventoryTarget(ctx context.Context, namespace string, item *adoptionInventoryItem, target *adoption.TargetIdentity) client.Object {
	var apps api.HankoApplicationList
	if !r.listInventoryTargets(ctx, namespace, item, &apps) {
		return nil
	}
	obj, ambiguous := firstInventoryMatch(apps.Items, func(o *api.HankoApplication) bool {
		return o.Spec.RealmRef == item.realm && o.Spec.ClientID == item.name
	})
	if obj != nil {
		target.Kind = "HankoApplication"
	}
	if ambiguous {
		item.failed("target_ambiguous")
		return nil
	}
	var list api.HankoServiceAccountList
	if !r.listInventoryTargets(ctx, namespace, item, &list) {
		return nil
	}
	account, ambiguous := firstInventoryMatch(list.Items, func(o *api.HankoServiceAccount) bool {
		return o.Spec.RealmRef == item.realm && o.Spec.ClientID == item.name
	})
	if ambiguous || (account != nil && obj != nil) {
		item.failed("target_ambiguous")
		return nil
	}
	if account != nil {
		obj = account
	}
	if target.Kind == "" {
		target.Kind = "HankoServiceAccount"
	}
	return obj
}

func (r *HankoImportReconciler) findRoleInventoryTarget(ctx context.Context, namespace string, item *adoptionInventoryItem, target *adoption.TargetIdentity) client.Object {
	var list api.HankoRoleList
	if !r.listInventoryTargets(ctx, namespace, item, &list) {
		return nil
	}
	obj, ambiguous := firstInventoryMatch(list.Items, func(o *api.HankoRole) bool {
		return o.Spec.RealmRef == item.realm && o.Spec.Name == item.name
	})
	if ambiguous {
		item.failed("target_ambiguous")
		return nil
	}
	target.Kind = "HankoRole"
	return obj
}

func (r *HankoImportReconciler) findResourceServerInventoryTarget(ctx context.Context, namespace string, item *adoptionInventoryItem, target *adoption.TargetIdentity) client.Object {
	var apps api.HankoApplicationList
	if !r.listInventoryTargets(ctx, namespace, item, &apps) {
		return nil
	}
	appNames := map[string]bool{}
	for _, app := range apps.Items {
		if app.Spec.RealmRef == item.realm && app.Spec.ClientID == item.name {
			appNames[app.Name] = true
		}
	}
	var list api.HankoResourceServerList
	if !r.listInventoryTargets(ctx, namespace, item, &list) {
		return nil
	}
	obj, ambiguous := firstInventoryMatch(list.Items, func(o *api.HankoResourceServer) bool {
		return o.Spec.RealmRef == item.realm && appNames[o.Spec.ApplicationRef]
	})
	if ambiguous {
		item.failed("target_ambiguous")
		return nil
	}
	target.Kind = "HankoResourceServer"
	return obj
}

// markInventoryOwnerFacts reclassifies the observed owner facts of the item
// against the resolved target.
func markInventoryOwnerFacts(item *adoptionInventoryItem, target adoption.TargetIdentity) {
	if item.ownerID == "" {
		return
	}
	for i, f := range item.observation.Facts {
		if f.Field != "owner" || f.Identity != item.id || f.Value.Text == "unknown-owner" {
			continue
		}
		if item.ownerID == target.UID && (target.Kind == "HankoApplication" || target.Kind == "HankoRole" || target.Kind == "HankoServiceAccount") {
			item.observation.Facts[i].Value = textValue("owned")
			item.observation.Facts[i].Classification = adoption.Supported
		} else {
			item.observation.Facts[i].Classification = adoption.Conflicting
			item.observation.Facts[i].Value = textValue("foreign")
		}
	}
}

func markInventoryMapperOwnerFacts(item *adoptionInventoryItem, target adoption.TargetIdentity) {
	for i, fact := range item.observation.Facts {
		if fact.Domain != adoptionDomainProtocolMapper || fact.Field != "owner" {
			continue
		}
		if item.mapperOwners[fact.Identity] == target.UID && target.Kind == "HankoApplication" {
			item.observation.Facts[i].Classification = adoption.Supported
			item.observation.Facts[i].Value = textValue("owned")
		} else {
			item.observation.Facts[i].Classification = adoption.Conflicting
			item.observation.Facts[i].Value = textValue("foreign")
		}
	}
}

// desiredFactAdder appends one desired inventory fact, excluding unsafe URLs.
type desiredFactAdder func(field string, value adoption.Value)

func desiredInventoryFacts(item *adoptionInventoryItem, obj client.Object) []adoption.Fact {
	facts := []adoption.Fact{}
	add := func(field string, value adoption.Value) {
		if slices.Contains([]string{"redirectURIs", "postLogoutURIs", "acs", "webOrigins"}, field) && !safeInventoryURLs(value.Set) {
			item.finding("desired_url_excluded", "credential-bearing or unqualified desired URL is excluded from public evidence", true)
			return
		}
		facts = append(facts, inventoryFact(item.kind, item.id, item.name, field, value))
	}
	add("importLatch", flagValue(isImported(obj.GetLabels())))
	switch o := obj.(type) {
	case *api.HankoApplication:
		desiredApplicationFacts(item, add, &facts, o)
	case *api.HankoServiceAccount:
		desiredServiceAccountFacts(item, add, &facts, o)
	case *api.HankoRole:
		desiredRoleFacts(item, add, o)
	case *api.HankoResourceServer:
		desiredResourceServerFacts(item, add, o)
	}
	return facts
}

func desiredApplicationFacts(item *adoptionInventoryItem, add desiredFactAdder, facts *[]adoption.Fact, o *api.HankoApplication) {
	desiredApplicationCoreFacts(add, o)
	desiredApplicationExclusions(item, add, o)
	add("theme", textValue(o.Spec.Theme))
	desiredApplicationSAMLOrigins(add, o)
	if len(o.Spec.RuntimeBindings) > 0 {
		add("runtimeBindings", flagValue(true))
		item.finding("runtime_binding_change_deferred", "adoption inventory does not acquire runtime workload bindings", true)
	}
	desiredMetadata(item, add, o.Spec.Attributes)
	desiredClientRoles(item, facts, o.Spec.Roles)
	desiredTokenClaims(item, facts, o.Spec.TokenClaims)
}

func desiredApplicationCoreFacts(add desiredFactAdder, o *api.HankoApplication) {
	add("realmRef", textValue(o.Spec.RealmRef))
	add("mode", textValue(o.Spec.Mode))
	protocol := o.Spec.Protocol
	if protocol == "" || protocol == "oidc" {
		protocol = keycloakProtocolOIDC
	}
	add("protocol", textValue(protocol))
	add("name", textValue(o.Spec.ClientID))
	add("redirectURIs", setValue(o.Spec.RedirectURIs))
	add("postLogoutURIs", setValue(o.Spec.PostLogoutRedirectURIs))
	add("pattern", textValue(o.Spec.Type))
	add("enabled", flagValue(true))
	add("publicClient", flagValue(o.Spec.Type == "spa"))
	add("standardFlow", flagValue(o.Spec.Type != "m2m"))
	add("serviceAccounts", flagValue(o.Spec.Type == "m2m"))
	add("directAccessGrants", flagValue(false))
	add("implicitFlow", flagValue(false))
	add("fullScopeAllowed", flagValue(false))
	if o.Spec.RealmRoleScopes != nil {
		add("realmRoles", setValue(o.Spec.RealmRoleScopes))
	}
}

func desiredApplicationExclusions(item *adoptionInventoryItem, add desiredFactAdder, o *api.HankoApplication) {
	if len(o.Spec.ServiceAccountRealmRoles) > 0 {
		item.finding("service_account_realm_roles_excluded", "service-account realm-role grants are outside discovery and adoption diff", true)
	}
	if len(o.Spec.IdentityMappings) > 0 {
		item.finding("identity_mapping_selection_deferred", "realm-scoped identity mapper selection requires reviewed broker references", true)
	}
	desiredCredentialRotation(item, add, o.Spec.SecretRotationPolicy)
	if len(o.Spec.ClientSecretProjections) > 0 {
		item.finding("credential_projection_excluded", "credential delivery is outside discovery and adoption diff", true)
	}
}

func desiredCredentialRotation(item *adoptionInventoryItem, add desiredFactAdder, policy *api.SecretRotationPolicy) {
	if policy != nil && policy.Enabled {
		add("credentialRotation", flagValue(true))
		item.finding("credential_rotation_excluded", "credential rotation is outside discovery and adoption diff", true)
	}
}

func desiredApplicationSAMLOrigins(add desiredFactAdder, o *api.HankoApplication) {
	if o.Spec.SAML != nil {
		add("acs", setValue(o.Spec.SAML.AssertionConsumerServices))
		add("nameID", textValue(o.Spec.SAML.NameIDFormat))
		add("signedAssertions", flagValue(o.Spec.SAML.RequireSignedAssertions == nil || *o.Spec.SAML.RequireSignedAssertions))
		add("signedResponses", flagValue(true))
		add("webOrigins", setValue(nil))
		return
	}
	origins := []string{"+"}
	if o.Spec.WebOrigins != nil {
		origins = *o.Spec.WebOrigins
	}
	add("webOrigins", setValue(origins))
}

func desiredServiceAccountFacts(item *adoptionInventoryItem, add desiredFactAdder, facts *[]adoption.Fact, o *api.HankoServiceAccount) {
	add("mode", textValue(o.Spec.Mode))
	add("realmRef", textValue(o.Spec.RealmRef))
	add("name", textValue(o.Spec.ClientID))
	add("scopes", setValue(o.Spec.Scopes))
	method := "client-secret"
	if o.Spec.Authentication != nil && o.Spec.Authentication.Mode == "Kubernetes" {
		method = "federated-jwt"
		if o.Spec.Authentication.Kubernetes != nil {
			w := o.Spec.Authentication.Kubernetes.Workload
			add("federatedSubject", textValue("system:serviceaccount:"+w.Namespace+":"+w.ServiceAccountRef))
		}
	}
	add("clientAuthenticatorType", textValue(method))
	desiredMetadata(item, add, o.Spec.Attributes)
	desiredTokenClaims(item, facts, o.Spec.TokenClaims)
	desiredCredentialRotation(item, add, o.Spec.SecretRotationPolicy)
}

func desiredRoleFacts(item *adoptionInventoryItem, add desiredFactAdder, o *api.HankoRole) {
	add("mode", textValue(o.Spec.Mode))
	add("realmRef", textValue(o.Spec.RealmRef))
	add("name", textValue(o.Spec.Name))
	add("description", textValue(o.Spec.Description))
	add("composites", setValue(o.Spec.Composites))
	if len(o.Spec.Attributes) > 0 {
		item.finding("desired_role_attributes_unqualified", "arbitrary desired role attributes require a reviewed typed projection", true)
	}
}

func desiredResourceServerFacts(item *adoptionInventoryItem, add desiredFactAdder, o *api.HankoResourceServer) {
	add("realmRef", textValue(o.Spec.RealmRef))
	add("mode", textValue(o.Spec.Mode))
	add("name", textValue(o.Spec.Audience))
	add("scopes", setValue(scopeNames(o.Spec.Scopes)))
	add("resources", setValue(resourceNames(o.Spec.Resources)))
	add("policies", setValue(permissionNames(o.Spec.Permissions)))
	item.finding("aggregate_acquisition_deferred", "provider-native graph is not portable aggregate ownership authority", true)
}
func desiredMetadata(item *adoptionInventoryItem, add func(string, adoption.Value), attrs map[string]string) {
	for k, v := range attrs {
		if k == keycloakAttrPKCEMethod && (v == "S256" || v == "plain") {
			add("attributes", setValue([]string{k + "=" + v}))
		} else {
			item.finding("desired_metadata_unqualified", "desired metadata is outside the typed adoption projection", true)
		}
	}
}
func desiredClientRoles(item *adoptionInventoryItem, facts *[]adoption.Fact, roles []api.ApplicationRole) {
	for _, role := range roles {
		found := false
		for _, f := range item.observation.Facts {
			if f.Domain == "client-role" && f.Object == role.Name && f.Field == "description" {
				f.Value = textValue(role.Description)
				*facts = append(*facts, f)
				found = true
				break
			}
		}
		if !found {
			*facts = append(*facts, inventoryFact("client-role", "", role.Name, "description", textValue(role.Description)))
		}
	}
}
func desiredTokenClaims(item *adoptionInventoryItem, facts *[]adoption.Fact, claims []api.ApplicationTokenClaim) {
	for _, claim := range claims {
		id := ""
		for _, f := range item.observation.Facts {
			if f.Domain == adoptionDomainProtocolMapper && f.Object == effectiveClaimName(claim) {
				id = f.Identity
				break
			}
		}
		*facts = append(*facts, mapperClaimFacts(id, effectiveClaimName(claim), claim)...)
		if claim.Value != nil {
			item.finding("claim_value_excluded", "fixed token claim values are excluded from public adoption evidence", true)
		}
	}
}
func scopeNames(v []api.AuthorizationScope) []string {
	r := []string{}
	for _, x := range v {
		r = append(r, x.Name)
	}
	return r
}
func resourceNames(v []api.AuthorizationResource) []string {
	r := []string{}
	for _, x := range v {
		r = append(r, x.Name)
	}
	return r
}
func permissionNames(v []api.AuthorizationPermission) []string {
	r := []string{}
	for _, x := range v {
		r = append(r, x.Name)
	}
	return r
}
func (r *HankoImportReconciler) patchInventoryCandidate(ctx context.Context, target adoption.TargetIdentity, c adoption.Candidate) (bool, error) {
	var object client.Object
	switch target.Kind {
	case "HankoApplication":
		object = &api.HankoApplication{}
	case "HankoServiceAccount":
		object = &api.HankoServiceAccount{}
	case "HankoRole":
		object = &api.HankoRole{}
	case "HankoResourceServer":
		object = &api.HankoResourceServer{}
	default:
		return false, nil
	}
	key := types.NamespacedName{Namespace: target.Namespace, Name: target.Name}
	published := false
	// The ordinary leaf reconciler can update status between this direct read
	// and the conditional patch. Retry only conflicts, revalidating authority on
	// every attempt. Other API errors must keep the parent import resumable.
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		if err := r.importReader().Get(ctx, key, object); err != nil {
			return err
		}
		if !object.GetDeletionTimestamp().IsZero() || string(object.GetUID()) != target.UID || object.GetGeneration() != target.Generation || object.GetLabels()[importedByLabel] != target.ImportRef || object.GetLabels()["hanko.sh/tenant"] != target.TenantRef {
			return nil
		}
		// Evidence is bound to the exact fresh spec and metadata, not status. Avoid
		// timestamps and semantic no-op writes that would create informer hot loops.
		base, ok := object.DeepCopyObject().(client.Object)
		if !ok {
			return nil
		}
		patch := client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})
		status := candidateStatus(c)
		var old *api.AdoptionCandidateStatus
		switch o := object.(type) {
		case *api.HankoApplication:
			old = o.Status.AdoptionCandidate
			o.Status.AdoptionCandidate = status
		case *api.HankoServiceAccount:
			old = o.Status.AdoptionCandidate
			o.Status.AdoptionCandidate = status
		case *api.HankoRole:
			old = o.Status.AdoptionCandidate
			o.Status.AdoptionCandidate = status
		case *api.HankoResourceServer:
			old = o.Status.AdoptionCandidate
			o.Status.AdoptionCandidate = status
		}
		if !reflect.DeepEqual(old, status) {
			if err := r.Status().Patch(ctx, object, patch); err != nil {
				return err
			}
		}
		published = true
		return nil
	})
	return published, err
}

func effectiveClaimName(claim api.ApplicationTokenClaim) string {
	if claim.KeycloakName != "" {
		return claim.KeycloakName
	}
	return claim.Name
}
func boolDefault(value *bool) string {
	if value == nil || *value {
		return "true"
	}
	return "false"
}
func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func safeInventoryURLs(values []string) bool {
	for _, value := range values {
		if value == "" || value == "+" || value == "*" {
			continue
		}
		endpoint, err := url.Parse(value)
		if err != nil || !endpoint.IsAbs() || len(value) > adoption.MaxTextBytes || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || strings.ContainsAny(value, "\r\n\t ") {
			return false
		}
	}
	return true
}
