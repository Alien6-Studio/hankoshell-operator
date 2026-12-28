package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=hi,categories=hanko
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="Source",type=string,JSONPath=".spec.sourceRef"
// +kubebuilder:printcolumn:name="Applied",type=integer,JSONPath=".status.applied.total"
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=".metadata.creationTimestamp"

// HankoImport is a one-shot operation that scans an existing Keycloak instance
// and generates HankoRealm, HankoApplication and HankoServiceAccount CRDs.
type HankoImport struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   HankoImportSpec   `json:"spec,omitempty"`
	Status HankoImportStatus `json:"status,omitempty"`
}

// HankoImportSpec defines the desired state of an import operation.
// +kubebuilder:validation:XValidation:rule="!has(self.retire) || size(self.retire) == 0 || !has(self.realms) || size(self.realms) == 0",message="retire is a separate operation and cannot be combined with realms"
type HankoImportSpec struct {
	// SourceRef is the name of the HankoKeycloakInstance to import from.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	SourceRef string `json:"sourceRef"`

	// Realms is the list of realm names to import. Empty means all realms.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=255
	Realms []string `json:"realms,omitempty"`

	// IncludeClients controls whether qualified OIDC and SAML clients are imported as HankoApplication objects.
	// +kubebuilder:default=true
	IncludeClients *bool `json:"includeClients,omitempty"`

	// IncludeServiceAccounts controls whether M2M clients are imported as HankoServiceAccount objects.
	// +kubebuilder:default=true
	IncludeServiceAccounts *bool `json:"includeServiceAccounts,omitempty"`

	// IncludeIdentityProviders controls whether realm brokers and their mappers
	// are captured in generated HankoRealm objects. Sensitive config is omitted.
	// +kubebuilder:default=true
	IncludeIdentityProviders *bool `json:"includeIdentityProviders,omitempty"`

	// DryRun generates the import report without applying any CRDs. With retire,
	// it reports what would be deleted and what blocks it, without deleting.
	DryRun bool `json:"dryRun,omitempty"`

	// Retire deletes named realm roles and groups left behind in Keycloak, once
	// nothing uses or declares them. An operation with retire imports nothing.
	// Provider state the operator did not create is otherwise always kept.
	// +listType=map
	// +listMapKey=realm
	// +kubebuilder:validation:MaxItems=8
	Retire []RealmRetirement `json:"retire,omitempty"`
}

// RealmRetirement names the leftover objects to delete from one realm.
// +kubebuilder:validation:XValidation:rule="(has(self.realmRoles) && size(self.realmRoles) > 0) || (has(self.groups) && size(self.groups) > 0) || (has(self.groupRoles) && size(self.groupRoles) > 0)",message="name at least one realm role, group or group role"
type RealmRetirement struct {
	// Realm is the Keycloak realm name. The master realm is always refused.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	Realm string `json:"realm"`

	// RealmRoles lists the exact names of the realm roles to delete.
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=255
	// +kubebuilder:validation:items:Pattern=`^[^\x00-\x1F\x7F]+$`
	RealmRoles []string `json:"realmRoles,omitempty"`

	// Groups lists the full paths of the groups to delete, such as /team/legacy.
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=2
	// +kubebuilder:validation:items:MaxLength=1024
	// +kubebuilder:validation:items:Pattern=`^(/[^\x00-\x1F\x7F/]+)+$`
	Groups []string `json:"groups,omitempty"`

	// GroupRoles lists the realm roles to take away from groups. Neither the
	// role nor the group is deleted.
	// +listType=map
	// +listMapKey=group
	// +listMapKey=realmRole
	// +kubebuilder:validation:MaxItems=16
	GroupRoles []GroupRoleRetirement `json:"groupRoles,omitempty"`
}

// GroupRoleRetirement names one realm role granted by one group.
type GroupRoleRetirement struct {
	// Group is the full path of the group, such as /team/legacy.
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^(/[^\x00-\x1F\x7F/]+)+$`
	Group string `json:"group"`

	// RealmRole is the exact name of the realm role to take away.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:Pattern=`^[^\x00-\x1F\x7F]+$`
	RealmRole string `json:"realmRole"`
}

// RetirementStatus reports one named object of a retirement operation.
type RetirementStatus struct {
	// Realm is the Keycloak realm name.
	// +kubebuilder:validation:MaxLength=255
	Realm string `json:"realm"`

	// Kind is RealmRole, Group or GroupRole.
	// +kubebuilder:validation:Enum=RealmRole;Group;GroupRole
	Kind string `json:"kind"`

	// Name is the role name or the group path.
	// +kubebuilder:validation:MaxLength=1024
	Name string `json:"name"`

	// Group is the path of the group that loses the role, for a GroupRole.
	// +kubebuilder:default=""
	// +kubebuilder:validation:MaxLength=1024
	Group string `json:"group,omitempty"`

	// State is Eligible (dry run only), Blocked, Retired or Absent.
	// +kubebuilder:validation:Enum=Eligible;Blocked;Retired;Absent
	State string `json:"state"`

	// Reason is a stable code explaining a Blocked state.
	// +kubebuilder:validation:MaxLength=64
	Reason string `json:"reason,omitempty"`

	// Message explains what to do, without naming any user.
	// +kubebuilder:validation:MaxLength=512
	Message string `json:"message,omitempty"`

	// Holders counts what still uses the object, up to 100.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	Holders int `json:"holders,omitempty"`

	// HoldersTruncated is true when there are more than 100 holders.
	HoldersTruncated bool `json:"holdersTruncated,omitempty"`

	// RetiredAt is when this operation deleted the object.
	RetiredAt *metav1.Time `json:"retiredAt,omitempty"`
}

// HankoImportStatus describes the observed state of the import operation.
type HankoImportStatus struct {
	// Coverage measures discovery; terminal Done does not imply complete inventory.
	Coverage ImportCoverage `json:"coverage,omitempty"`
	// Inventory holds bounded summaries; full diffs live on Observe targets.
	// +kubebuilder:validation:MaxItems=128
	Inventory []ImportInventoryReference `json:"inventory,omitempty"`

	// Findings reports protocol inventory that cannot be imported safely.
	// No incompatible OIDC manifest is generated for a SAML/unknown client.
	// +listType=map
	// +listMapKey=classification
	// +listMapKey=objectKind
	// +listMapKey=objectName
	// +listMapKey=code
	// +kubebuilder:validation:MaxItems=32
	Findings []AuthorizationFinding `json:"findings,omitempty"`
	// Retirements reports every object named by spec.retire.
	// +listType=map
	// +listMapKey=realm
	// +listMapKey=kind
	// +listMapKey=name
	// +listMapKey=group
	// +kubebuilder:validation:MaxItems=384
	Retirements []RetirementStatus `json:"retirements,omitempty"`
	// Phase: Pending | Scanning | Applying | Done | Failed
	// +kubebuilder:validation:Enum=Pending;Scanning;Applying;Done;Failed
	Phase string `json:"phase,omitempty"`

	// Discovered holds counts of resources found in the source Keycloak instance.
	Discovered ImportCounts `json:"discovered,omitempty"`

	// Applied holds counts of CRDs successfully created or updated.
	Applied ImportCounts `json:"applied,omitempty"`

	// Skipped holds counts of resources that were not imported (dry-run or already exist).
	Skipped ImportCounts `json:"skipped,omitempty"`

	// CompletedAt is the timestamp when the import finished.
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// LastReconciled is the timestamp of the last reconcile loop.
	LastReconciled *metav1.Time `json:"lastReconciled,omitempty"`

	// Conditions holds standard Kubernetes condition objects.
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ImportCounts tracks resource counts across a single import phase.
type ImportCounts struct {
	Roles                int `json:"roles,omitempty"`
	Groups               int `json:"groups,omitempty"`
	Organizations        int `json:"organizations,omitempty"`
	ResourceServers      int `json:"resourceServers,omitempty"`
	AuthorizationObjects int `json:"authorizationObjects,omitempty"`

	// Realms is the count of Keycloak realms.
	Realms int `json:"realms,omitempty"`

	// Applications is the count of OIDC client applications.
	Applications int `json:"applications,omitempty"`

	// ServiceAccounts is the count of M2M service account clients.
	ServiceAccounts int `json:"serviceAccounts,omitempty"`

	// IdentityProviders is the count of realm-scoped upstream brokers.
	IdentityProviders int `json:"identityProviders,omitempty"`

	// IdentityProviderMappers is the count of mappers attached to imported brokers.
	IdentityProviderMappers int `json:"identityProviderMappers,omitempty"`

	// Total is the sum of every discovered or applied resource and nested broker object.
	Total int `json:"total,omitempty"`
}

// +kubebuilder:object:root=true

// HankoImportList contains a list of HankoImport.
type HankoImportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []HankoImport `json:"items"`
}
