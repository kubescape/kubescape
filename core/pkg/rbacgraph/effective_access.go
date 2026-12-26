package rbacgraph

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authentication/user"
)

// ScopeKind distinguishes cluster-scoped, namespace-scoped, and malformed
// unknown-scope RBAC grants.
type ScopeKind string

const (
	ScopeCluster   ScopeKind = "cluster"
	ScopeNamespace ScopeKind = "namespace"
	// ScopeUnknown marks a malformed RoleBinding with no namespace. It is never
	// treated as cluster-wide access.
	ScopeUnknown ScopeKind = "unknown"
)

// Applicability describes whether a resolved policy rule can actually authorize
// requests at the binding's scope.
type Applicability string

const (
	ApplicabilityApplicable   Applicability = "applicable"
	ApplicabilityInapplicable Applicability = "inapplicable"
	ApplicabilityUnknown      Applicability = "unknown"
	// ApplicabilityMixed is used only on EffectiveAccessGrant summaries when a
	// single binding resolves rules falling into more than one applicability
	// category. Individual EffectivePermission entries are never mixed.
	ApplicabilityMixed Applicability = "mixed"
)

// ResourceScope identifies whether a Kubernetes (apiGroup, resource) pair is
// namespace-scoped, cluster-scoped, or unknown (e.g. CRDs, wildcards, or
// unavailable discovery metadata).
type ResourceScope int

const (
	ResourceScopeUnknown ResourceScope = iota
	ResourceScopeNamespaced
	ResourceScopeCluster
)

// ResourceScopeResolver reports the API scope of a (apiGroup, resource) pair.
// Subresources (e.g. pods/log) inherit the scope of their parent resource.
type ResourceScopeResolver func(apiGroup, resource string) ResourceScope

// builtinAPIGroups lists immutable built-in Kubernetes API groups whose
// resource scopes cannot be changed at runtime by recreating a CRD.
// Non-built-in groups return ResourceScopeUnknown from
// DefaultResourceScopeResolver so a process-global discovery cache in
// k8s-interface cannot misclassify a recreated custom resource.
var builtinAPIGroups = map[string]bool{
	"":                             true,
	"admissionregistration.k8s.io": true,
	"apiextensions.k8s.io":         true,
	"apiregistration.k8s.io":       true,
	"apps":                         true,
	"authentication.k8s.io":        true,
	"authorization.k8s.io":         true,
	"autoscaling":                  true,
	"batch":                        true,
	"certificates.k8s.io":          true,
	"coordination.k8s.io":          true,
	"discovery.k8s.io":             true,
	"events.k8s.io":                true,
	"flowcontrol.apiserver.k8s.io": true,
	"networking.k8s.io":            true,
	"node.k8s.io":                  true,
	"policy":                       true,
	"rbac.authorization.k8s.io":    true,
	"resource.k8s.io":              true,
	"scheduling.k8s.io":            true,
	"storage.k8s.io":               true,
}

// builtinResourceScopes maps immutable built-in Kubernetes (apiGroup, resource)
// pairs directly to their API scope in O(1) without consulting or copying
// k8s-interface's process-global discovery slices. Kubernetes API guarantees
// prohibit changing the scope of built-in resources across versions.
var builtinResourceScopes = map[groupResourceKey]ResourceScope{
	// Core ("")
	{group: "", resource: "bindings"}:               ResourceScopeNamespaced,
	{group: "", resource: "configmaps"}:             ResourceScopeNamespaced,
	{group: "", resource: "endpoints"}:              ResourceScopeNamespaced,
	{group: "", resource: "events"}:                 ResourceScopeNamespaced,
	{group: "", resource: "limitranges"}:            ResourceScopeNamespaced,
	{group: "", resource: "persistentvolumeclaims"}: ResourceScopeNamespaced,
	{group: "", resource: "pods"}:                   ResourceScopeNamespaced,
	{group: "", resource: "podtemplates"}:           ResourceScopeNamespaced,
	{group: "", resource: "replicationcontrollers"}: ResourceScopeNamespaced,
	{group: "", resource: "resourcequotas"}:         ResourceScopeNamespaced,
	{group: "", resource: "secrets"}:                ResourceScopeNamespaced,
	{group: "", resource: "serviceaccounts"}:        ResourceScopeNamespaced,
	{group: "", resource: "services"}:               ResourceScopeNamespaced,
	{group: "", resource: "componentstatuses"}:      ResourceScopeCluster,
	{group: "", resource: "namespaces"}:             ResourceScopeCluster,
	{group: "", resource: "nodes"}:                  ResourceScopeCluster,
	{group: "", resource: "persistentvolumes"}:      ResourceScopeCluster,

	// admissionregistration.k8s.io
	{group: "admissionregistration.k8s.io", resource: "mutatingadmissionpolicies"}:         ResourceScopeCluster,
	{group: "admissionregistration.k8s.io", resource: "mutatingadmissionpolicybindings"}:   ResourceScopeCluster,
	{group: "admissionregistration.k8s.io", resource: "mutatingwebhookconfigurations"}:     ResourceScopeCluster,
	{group: "admissionregistration.k8s.io", resource: "validatingadmissionpolicies"}:       ResourceScopeCluster,
	{group: "admissionregistration.k8s.io", resource: "validatingadmissionpolicybindings"}: ResourceScopeCluster,
	{group: "admissionregistration.k8s.io", resource: "validatingwebhookconfigurations"}:   ResourceScopeCluster,

	// apiextensions.k8s.io
	{group: "apiextensions.k8s.io", resource: "customresourcedefinitions"}: ResourceScopeCluster,

	// apiregistration.k8s.io
	{group: "apiregistration.k8s.io", resource: "apiservices"}: ResourceScopeCluster,

	// apps
	{group: "apps", resource: "controllerrevisions"}: ResourceScopeNamespaced,
	{group: "apps", resource: "daemonsets"}:          ResourceScopeNamespaced,
	{group: "apps", resource: "deployments"}:         ResourceScopeNamespaced,
	{group: "apps", resource: "replicasets"}:         ResourceScopeNamespaced,
	{group: "apps", resource: "statefulsets"}:        ResourceScopeNamespaced,

	// authentication.k8s.io
	{group: "authentication.k8s.io", resource: "selfsubjectreviews"}: ResourceScopeCluster,
	{group: "authentication.k8s.io", resource: "tokenreviews"}:       ResourceScopeCluster,

	// authorization.k8s.io
	{group: "authorization.k8s.io", resource: "localsubjectaccessreviews"}: ResourceScopeNamespaced,
	{group: "authorization.k8s.io", resource: "selfsubjectaccessreviews"}:  ResourceScopeCluster,
	{group: "authorization.k8s.io", resource: "selfsubjectrulesreviews"}:   ResourceScopeCluster,
	{group: "authorization.k8s.io", resource: "subjectaccessreviews"}:      ResourceScopeCluster,

	// autoscaling
	{group: "autoscaling", resource: "horizontalpodautoscalers"}: ResourceScopeNamespaced,

	// batch
	{group: "batch", resource: "cronjobs"}: ResourceScopeNamespaced,
	{group: "batch", resource: "jobs"}:     ResourceScopeNamespaced,

	// certificates.k8s.io
	{group: "certificates.k8s.io", resource: "certificatesigningrequests"}: ResourceScopeCluster,
	{group: "certificates.k8s.io", resource: "clustertrustbundles"}:        ResourceScopeCluster,

	// coordination.k8s.io
	{group: "coordination.k8s.io", resource: "leasecandidates"}: ResourceScopeNamespaced,
	{group: "coordination.k8s.io", resource: "leases"}:          ResourceScopeNamespaced,

	// discovery.k8s.io
	{group: "discovery.k8s.io", resource: "endpointslices"}: ResourceScopeNamespaced,

	// events.k8s.io
	{group: "events.k8s.io", resource: "events"}: ResourceScopeNamespaced,

	// flowcontrol.apiserver.k8s.io
	{group: "flowcontrol.apiserver.k8s.io", resource: "flowschemas"}:                 ResourceScopeCluster,
	{group: "flowcontrol.apiserver.k8s.io", resource: "prioritylevelconfigurations"}: ResourceScopeCluster,

	// networking.k8s.io
	{group: "networking.k8s.io", resource: "ingresses"}:       ResourceScopeNamespaced,
	{group: "networking.k8s.io", resource: "networkpolicies"}: ResourceScopeNamespaced,
	{group: "networking.k8s.io", resource: "ingressclasses"}:  ResourceScopeCluster,
	{group: "networking.k8s.io", resource: "ipaddresses"}:     ResourceScopeCluster,
	{group: "networking.k8s.io", resource: "servicecidrs"}:    ResourceScopeCluster,

	// node.k8s.io
	{group: "node.k8s.io", resource: "runtimeclasses"}: ResourceScopeCluster,

	// policy
	{group: "policy", resource: "poddisruptionbudgets"}: ResourceScopeNamespaced,
	{group: "policy", resource: "podsecuritypolicies"}:  ResourceScopeCluster,

	// rbac.authorization.k8s.io
	{group: "rbac.authorization.k8s.io", resource: "rolebindings"}:        ResourceScopeNamespaced,
	{group: "rbac.authorization.k8s.io", resource: "roles"}:               ResourceScopeNamespaced,
	{group: "rbac.authorization.k8s.io", resource: "clusterrolebindings"}: ResourceScopeCluster,
	{group: "rbac.authorization.k8s.io", resource: "clusterroles"}:        ResourceScopeCluster,

	// resource.k8s.io
	{group: "resource.k8s.io", resource: "podschedulingcontexts"}:  ResourceScopeNamespaced,
	{group: "resource.k8s.io", resource: "resourceclaims"}:         ResourceScopeNamespaced,
	{group: "resource.k8s.io", resource: "resourceclaimtemplates"}: ResourceScopeNamespaced,
	{group: "resource.k8s.io", resource: "deviceclasses"}:          ResourceScopeCluster,
	{group: "resource.k8s.io", resource: "resourceclasses"}:        ResourceScopeCluster,
	{group: "resource.k8s.io", resource: "resourceslices"}:         ResourceScopeCluster,

	// scheduling.k8s.io
	{group: "scheduling.k8s.io", resource: "priorityclasses"}: ResourceScopeCluster,

	// storage.k8s.io
	{group: "storage.k8s.io", resource: "csistoragecapacities"}:    ResourceScopeNamespaced,
	{group: "storage.k8s.io", resource: "csidrivers"}:              ResourceScopeCluster,
	{group: "storage.k8s.io", resource: "csinodes"}:                ResourceScopeCluster,
	{group: "storage.k8s.io", resource: "storageclasses"}:          ResourceScopeCluster,
	{group: "storage.k8s.io", resource: "volumeattachments"}:       ResourceScopeCluster,
	{group: "storage.k8s.io", resource: "volumeattributesclasses"}: ResourceScopeCluster,
}

// DefaultResourceScopeResolver resolves built-in Kubernetes resource scopes
// using an O(1) table of immutable built-in API resources, falling back to an
// indexed lookup over k8s-interface's discovery snapshot only for built-in
// group resources not listed in the static table. Wildcards, non-built-in
// groups (CRDs, which could be recreated with a different scope independently
// of a cached discovery table), and unrecognized (group, resource) pairs return
// ResourceScopeUnknown. Callers with a fresh cluster discovery snapshot can
// supply a custom EffectiveAccessOptions.ResourceScope instead.
func DefaultResourceScopeResolver(apiGroup, resource string) ResourceScope {
	return resolveBuiltinResourceScope(apiGroup, resource, nil)
}

// newDefaultResourceScopeResolver returns a per-evaluation scope resolver that
// resolves known built-in resources in O(1) and lazily indexes k8s-interface's
// namespaced discovery list at most once per evaluation if an unlisted built-in
// resource is encountered.
func newDefaultResourceScopeResolver() ResourceScopeResolver {
	var namespacedSet map[string]struct{}
	loadNamespacedSet := func() map[string]struct{} {
		if namespacedSet == nil {
			namespaced := k8sinterface.GetResourceNamesapcedScope()
			namespacedSet = make(map[string]struct{}, len(namespaced))
			for _, triplet := range namespaced {
				namespacedSet[triplet] = struct{}{}
			}
		}
		return namespacedSet
	}
	return func(apiGroup, resource string) ResourceScope {
		return resolveBuiltinResourceScope(apiGroup, resource, loadNamespacedSet)
	}
}

func resolveBuiltinResourceScope(apiGroup, resource string, loadNamespacedSet func() map[string]struct{}) ResourceScope {
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(resource)), "/")
	if base == "" || base == "*" || apiGroup == "*" || !builtinAPIGroups[apiGroup] {
		return ResourceScopeUnknown
	}
	if scope, ok := builtinResourceScopes[groupResourceKey{group: apiGroup, resource: base}]; ok {
		return scope
	}
	gvs, ok := k8sinterface.GetResourceFromGroupMapping(base)
	if !ok || len(gvs) == 0 {
		return ResourceScopeUnknown
	}
	var matchingVersions []string
	for _, gv := range gvs {
		group, version, found := strings.Cut(gv, "/")
		if !found || group != apiGroup {
			continue
		}
		matchingVersions = append(matchingVersions, version)
	}
	if len(matchingVersions) == 0 {
		return ResourceScopeUnknown
	}
	var namespacedSet map[string]struct{}
	if loadNamespacedSet != nil {
		namespacedSet = loadNamespacedSet()
	} else {
		namespaced := k8sinterface.GetResourceNamesapcedScope()
		namespacedSet = make(map[string]struct{}, len(namespaced))
		for _, triplet := range namespaced {
			namespacedSet[triplet] = struct{}{}
		}
	}
	var sawNamespaced, sawCluster bool
	for _, version := range matchingVersions {
		triplet := k8sinterface.JoinResourceTriplets(apiGroup, version, base)
		if _, isNamespaced := namespacedSet[triplet]; isNamespaced {
			sawNamespaced = true
		} else {
			sawCluster = true
		}
	}
	switch {
	case sawNamespaced && !sawCluster:
		return ResourceScopeNamespaced
	case sawCluster && !sawNamespaced:
		return ResourceScopeCluster
	default:
		return ResourceScopeUnknown
	}
}

// GrantSource describes whether a binding matched the queried identity
// directly or only through a Kubernetes implicit Group subject.
type GrantSource string

const (
	GrantSourceDirect GrantSource = "direct"
	GrantSourceGroup  GrantSource = "group"
)

// ResolutionStatus reports whether a binding's RoleRef resolved to a collected
// Role or ClusterRole.
type ResolutionStatus string

const (
	ResolutionResolved         ResolutionStatus = "resolved"
	ResolutionUnresolved       ResolutionStatus = "unresolved"
	ResolutionInvalidRoleRef   ResolutionStatus = "invalid-role-ref"
	ResolutionMissingNamespace ResolutionStatus = "missing-namespace"
)

// TruncationReason identifies why EffectiveAccess evaluation or output stopped
// early.
type TruncationReason string

const (
	TruncationReasonBindingsExamined TruncationReason = "max_bindings_examined"
	TruncationReasonSubjectsExamined TruncationReason = "max_subjects_examined"
	TruncationReasonGrants           TruncationReason = "max_grants"
	TruncationReasonRulesExamined    TruncationReason = "max_rules_examined"
	TruncationReasonPermissions      TruncationReason = "max_permissions"
	TruncationReasonEvidence         TruncationReason = "max_evidence"
	TruncationReasonValuesPerField   TruncationReason = "max_values_per_field"
	TruncationReasonTotalValues      TruncationReason = "max_total_values"
	TruncationReasonContextCanceled  TruncationReason = "context_canceled"
)

// TruncationInfo records whether evaluation hit a budget or cancellation limit
// and which limits fired. A truncated result must never be read as complete
// or as proof that a subject lacks permissions.
type TruncationInfo struct {
	Truncated bool               `json:"truncated"`
	Reasons   []TruncationReason `json:"reasons,omitempty"`
}

func (t *TruncationInfo) mark(reason TruncationReason) {
	t.Truncated = true
	if !slices.Contains(t.Reasons, reason) {
		t.Reasons = append(t.Reasons, reason)
	}
}

// EvaluationBudget bounds both computation and retained output during
// EffectiveAccess evaluation. Any field <= 0 falls back to
// DefaultEvaluationBudget so zero-value structs cannot bypass bounds.
type EvaluationBudget struct {
	MaxBindingsExamined int
	MaxSubjectsExamined int
	MaxGrants           int
	MaxRulesExamined    int
	MaxPermissions      int // shared across applicable, inapplicable, and unknown buckets
	MaxEvidence         int // per deduplicated permission entry
	MaxValuesPerField   int // per PolicyRule string slice
	MaxTotalValues      int // total nested rule string values across grants and permissions
}

// DefaultEvaluationBudget returns the repository's bounded defaults for
// single-subject effective-access analysis.
func DefaultEvaluationBudget() EvaluationBudget {
	return EvaluationBudget{
		MaxBindingsExamined: 1000,
		MaxSubjectsExamined: 10000,
		MaxGrants:           100,
		MaxRulesExamined:    1000,
		MaxPermissions:      100,
		MaxEvidence:         20,
		MaxValuesPerField:   64,
		MaxTotalValues:      2000,
	}
}

func normalizeBudget(b EvaluationBudget) EvaluationBudget {
	def := DefaultEvaluationBudget()
	if b.MaxBindingsExamined <= 0 {
		b.MaxBindingsExamined = def.MaxBindingsExamined
	}
	if b.MaxSubjectsExamined <= 0 {
		b.MaxSubjectsExamined = def.MaxSubjectsExamined
	}
	if b.MaxGrants <= 0 {
		b.MaxGrants = def.MaxGrants
	}
	if b.MaxRulesExamined <= 0 {
		b.MaxRulesExamined = def.MaxRulesExamined
	}
	if b.MaxPermissions <= 0 {
		b.MaxPermissions = def.MaxPermissions
	}
	if b.MaxEvidence <= 0 {
		b.MaxEvidence = def.MaxEvidence
	}
	if b.MaxValuesPerField <= 0 {
		b.MaxValuesPerField = def.MaxValuesPerField
	}
	if b.MaxTotalValues <= 0 {
		b.MaxTotalValues = def.MaxTotalValues
	}
	return b
}

// EffectiveAccessOptions configures EffectiveAccessWithOptions.
type EffectiveAccessOptions struct {
	Budget        EvaluationBudget
	ResourceScope ResourceScopeResolver
}

// ObjectRef identifies a Kubernetes RBAC source object as evidence.
type ObjectRef struct {
	APIVersion string `json:"api_version,omitempty"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
}

// MatchedSubject records a binding Subject entry that matched the queried
// Subject. EffectiveNamespace is set when a RoleBinding ServiceAccount subject
// omitted its namespace and defaulted to the binding namespace.
type MatchedSubject struct {
	Kind               string `json:"kind"`
	Namespace          string `json:"namespace,omitempty"`
	Name               string `json:"name"`
	EffectiveNamespace string `json:"effective_namespace,omitempty"`
	ImplicitGroup      bool   `json:"implicit_group,omitempty"`
}

// EffectiveAccessGrant represents one binding-level link of raw provenance:
// Subject -> Binding -> Role -> Scope -> Rules.
//
// Rules holds the bounded, canonical rules resolved from the referenced role.
// Check Applicability (and EffectiveAccessResult.Permissions vs
// InapplicablePermissions vs UnknownPermissions) to determine which rules can
// actually be exercised at the binding's scope.
type EffectiveAccessGrant struct {
	Binding          ObjectRef           `json:"binding"`
	RoleRef          RoleTarget          `json:"role_ref"`
	ScopeKind        ScopeKind           `json:"scope_kind"`
	Scope            string              `json:"scope,omitempty"`
	GrantSource      GrantSource         `json:"grant_source"`
	MatchedSubjects  []MatchedSubject    `json:"matched_subjects"`
	Resolved         bool                `json:"resolved"`
	ResolutionStatus ResolutionStatus    `json:"resolution_status"`
	Applicability    Applicability       `json:"applicability,omitempty"`
	Rules            []rbacv1.PolicyRule `json:"rules,omitempty"`
	RulesTruncated   bool                `json:"rules_truncated,omitempty"`
	// RuleFieldTotals is parallel to Rules when at least one rule in Rules had
	// a field capped at MaxValuesPerField. Each entry is nil for an untruncated
	// rule and maps truncated field names to their raw pre-deduplication input
	// lengths (captured in O(1) without scanning omitted values).
	RuleFieldTotals []map[string]int `json:"rule_field_totals,omitempty"`
}

// PermissionEvidence identifies a binding and referenced role supporting an
// EffectivePermission.
type PermissionEvidence struct {
	Binding     ObjectRef   `json:"binding"`
	RoleRef     RoleTarget  `json:"role_ref"`
	GrantSource GrantSource `json:"grant_source"`
}

// EffectivePermission is a deduplicated permission entry at a specific scope
// with an explicit Applicability classification and supporting binding->role
// evidence.
//
// Per Kubernetes RBAC semantics, "*" is a wildcard in APIGroups and Verbs, and
// "*" or "*/<subresource>" is a wildcard in Resources. ResourceNames has no
// wildcard: ["*"] matches only an object literally named "*".
// When TruncatedFields is non-empty, wildcard flags reflect only the retained
// rule values.
type EffectivePermission struct {
	ScopeKind            ScopeKind            `json:"scope_kind"`
	Scope                string               `json:"scope,omitempty"`
	Applicability        Applicability        `json:"applicability"`
	Rule                 rbacv1.PolicyRule    `json:"rule"`
	TruncatedFields      []string             `json:"truncated_fields,omitempty"`
	TruncatedFieldTotals map[string]int       `json:"truncated_field_totals,omitempty"`
	WildcardAPIGroups    bool                 `json:"wildcard_api_groups,omitempty"`
	WildcardResources    bool                 `json:"wildcard_resources,omitempty"`
	WildcardVerbs        bool                 `json:"wildcard_verbs,omitempty"`
	GrantSource          GrantSource          `json:"grant_source"`
	Evidence             []PermissionEvidence `json:"evidence"`
	EvidenceTruncated    bool                 `json:"evidence_truncated,omitempty"`
}

// EffectiveAccessResult reports the direct, evidence-backed RBAC access of a
// single Subject from the collected cluster snapshot.
//
// Permissions contains ONLY rules demonstrably applicable at the binding's
// scope. Cluster-scoped resource rules and non-resource URL rules referenced by
// a RoleBinding are separated into InapplicablePermissions; wildcard, CRD, and
// otherwise unresolvable-scope rules under a RoleBinding are separated into
// UnknownPermissions.
//
// It does not perform escalation closure (use AnalyzeEscalation for multi-hop
// paths) and does not infer external identity-provider or employee-directory
// relationships.
type EffectiveAccessResult struct {
	Subject                 Subject                `json:"subject"`
	Grants                  []EffectiveAccessGrant `json:"grants"`
	Permissions             []EffectivePermission  `json:"permissions"`
	InapplicablePermissions []EffectivePermission  `json:"inapplicable_permissions,omitempty"`
	UnknownPermissions      []EffectivePermission  `json:"unknown_permissions,omitempty"`
	UnresolvedCount         int                    `json:"unresolved_count"`
	BindingsExamined        int                    `json:"bindings_examined"`
	RulesExamined           int                    `json:"rules_examined"`
	TotalValues             int                    `json:"total_values"`
	Truncation              TruncationInfo         `json:"truncation"`
}

// matchBindingSubject reports whether a single binding Subject entry matches
// subject using Kubernetes RBAC authorizer semantics (see bindingNamesSubject).
// implicitGroup is true when the match relies on authenticator-assigned group
// membership (system:serviceaccounts, system:serviceaccounts:<ns>,
// system:authenticated, system:unauthenticated).
func matchBindingSubject(s rbacv1.Subject, bindingNamespace string, subject Subject) (matched bool, implicitGroup bool, effectiveNS string) {
	switch subject.Kind {
	case KindServiceAccount:
		if s.Kind == "ServiceAccount" && s.Name == subject.Name {
			saNamespace := s.Namespace
			if saNamespace == "" {
				saNamespace = bindingNamespace
			}
			if saNamespace != "" && saNamespace == subject.Namespace {
				if s.Namespace == "" {
					return true, false, saNamespace
				}
				return true, false, ""
			}
		}
		if s.Kind == "User" && serviceaccount.MatchesUsername(subject.Namespace, subject.Name, s.Name) {
			return true, false, ""
		}
		if s.Kind == "Group" && (s.Name == "system:serviceaccounts" ||
			s.Name == "system:serviceaccounts:"+subject.Namespace ||
			s.Name == "system:authenticated") {
			return true, true, ""
		}
	case KindUser:
		if s.Kind == "User" && s.Name == subject.Name {
			return true, false, ""
		}
		if s.Kind == "ServiceAccount" {
			saNamespace := s.Namespace
			if saNamespace == "" {
				saNamespace = bindingNamespace
			}
			if saNamespace != "" && serviceaccount.MatchesUsername(saNamespace, s.Name, subject.Name) {
				if s.Namespace == "" {
					return true, false, saNamespace
				}
				return true, false, ""
			}
		}
		if s.Kind == "Group" && ((subject.Name == user.Anonymous && s.Name == user.AllUnauthenticated) ||
			(subject.Name != user.Anonymous && s.Name == user.AllAuthenticated)) {
			return true, true, ""
		}
	case KindGroup:
		if s.Kind == "Group" && s.Name == subject.Name {
			return true, false, ""
		}
	}
	return false, false, ""
}

func isValidSubject(s Subject) bool {
	if s.Name == "" {
		return false
	}
	switch s.Kind {
	case KindServiceAccount:
		return s.Namespace != ""
	case KindUser, KindGroup:
		return true
	default:
		return false
	}
}

type boundedRule struct {
	rule            rbacv1.PolicyRule
	truncatedFields []string
	fieldTotals     map[string]int
	valueCount      int
}

type scopedRuleChunk struct {
	applicability   Applicability
	rule            rbacv1.PolicyRule
	truncatedFields []string
	fieldTotals     map[string]int
	valueCount      int
}

type roleScopeKey struct {
	roleRef   RoleTarget
	scopeKind ScopeKind
	scope     string
}

type expandedRuleRef struct {
	applicability Applicability
	pos           int
}

type permEntry struct {
	key  string
	perm EffectivePermission
}

type groupResourceKey struct {
	group    string
	resource string
}

// EffectiveAccess computes the bounded, scope-aware, evidence-backed RBAC
// access for subject using DefaultEvaluationBudget and
// DefaultResourceScopeResolver.
func (idx *Index) EffectiveAccess(subject Subject) EffectiveAccessResult {
	return idx.EffectiveAccessWithOptions(context.Background(), subject, EffectiveAccessOptions{})
}

// EffectiveAccessWithOptions computes the direct, scope-aware, evidence-backed
// RBAC access chain for subject while enforcing opts.Budget during traversal
// and expansion (not only at serialization) and honoring ctx cancellation.
//
// It uses the Index's subject-indexed binding maps rather than scanning every
// binding in the cluster, caches canonicalized roles per call, and caches
// expanded permission positions per (RoleRef, ScopeKind, Scope) so repeated
// bindings append evidence without re-encoding wide rule keys.
//
// It never mutates the Index or input objects, so concurrent calls on the same
// Index are safe.
func (idx *Index) EffectiveAccessWithOptions(ctx context.Context, subject Subject, opts EffectiveAccessOptions) EffectiveAccessResult {
	res := EffectiveAccessResult{Subject: subject}
	if idx == nil || !isValidSubject(subject) {
		return res
	}
	if ctx == nil {
		ctx = context.Background()
	}
	budget := normalizeBudget(opts.Budget)
	resolver := opts.ResourceScope
	if resolver == nil {
		resolver = newDefaultResourceScopeResolver()
	}

	// Per-call caches isolate all mutable state to this request.
	scopeCache := make(map[groupResourceKey]ResourceScope)
	resolveScope := func(apiGroup, resource string) ResourceScope {
		k := groupResourceKey{group: apiGroup, resource: resource}
		if s, ok := scopeCache[k]; ok {
			return s
		}
		s := resolver(apiGroup, resource)
		scopeCache[k] = s
		return s
	}

	seenBindings := make(map[ObjectRef]bool)
	canonicalByRole := make(map[RoleTarget]canonicalRole)
	var keyBuf strings.Builder

	type pendingGrant struct {
		grant EffectiveAccessGrant
		rules []boundedRule // resolved, bounded canonical rules (pre-total-value gating)
	}
	var grants []pendingGrant

	subjectKeys := directBindingSubjectKeys(subject)
	stopTraversal := false

	checkCanceled := func() bool {
		if ctx.Err() != nil {
			res.Truncation.mark(TruncationReasonContextCanceled)
			stopTraversal = true
			return true
		}
		return false
	}

	remainingSubjects := budget.MaxSubjectsExamined
	matchGrantSubjects := func(subjects []rbacv1.Subject, namespace string) ([]MatchedSubject, GrantSource) {
		// An omitted subject could change the grant source, so only report
		// provenance after the entire binding has been checked.
		if len(subjects) > remainingSubjects {
			res.Truncation.mark(TruncationReasonSubjectsExamined)
			stopTraversal = true
			return nil, ""
		}
		remainingSubjects -= len(subjects)
		return matchSubjects(subjects, namespace, subject, checkCanceled)
	}

	canonicalRulesFor := func(target RoleTarget, rules []rbacv1.PolicyRule) canonicalRole {
		if len(rules) == 0 {
			return canonicalRole{}
		}
		if cached, ok := canonicalByRole[target]; ok {
			return cached
		}
		remainingRules := budget.MaxRulesExamined - res.RulesExamined
		if remainingRules <= 0 {
			res.Truncation.mark(TruncationReasonRulesExamined)
			return canonicalRole{truncated: true}
		}
		cr := canonicalizeRulesBounded(rules, remainingRules, budget.MaxValuesPerField, &keyBuf)
		res.RulesExamined += cr.examined
		if cr.truncated {
			res.Truncation.mark(TruncationReasonRulesExamined)
		}
		if cr.valuesTruncated {
			res.Truncation.mark(TruncationReasonValuesPerField)
		}
		canonicalByRole[target] = cr
		return cr
	}

	visitGrant := func(grant EffectiveAccessGrant, resolvedRules []rbacv1.PolicyRule, roleTarget RoleTarget, validForLookup bool) {
		if len(grants) >= budget.MaxGrants {
			res.Truncation.mark(TruncationReasonGrants)
			stopTraversal = true
			return
		}
		pg := pendingGrant{grant: grant}
		if validForLookup && grant.Resolved && len(resolvedRules) > 0 {
			cr := canonicalRulesFor(roleTarget, resolvedRules)
			pg.rules = cr.rules
			pg.grant.RulesTruncated = cr.truncated
		}
		if !pg.grant.Resolved {
			res.UnresolvedCount++
		}
		grants = append(grants, pg)
	}

	for _, subjectKey := range subjectKeys {
		if stopTraversal || checkCanceled() {
			break
		}
		for _, crb := range idx.clusterRoleBindingsBySubject[subjectKey] {
			if checkCanceled() {
				break
			}
			if res.BindingsExamined >= budget.MaxBindingsExamined {
				res.Truncation.mark(TruncationReasonBindingsExamined)
				stopTraversal = true
				break
			}
			res.BindingsExamined++
			bindingRef := bindingObjectRef(crb.APIVersion, "ClusterRoleBinding", "", crb.Name)
			dedupKey := ObjectRef{Kind: bindingRef.Kind, Namespace: bindingRef.Namespace, Name: bindingRef.Name}
			if seenBindings[dedupKey] {
				continue
			}
			seenBindings[dedupKey] = true

			matched, source := matchGrantSubjects(crb.Subjects, "")
			if stopTraversal {
				break
			}
			if len(matched) == 0 {
				continue
			}
			roleRef := RoleTarget{Kind: crb.RoleRef.Kind, Name: crb.RoleRef.Name}
			grant := EffectiveAccessGrant{
				Binding:         bindingRef,
				RoleRef:         roleRef,
				ScopeKind:       ScopeCluster,
				GrantSource:     source,
				MatchedSubjects: matched,
			}
			if crb.RoleRef.Kind != "ClusterRole" || crb.RoleRef.Name == "" || (crb.RoleRef.APIGroup != "" && crb.RoleRef.APIGroup != rbacv1.GroupName) {
				grant.ResolutionStatus = ResolutionInvalidRoleRef
				visitGrant(grant, nil, roleRef, false)
				continue
			}
			cr, ok := idx.clusterRoles[crb.RoleRef.Name]
			if !ok {
				grant.ResolutionStatus = ResolutionUnresolved
				visitGrant(grant, nil, roleRef, false)
				continue
			}
			grant.Resolved = true
			grant.ResolutionStatus = ResolutionResolved
			visitGrant(grant, cr.Rules, roleRef, true)
			if stopTraversal {
				break
			}
		}
	}

	for _, subjectKey := range subjectKeys {
		if stopTraversal || checkCanceled() {
			break
		}
		for _, rb := range idx.roleBindingsBySubject[subjectKey] {
			if checkCanceled() {
				break
			}
			if res.BindingsExamined >= budget.MaxBindingsExamined {
				res.Truncation.mark(TruncationReasonBindingsExamined)
				stopTraversal = true
				break
			}
			res.BindingsExamined++
			bindingRef := bindingObjectRef(rb.APIVersion, "RoleBinding", rb.Namespace, rb.Name)
			dedupKey := ObjectRef{Kind: bindingRef.Kind, Namespace: bindingRef.Namespace, Name: bindingRef.Name}
			if seenBindings[dedupKey] {
				continue
			}
			seenBindings[dedupKey] = true

			matched, source := matchGrantSubjects(rb.Subjects, rb.Namespace)
			if stopTraversal {
				break
			}
			if len(matched) == 0 {
				continue
			}
			roleRef := RoleTarget{Kind: rb.RoleRef.Kind, Name: rb.RoleRef.Name}
			if rb.RoleRef.Kind == "Role" {
				roleRef.Namespace = rb.Namespace
			}
			grant := EffectiveAccessGrant{
				Binding:         bindingRef,
				RoleRef:         roleRef,
				ScopeKind:       ScopeNamespace,
				Scope:           rb.Namespace,
				GrantSource:     source,
				MatchedSubjects: matched,
			}
			if rb.Namespace == "" {
				// Never treat a namespace-less RoleBinding as cluster-wide.
				grant.ScopeKind = ScopeUnknown
				grant.ResolutionStatus = ResolutionMissingNamespace
				visitGrant(grant, nil, roleRef, false)
				continue
			}
			if rb.RoleRef.Name == "" || (rb.RoleRef.APIGroup != "" && rb.RoleRef.APIGroup != rbacv1.GroupName) {
				grant.ResolutionStatus = ResolutionInvalidRoleRef
				visitGrant(grant, nil, roleRef, false)
				continue
			}
			switch rb.RoleRef.Kind {
			case "Role":
				r, ok := idx.roles[roleKey(rb.Namespace, rb.RoleRef.Name)]
				if !ok {
					grant.ResolutionStatus = ResolutionUnresolved
					visitGrant(grant, nil, roleRef, false)
					continue
				}
				grant.Resolved = true
				grant.ResolutionStatus = ResolutionResolved
				visitGrant(grant, r.Rules, roleRef, true)
			case "ClusterRole":
				cr, ok := idx.clusterRoles[rb.RoleRef.Name]
				if !ok {
					grant.ResolutionStatus = ResolutionUnresolved
					visitGrant(grant, nil, roleRef, false)
					continue
				}
				grant.Resolved = true
				grant.ResolutionStatus = ResolutionResolved
				// Scope stays rb.Namespace (RoleBinding->ClusterRole is namespace-confined).
				visitGrant(grant, cr.Rules, roleRef, true)
			default:
				grant.ResolutionStatus = ResolutionInvalidRoleRef
				visitGrant(grant, nil, roleRef, false)
			}
			if stopTraversal {
				break
			}
		}
	}

	// Sort grants deterministically before expanding permissions so evidence
	// ordering is stable regardless of input slice ordering.
	slices.SortFunc(grants, func(a, b pendingGrant) int {
		return compareGrants(a.grant, b.grant)
	})

	var applicableEntries, inapplicableEntries, unknownEntries []permEntry
	permIndex := make(map[string]int)
	expandedByRoleScope := make(map[roleScopeKey][]expandedRuleRef)

	bucketSlice := func(app Applicability) *[]permEntry {
		switch app {
		case ApplicabilityApplicable:
			return &applicableEntries
		case ApplicabilityInapplicable:
			return &inapplicableEntries
		default:
			return &unknownEntries
		}
	}
	totalPermEntries := func() int {
		return len(applicableEntries) + len(inapplicableEntries) + len(unknownEntries)
	}

	appendEvidence := func(ref expandedRuleRef, ev PermissionEvidence) {
		slice := bucketSlice(ref.applicability)
		p := &(*slice)[ref.pos].perm
		if ev.GrantSource == GrantSourceDirect {
			p.GrantSource = GrantSourceDirect
		}
		if len(p.Evidence) >= budget.MaxEvidence {
			p.EvidenceTruncated = true
			res.Truncation.mark(TruncationReasonEvidence)
			return
		}
		p.Evidence = append(p.Evidence, ev)
	}

	// Cache applicability summary per (RoleRef, ScopeKind, Scope) so repeated
	// bindings to the same role reuse classification without recomputation.
	applicabilityByRoleScope := make(map[roleScopeKey]Applicability)
	res.Grants = make([]EffectiveAccessGrant, 0, len(grants))

	for i := range grants {
		if ctx.Err() != nil {
			res.Truncation.mark(TruncationReasonContextCanceled)
			break
		}
		pg := &grants[i]
		g := &pg.grant

		// Populate raw grant rules within the shared TotalValues budget.
		if g.Resolved && len(pg.rules) > 0 {
			var hasPerRuleTrunc bool
			for _, br := range pg.rules {
				if res.TotalValues+br.valueCount > budget.MaxTotalValues {
					g.RulesTruncated = true
					res.Truncation.mark(TruncationReasonTotalValues)
					break
				}
				res.TotalValues += br.valueCount
				g.Rules = append(g.Rules, br.rule)
				if len(br.fieldTotals) > 0 {
					hasPerRuleTrunc = true
				}
			}
			if hasPerRuleTrunc {
				g.RuleFieldTotals = make([]map[string]int, len(g.Rules))
				for idxRule := range g.Rules {
					g.RuleFieldTotals[idxRule] = pg.rules[idxRule].fieldTotals
				}
			}
		}

		if g.Resolved && len(pg.rules) > 0 {
			ev := PermissionEvidence{
				Binding:     g.Binding,
				RoleRef:     g.RoleRef,
				GrantSource: g.GrantSource,
			}
			rsKey := roleScopeKey{roleRef: g.RoleRef, scopeKind: g.ScopeKind, scope: g.Scope}
			if cachedRefs, ok := expandedByRoleScope[rsKey]; ok {
				for _, ref := range cachedRefs {
					if res.RulesExamined >= budget.MaxRulesExamined {
						res.Truncation.mark(TruncationReasonRulesExamined)
						break
					}
					res.RulesExamined++
					appendEvidence(ref, ev)
				}
				g.Applicability = applicabilityByRoleScope[rsKey]
			} else {
				var seenApp, seenInapp, seenUnknown bool
				var refs []expandedRuleRef
				cacheComplete := true
				seenRuleIdx := make(map[expandedRuleRef]bool)
				pairBudgetLeft := budget.MaxRulesExamined - res.RulesExamined
				if pairBudgetLeft < 0 {
					pairBudgetLeft = 0
				}

				for _, br := range pg.rules {
					if ctx.Err() != nil {
						res.Truncation.mark(TruncationReasonContextCanceled)
						cacheComplete = false
						break
					}
					chunks, pairsUsed, pairTruncated, canceled := classifyRuleChunks(ctx, g.ScopeKind, g.Scope, br, resolveScope, pairBudgetLeft)
					res.RulesExamined += pairsUsed
					pairBudgetLeft -= pairsUsed
					if canceled {
						res.Truncation.mark(TruncationReasonContextCanceled)
						cacheComplete = false
						break
					}
					if pairTruncated {
						res.Truncation.mark(TruncationReasonRulesExamined)
						cacheComplete = false
					}
					for _, chunk := range chunks {
						switch chunk.applicability {
						case ApplicabilityApplicable:
							seenApp = true
						case ApplicabilityInapplicable:
							seenInapp = true
						default:
							seenUnknown = true
						}
						k := scopedApplicabilityRuleKeyWithBuf(&keyBuf, g.ScopeKind, g.Scope, chunk.applicability, chunk.rule)
						if pos, exists := permIndex[k]; exists {
							ref := expandedRuleRef{applicability: chunk.applicability, pos: pos}
							if len(chunk.fieldTotals) > 0 {
								slice := bucketSlice(chunk.applicability)
								(*slice)[pos].perm.TruncatedFieldTotals = mergeFieldTotals((*slice)[pos].perm.TruncatedFieldTotals, chunk.fieldTotals)
								(*slice)[pos].perm.TruncatedFields = unionSortedStrings((*slice)[pos].perm.TruncatedFields, chunk.truncatedFields)
							}
							if !seenRuleIdx[ref] {
								seenRuleIdx[ref] = true
								refs = append(refs, ref)
								appendEvidence(ref, ev)
							}
							continue
						}
						if totalPermEntries() >= budget.MaxPermissions {
							res.Truncation.mark(TruncationReasonPermissions)
							cacheComplete = false
							continue
						}
						if res.TotalValues+chunk.valueCount > budget.MaxTotalValues {
							res.Truncation.mark(TruncationReasonTotalValues)
							cacheComplete = false
							continue
						}
						res.TotalValues += chunk.valueCount
						slice := bucketSlice(chunk.applicability)
						pos := len(*slice)
						permIndex[k] = pos
						*slice = append(*slice, permEntry{
							key: k,
							perm: EffectivePermission{
								ScopeKind:            g.ScopeKind,
								Scope:                g.Scope,
								Applicability:        chunk.applicability,
								Rule:                 chunk.rule,
								TruncatedFields:      chunk.truncatedFields,
								TruncatedFieldTotals: cloneFieldTotals(chunk.fieldTotals),
								WildcardAPIGroups:    slices.Contains(chunk.rule.APIGroups, "*"),
								WildcardResources:    hasWildcardResource(chunk.rule.Resources),
								WildcardVerbs:        slices.Contains(chunk.rule.Verbs, "*"),
								GrantSource:          g.GrantSource,
								Evidence:             []PermissionEvidence{ev},
							},
						})
						ref := expandedRuleRef{applicability: chunk.applicability, pos: pos}
						seenRuleIdx[ref] = true
						refs = append(refs, ref)
					}
				}
				app := combineApplicability(seenApp, seenInapp, seenUnknown)
				g.Applicability = app
				if cacheComplete && !g.RulesTruncated {
					applicabilityByRoleScope[rsKey] = app
					expandedByRoleScope[rsKey] = refs
				}
			}
		}

		res.Grants = append(res.Grants, *g)
	}

	res.Permissions = finalizePermEntries(applicableEntries)
	res.InapplicablePermissions = finalizePermEntries(inapplicableEntries)
	res.UnknownPermissions = finalizePermEntries(unknownEntries)
	return res
}

func combineApplicability(hasApp, hasInapp, hasUnknown bool) Applicability {
	count := 0
	if hasApp {
		count++
	}
	if hasInapp {
		count++
	}
	if hasUnknown {
		count++
	}
	if count == 0 {
		return ""
	}
	if count > 1 {
		return ApplicabilityMixed
	}
	switch {
	case hasApp:
		return ApplicabilityApplicable
	case hasInapp:
		return ApplicabilityInapplicable
	default:
		return ApplicabilityUnknown
	}
}

func finalizePermEntries(entries []permEntry) []EffectivePermission {
	if len(entries) == 0 {
		return nil
	}
	slices.SortFunc(entries, func(a, b permEntry) int {
		return cmp.Compare(a.key, b.key)
	})
	out := make([]EffectivePermission, len(entries))
	for i, pe := range entries {
		out[i] = pe.perm
	}
	return out
}

// classifyRuleChunks splits a bounded canonical PolicyRule into
// applicability-homogeneous chunks for the given binding scope.
//
// Per k8s.io/api/rbac/v1.PolicyRule.NonResourceURLs, non-resource URL rules
// are effective ONLY through a ClusterRoleBinding; under a RoleBinding they
// are always classified as ApplicabilityInapplicable.
//
// Under a RoleBinding, each (apiGroup, resource) pair is checked against
// resolveScope. Pairs whose scope cannot be established (wildcards, CRDs,
// truncated group/resource lists, or missing discovery data) are classified as
// ApplicabilityUnknown and are never promoted to effective Permissions.
func classifyRuleChunks(ctx context.Context, scopeKind ScopeKind, bindingScope string, br boundedRule, resolveScope ResourceScopeResolver, pairBudget int) ([]scopedRuleChunk, int, bool, bool) {
	r := br.rule
	if scopeKind == ScopeCluster {
		return []scopedRuleChunk{{
			applicability:   ApplicabilityApplicable,
			rule:            r,
			truncatedFields: br.truncatedFields,
			fieldTotals:     cloneFieldTotals(br.fieldTotals),
			valueCount:      br.valueCount,
		}}, 0, false, false
	}

	var chunks []scopedRuleChunk
	if len(r.NonResourceURLs) > 0 {
		nrRule := rbacv1.PolicyRule{
			Verbs:           r.Verbs,
			NonResourceURLs: r.NonResourceURLs,
		}
		chunks = append(chunks, scopedRuleChunk{
			applicability:   ApplicabilityInapplicable,
			rule:            nrRule,
			truncatedFields: filterFields(br.truncatedFields, "verbs", "non_resource_urls"),
			fieldTotals:     filterFieldTotals(br.fieldTotals, "verbs", "non_resource_urls"),
			valueCount:      policyRuleValueCount(nrRule),
		})
	}

	hasResourceFields := len(r.APIGroups) > 0 || len(r.Resources) > 0 || len(r.ResourceNames) > 0
	if !hasResourceFields {
		return chunks, 0, false, false
	}

	resTruncatedFields := filterFields(br.truncatedFields, "api_groups", "resources", "resource_names", "verbs")
	resFieldTotals := filterFieldTotals(br.fieldTotals, "api_groups", "resources", "resource_names", "verbs")
	resRule := rbacv1.PolicyRule{
		Verbs:         r.Verbs,
		APIGroups:     r.APIGroups,
		Resources:     r.Resources,
		ResourceNames: r.ResourceNames,
	}

	// Missing apiGroups/resources or truncated apiGroups/resources prevents a
	// trustworthy scope determination for the resource portion.
	if len(r.APIGroups) == 0 || len(r.Resources) == 0 ||
		slices.Contains(br.truncatedFields, "api_groups") || slices.Contains(br.truncatedFields, "resources") {
		chunks = append(chunks, scopedRuleChunk{
			applicability:   ApplicabilityUnknown,
			rule:            resRule,
			truncatedFields: resTruncatedFields,
			fieldTotals:     resFieldTotals,
			valueCount:      policyRuleValueCount(resRule),
		})
		return chunks, 0, false, false
	}

	// Check pair-expansion budget to prevent |APIGroups|*|Resources| blowup.
	pairsNeeded := len(r.APIGroups) * len(r.Resources)
	if pairsNeeded > pairBudget {
		chunks = append(chunks, scopedRuleChunk{
			applicability:   ApplicabilityUnknown,
			rule:            resRule,
			truncatedFields: resTruncatedFields,
			fieldTotals:     resFieldTotals,
			valueCount:      policyRuleValueCount(resRule),
		})
		return chunks, 0, true, false
	}

	type groupBucket struct {
		applicability Applicability
		resources     []string
	}
	// Classify per (group, applicability) and merge groups sharing the exact
	// same resource list + applicability so common multi-group rules stay compact.
	type mergedKey struct {
		applicability Applicability
		resourcesKey  string
	}
	type mergedValue struct {
		groups    []string
		resources []string
	}
	merged := make(map[mergedKey]*mergedValue)
	var mergedOrder []mergedKey
	var buf strings.Builder

	pairsChecked := 0
	for _, group := range r.APIGroups {
		var appRes, inappRes, unkRes []string
		for _, resource := range r.Resources {
			if ctx != nil && ctx.Err() != nil {
				return nil, pairsChecked, false, true
			}
			pairsChecked++
			if isNamespaceObjectResource(group, resource) {
				chunks = append(chunks, classifyNamespaceObjectRule(bindingScope, resource, r, br.truncatedFields, br.fieldTotals)...)
				continue
			}
			switch resolveScope(group, resource) {
			case ResourceScopeNamespaced:
				appRes = append(appRes, resource)
			case ResourceScopeCluster:
				inappRes = append(inappRes, resource)
			default:
				unkRes = append(unkRes, resource)
			}
		}
		for _, gb := range []groupBucket{
			{ApplicabilityApplicable, appRes},
			{ApplicabilityInapplicable, inappRes},
			{ApplicabilityUnknown, unkRes},
		} {
			if len(gb.resources) == 0 {
				continue
			}
			buf.Reset()
			writeSliceToken(&buf, gb.resources)
			mk := mergedKey{applicability: gb.applicability, resourcesKey: buf.String()}
			mv, ok := merged[mk]
			if !ok {
				mv = &mergedValue{resources: gb.resources}
				merged[mk] = mv
				mergedOrder = append(mergedOrder, mk)
			}
			mv.groups = append(mv.groups, group)
		}
	}

	for _, mk := range mergedOrder {
		mv := merged[mk]
		cr := rbacv1.PolicyRule{
			Verbs:         r.Verbs,
			APIGroups:     canonicalSlice(mv.groups),
			Resources:     mv.resources,
			ResourceNames: r.ResourceNames,
		}
		chunks = append(chunks, scopedRuleChunk{
			applicability:   mk.applicability,
			rule:            cr,
			truncatedFields: resTruncatedFields,
			fieldTotals:     cloneFieldTotals(resFieldTotals),
			valueCount:      policyRuleValueCount(cr),
		})
	}
	return chunks, pairsNeeded, false, false
}

// isNamespaceObjectResource reports whether (apiGroup, resource) targets the
// core Namespace resource or one of its subresources (e.g. namespaces/status).
func isNamespaceObjectResource(apiGroup, resource string) bool {
	if apiGroup != "" {
		return false
	}
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(resource)), "/")
	return base == "namespaces"
}

// classifyNamespaceObjectRule handles Kubernetes' special authorization rule
// for Namespace objects: requests such as GET /api/v1/namespaces/<ns> carry
// authorization namespace <ns>, so a RoleBinding in <ns> can authorize
// object-scoped verbs (get, update, patch, delete) on <ns> itself even though
// discovery reports namespaces as cluster-scoped. Kubernetes also supports a
// legacy named watch on the Namespace itself. Collection operations remain
// cluster-wide.
func classifyNamespaceObjectRule(bindingScope, resource string, r rbacv1.PolicyRule, truncFields []string, fieldTotals map[string]int) []scopedRuleChunk {
	resTrunc := filterFields(truncFields, "api_groups", "resources", "resource_names", "verbs")
	resTotals := filterFieldTotals(fieldTotals, "api_groups", "resources", "resource_names", "verbs")
	single := func(app Applicability, verbs []string) scopedRuleChunk {
		cr := rbacv1.PolicyRule{
			Verbs:         verbs,
			APIGroups:     []string{""},
			Resources:     []string{resource},
			ResourceNames: r.ResourceNames,
		}
		return scopedRuleChunk{
			applicability:   app,
			rule:            cr,
			truncatedFields: resTrunc,
			fieldTotals:     cloneFieldTotals(resTotals),
			valueCount:      policyRuleValueCount(cr),
		}
	}

	if len(r.ResourceNames) > 0 && !slices.Contains(r.ResourceNames, bindingScope) {
		if slices.Contains(truncFields, "resource_names") {
			return []scopedRuleChunk{single(ApplicabilityUnknown, r.Verbs)}
		}
		return []scopedRuleChunk{single(ApplicabilityInapplicable, r.Verbs)}
	}
	if len(r.Verbs) == 0 || slices.Contains(truncFields, "verbs") {
		return []scopedRuleChunk{single(ApplicabilityUnknown, r.Verbs)}
	}

	var objVerbs, collVerbs, unkVerbs []string
	for _, v := range r.Verbs {
		switch v {
		case "get", "update", "patch", "delete":
			objVerbs = append(objVerbs, v)
		case "watch":
			if resource == "namespaces" {
				objVerbs = append(objVerbs, v)
			} else {
				collVerbs = append(collVerbs, v)
			}
		case "list", "create", "deletecollection":
			collVerbs = append(collVerbs, v)
		default:
			// Includes "*" (spans object and collection ops) and unknown verbs.
			unkVerbs = append(unkVerbs, v)
		}
	}
	var out []scopedRuleChunk
	if len(objVerbs) > 0 {
		out = append(out, single(ApplicabilityApplicable, objVerbs))
	}
	if len(collVerbs) > 0 {
		out = append(out, single(ApplicabilityInapplicable, collVerbs))
	}
	if len(unkVerbs) > 0 {
		out = append(out, single(ApplicabilityUnknown, unkVerbs))
	}
	return out
}

func filterFieldTotals(totals map[string]int, keep ...string) map[string]int {
	if len(totals) == 0 {
		return nil
	}
	var out map[string]int
	for _, f := range keep {
		if n, ok := totals[f]; ok {
			if out == nil {
				out = make(map[string]int)
			}
			out[f] = n
		}
	}
	return out
}

func cloneFieldTotals(in map[string]int) map[string]int {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mergeFieldTotals(dst, src map[string]int) map[string]int {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		return cloneFieldTotals(src)
	}
	for k, v := range src {
		if v > dst[k] {
			dst[k] = v
		}
	}
	return dst
}

func filterFields(fields []string, keep ...string) []string {
	if len(fields) == 0 {
		return nil
	}
	var out []string
	for _, f := range fields {
		if slices.Contains(keep, f) {
			out = append(out, f)
		}
	}
	return out
}

func policyRuleValueCount(r rbacv1.PolicyRule) int {
	return len(r.APIGroups) + len(r.Resources) + len(r.ResourceNames) + len(r.Verbs) + len(r.NonResourceURLs)
}

func bindingObjectRef(apiVersion, kind, namespace, name string) ObjectRef {
	if apiVersion == "" {
		apiVersion = rbacv1.SchemeGroupVersion.String()
	}
	return ObjectRef{
		APIVersion: apiVersion,
		Kind:       kind,
		Namespace:  namespace,
		Name:       name,
	}
}

func matchSubjects(subjects []rbacv1.Subject, bindingNamespace string, subject Subject, canceled func() bool) ([]MatchedSubject, GrantSource) {
	var matched []MatchedSubject
	var seen map[MatchedSubject]bool
	hasDirect := false
	for _, s := range subjects {
		if canceled() {
			return nil, ""
		}
		ok, implicitGroup, effNS := matchBindingSubject(s, bindingNamespace, subject)
		if !ok {
			continue
		}
		if !implicitGroup {
			hasDirect = true
		}
		ms := MatchedSubject{
			Kind:               s.Kind,
			Namespace:          s.Namespace,
			Name:               s.Name,
			EffectiveNamespace: effNS,
			ImplicitGroup:      implicitGroup,
		}
		if len(matched) == 0 {
			matched = append(matched, ms)
			continue
		}
		if seen == nil {
			seen = make(map[MatchedSubject]bool)
			seen[matched[0]] = true
		}
		if !seen[ms] {
			seen[ms] = true
			matched = append(matched, ms)
		}
	}
	if len(matched) == 0 {
		return nil, ""
	}
	slices.SortFunc(matched, compareMatchedSubjects)
	if hasDirect {
		return matched, GrantSourceDirect
	}
	return matched, GrantSourceGroup
}

func hasWildcardResource(resources []string) bool {
	for _, r := range resources {
		if r == "*" || strings.HasPrefix(r, "*/") {
			return true
		}
	}
	return false
}

type canonicalRole struct {
	rules           []boundedRule
	examined        int
	truncated       bool
	valuesTruncated bool
	truncatedFields []string
}

func boundedCanonicalSlice(in []string, maxValues int) (out []string, rawTotal int, truncated bool) {
	if len(in) == 0 {
		return nil, 0, false
	}
	rawTotal = len(in)
	if len(in) > maxValues {
		// Cap before cloning/sorting so a single oversized rule slice cannot
		// consume unbounded CPU or memory; rawTotal is captured in O(1).
		truncated = true
		in = in[:maxValues]
	}
	out = slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out), rawTotal, truncated
}

func canonicalizeRuleBounded(r rbacv1.PolicyRule, maxValues int) boundedRule {
	var truncFields []string
	var fieldTotals map[string]int
	record := func(name string, rawTotal int, trunc bool) {
		if !trunc {
			return
		}
		truncFields = append(truncFields, name)
		if fieldTotals == nil {
			fieldTotals = make(map[string]int)
		}
		fieldTotals[name] = rawTotal
	}
	verbs, vr, vt := boundedCanonicalSlice(r.Verbs, maxValues)
	record("verbs", vr, vt)
	apiGroups, ar, at := boundedCanonicalSlice(r.APIGroups, maxValues)
	record("api_groups", ar, at)
	resources, rr, rt := boundedCanonicalSlice(r.Resources, maxValues)
	record("resources", rr, rt)
	resourceNames, nr, nt := boundedCanonicalSlice(r.ResourceNames, maxValues)
	record("resource_names", nr, nt)
	nonResourceURLs, ur, ut := boundedCanonicalSlice(r.NonResourceURLs, maxValues)
	record("non_resource_urls", ur, ut)
	canon := rbacv1.PolicyRule{
		Verbs:           verbs,
		APIGroups:       apiGroups,
		Resources:       resources,
		ResourceNames:   resourceNames,
		NonResourceURLs: nonResourceURLs,
	}
	slices.Sort(truncFields)
	return boundedRule{
		rule:            canon,
		truncatedFields: truncFields,
		fieldTotals:     fieldTotals,
		valueCount:      policyRuleValueCount(canon),
	}
}

func canonicalSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func canonicalizeRulesBounded(rules []rbacv1.PolicyRule, maxRules int, maxValuesPerField int, buf *strings.Builder) canonicalRole {
	if len(rules) == 0 {
		return canonicalRole{}
	}
	limit := len(rules)
	truncated := false
	if limit > maxRules {
		limit = maxRules
		truncated = true
	}
	type keyedRule struct {
		key string
		br  boundedRule
	}
	seen := make(map[string]keyedRule, limit)
	var truncFieldSet map[string]bool
	valuesTruncated := false

	for _, r := range rules[:limit] {
		br := canonicalizeRuleBounded(r, maxValuesPerField)
		if len(br.truncatedFields) > 0 {
			valuesTruncated = true
			if truncFieldSet == nil {
				truncFieldSet = make(map[string]bool, len(br.truncatedFields))
			}
			for _, f := range br.truncatedFields {
				truncFieldSet[f] = true
			}
		}
		buf.Reset()
		writePolicyRuleKey(buf, br.rule)
		k := buf.String()
		if existing, exists := seen[k]; exists {
			if len(br.truncatedFields) > 0 {
				existing.br.truncatedFields = unionSortedStrings(existing.br.truncatedFields, br.truncatedFields)
				existing.br.fieldTotals = mergeFieldTotals(existing.br.fieldTotals, br.fieldTotals)
				seen[k] = existing
			}
			continue
		}
		seen[k] = keyedRule{key: k, br: br}
	}

	keyed := make([]keyedRule, 0, len(seen))
	for _, kr := range seen {
		keyed = append(keyed, kr)
	}
	slices.SortFunc(keyed, func(a, b keyedRule) int {
		return cmp.Compare(a.key, b.key)
	})
	out := make([]boundedRule, len(keyed))
	for i, kr := range keyed {
		out[i] = kr.br
	}
	var truncFields []string
	if len(truncFieldSet) > 0 {
		truncFields = make([]string, 0, len(truncFieldSet))
		for f := range truncFieldSet {
			truncFields = append(truncFields, f)
		}
		slices.Sort(truncFields)
	}
	return canonicalRole{
		rules:           out,
		examined:        limit,
		truncated:       truncated,
		valuesTruncated: valuesTruncated,
		truncatedFields: truncFields,
	}
}

func unionSortedStrings(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	return slices.Compact(out)
}

func scopedApplicabilityRuleKeyWithBuf(buf *strings.Builder, scopeKind ScopeKind, scope string, app Applicability, r rbacv1.PolicyRule) string {
	buf.Reset()
	writeStringToken(buf, string(scopeKind))
	writeStringToken(buf, scope)
	writeStringToken(buf, string(app))
	writePolicyRuleKey(buf, r)
	return buf.String()
}

func writePolicyRuleKey(b *strings.Builder, r rbacv1.PolicyRule) {
	writeSliceToken(b, r.APIGroups)
	writeSliceToken(b, r.Resources)
	writeSliceToken(b, r.ResourceNames)
	writeSliceToken(b, r.Verbs)
	writeSliceToken(b, r.NonResourceURLs)
}

func writeStringToken(b *strings.Builder, s string) {
	var num [20]byte
	b.Write(strconv.AppendInt(num[:0], int64(len(s)), 10))
	b.WriteByte(':')
	b.WriteString(s)
	b.WriteByte(';')
}

func writeSliceToken(b *strings.Builder, vals []string) {
	var num [20]byte
	b.Write(strconv.AppendInt(num[:0], int64(len(vals)), 10))
	b.WriteByte('[')
	for _, v := range vals {
		writeStringToken(b, v)
	}
	b.WriteByte(']')
}

func compareMatchedSubjects(a, b MatchedSubject) int {
	return cmp.Or(
		cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.Namespace, b.Namespace),
		cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.EffectiveNamespace, b.EffectiveNamespace),
	)
}

func compareGrants(a, b EffectiveAccessGrant) int {
	return cmp.Or(
		cmp.Compare(a.Binding.Kind, b.Binding.Kind),
		cmp.Compare(a.Binding.Namespace, b.Binding.Namespace),
		cmp.Compare(a.Binding.Name, b.Binding.Name),
	)
}
