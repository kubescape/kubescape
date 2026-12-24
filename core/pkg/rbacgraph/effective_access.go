package rbacgraph

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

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

// EffectiveAccessGrant represents one binding-level link in the chain:
// Subject -> Binding -> Role -> Scope -> Rules.
type EffectiveAccessGrant struct {
	Binding          ObjectRef           `json:"binding"`
	RoleRef          RoleTarget          `json:"role_ref"`
	ScopeKind        ScopeKind           `json:"scope_kind"`
	Scope            string              `json:"scope,omitempty"`
	GrantSource      GrantSource         `json:"grant_source"`
	MatchedSubjects  []MatchedSubject    `json:"matched_subjects"`
	Resolved         bool                `json:"resolved"`
	ResolutionStatus ResolutionStatus    `json:"resolution_status"`
	Rules            []rbacv1.PolicyRule `json:"rules,omitempty"`
}

// PermissionEvidence identifies a binding and referenced role supporting an
// EffectivePermission.
type PermissionEvidence struct {
	Binding     ObjectRef   `json:"binding"`
	RoleRef     RoleTarget  `json:"role_ref"`
	GrantSource GrantSource `json:"grant_source"`
}

// EffectivePermission is a deduplicated permission granted at a specific scope,
// together with all collected binding->role evidence backing it.
//
// Per Kubernetes RBAC semantics, "*" is a wildcard in APIGroups and Verbs, and
// "*" or "*/<subresource>" is a wildcard in Resources. ResourceNames has no
// wildcard: ["*"] matches only an object literally named "*".
type EffectivePermission struct {
	ScopeKind         ScopeKind            `json:"scope_kind"`
	Scope             string               `json:"scope,omitempty"`
	Rule              rbacv1.PolicyRule    `json:"rule"`
	WildcardAPIGroups bool                 `json:"wildcard_api_groups,omitempty"`
	WildcardResources bool                 `json:"wildcard_resources,omitempty"`
	WildcardVerbs     bool                 `json:"wildcard_verbs,omitempty"`
	GrantSource       GrantSource          `json:"grant_source"`
	Evidence          []PermissionEvidence `json:"evidence"`
}

// EffectiveAccessResult reports the direct, evidence-backed RBAC access of a
// single Subject from the collected cluster snapshot. It does not perform
// escalation closure (use AnalyzeEscalation for multi-hop paths) and does not
// infer external identity-provider or employee-directory relationships.
type EffectiveAccessResult struct {
	Subject         Subject                `json:"subject"`
	Grants          []EffectiveAccessGrant `json:"grants"`
	Permissions     []EffectivePermission  `json:"permissions"`
	UnresolvedCount int                    `json:"unresolved_count"`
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

// EffectiveAccess computes the direct, evidence-backed RBAC access chain for
// subject in a single pass over the indexed bindings. It never mutates the
// Index or input objects, so concurrent calls on the same Index are safe.
//
// RoleBinding references to a ClusterRole preserve the RoleBinding's namespace
// scope (never elevated to cluster scope). Missing or invalid role references
// are preserved as unresolved grants with no synthesized rules.
func (idx *Index) EffectiveAccess(subject Subject) EffectiveAccessResult {
	res := EffectiveAccessResult{Subject: subject}
	if idx == nil || !isValidSubject(subject) {
		return res
	}

	seenBindings := make(map[ObjectRef]bool)
	canonicalByRole := make(map[RoleTarget][]rbacv1.PolicyRule)
	permIndex := make(map[string]int)
	type permEntry struct {
		key  string
		perm EffectivePermission
	}
	var perms []permEntry
	var keyBuf strings.Builder

	canonicalRulesFor := func(target RoleTarget, rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
		if len(rules) == 0 {
			return nil
		}
		if cached, ok := canonicalByRole[target]; ok {
			return cached
		}
		canon := canonicalizeRulesWithBuf(rules, &keyBuf)
		canonicalByRole[target] = canon
		return canon
	}

	addGrant := func(grant EffectiveAccessGrant) {
		key := ObjectRef{Kind: grant.Binding.Kind, Namespace: grant.Binding.Namespace, Name: grant.Binding.Name}
		if seenBindings[key] {
			return
		}
		seenBindings[key] = true
		if !grant.Resolved {
			res.UnresolvedCount++
		}
		res.Grants = append(res.Grants, grant)
	}

	for _, crb := range idx.clusterRoleBindings {
		matched, source := matchSubjects(crb.Subjects, "", subject)
		if len(matched) == 0 {
			continue
		}
		bindingRef := bindingObjectRef(crb.APIVersion, "ClusterRoleBinding", "", crb.Name)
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
			addGrant(grant)
			continue
		}
		cr, ok := idx.clusterRoles[crb.RoleRef.Name]
		if !ok {
			grant.ResolutionStatus = ResolutionUnresolved
			addGrant(grant)
			continue
		}
		grant.Resolved = true
		grant.ResolutionStatus = ResolutionResolved
		grant.Rules = canonicalRulesFor(roleRef, cr.Rules)
		addGrant(grant)
	}

	for _, rb := range idx.roleBindings {
		matched, source := matchSubjects(rb.Subjects, rb.Namespace, subject)
		if len(matched) == 0 {
			continue
		}
		bindingRef := bindingObjectRef(rb.APIVersion, "RoleBinding", rb.Namespace, rb.Name)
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
			addGrant(grant)
			continue
		}
		if rb.RoleRef.Name == "" || (rb.RoleRef.APIGroup != "" && rb.RoleRef.APIGroup != rbacv1.GroupName) {
			grant.ResolutionStatus = ResolutionInvalidRoleRef
			addGrant(grant)
			continue
		}
		switch rb.RoleRef.Kind {
		case "Role":
			r, ok := idx.roles[roleKey(rb.Namespace, rb.RoleRef.Name)]
			if !ok {
				grant.ResolutionStatus = ResolutionUnresolved
				addGrant(grant)
				continue
			}
			grant.Resolved = true
			grant.ResolutionStatus = ResolutionResolved
			grant.Rules = canonicalRulesFor(roleRef, r.Rules)
		case "ClusterRole":
			cr, ok := idx.clusterRoles[rb.RoleRef.Name]
			if !ok {
				grant.ResolutionStatus = ResolutionUnresolved
				addGrant(grant)
				continue
			}
			grant.Resolved = true
			grant.ResolutionStatus = ResolutionResolved
			// Scope stays rb.Namespace (RoleBinding->ClusterRole is namespace-confined).
			grant.Rules = canonicalRulesFor(roleRef, cr.Rules)
		default:
			grant.ResolutionStatus = ResolutionInvalidRoleRef
		}
		addGrant(grant)
	}

	// Sort grants deterministically before building Permissions so evidence
	// ordering is stable regardless of input slice ordering.
	slices.SortFunc(res.Grants, compareGrants)

	for _, g := range res.Grants {
		if !g.Resolved || len(g.Rules) == 0 {
			continue
		}
		// Because Grants are deduplicated by binding ref and each grant's Rules
		// are deduplicated, every (grant, rule) pair is visited at most once.
		ev := PermissionEvidence{
			Binding:     g.Binding,
			RoleRef:     g.RoleRef,
			GrantSource: g.GrantSource,
		}
		for _, rule := range g.Rules {
			k := scopedRuleKeyWithBuf(&keyBuf, g.ScopeKind, g.Scope, rule)
			pos, exists := permIndex[k]
			if !exists {
				pos = len(perms)
				permIndex[k] = pos
				perms = append(perms, permEntry{
					key: k,
					perm: EffectivePermission{
						ScopeKind:         g.ScopeKind,
						Scope:             g.Scope,
						Rule:              rule,
						WildcardAPIGroups: slices.Contains(rule.APIGroups, "*"),
						WildcardResources: hasWildcardResource(rule.Resources),
						WildcardVerbs:     slices.Contains(rule.Verbs, "*"),
						GrantSource:       g.GrantSource,
						Evidence:          []PermissionEvidence{ev},
					},
				})
				continue
			}
			if g.GrantSource == GrantSourceDirect {
				perms[pos].perm.GrantSource = GrantSourceDirect
			}
			perms[pos].perm.Evidence = append(perms[pos].perm.Evidence, ev)
		}
	}

	// Sort using precomputed scoped-rule keys to avoid re-encoding during sort.
	slices.SortFunc(perms, func(a, b permEntry) int {
		return cmp.Compare(a.key, b.key)
	})
	if len(perms) > 0 {
		res.Permissions = make([]EffectivePermission, len(perms))
		for i, pe := range perms {
			res.Permissions[i] = pe.perm
		}
	}
	return res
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

func matchSubjects(subjects []rbacv1.Subject, bindingNamespace string, subject Subject) ([]MatchedSubject, GrantSource) {
	var matched []MatchedSubject
	var seen map[MatchedSubject]bool
	hasDirect := false
	for _, s := range subjects {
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
			seen = make(map[MatchedSubject]bool, len(subjects))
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

func canonicalizeRule(r rbacv1.PolicyRule) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{
		Verbs:           canonicalSlice(r.Verbs),
		APIGroups:       canonicalSlice(r.APIGroups),
		Resources:       canonicalSlice(r.Resources),
		ResourceNames:   canonicalSlice(r.ResourceNames),
		NonResourceURLs: canonicalSlice(r.NonResourceURLs),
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

func canonicalizeRulesWithBuf(rules []rbacv1.PolicyRule, buf *strings.Builder) []rbacv1.PolicyRule {
	if len(rules) == 0 {
		return nil
	}
	type keyedRule struct {
		key  string
		rule rbacv1.PolicyRule
	}
	seen := make(map[string]bool, len(rules))
	keyed := make([]keyedRule, 0, len(rules))
	for _, r := range rules {
		canon := canonicalizeRule(r)
		buf.Reset()
		writePolicyRuleKey(buf, canon)
		k := buf.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		keyed = append(keyed, keyedRule{key: k, rule: canon})
	}
	slices.SortFunc(keyed, func(a, b keyedRule) int {
		return cmp.Compare(a.key, b.key)
	})
	out := make([]rbacv1.PolicyRule, len(keyed))
	for i, kr := range keyed {
		out[i] = kr.rule
	}
	return out
}

func scopedRuleKeyWithBuf(buf *strings.Builder, scopeKind ScopeKind, scope string, r rbacv1.PolicyRule) string {
	buf.Reset()
	writeStringToken(buf, string(scopeKind))
	writeStringToken(buf, scope)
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
