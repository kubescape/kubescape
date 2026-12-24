package mcpserver

import (
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	// Bounds keep MCP responses predictable on clusters with large numbers of
	// bindings, roles, or rules, matching the 100-item / 20-evidence pattern
	// used elsewhere in cmd/mcpserver.
	maxEffectiveAccessGrants      = 100
	maxEffectiveAccessPermissions = 100
	maxEffectiveAccessRules       = 100
	maxEffectiveAccessEvidence    = 20
)

func buildEffectiveAccessSummary(res rbacgraph.EffectiveAccessResult) map[string]any {
	totalGrants := len(res.Grants)
	grantsLimit := min(totalGrants, maxEffectiveAccessGrants)
	grants := make([]map[string]any, 0, grantsLimit)
	for _, g := range res.Grants[:grantsLimit] {
		grants = append(grants, effectiveAccessGrantSummary(g))
	}

	totalPerms := len(res.Permissions)
	permsLimit := min(totalPerms, maxEffectiveAccessPermissions)
	perms := make([]map[string]any, 0, permsLimit)
	for _, p := range res.Permissions[:permsLimit] {
		perms = append(perms, effectivePermissionSummary(p))
	}

	return map[string]any{
		"subject":               res.Subject.String(),
		"grants":                grants,
		"total_grants":          totalGrants,
		"returned_grants":       len(grants),
		"grants_truncated":      totalGrants > len(grants),
		"permissions":           perms,
		"total_permissions":     totalPerms,
		"returned_permissions":  len(perms),
		"permissions_truncated": totalPerms > len(perms),
		"unresolved_count":      res.UnresolvedCount,
	}
}

func effectiveAccessGrantSummary(g rbacgraph.EffectiveAccessGrant) map[string]any {
	totalRules := len(g.Rules)
	rulesLimit := min(totalRules, maxEffectiveAccessRules)
	rules := make([]map[string]any, 0, rulesLimit)
	for _, r := range g.Rules[:rulesLimit] {
		rules = append(rules, policyRuleSummary(r))
	}

	matched := make([]map[string]any, 0, len(g.MatchedSubjects))
	for _, ms := range g.MatchedSubjects {
		entry := map[string]any{
			"kind": ms.Kind,
			"name": ms.Name,
		}
		if ms.Namespace != "" {
			entry["namespace"] = ms.Namespace
		}
		if ms.EffectiveNamespace != "" {
			entry["effective_namespace"] = ms.EffectiveNamespace
		}
		if ms.ImplicitGroup {
			entry["implicit_group"] = true
		}
		matched = append(matched, entry)
	}

	out := map[string]any{
		"binding":           objectRefSummary(g.Binding),
		"role_ref":          map[string]any{"kind": g.RoleRef.Kind, "namespace": g.RoleRef.Namespace, "name": g.RoleRef.Name},
		"scope_kind":        string(g.ScopeKind),
		"scope":             formatScope(g.ScopeKind, g.Scope),
		"grant_source":      string(g.GrantSource),
		"matched_subjects":  matched,
		"resolved":          g.Resolved,
		"resolution_status": string(g.ResolutionStatus),
		"rules":             rules,
	}
	if totalRules > len(rules) {
		out["rules_truncated"] = true
		out["total_rules"] = totalRules
	}
	return out
}

func effectivePermissionSummary(p rbacgraph.EffectivePermission) map[string]any {
	totalEv := len(p.Evidence)
	evLimit := min(totalEv, maxEffectiveAccessEvidence)
	evidence := make([]map[string]any, 0, evLimit)
	for _, ev := range p.Evidence[:evLimit] {
		evidence = append(evidence, map[string]any{
			"binding":      objectRefSummary(ev.Binding),
			"role_ref":     map[string]any{"kind": ev.RoleRef.Kind, "namespace": ev.RoleRef.Namespace, "name": ev.RoleRef.Name},
			"grant_source": string(ev.GrantSource),
		})
	}

	out := map[string]any{
		"scope_kind":          string(p.ScopeKind),
		"scope":               formatScope(p.ScopeKind, p.Scope),
		"rule":                policyRuleSummary(p.Rule),
		"wildcard_api_groups": p.WildcardAPIGroups,
		"wildcard_resources":  p.WildcardResources,
		"wildcard_verbs":      p.WildcardVerbs,
		"grant_source":        string(p.GrantSource),
		"evidence":            evidence,
	}
	if totalEv > len(evidence) {
		out["evidence_truncated"] = true
		out["total_evidence"] = totalEv
	}
	return out
}

func objectRefSummary(ref rbacgraph.ObjectRef) map[string]any {
	m := map[string]any{
		"kind": ref.Kind,
		"name": ref.Name,
	}
	if ref.APIVersion != "" {
		m["api_version"] = ref.APIVersion
	}
	if ref.Namespace != "" {
		m["namespace"] = ref.Namespace
	}
	return m
}

func formatScope(kind rbacgraph.ScopeKind, scope string) string {
	switch kind {
	case rbacgraph.ScopeCluster:
		return "cluster-wide"
	case rbacgraph.ScopeUnknown:
		return "unknown"
	default:
		return scope
	}
}

func policyRuleSummary(r rbacv1.PolicyRule) map[string]any {
	m := map[string]any{}
	if len(r.APIGroups) > 0 {
		m["api_groups"] = r.APIGroups
	}
	if len(r.Resources) > 0 {
		m["resources"] = r.Resources
	}
	if len(r.ResourceNames) > 0 {
		m["resource_names"] = r.ResourceNames
	}
	if len(r.Verbs) > 0 {
		m["verbs"] = r.Verbs
	}
	if len(r.NonResourceURLs) > 0 {
		m["non_resource_urls"] = r.NonResourceURLs
	}
	return m
}
