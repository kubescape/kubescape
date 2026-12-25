package mcpserver

import (
	"slices"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	// Output bounds mirror rbacgraph.DefaultEvaluationBudget as defense in
	// depth when summarizing an EffectiveAccessResult for MCP transport.
	maxEffectiveAccessGrants         = 100
	maxEffectiveAccessPermissions    = 100
	maxEffectiveAccessRules          = 100
	maxEffectiveAccessEvidence       = 20
	maxEffectiveAccessValuesPerField = 64
	maxEffectiveAccessTotalValues    = 2000
)

type summaryBudget struct {
	remainingValues int
	outputTruncated bool
	reasons         []rbacgraph.TruncationReason
}

func (b *summaryBudget) mark(reason rbacgraph.TruncationReason) {
	b.outputTruncated = true
	if !slices.Contains(b.reasons, reason) {
		b.reasons = append(b.reasons, reason)
	}
}

func buildEffectiveAccessSummary(res rbacgraph.EffectiveAccessResult) map[string]any {
	sb := &summaryBudget{remainingValues: maxEffectiveAccessTotalValues}

	grantsLimit := min(len(res.Grants), maxEffectiveAccessGrants)
	if len(res.Grants) > grantsLimit {
		sb.mark(rbacgraph.TruncationReasonGrants)
	}
	grants := make([]map[string]any, 0, grantsLimit)
	for _, g := range res.Grants[:grantsLimit] {
		grants = append(grants, effectiveAccessGrantSummary(g, sb))
	}

	remainingPerms := maxEffectiveAccessPermissions
	perms, permsTrunc := summarizePermissionBucket(res.Permissions, &remainingPerms, sb)
	inappPerms, inappTrunc := summarizePermissionBucket(res.InapplicablePermissions, &remainingPerms, sb)
	unkPerms, unkTrunc := summarizePermissionBucket(res.UnknownPermissions, &remainingPerms, sb)

	evalTrunc := res.Truncation.Truncated
	allReasons := slices.Clone(res.Truncation.Reasons)
	for _, r := range sb.reasons {
		if !slices.Contains(allReasons, r) {
			allReasons = append(allReasons, r)
		}
	}
	truncated := evalTrunc || sb.outputTruncated

	truncObj := map[string]any{
		"truncated": truncated,
	}
	if len(allReasons) > 0 {
		reasonStrs := make([]string, len(allReasons))
		for i, r := range allReasons {
			reasonStrs[i] = string(r)
		}
		truncObj["reasons"] = reasonStrs
	}

	collectionTruncated := slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonBindingsExamined) ||
		slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonSubjectsExamined) ||
		slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonGrants) ||
		slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonContextCanceled)
	grantsTruncated := collectionTruncated || len(res.Grants) > len(grants)
	permissionsTruncated := collectionTruncated || permsTrunc || inappTrunc || unkTrunc ||
		slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonRulesExamined) ||
		slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonPermissions) ||
		slices.Contains(res.Truncation.Reasons, rbacgraph.TruncationReasonTotalValues)
	out := map[string]any{
		"subject":                           res.Subject.String(),
		"grants":                            grants,
		"returned_grants":                   len(grants),
		"grants_truncated":                  grantsTruncated,
		"permissions":                       perms,
		"returned_permissions":              len(perms),
		"inapplicable_permissions":          inappPerms,
		"returned_inapplicable_permissions": len(inappPerms),
		"unknown_permissions":               unkPerms,
		"returned_unknown_permissions":      len(unkPerms),
		"permissions_truncated":             permissionsTruncated,
		"unresolved_count":                  res.UnresolvedCount,
		"evaluation_truncated":              evalTrunc,
		"output_truncated":                  sb.outputTruncated,
		"truncation":                        truncObj,
	}
	// Only expose exact totals when evaluation finished without hitting any
	// budget limit, so truncated responses never pretend to know omitted counts.
	if !evalTrunc {
		out["total_grants"] = len(res.Grants)
		out["total_permissions"] = len(res.Permissions)
	}
	return out
}

func summarizePermissionBucket(entries []rbacgraph.EffectivePermission, remainingPerms *int, sb *summaryBudget) ([]map[string]any, bool) {
	if len(entries) == 0 {
		return []map[string]any{}, false
	}
	limit := min(len(entries), *remainingPerms)
	truncated := len(entries) > limit
	if truncated {
		sb.mark(rbacgraph.TruncationReasonPermissions)
	}
	out := make([]map[string]any, 0, limit)
	for _, p := range entries[:limit] {
		out = append(out, effectivePermissionSummary(p, sb))
	}
	*remainingPerms -= limit
	return out, truncated
}

func effectiveAccessGrantSummary(g rbacgraph.EffectiveAccessGrant, sb *summaryBudget) map[string]any {
	rulesLimit := min(len(g.Rules), maxEffectiveAccessRules)
	rulesTrunc := g.RulesTruncated || len(g.Rules) > rulesLimit
	if len(g.Rules) > rulesLimit {
		sb.mark(rbacgraph.TruncationReasonRulesExamined)
	}
	rules := make([]map[string]any, 0, rulesLimit)
	for i, r := range g.Rules[:rulesLimit] {
		var fieldTotals map[string]int
		if i < len(g.RuleFieldTotals) {
			fieldTotals = g.RuleFieldTotals[i]
		}
		ruleMap, hitTotal := policyRuleSummary(r, fieldTotals, sb)
		if hitTotal {
			rulesTrunc = true
			break
		}
		rules = append(rules, ruleMap)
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
	if g.Applicability != "" {
		out["applicability"] = string(g.Applicability)
	}
	if rulesTrunc {
		out["rules_truncated"] = true
	}
	return out
}

func effectivePermissionSummary(p rbacgraph.EffectivePermission, sb *summaryBudget) map[string]any {
	evLimit := min(len(p.Evidence), maxEffectiveAccessEvidence)
	evTrunc := p.EvidenceTruncated || len(p.Evidence) > evLimit
	if len(p.Evidence) > evLimit {
		sb.mark(rbacgraph.TruncationReasonEvidence)
	}
	evidence := make([]map[string]any, 0, evLimit)
	for _, ev := range p.Evidence[:evLimit] {
		evidence = append(evidence, map[string]any{
			"binding":      objectRefSummary(ev.Binding),
			"role_ref":     map[string]any{"kind": ev.RoleRef.Kind, "namespace": ev.RoleRef.Namespace, "name": ev.RoleRef.Name},
			"grant_source": string(ev.GrantSource),
		})
	}

	ruleMap, _ := policyRuleSummary(p.Rule, p.TruncatedFieldTotals, sb)
	out := map[string]any{
		"scope_kind":          string(p.ScopeKind),
		"scope":               formatScope(p.ScopeKind, p.Scope),
		"applicability":       string(p.Applicability),
		"rule":                ruleMap,
		"wildcard_api_groups": p.WildcardAPIGroups,
		"wildcard_resources":  p.WildcardResources,
		"wildcard_verbs":      p.WildcardVerbs,
		"grant_source":        string(p.GrantSource),
		"evidence":            evidence,
	}
	if len(p.TruncatedFields) > 0 {
		out["truncated_fields"] = p.TruncatedFields
	}
	if len(p.TruncatedFieldTotals) > 0 {
		out["truncated_field_totals"] = p.TruncatedFieldTotals
	}
	if evTrunc {
		out["evidence_truncated"] = true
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

func policyRuleSummary(r rbacv1.PolicyRule, upstreamFieldTotals map[string]int, sb *summaryBudget) (map[string]any, bool) {
	m := map[string]any{}
	var truncFields []string
	var fieldTotals map[string]int
	hitTotal := false

	appendField := func(name string, vals []string) {
		if len(vals) == 0 {
			return
		}
		upstreamTotal, wasUpstreamTrunc := upstreamFieldTotals[name]
		limit := min(len(vals), maxEffectiveAccessValuesPerField)
		fieldTrunc := wasUpstreamTrunc || len(vals) > limit
		if len(vals) > limit {
			sb.mark(rbacgraph.TruncationReasonValuesPerField)
		}
		if limit > sb.remainingValues {
			limit = sb.remainingValues
			fieldTrunc = true
			hitTotal = true
			sb.mark(rbacgraph.TruncationReasonTotalValues)
		}
		if limit > 0 {
			m[name] = vals[:limit]
			sb.remainingValues -= limit
		}
		if fieldTrunc {
			truncFields = append(truncFields, name)
			total := len(vals)
			if wasUpstreamTrunc && upstreamTotal > total {
				total = upstreamTotal
			}
			if fieldTotals == nil {
				fieldTotals = make(map[string]int)
			}
			fieldTotals[name] = total
		}
	}

	appendField("api_groups", r.APIGroups)
	appendField("resources", r.Resources)
	appendField("resource_names", r.ResourceNames)
	appendField("verbs", r.Verbs)
	appendField("non_resource_urls", r.NonResourceURLs)

	if len(truncFields) > 0 {
		slices.Sort(truncFields)
		m["truncated_fields"] = truncFields
		m["field_totals"] = fieldTotals
		m["values_truncated"] = true
	}
	return m, hitTotal
}
