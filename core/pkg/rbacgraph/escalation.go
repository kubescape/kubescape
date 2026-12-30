package rbacgraph

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/validate/content"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authentication/user"
)

// superuserGroups are RBAC subject names the authorizer treats as
// omnipotent without any RBAC object ever binding them -- reaching one via
// impersonation is an immediate, unconditional cluster-admin win, and the
// BFS would otherwise dead-end there (nothing binds these names, so
// DirectRules finds nothing further).
var superuserGroups = map[string]bool{
	"system:masters": true,
}

// IsSuperuserSubject reports whether subject is an identity Kubernetes treats
// as omnipotent without requiring an RBAC binding.
func IsSuperuserSubject(subject Subject) bool {
	// Group identities are cluster-scoped. Keep this check aligned with the
	// binding index, which canonicalizes a Group by dropping any supplied
	// namespace before lookup.
	return subject.Kind == KindGroup && superuserGroups[subject.Name]
}

// DirectEscalationEdges returns every one-hop escalation technique subject
// can exercise given rules (their currently-known ScopedRules -- either
// DirectRules(subject), or an enriched set after a bind-verb/escalate-verb
// edge has already granted additional rules to subject). Self-edges (an
// edge whose ToSubject is subject itself, e.g. a Pod-creation right letting
// a ServiceAccount "assign" its own identity) are filtered out -- they
// don't represent an escalation.
func (idx *Index) DirectEscalationEdges(subject Subject, rules []ScopedRule) []EscalationEdge {
	var rewrites []roleRewrite
	for _, edge := range idx.escalateVerbEdges(rules) {
		rewrites = append(rewrites, roleRewrite{subject: subject, edge: edge})
	}
	return idx.directEscalationEdges(subject, rules, rewrites, nil)
}

type escalationCandidate struct {
	edge            EscalationEdge
	ownerProvenance []EscalationEdge
}

type bindingNamespaceRestriction struct {
	enabled   bool
	namespace string
}

func (scope bindingNamespaceRestriction) allows(namespace string) bool {
	return !scope.enabled || (scope.namespace != "" && scope.namespace == namespace)
}

// DirectEscalationEdgesForPrimitive evaluates only the requested primitive.
// Callers that need one technique must not materialize every other technique's
// expansion merely to discard it afterwards.
func (idx *Index) DirectEscalationEdgesForPrimitive(subject Subject, rules []ScopedRule, primitive EscalationPrimitive) []EscalationEdge {
	return idx.directEscalationEdgesForPrimitive(subject, rules, primitive, nil)
}

func (idx *Index) directEscalationEdgesForPrimitive(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, additionalNamespaces []string) []EscalationEdge {
	return idx.directEscalationEdgesForPrimitiveInScope(subject, rules, primitive, additionalNamespaces, bindingNamespaceRestriction{})
}

func (idx *Index) directEscalationEdgesForPrimitiveInScope(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, additionalNamespaces []string, scope bindingNamespaceRestriction) []EscalationEdge {
	var candidates []escalationCandidate
	appendEdges := func(edges []EscalationEdge) {
		for _, edge := range edges {
			candidates = append(candidates, escalationCandidate{edge: edge})
		}
	}
	switch primitive {
	case PrimitiveImpersonate:
		appendEdges(idx.impersonateEdges(rules))
	case PrimitiveEscalateVerb:
		var rewrites []roleRewrite
		for _, edge := range idx.escalateVerbEdgesInScope(rules, scope) {
			rewrites = append(rewrites, roleRewrite{subject: subject, edge: edge})
		}
		candidates = idx.rewriteEdgesInScope(subject, rules, rewrites, additionalNamespaces, scope, nil)
	case PrimitiveBindVerb:
		appendEdges(idx.bindVerbEdgesInScope(subject, rules, additionalNamespaces, scope))
	case PrimitiveAssignServiceAccount:
		appendEdges(idx.assignServiceAccountEdges(rules))
	case PrimitiveMintServiceAccountToken:
		appendEdges(idx.mintServiceAccountTokenEdges(rules))
	default:
		return nil
	}

	out := make([]EscalationEdge, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.edge.ToSubject != nil && *candidate.edge.ToSubject == subject {
			continue
		}
		out = append(out, idx.oneHopEdge(candidate.edge))
	}
	return out
}

// DirectEscalationEdgesForPrimitiveBounded rejects an expansion before any
// edge slice is materialized when a conservative upper bound exceeds maxEdges.
// The bound is intentionally conservative: exhaustion means the caller lacks
// enough budget to prove a negative, not that the escalation is absent.
func (idx *Index) DirectEscalationEdgesForPrimitiveBounded(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, maxEdges int) ([]EscalationEdge, bool) {
	return idx.DirectEscalationEdgesForPrimitiveInNamespacesBounded(subject, rules, primitive, nil, maxEdges)
}

// DirectEscalationEdgesForPrimitiveInNamespacesBounded includes additional
// namespaces that the caller has independently proved exist. This lets a
// query evaluate a new RoleBinding in a collected Namespace even when no
// Role, RoleBinding, or ServiceAccount currently mentions that namespace.
func (idx *Index) DirectEscalationEdgesForPrimitiveInNamespacesBounded(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, additionalNamespaces []string, maxEdges int) ([]EscalationEdge, bool) {
	return idx.directEscalationEdgesForPrimitiveInScopeBounded(subject, rules, primitive, additionalNamespaces, bindingNamespaceRestriction{}, maxEdges)
}

// DirectEscalationEdgesForPrimitiveInScopeBounded applies a requested RBAC
// scope before RoleBinding expansion is budgeted. namespace restricts
// namespaced binding paths to one namespace; clusterOnly preserves only
// ClusterRoleBinding paths. Empty namespace with clusterOnly false retains the
// broad behavior of DirectEscalationEdgesForPrimitiveInNamespacesBounded.
func (idx *Index) DirectEscalationEdgesForPrimitiveInScopeBounded(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, additionalNamespaces []string, namespace string, clusterOnly bool, maxEdges int) ([]EscalationEdge, bool) {
	scope := bindingNamespaceRestriction{enabled: namespace != "" || clusterOnly, namespace: namespace}
	if clusterOnly {
		// A cluster-only query must never admit a RoleBinding path, even when a
		// caller also supplied a namespace.
		scope.namespace = ""
	}
	return idx.directEscalationEdgesForPrimitiveInScopeBounded(subject, rules, primitive, additionalNamespaces, scope, maxEdges)
}

func (idx *Index) directEscalationEdgesForPrimitiveInScopeBounded(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, additionalNamespaces []string, scope bindingNamespaceRestriction, maxEdges int) ([]EscalationEdge, bool) {
	if maxEdges < 0 || !idx.primitiveExpansionWithinBudget(subject, rules, primitive, additionalNamespaces, scope, maxEdges) {
		return nil, true
	}
	edges := idx.directEscalationEdgesForPrimitiveInScope(subject, rules, primitive, additionalNamespaces, scope)
	if len(edges) > maxEdges {
		return edges[:maxEdges], true
	}
	return edges, false
}

func (idx *Index) primitiveExpansionWithinBudget(subject Subject, rules []ScopedRule, primitive EscalationPrimitive, additionalNamespaces []string, scope bindingNamespaceRestriction, maxEdges int) bool {
	remaining := maxEdges
	consume := func(count int) bool {
		if count < 0 || count > remaining {
			return false
		}
		remaining -= count
		return true
	}
	consumeProduct := func(left, right int) bool {
		if left <= 0 || right <= 0 {
			return true
		}
		if left > remaining/right {
			return false
		}
		remaining -= left * right
		return true
	}
	consumeFactors := func(factors ...int) bool {
		product := 1
		for _, factor := range factors {
			if factor <= 0 {
				return true
			}
			if product > remaining/factor {
				return false
			}
			product *= factor
		}
		remaining -= product
		return true
	}
	ruleScanCost := len(rules)
	for _, scoped := range rules {
		ruleScanCost += len(scoped.Rule.Verbs) + len(scoped.Rule.APIGroups) + len(scoped.Rule.Resources) + len(scoped.Rule.ResourceNames)
	}
	consumeRewriteBindingChecks := func(target RoleTarget) bool {
		checkBinding := func(subjects []rbacv1.Subject, namespace, resource, name string) bool {
			if !consume(1) || !consume(len(subjects)) {
				return false
			}
			if bindingNamesSubject(subjects, namespace, subject) {
				return true
			}
			for _, scoped := range rules {
				// Charge the scope comparison and resourceNames lookup before
				// repeating the two ruleGrants checks used by canEditBinding.
				if !consume(1) {
					return false
				}
				if scoped.Namespace != "" && scoped.Namespace != namespace {
					continue
				}
				if !consume(len(scoped.Rule.ResourceNames)) {
					return false
				}
				if len(scoped.Rule.ResourceNames) != 0 && !resourceNameMatches(scoped.Rule.ResourceNames, name) {
					continue
				}
				if !consume(2) ||
					!consumeProduct(2, len(scoped.Rule.Verbs)) ||
					!consumeProduct(2, len(scoped.Rule.APIGroups)) ||
					!consumeProduct(2, len(scoped.Rule.Resources)) {
					return false
				}
				if ruleGrants(scoped.Rule, rbacv1.GroupName, resource, "update") ||
					ruleGrants(scoped.Rule, rbacv1.GroupName, resource, "patch") {
					return true
				}
			}
			return true
		}
		if target.Kind == "ClusterRole" {
			for _, binding := range idx.clusterRoleBindingsByRole[target.Name] {
				if !checkBinding(binding.Subjects, "", "clusterrolebindings", binding.Name) {
					return false
				}
			}
		}
		for _, binding := range idx.roleBindingsByRole[target] {
			if !scope.allows(binding.Namespace) {
				continue
			}
			if !checkBinding(binding.Subjects, binding.Namespace, "rolebindings", binding.Name) {
				return false
			}
		}
		return true
	}
	// Checking named creates costs a pass over their names, repeated for every
	// namespace asked about, so it is charged before it is run.
	clusterBindingScans := newNamedCreateScanCost(rules, "clusterrolebindings")
	roleBindingScans := newNamedCreateScanCost(rules, "rolebindings")
	consumeClusterBindingPath := func(clusterRole string) bool {
		if !consume(ruleScanCost) || !consume(clusterBindingScans.in("")) {
			return false
		}
		if create, names := idx.bindingCreation(rules, "clusterrolebindings", ""); create && names == nil {
			return true
		}
		return consumeProduct(len(idx.clusterRoleBindingsByRole[clusterRole]), ruleScanCost)
	}
	consumeRoleBindingPath := func(namespace string, target RoleTarget) bool {
		if !consumeProduct(2, ruleScanCost) || !consume(roleBindingScans.in(namespace)) {
			return false
		}
		if create, names := idx.bindingCreation(rules, "rolebindings", namespace); create && names == nil {
			return true
		}
		return consumeProduct(len(idx.roleBindingsByRole[target]), ruleScanCost)
	}
	serviceAccounts := 0
	for _, names := range idx.serviceAccountsByNS {
		serviceAccounts += len(names)
	}
	bindingSubjects := 0
	for _, binding := range idx.roleBindings {
		bindingSubjects += len(binding.Subjects)
	}
	for _, binding := range idx.clusterRoleBindings {
		bindingSubjects += len(binding.Subjects)
	}
	switch primitive {
	case PrimitiveImpersonate:
		for _, scoped := range rules {
			rule := scoped.Rule
			if !containsOrWildcard(rule.Verbs, "impersonate") || !containsOrWildcard(rule.APIGroups, "") {
				continue
			}
			names, restricted := namedResources(rule)
			serviceAccountsCovered := containsOrWildcard(rule.Resources, "serviceaccounts") || containsOrWildcard(rule.Resources, "*")
			usersCovered := containsOrWildcard(rule.Resources, "users") || containsOrWildcard(rule.Resources, "*")
			groupsCovered := containsOrWildcard(rule.Resources, "groups") || containsOrWildcard(rule.Resources, "*")
			if serviceAccountsCovered {
				// Collected and binding-evidenced identities are scanned once. Group
				// bindings may synthesize each restricted literal name per namespace.
				if !consume(serviceAccounts) || !consume(bindingSubjects) {
					return false
				}
				if restricted {
					if !consumeProduct(bindingSubjects, len(names)) {
						return false
					}
				} else if !consume(bindingSubjects) {
					return false
				}
			}
			if usersCovered && scoped.Namespace == "" {
				if restricted {
					if !consume(len(names)) {
						return false
					}
				} else if !consume(bindingSubjects + 1) {
					return false
				}
			}
			if groupsCovered && scoped.Namespace == "" {
				if restricted {
					if !consume(len(names)) {
						return false
					}
				} else if !consume(1) {
					return false
				}
			}
		}
	case PrimitiveBindVerb:
		hasBindRule := false
		for _, scoped := range rules {
			if ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", "clusterroles", "bind") ||
				ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", "roles", "bind") {
				hasBindRule = true
				break
			}
		}
		if !hasBindRule {
			return true
		}
		namespaces, namespaceTruncated := idx.bindingNamespacesInScopeBounded(subject, rules, additionalNamespaces, scope, remaining)
		if namespaceTruncated {
			return false
		}
		if !consume(len(namespaces)) {
			return false
		}
		for _, scoped := range rules {
			if ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", "clusterroles", "bind") {
				names, restricted := namedResources(scoped.Rule)
				scopes := len(namespaces)
				if scoped.Namespace == "" {
					scopes++ // possible ClusterRoleBinding path
				} else if slices.Contains(namespaces, scoped.Namespace) {
					scopes = 1
				} else {
					scopes = 0
				}
				if scopes == 0 {
					continue
				}
				processTarget := func(target *rbacv1.ClusterRole) bool {
					if scoped.Namespace == "" && !consumeClusterBindingPath(target.Name) {
						return false
					}
					for _, namespace := range namespaces {
						if scoped.Namespace == "" || scoped.Namespace == namespace {
							roleTarget := RoleTarget{Kind: "ClusterRole", Name: target.Name}
							if !consumeRoleBindingPath(namespace, roleTarget) {
								return false
							}
						}
					}
					// Charge both the edge and every ScopedRule scopeRules would
					// allocate on it before dispatching the expansion.
					if !consumeProduct(scopes, len(target.Rules)+1) {
						return false
					}
					return true
				}
				if restricted {
					for _, target := range idx.matchingClusterRoles(names, true) {
						if !processTarget(target) {
							return false
						}
					}
				} else {
					for _, target := range idx.clusterRoles {
						if !processTarget(target) {
							return false
						}
					}
				}
			}
			if ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", "roles", "bind") {
				if scope.enabled && scoped.Namespace != "" && scoped.Namespace != scope.namespace {
					continue
				}
				names, restricted := namedResources(scoped.Rule)
				processTarget := func(target *rbacv1.Role) bool {
					if !scope.allows(target.Namespace) {
						return true
					}
					roleTarget := RoleTarget{Kind: "Role", Namespace: target.Namespace, Name: target.Name}
					if !consumeRoleBindingPath(target.Namespace, roleTarget) {
						return false
					}
					if !consume(len(target.Rules) + 1) {
						return false
					}
					return true
				}
				if scope.enabled && scope.namespace == "" {
					continue
				}
				if restricted {
					var targets []*rbacv1.Role
					if scope.enabled {
						targets = idx.matchingRoles(scope.namespace, names, true)
					} else if scoped.Namespace == "" {
						targets = idx.matchingRolesAnyNamespace(names, true)
					} else {
						targets = idx.matchingRoles(scoped.Namespace, names, true)
					}
					for _, target := range targets {
						if !processTarget(target) {
							return false
						}
					}
				} else {
					var targets []*rbacv1.Role
					if scope.enabled {
						targets = idx.rolesByNamespace[scope.namespace]
					} else {
						targets = make([]*rbacv1.Role, 0, len(idx.roles))
						for _, target := range idx.roles {
							targets = append(targets, target)
						}
					}
					for _, target := range targets {
						if scoped.Namespace != "" && target.Namespace != scoped.Namespace {
							continue
						}
						if !processTarget(target) {
							return false
						}
					}
				}
			}
		}
	case PrimitiveAssignServiceAccount:
		if !canAssignServiceAccount(rules) {
			return true
		}
		if !consume(serviceAccounts) {
			return false
		}
		namespaces := ruleNamespaces(idx, rules)
		// Capability extraction visits each rule once. Namespace expansion is
		// charged by distinct scope: the collected ServiceAccount namespace set
		// is materialized once for all cluster-wide rules, not once per rule.
		expandedScopes := make(map[string]struct{})
		clusterWide := false
		for _, scoped := range rules {
			if scoped.Namespace == "" {
				clusterWide = true
			} else {
				expandedScopes[scoped.Namespace] = struct{}{}
			}
		}
		expansions := len(expandedScopes)
		if clusterWide {
			expansions += len(idx.serviceAccountsByNS)
		}
		if !consumeFactors(len(rules), len(serviceAccountWorkloads)) ||
			!consumeFactors(max(1, expansions), len(serviceAccountWorkloads)) {
			return false
		}
		for _, namespace := range namespaces {
			for _, workload := range serviceAccountWorkloads {
				resourceNames := 0
				ruleFieldWork := 0
				for _, scoped := range rules {
					// The generator calls ruleGrants for create and patch. Charge
					// both complete field scans before repeating them for each
					// namespace/workload pair.
					ruleFieldWork += 2 * (1 + len(scoped.Rule.Verbs) + len(scoped.Rule.APIGroups) + len(scoped.Rule.Resources))
					if inEffectIn(scoped, namespace) &&
						(ruleGrants(scoped.Rule, workload.apiGroup, workload.resource, "create") ||
							ruleGrants(scoped.Rule, workload.apiGroup, workload.resource, "patch")) {
						resourceNames += len(scoped.Rule.ResourceNames)
					}
				}
				// applyCreatesWorkload indexes patch names once, then probes create
				// names. Charge both the rule scan and every indexed/probed name.
				if !consume(ruleFieldWork) || !consume(resourceNames) {
					return false
				}
			}
		}
		return true
	case PrimitiveMintServiceAccountToken:
		for _, scoped := range rules {
			if !ruleGrantsSubresource(scoped.Rule, "", "serviceaccounts", "token", "create") {
				continue
			}
			names, restricted := namedResources(scoped.Rule)
			if restricted && !consume(len(names)) {
				return false
			}
			accounts := serviceAccounts
			if scoped.Namespace != "" {
				accounts = len(idx.serviceAccountsByNS[scoped.Namespace])
			}
			if !consume(accounts) {
				return false
			}
		}
	case PrimitiveEscalateVerb:
		hasRewritePair := false
		for _, resource := range []string{"roles", "clusterroles"} {
			hasEscalate := false
			hasMutate := false
			for _, scoped := range rules {
				hasEscalate = hasEscalate || ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", resource, "escalate")
				hasMutate = hasMutate || ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", resource, "update") ||
					ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", resource, "patch")
			}
			if hasEscalate && hasMutate {
				hasRewritePair = true
				break
			}
		}
		if !hasRewritePair {
			return true
		}
		boundedNamespaces, namespaceTruncated := idx.bindingNamespacesInScopeBounded(subject, rules, additionalNamespaces, scope, remaining)
		if namespaceTruncated {
			return false
		}
		namespaces := len(boundedNamespaces)
		if !consume(namespaces) || !consume(clusterBindingScans.in("")) {
			return false
		}
		for _, namespace := range boundedNamespaces {
			if !consume(roleBindingScans.in(namespace)) {
				return false
			}
		}
		// Only rules that participate in an escalate + update/patch pair can
		// produce rewrite edges. Do not charge unrelated direct rules against
		// the edge budget: large ordinary RBAC subjects must still prove a
		// complete negative. Each collected or explicitly named role can yield
		// at most one acquired edge per known binding scope, plus one
		// unconfirmed rewrite edge.
		for _, resource := range []string{"roles", "clusterroles"} {
			escalateByScope, mutateByScope := rewriteCoverageByScope(rules, resource)
			var targets []RoleTarget
			if resource == "roles" {
				for _, role := range idx.roles {
					if !scope.allows(role.Namespace) {
						continue
					}
					target := RoleTarget{Kind: "Role", Namespace: role.Namespace, Name: role.Name}
					if rewriteTargetCovered(target, escalateByScope, mutateByScope) {
						targets = append(targets, target)
					}
				}
			} else {
				for _, role := range idx.clusterRoles {
					target := RoleTarget{Kind: "ClusterRole", Name: role.Name}
					if rewriteTargetCovered(target, escalateByScope, mutateByScope) {
						targets = append(targets, target)
					}
				}
			}
			if !consumeProduct(len(targets), namespaces+1) {
				return false
			}
			for _, target := range targets {
				if !consumeRewriteBindingChecks(target) {
					return false
				}
			}
			for _, scoped := range rules {
				relevant := ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", resource, "escalate") ||
					ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", resource, "update") ||
					ruleGrants(scoped.Rule, "rbac.authorization.k8s.io", resource, "patch")
				if relevant && (!consume(1) || !consumeProduct(len(scoped.Rule.ResourceNames), namespaces+1)) {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
	return true
}

func (idx *Index) directEscalationEdges(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string) []EscalationEdge {
	candidates := idx.directEscalationCandidates(subject, rules, rewrites, additionalNamespaces)
	edges := make([]EscalationEdge, 0, len(candidates))
	for _, c := range candidates {
		edges = append(edges, idx.oneHopEdge(c.edge))
	}
	return edges
}

func (idx *Index) directEscalationCandidates(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string) []escalationCandidate {
	return idx.directEscalationCandidatesAcquired(subject, rules, rewrites, additionalNamespaces, nil)
}

// directEscalationCandidatesAcquired is directEscalationCandidates for a subject
// that already holds the given bindings, which the rewrite paths may rely on.
func (idx *Index) directEscalationCandidatesAcquired(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string, acquired []acquiredBinding) []escalationCandidate {
	var candidates []escalationCandidate
	appendEdges := func(edges []EscalationEdge) {
		for _, e := range edges {
			candidates = append(candidates, escalationCandidate{edge: e})
		}
	}
	appendEdges(idx.impersonateEdges(rules))
	candidates = append(candidates, idx.rewriteEdges(subject, rules, rewrites, additionalNamespaces, acquired)...)
	appendEdges(idx.bindVerbEdges(subject, rules, additionalNamespaces))
	appendEdges(idx.assignServiceAccountEdges(rules))
	appendEdges(idx.mintServiceAccountTokenEdges(rules))

	out := candidates[:0]
	for _, c := range candidates {
		if c.edge.ToSubject != nil && *c.edge.ToSubject == subject {
			continue
		}
		out = append(out, c)
	}
	return out
}

// impersonateEdges implements the impersonate primitive: the "impersonate"
// verb (core API group) on serviceaccounts/users/groups lets a subject act
// as the impersonated identity outright.
//
// serviceaccounts targets include collected objects and binding-evidenced
// identities regardless of whether the rule is resourceNames-restricted (an
// unrestricted grant is a superset of the restricted case, so it must
// enumerate the same targets too, in addition to being reported as
// Unbounded for whatever this Index didn't collect).
//
// User targets come from resourceNames or, for an unrestricted grant, User
// subjects in collected bindings. The latter is not a complete inventory, so
// the unbounded warning remains. Groups are enumerated only when explicitly
// named by resourceNames; unrestricted groups include system:masters.
// These two branches also
// only fire from a cluster-wide rule (granted via ClusterRoleBinding):
// Users and Groups are not namespaced identities, and Kubernetes' RBAC
// authorizer does not honor a namespace-scoped Role/RoleBinding's grant
// against them -- only serviceaccounts is itself a namespaced resource
// type a Role can meaningfully constrain.
func (idx *Index) impersonateEdges(rules []ScopedRule) []EscalationEdge {
	var edges []EscalationEdge
	usernameAuthorized := canImpersonateUsername(rules)
	for _, sr := range rules {
		rule := sr.Rule
		if !containsOrWildcard(rule.Verbs, "impersonate") || !containsOrWildcard(rule.APIGroups, "") {
			continue
		}
		names, restricted := namedResources(rule)

		if containsOrWildcard(rule.Resources, "serviceaccounts") || containsOrWildcard(rule.Resources, "*") {
			if !restricted {
				edges = append(edges, EscalationEdge{
					Primitive:        PrimitiveImpersonate,
					ImpersonatedKind: KindServiceAccount,
					Detail:           "can impersonate any ServiceAccount (unrestricted impersonate on serviceaccounts)",
					Unbounded:        true,
					Scope:            sr.Namespace,
				})
			}
			for _, target := range idx.serviceAccountImpersonationTargetsMatching(sr.Namespace, names, restricted) {
				edges = append(edges, EscalationEdge{
					Primitive: PrimitiveImpersonate,
					Detail:    fmt.Sprintf("can impersonate ServiceAccount %s/%s", target.Namespace, target.Name),
					ToSubject: &target,
				})
			}
		}
		if sr.Namespace != "" {
			continue // users/groups impersonation is not honored from a namespace-scoped grant
		}
		if containsOrWildcard(rule.Resources, "users") || containsOrWildcard(rule.Resources, "*") {
			targets := names
			if !restricted {
				edges = append(edges, EscalationEdge{Primitive: PrimitiveImpersonate, ImpersonatedKind: KindUser, Detail: "can impersonate any User (unrestricted impersonate on users)", Unbounded: true})
				targets = idx.boundUserNames()
			}
			for _, name := range targets {
				// ServiceAccount usernames require impersonate on serviceaccounts.
				if name == "" {
					continue
				}
				if _, _, err := serviceaccount.SplitUsername(name); err == nil {
					continue
				}
				edges = append(edges, EscalationEdge{Primitive: PrimitiveImpersonate, Detail: fmt.Sprintf("can impersonate User %q", name), ToSubject: &Subject{Kind: KindUser, Name: name}})
			}
		}
		if containsOrWildcard(rule.Resources, "groups") || containsOrWildcard(rule.Resources, "*") {
			// Impersonate-Group must accompany an authorized Impersonate-User.
			// Being the caller already does not authorize impersonating oneself.
			if !usernameAuthorized {
				continue
			}
			if !restricted {
				edges = append(edges, EscalationEdge{Primitive: PrimitiveImpersonate, ImpersonatedKind: KindGroup, Detail: "can impersonate any Group (unrestricted impersonate on groups)", Unbounded: true})
			} else {
				for _, name := range names {
					edges = append(edges, EscalationEdge{Primitive: PrimitiveImpersonate, Detail: fmt.Sprintf("can impersonate Group %q", name), ToSubject: &Subject{Kind: KindGroup, Name: name}})
				}
			}
		}
	}
	return edges
}

// boundUserNames enumerates only user identities whose permissions can be
// recovered from this snapshot. An unrestricted grant still carries a warning
// for all other users; it does not prove they hold arbitrary permissions.
func (idx *Index) boundUserNames() []string {
	seen := map[string]bool{}
	add := func(subjects []rbacv1.Subject) {
		for _, subject := range subjects {
			if subject.Kind == "User" && subject.Name != "" {
				seen[subject.Name] = true
			} else if subject.Kind == "Group" && subject.Name == user.AllUnauthenticated {
				// Kubernetes assigns this group when impersonating system:anonymous,
				// even when no binding explicitly names that user.
				seen[user.Anonymous] = true
			} else if subject.Kind == "Group" && subject.Name == user.AllAuthenticated {
				// An unrestricted User grant can choose an ordinary username even
				// when only the authenticated group, not a concrete user, is bound.
				seen["impersonation-target"] = true
			}
		}
	}
	for _, binding := range idx.roleBindings {
		add(binding.Subjects)
	}
	for _, binding := range idx.clusterRoleBindings {
		add(binding.Subjects)
	}
	return slices.Sorted(maps.Keys(seen))
}

// roleCoverage tracks, for one verb across one scope, whether a subject's
// rules cover every object of a resource type (Unrestricted) or only
// specific named ones (Names) -- used by escalateVerbEdges to correlate
// two different verbs (escalate, and update/patch) against the same
// target role, not just the same scope.
type roleCoverage struct {
	unrestricted bool
	names        map[string]bool
}

func rewriteCoverageByScope(rules []ScopedRule, resource string) (map[string]*roleCoverage, map[string]*roleCoverage) {
	escalateByScope := map[string]*roleCoverage{}
	mutateByScope := map[string]*roleCoverage{}
	for _, sr := range rules {
		if ruleGrants(sr.Rule, "rbac.authorization.k8s.io", resource, "escalate") {
			c, ok := escalateByScope[sr.Namespace]
			if !ok {
				c = &roleCoverage{names: map[string]bool{}}
				escalateByScope[sr.Namespace] = c
			}
			c.add(sr.Rule)
		}
		if ruleGrants(sr.Rule, "rbac.authorization.k8s.io", resource, "update") || ruleGrants(sr.Rule, "rbac.authorization.k8s.io", resource, "patch") {
			c, ok := mutateByScope[sr.Namespace]
			if !ok {
				c = &roleCoverage{names: map[string]bool{}}
				mutateByScope[sr.Namespace] = c
			}
			c.add(sr.Rule)
		}
	}
	return escalateByScope, mutateByScope
}

func rewriteTargetCovered(target RoleTarget, escalateByScope, mutateByScope map[string]*roleCoverage) bool {
	escalateGlobal, mutateGlobal := (*roleCoverage)(nil), (*roleCoverage)(nil)
	if target.Kind == "Role" && target.Namespace != "" {
		escalateGlobal = escalateByScope[""]
		mutateGlobal = mutateByScope[""]
	}
	return coverageContains(escalateByScope[target.Namespace], escalateGlobal, target.Name) &&
		coverageContains(mutateByScope[target.Namespace], mutateGlobal, target.Name)
}

func coverageContains(local, global *roleCoverage, name string) bool {
	for _, coverage := range []*roleCoverage{local, global} {
		if coverage != nil && (coverage.unrestricted || coverage.names[name]) {
			return true
		}
	}
	return false
}

func (c *roleCoverage) add(rule rbacv1.PolicyRule) {
	names, restricted := namedResources(rule)
	if !restricted {
		c.unrestricted = true
		return
	}
	for _, n := range names {
		// escalate, update and patch always name the Role they act on, so an
		// empty entry matches none of those requests. No object can have an
		// empty name either, so it is never a Role the snapshot missed.
		if n == "" {
			continue
		}
		c.names[n] = true
	}
}

// mergeCoverage returns the union of two coverages, either of which may be
// nil; it is nil only when both are.
func mergeCoverage(a, b *roleCoverage) *roleCoverage {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	merged := &roleCoverage{unrestricted: a.unrestricted || b.unrestricted, names: map[string]bool{}}
	maps.Copy(merged.names, a.names)
	maps.Copy(merged.names, b.names)
	return merged
}

// coverageScopes returns, sorted, every scope either map has an entry for.
func coverageScopes(a, b map[string]*roleCoverage) []string {
	scopes := map[string]bool{}
	for scope := range a {
		scopes[scope] = true
	}
	for scope := range b {
		scopes[scope] = true
	}
	return slices.Sorted(maps.Keys(scopes))
}

// escalateVerbEdges implements the escalate-verb primitive: Kubernetes'
// RBAC self-escalation prevention normally stops a subject from granting a
// Role/ClusterRole rules it doesn't already itself hold, unless the
// subject also holds the "escalate" verb on that resource type -- combined
// with update/patch (needed to actually modify the object), that's a
// documented built-in bypass for rewriting the role. These are rewrite
// capabilities; rewriteEdges separately establishes how their rules can be
// acquired through bindings. The escalate grant and the update/patch grant
// must actually cover the *same* role -- two independent resourceNames-
// restricted grants for different roles (escalate on role-a, update on
// role-b) don't combine into anything exploitable, so this correlates them
// by target name (or scope-wide, when either or both sides are
// unrestricted) rather than just checking "does the subject hold both verbs
// somewhere in this scope." The two grants need not have the same scope: for
// a Role, either half may be granted in the Role's namespace or cluster-wide
// (see the loop below). Only clusterroles at cluster scope and roles at
// either scope are modeled; a namespace-scoped rule naming the
// cluster-scoped "clusterroles" resource type is an unusual enough pattern
// that this package doesn't attempt to reason about its effect.
func (idx *Index) escalateVerbEdges(rules []ScopedRule) []EscalationEdge {
	return idx.escalateVerbEdgesInScope(rules, bindingNamespaceRestriction{})
}

func (idx *Index) escalateVerbEdgesInScope(rules []ScopedRule, restriction bindingNamespaceRestriction) []EscalationEdge {
	roleKinds := map[string]string{"clusterroles": "ClusterRole", "roles": "Role"}
	var edges []EscalationEdge
	for _, resource := range []string{"clusterroles", "roles"} {
		escalateByScope, mutateByScope := rewriteCoverageByScope(rules, resource)
		scopes := coverageScopes(escalateByScope, mutateByScope)
		if resource == "roles" && restriction.enabled {
			if restriction.namespace == "" {
				continue
			}
			// A cluster-wide grant on Roles applies in the requested namespace,
			// even when no namespace-scoped rule created that coverage key.
			scopes = []string{restriction.namespace}
		}

		for _, scope := range scopes {
			if resource == "clusterroles" && scope != "" {
				continue
			}
			esc, mut := escalateByScope[scope], mutateByScope[scope]
			if scope != "" {
				// The API server authorizes escalate and update/patch as two
				// separate requests in the Role's namespace, and a
				// cluster-wide grant answers either one there. So within a
				// namespace each half may come from that namespace's own
				// grants or from the cluster-wide ones.
				esc = mergeCoverage(esc, escalateByScope[""])
				mut = mergeCoverage(mut, mutateByScope[""])
			}
			if esc == nil || mut == nil {
				continue
			}

			if esc.unrestricted && mut.unrestricted {
				edges = append(edges, EscalationEdge{
					Primitive: PrimitiveEscalateVerb,
					Detail:    fmt.Sprintf("holds escalate + update/patch on %s.rbac.authorization.k8s.io", resource),
					Unbounded: true,
					Scope:     scope,
					Target:    &RoleTarget{Kind: roleKinds[resource], Namespace: scope},
				})
				continue
			}

			// targetNames == empty here (both grants restricted, no
			// overlapping name) is a genuine rejection -- escalate on
			// role-a and update on role-b don't authorize rewriting
			// either, so no edge, no fallback.
			var targetNames []string
			switch {
			case esc.unrestricted:
				targetNames = setToSlice(mut.names)
			case mut.unrestricted:
				targetNames = setToSlice(esc.names)
			default:
				targetNames = intersectSets(esc.names, mut.names)
			}
			if len(targetNames) == 0 {
				continue
			}
			sort.Strings(targetNames)

			if resource == "clusterroles" {
				matched := idx.matchingClusterRoles(targetNames, true)
				found := make(map[string]bool, len(matched))
				for _, cr := range matched {
					found[cr.Name] = true
					edges = append(edges, EscalationEdge{
						Primitive: PrimitiveEscalateVerb,
						Detail:    fmt.Sprintf("holds escalate + update/patch on ClusterRole %q: can rewrite its rules", cr.Name),
						Unbounded: true,
						Scope:     "",
						Target:    &RoleTarget{Kind: "ClusterRole", Name: cr.Name},
					})
				}
				// Report a partial-collection warning for each overlapping name
				// absent from the collected snapshot, even when siblings matched.
				for _, name := range targetNames {
					if found[name] {
						continue
					}
					edges = append(edges, EscalationEdge{
						Primitive: PrimitiveEscalateVerb,
						Detail:    fmt.Sprintf("holds escalate + update/patch on ClusterRole %q, not found in the collected snapshot -- may be a partial collection, not a confirmed absence", name),
						Unbounded: true,
						Scope:     "",
						Target:    &RoleTarget{Kind: "ClusterRole", Name: name},
					})
				}
				continue
			}

			var roles []*rbacv1.Role
			if scope == "" {
				roles = idx.matchingRolesAnyNamespace(targetNames, true)
			} else {
				roles = idx.matchingRoles(scope, targetNames, true)
			}
			found := make(map[string]bool, len(roles))
			for _, r := range roles {
				found[r.Name] = true
				edges = append(edges, EscalationEdge{
					Primitive: PrimitiveEscalateVerb,
					Detail:    fmt.Sprintf("holds escalate + update/patch on Role %q in namespace %q: can rewrite its rules", r.Name, r.Namespace),
					Unbounded: true,
					Scope:     r.Namespace,
					Target:    &RoleTarget{Kind: "Role", Namespace: r.Namespace, Name: r.Name},
				})
			}
			// Preserve the partial-collection warning for every named target
			// absent from the collected snapshot in this scope, even when sibling
			// targetNames matched. A cluster-wide grant on Roles still targets
			// namespaced objects: without a matching Role, its namespace is
			// unknown, not cluster-wide.
			for _, name := range targetNames {
				if found[name] {
					continue
				}
				edges = append(edges, EscalationEdge{
					Primitive:    PrimitiveEscalateVerb,
					Detail:       fmt.Sprintf("holds escalate + update/patch on Role %q in namespace scope %q, not found in the collected snapshot -- may be a partial collection, not a confirmed absence", name, scope),
					Unbounded:    true,
					Scope:        scope,
					ScopeUnknown: scope == "",
					Target:       &RoleTarget{Kind: "Role", Namespace: scope, Name: name},
				})
			}
		}
	}
	return edges
}

// bindVerbEdges implements the bind-verb primitive: the "bind" verb on a
// Role/ClusterRole is RBAC's other documented self-escalation-prevention
// bypass -- combined with the ability to create a RoleBinding or
// ClusterRoleBinding, or to update an existing binding of that role, a subject
// can attach any Role/ClusterRole they can
// bind to a subject of their choosing (in practice, themselves), adopting
// its rules without ever having held them directly. A cluster-wide grant of
// either half (bind, or create rolebindings/clusterrolebindings) is treated
// as covering every namespace this Index knows about, not skipped -- it is
// the more powerful case, not an edge case to exclude. A namespace-scoped
// bind grant, on the other hand, reaches no further than RoleBindings in
// that namespace.
func (idx *Index) bindVerbEdges(subject Subject, rules []ScopedRule, additionalNamespaces []string) []EscalationEdge {
	return idx.bindVerbEdgesInScope(subject, rules, additionalNamespaces, bindingNamespaceRestriction{})
}

func (idx *Index) bindVerbEdgesInScope(subject Subject, rules []ScopedRule, additionalNamespaces []string, scope bindingNamespaceRestriction) []EscalationEdge {
	var edges []EscalationEdge
	hasBindRule := false
	for _, rule := range rules {
		if ruleGrants(rule.Rule, "rbac.authorization.k8s.io", "clusterroles", "bind") ||
			ruleGrants(rule.Rule, "rbac.authorization.k8s.io", "roles", "bind") {
			hasBindRule = true
			break
		}
	}
	if !hasBindRule {
		return nil
	}
	namespaces := idx.bindingNamespacesInScope(subject, rules, additionalNamespaces, scope)

	for _, sr := range rules {
		if !ruleGrants(sr.Rule, "rbac.authorization.k8s.io", "clusterroles", "bind") {
			continue
		}
		if sr.Namespace != "" && !scope.allows(sr.Namespace) {
			continue
		}
		names, restricted := namedResources(sr.Rule)
		targets := idx.matchingClusterRoles(names, restricted)

		// The API server checks bind in the namespace of the binding being
		// created: none for a ClusterRoleBinding, the RoleBinding's own
		// otherwise (BindingAuthorized in Kubernetes' pkg/registry/rbac).
		// A bind grant confined to one namespace therefore authorizes
		// neither a ClusterRoleBinding nor a RoleBinding anywhere else.
		if sr.Namespace == "" {
			for _, cr := range targets {
				via, claim := idx.clusterRoleBindingPath(rules, cr.Name)
				if via == "" {
					continue
				}
				edges = append(edges, EscalationEdge{
					Primitive:    PrimitiveBindVerb,
					Detail:       fmt.Sprintf("can bind ClusterRole %q cluster-wide via %s", cr.Name, via),
					GrantedRules: scopeRules(cr.Rules, ""),
					Target:       &RoleTarget{Kind: "ClusterRole", Name: cr.Name},
					claim:        claim,
				})
			}
		}
		for _, ns := range namespaces {
			if sr.Namespace != "" && sr.Namespace != ns {
				continue
			}
			for _, cr := range targets {
				via, claim := idx.roleBindingPath(rules, ns, RoleTarget{Kind: "ClusterRole", Name: cr.Name})
				if via == "" {
					continue
				}
				edges = append(edges, EscalationEdge{
					Primitive:    PrimitiveBindVerb,
					Detail:       fmt.Sprintf("can bind ClusterRole %q within namespace %q via %s", cr.Name, ns, via),
					GrantedRules: scopeRules(cr.Rules, ns),
					Scope:        ns,
					Target:       &RoleTarget{Kind: "ClusterRole", Name: cr.Name},
					claim:        claim,
				})
			}
		}
	}

	for _, sr := range rules {
		if !ruleGrants(sr.Rule, "rbac.authorization.k8s.io", "roles", "bind") {
			continue
		}
		if scope.enabled && scope.namespace == "" {
			continue
		}
		if scope.enabled && sr.Namespace != "" && sr.Namespace != scope.namespace {
			continue
		}
		names, restricted := namedResources(sr.Rule)
		var candidates []*rbacv1.Role
		if scope.enabled {
			candidates = idx.matchingRoles(scope.namespace, names, restricted)
		} else if sr.Namespace == "" {
			candidates = idx.matchingRolesAnyNamespace(names, restricted)
		} else {
			candidates = idx.matchingRoles(sr.Namespace, names, restricted)
		}
		for _, r := range candidates {
			if !scope.allows(r.Namespace) {
				continue
			}
			via, claim := idx.roleBindingPath(rules, r.Namespace, RoleTarget{Kind: "Role", Namespace: r.Namespace, Name: r.Name})
			if via == "" {
				continue
			}
			edges = append(edges, EscalationEdge{
				Primitive:    PrimitiveBindVerb,
				Detail:       fmt.Sprintf("can bind Role %q within namespace %q via %s", r.Name, r.Namespace, via),
				GrantedRules: scopeRules(r.Rules, r.Namespace),
				Scope:        r.Namespace,
				Target:       &RoleTarget{Kind: "Role", Namespace: r.Namespace, Name: r.Name},
				claim:        claim,
			})
		}
	}
	return edges
}

// serviceAccountWorkload is a built-in resource whose spec carries a pod
// template (or is a Pod), so whoever writes it chooses the
// spec.serviceAccountName the resulting pods run under.
type serviceAccountWorkload struct {
	apiGroup string
	resource string
	// templateMutable reports whether the pod template of an existing object
	// can be changed, so update/patch on it can repoint it at another
	// ServiceAccount. A Pod's serviceAccountName and a Job's template are
	// immutable once the object exists, so for those only create counts.
	templateMutable bool
}

// serviceAccountWorkloads lists every built-in workload the
// assign-serviceaccount primitive recognizes. Custom resources that
// reconcile into pods are deliberately absent: nothing in RBAC objects says
// which of them do.
var serviceAccountWorkloads = []serviceAccountWorkload{
	{apiGroup: "", resource: "pods"},
	{apiGroup: "", resource: "replicationcontrollers", templateMutable: true},
	{apiGroup: "apps", resource: "deployments", templateMutable: true},
	{apiGroup: "apps", resource: "statefulsets", templateMutable: true},
	{apiGroup: "apps", resource: "daemonsets", templateMutable: true},
	{apiGroup: "apps", resource: "replicasets", templateMutable: true},
	{apiGroup: "batch", resource: "jobs"},
	{apiGroup: "batch", resource: "cronjobs", templateMutable: true},
}

// label names the workload the way kubectl does: group-qualified unless it
// is in the core group.
func (w serviceAccountWorkload) label() string {
	if w.apiGroup == "" {
		return w.resource
	}
	return w.apiGroup + "/" + w.resource
}

// workloadCapability is one way a rule lets its holder select the
// ServiceAccount a workload runs as, described as "<verb> <resource>".
type workloadCapability struct {
	description string
	// namedOnly is true when the rule grants it only for objects listed in
	// resourceNames, so it reaches those objects and not every one.
	namedOnly bool
}

// serviceAccountCapabilities returns what rule lets its holder do to
// workloads that selects the ServiceAccount they run as. It is empty when
// the rule grants none of them.
//
// create is a top-level create, so resourceNames cannot authorize a plain
// one (see ruleGrantsUnnamedCreate); server-side apply can, but only together
// with a patch rule, which applyCreateCapabilities pairs up. update and patch
// act on an existing, named object, so a rule restricted to real names still
// lets its holder repoint those objects -- and only those, which namedOnly
// records.
func serviceAccountCapabilities(rule rbacv1.PolicyRule) []workloadCapability {
	var caps []workloadCapability
	for _, w := range serviceAccountWorkloads {
		if ruleGrantsUnnamedCreate(rule, w.apiGroup, w.resource) {
			caps = append(caps, workloadCapability{description: "create " + w.label()})
		}
		if !w.templateMutable {
			continue
		}
		for _, verb := range []string{"update", "patch"} {
			if ruleGrantsExistingObject(rule, w.apiGroup, w.resource, verb) {
				caps = append(caps, workloadCapability{
					description: verb + " " + w.label(),
					namedOnly:   len(rule.ResourceNames) > 0,
				})
			}
		}
	}
	return caps
}

// canAssignServiceAccount is the shared cheap gate for both bounded planning
// and edge expansion. The create/patch check deliberately includes potential
// server-side-apply pairs whose individual rules do not produce a capability
// until they are considered together in applyCreateCapabilities.
func canAssignServiceAccount(rules []ScopedRule) bool {
	for _, scoped := range rules {
		if len(serviceAccountCapabilities(scoped.Rule)) > 0 {
			return true
		}
		for _, workload := range serviceAccountWorkloads {
			if ruleGrants(scoped.Rule, workload.apiGroup, workload.resource, "create") ||
				ruleGrants(scoped.Rule, workload.apiGroup, workload.resource, "patch") {
				return true
			}
		}
	}
	return false
}

// assignServiceAccountEdges implements the assign-serviceaccount primitive:
// a subject who can write a workload -- a Pod, or a controller such as a
// Deployment or CronJob whose pod template the controller turns into pods --
// chooses spec.serviceAccountName freely (see the package doc comment's
// trust-model note on admission-time restrictions this package does not
// model), so the subject can run a container as any ServiceAccount in that
// namespace and read its mounted token from within. The subject never needs
// permission to create the resulting Pods itself: the controller does that.
//
// One edge is emitted per target ServiceAccount, however many rules and
// workload resources grant the capability; its Detail lists them all. A
// capability is qualified "(named objects only)" only when every rule that
// grants it is restricted by resourceNames.
func (idx *Index) assignServiceAccountEdges(rules []ScopedRule) []EscalationEdge {
	if !canAssignServiceAccount(rules) {
		return nil
	}
	// namespace -> capability -> whether every granting rule names objects.
	namedOnlyByNS := map[string]map[string]bool{}
	namespacesByScope := make(map[string][]string)
	for _, sr := range rules {
		caps := serviceAccountCapabilities(sr.Rule)
		if len(caps) == 0 {
			continue
		}
		namespaces, cached := namespacesByScope[sr.Namespace]
		if !cached {
			namespaces = idx.targetNamespaces(sr.Namespace)
			namespacesByScope[sr.Namespace] = namespaces
		}
		for _, ns := range namespaces {
			if namedOnlyByNS[ns] == nil {
				namedOnlyByNS[ns] = map[string]bool{}
			}
			for _, c := range caps {
				prev, seen := namedOnlyByNS[ns][c.description]
				namedOnlyByNS[ns][c.description] = c.namedOnly && (!seen || prev)
			}
		}
	}

	for _, ns := range ruleNamespaces(idx, rules) {
		for _, c := range applyCreateCapabilities(rules, ns) {
			if namedOnlyByNS[ns] == nil {
				namedOnlyByNS[ns] = map[string]bool{}
			}
			namedOnlyByNS[ns][c.description] = c.namedOnly
		}
	}

	var edges []EscalationEdge
	for _, ns := range slices.Sorted(maps.Keys(namedOnlyByNS)) {
		var via []string
		for _, desc := range slices.Sorted(maps.Keys(namedOnlyByNS[ns])) {
			if namedOnlyByNS[ns][desc] {
				desc += " (named objects only)"
			}
			via = append(via, desc)
		}
		for _, saName := range idx.serviceAccountsByNS[ns] {
			edges = append(edges, EscalationEdge{
				Primitive: PrimitiveAssignServiceAccount,
				Detail:    fmt.Sprintf("can assign spec.serviceAccountName=%q to workloads in namespace %q (%s), inheriting its mounted token", saName, ns, strings.Join(via, ", ")),
				ToSubject: &Subject{Kind: KindServiceAccount, Namespace: ns, Name: saName},
			})
		}
	}
	return edges
}

// applyCreateCapabilities returns the workloads that the rules in effect in
// namespace ns let their holder create only through server-side apply. An
// apply to an object that does not exist yet is a patch request that creates
// it, and the API server authorizes that create with the object's own name,
// so create and patch narrowed by resourceNames to one common name still
// create that object, with any spec.serviceAccountName. Only the workloads
// whose template is immutable need this: a named update or patch already
// repoints the others (see serviceAccountCapabilities). A plain create
// already counts on its own, so it is not reported twice.
func applyCreateCapabilities(rules []ScopedRule, ns string) []workloadCapability {
	var caps []workloadCapability
	for _, w := range serviceAccountWorkloads {
		if w.templateMutable || grantsInNamespace(rules, ns, func(rule rbacv1.PolicyRule) bool {
			return ruleGrantsUnnamedCreate(rule, w.apiGroup, w.resource)
		}) {
			continue
		}
		if applyCreatesWorkload(rules, ns, w) {
			caps = append(caps, workloadCapability{
				description: "create " + w.label() + " through server-side apply",
				namedOnly:   true,
			})
		}
	}
	return caps
}

// applyCreatesWorkload reports whether a create rule and a patch rule in effect
// in ns reach one common name that an object of w can carry. A patch rule that
// is not narrowed reaches whatever name the create rule lists. "" and "*" are
// not names an object can have (see isWorkloadName), so they never count.
func applyCreatesWorkload(rules []ScopedRule, ns string, w serviceAccountWorkload) bool {
	patchNames := make(map[string]struct{})
	unrestrictedPatch := false
	for _, patch := range rules {
		if !inEffectIn(patch, ns) || !ruleGrants(patch.Rule, w.apiGroup, w.resource, "patch") {
			continue
		}
		if len(patch.Rule.ResourceNames) == 0 {
			unrestrictedPatch = true
			break
		}
		for _, name := range patch.Rule.ResourceNames {
			if isWorkloadName(w.resource, name) {
				patchNames[name] = struct{}{}
			}
		}
	}
	if !unrestrictedPatch && len(patchNames) == 0 {
		return false
	}
	for _, create := range rules {
		if !inEffectIn(create, ns) || !ruleGrants(create.Rule, w.apiGroup, w.resource, "create") {
			continue
		}
		for _, name := range create.Rule.ResourceNames {
			if !isWorkloadName(w.resource, name) {
				continue
			}
			if unrestrictedPatch {
				return true
			}
			if _, matched := patchNames[name]; matched {
				return true
			}
		}
	}
	return false
}

// grantsInNamespace reports whether some rule in effect in ns satisfies grants.
func grantsInNamespace(rules []ScopedRule, ns string, grants func(rbacv1.PolicyRule) bool) bool {
	for _, sr := range rules {
		if inEffectIn(sr, ns) && grants(sr.Rule) {
			return true
		}
	}
	return false
}

// inEffectIn reports whether sr applies in namespace ns: a cluster-wide rule
// applies in every namespace, a namespaced one only in its own.
func inEffectIn(sr ScopedRule, ns string) bool {
	return sr.Namespace == "" || sr.Namespace == ns
}

// ruleNamespaces lists, sorted, every namespace some rule in rules targets.
func ruleNamespaces(idx *Index, rules []ScopedRule) []string {
	set := map[string]bool{}
	clusterWide := false
	for _, sr := range rules {
		if sr.Namespace == "" {
			clusterWide = true
			continue
		}
		set[sr.Namespace] = true
	}
	if clusterWide {
		for ns := range idx.serviceAccountsByNS {
			set[ns] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// mintServiceAccountTokenEdges implements the mint-serviceaccount-token
// primitive: create on the serviceaccounts/token subresource (the
// TokenRequest API) mints a live token for the named ServiceAccount
// directly, no pod required. Unlike a top-level create, this is a create on
// an already-named parent object (POST .../serviceaccounts/{name}/token),
// so resourceNames legitimately restricts it -- this is intentionally not
// routed through ruleGrantsUnnamedCreate.
func (idx *Index) mintServiceAccountTokenEdges(rules []ScopedRule) []EscalationEdge {
	var edges []EscalationEdge
	for _, sr := range rules {
		if !ruleGrantsSubresource(sr.Rule, "", "serviceaccounts", "token", "create") {
			continue
		}
		names, restricted := namedResources(sr.Rule)
		wanted := serviceAccountNameSet(names, restricted)
		for _, ns := range idx.targetNamespaces(sr.Namespace) {
			for _, saName := range idx.matchingServiceAccountNames(ns, wanted, restricted) {
				edges = append(edges, EscalationEdge{
					Primitive: PrimitiveMintServiceAccountToken,
					Detail:    fmt.Sprintf("can mint a live token for ServiceAccount %s/%s via the TokenRequest API", ns, saName),
					ToSubject: &Subject{Kind: KindServiceAccount, Namespace: ns, Name: saName},
				})
			}
		}
	}
	return edges
}

func serviceAccountNameSet(names []string, restricted bool) map[string]struct{} {
	if !restricted {
		return nil
	}
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name != "" {
			wanted[name] = struct{}{}
		}
	}
	return wanted
}

func (idx *Index) matchingServiceAccountNames(namespace string, wanted map[string]struct{}, restricted bool) []string {
	available := idx.serviceAccountsByNS[namespace]
	if !restricted {
		return available
	}
	out := make([]string, 0, min(len(available), len(wanted)))
	for _, name := range available {
		if _, found := wanted[name]; found {
			out = append(out, name)
		}
	}
	return out
}

// targetNamespaces expands a ScopedRule's own scope into the namespaces an
// edge should enumerate targets against: just that one namespace for a
// namespace-scoped rule, or every namespace this Index has ServiceAccount
// data for when the rule is cluster-wide. Sorted, like every other
// map-derived list in this package -- see matchingClusterRoles.
func (idx *Index) targetNamespaces(scopeNamespace string) []string {
	if scopeNamespace != "" {
		return []string{scopeNamespace}
	}
	return slices.Sorted(maps.Keys(idx.serviceAccountsByNS))
}

// knownNamespaces returns every namespace this Index has any evidence of,
// drawn from collected ServiceAccounts, Roles, and RoleBindings -- used to
// expand a cluster-wide grant (e.g. create rolebindings with no namespace
// restriction) into the concrete namespaces this package can reason about.
// Sorted, like every other map-derived list in this package -- see
// matchingClusterRoles.
func (idx *Index) knownNamespaces() []string {
	return idx.knownNamespaceNames
}

// bindingNamespacesInScope returns every allowed namespace a subject or
// rule-set can place a RoleBinding into, in sorted order.
func (idx *Index) bindingNamespacesInScope(subject Subject, rules []ScopedRule, additionalNamespaces []string, scope bindingNamespaceRestriction) []string {
	namespaces, _ := idx.bindingNamespacesInScopeBounded(subject, rules, additionalNamespaces, scope, -1)
	return namespaces
}

func (idx *Index) bindingNamespacesInScopeBounded(subject Subject, rules []ScopedRule, additionalNamespaces []string, scope bindingNamespaceRestriction, maxNamespaces int) ([]string, bool) {
	if scope.enabled {
		if scope.namespace == "" {
			return nil, false
		}
		known := false
		if _, found := slices.BinarySearch(idx.knownNamespaceNames, scope.namespace); found {
			known = true
		}
		if subject.Namespace == scope.namespace {
			known = true
		}
		for _, sr := range rules {
			if sr.Namespace == scope.namespace {
				known = true
				break
			}
		}
		if !known {
			for _, namespace := range additionalNamespaces {
				if namespace == scope.namespace {
					known = true
					break
				}
			}
		}
		if !known {
			return nil, false
		}
		if maxNamespaces >= 0 && maxNamespaces < 1 {
			return nil, true
		}
		return []string{scope.namespace}, false
	}
	if maxNamespaces >= 0 && len(idx.knownNamespaceNames) > maxNamespaces {
		return nil, true
	}
	seen := make(map[string]struct{})
	truncated := false
	add := func(ns string) {
		if ns != "" {
			seen[ns] = struct{}{}
			if maxNamespaces >= 0 && len(seen) > maxNamespaces {
				truncated = true
			}
		}
	}
	for _, namespace := range idx.knownNamespaces() {
		add(namespace)
	}
	add(subject.Namespace)
	if truncated {
		return nil, true
	}
	for _, sr := range rules {
		add(sr.Namespace)
		if truncated {
			return nil, true
		}
	}
	for _, namespace := range additionalNamespaces {
		add(namespace)
		if truncated {
			return nil, true
		}
	}
	if truncated {
		return nil, true
	}
	namespaces := make([]string, 0, len(seen))
	for namespace := range seen {
		namespaces = append(namespaces, namespace)
	}
	sort.Strings(namespaces)
	return namespaces, false
}

// matchingClusterRoles returns the collected ClusterRoles a grant covers, in
// name order. idx.clusterRoles is a map, and every list this package derives
// from a map feeds an EscalationEdge and so reaches the reported result, both
// as the order edges are emitted in and as the order the BFS discovers
// subjects in. Reading map order directly would make the same cluster
// snapshot report differently-ordered escalation paths on every run.
func (idx *Index) matchingClusterRoles(names []string, restricted bool) []*rbacv1.ClusterRole {
	if restricted {
		wanted := make(map[string]struct{}, len(names))
		for _, name := range names {
			if name != "" {
				wanted[name] = struct{}{}
			}
		}
		out := make([]*rbacv1.ClusterRole, 0, len(wanted))
		for _, name := range slices.Sorted(maps.Keys(wanted)) {
			if role, ok := idx.clusterRoles[name]; ok {
				out = append(out, role)
			}
		}
		return out
	}
	var out []*rbacv1.ClusterRole
	for _, name := range slices.Sorted(maps.Keys(idx.clusterRoles)) {
		cr := idx.clusterRoles[name]
		if restricted && !resourceNameMatches(names, cr.Name) {
			continue
		}
		out = append(out, cr)
	}
	return out
}

func (idx *Index) matchingRoles(namespace string, names []string, restricted bool) []*rbacv1.Role {
	if restricted {
		wanted := make(map[string]struct{}, len(names))
		for _, name := range names {
			if name != "" {
				wanted[name] = struct{}{}
			}
		}
		out := make([]*rbacv1.Role, 0, len(wanted))
		for _, name := range slices.Sorted(maps.Keys(wanted)) {
			if role, ok := idx.roles[roleKey(namespace, name)]; ok {
				out = append(out, role)
			}
		}
		return out
	}
	var out []*rbacv1.Role
	for _, key := range slices.Sorted(maps.Keys(idx.roles)) {
		r := idx.roles[key]
		if r.Namespace != namespace {
			continue
		}
		if restricted && !resourceNameMatches(names, r.Name) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// matchingRolesAnyNamespace is matchingRoles without a namespace filter --
// for a cluster-wide grant (e.g. bind on roles via a ClusterRoleBinding),
// which applies to Role objects in every namespace, not just one.
func (idx *Index) matchingRolesAnyNamespace(names []string, restricted bool) []*rbacv1.Role {
	if restricted {
		wanted := make(map[string]struct{}, len(names))
		for _, name := range names {
			if name != "" {
				wanted[name] = struct{}{}
			}
		}
		var out []*rbacv1.Role
		for _, name := range slices.Sorted(maps.Keys(wanted)) {
			out = append(out, idx.rolesByName[name]...)
		}
		return out
	}
	var out []*rbacv1.Role
	for _, key := range slices.Sorted(maps.Keys(idx.roles)) {
		r := idx.roles[key]
		if restricted && !resourceNameMatches(names, r.Name) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// bindingCreation reports whether the rules in effect in ns let the subject
// create a binding of resource there. ns is "" for a ClusterRoleBinding.
//
// A plain create is authorized with an empty name, so it needs a create rule
// that is unrestricted or lists "". Server-side apply is the other way in: an
// apply to a binding that does not exist yet is a patch the API server turns
// into a create, authorized as create with the binding's name (and as patch
// with the same name), so a create narrowed to a real name works too once a
// patch rule reaches that name. The bind check the API server makes on the
// result is the same either way, and the callers make it separately.
//
// When the subject has no plain create, it also returns the names it can create
// a binding under, sorted. Otherwise names is nil.
//
// A name that is already taken does not count, whichever role the binding
// refers to. Applying over it updates that binding, and its roleRef is
// immutable, so no new binding comes out of it. When it already refers to the
// role the subject is after, adding a subject to it is an edit, which the
// callers find with canEditBinding.
func (idx *Index) bindingCreation(rules []ScopedRule, resource, ns string) (bool, []string) {
	// An unrestricted create settles it wherever it is in the list, so look for
	// one before walking any names. namedCreateScanCost relies on this.
	for _, sr := range rules {
		if len(sr.Rule.ResourceNames) == 0 && bindingRuleApplies(sr, ns) && ruleGrants(sr.Rule, rbacv1.GroupName, resource, "create") {
			return true, nil
		}
	}
	var free map[string]struct{}
	for _, sr := range rules {
		if !bindingRuleApplies(sr, ns) || !ruleGrants(sr.Rule, rbacv1.GroupName, resource, "create") {
			continue
		}
		if ruleGrantsUnnamedCreate(sr.Rule, rbacv1.GroupName, resource) {
			return true, nil
		}
		for _, name := range sr.Rule.ResourceNames {
			if !isBindingName(name) || idx.bindingExists(resource, ns, name) {
				continue
			}
			if free == nil {
				free = make(map[string]struct{})
			}
			free[name] = struct{}{}
		}
	}
	if len(free) == 0 {
		return false, nil
	}
	usable := map[string]struct{}{}
	for _, sr := range rules {
		if !bindingRuleApplies(sr, ns) || !ruleGrants(sr.Rule, rbacv1.GroupName, resource, "patch") {
			continue
		}
		if len(sr.Rule.ResourceNames) == 0 {
			return true, slices.Sorted(maps.Keys(free))
		}
		for _, name := range sr.Rule.ResourceNames {
			if _, ok := free[name]; ok {
				usable[name] = struct{}{}
			}
		}
	}
	return len(usable) > 0, slices.Sorted(maps.Keys(usable))
}

// namedCreateScanCost is the work bindingCreation does on resourceNames for one
// resource, by namespace.
type namedCreateScanCost struct {
	unrestricted, named map[string]bool
	names               map[string]int
}

func newNamedCreateScanCost(rules []ScopedRule, resource string) namedCreateScanCost {
	cost := namedCreateScanCost{unrestricted: map[string]bool{}, named: map[string]bool{}, names: map[string]int{}}
	for _, sr := range rules {
		create := ruleGrants(sr.Rule, rbacv1.GroupName, resource, "create")
		if !create && !ruleGrants(sr.Rule, rbacv1.GroupName, resource, "patch") {
			continue
		}
		cost.names[sr.Namespace] += len(sr.Rule.ResourceNames)
		if create {
			if len(sr.Rule.ResourceNames) == 0 {
				cost.unrestricted[sr.Namespace] = true
			} else {
				cost.named[sr.Namespace] = true
			}
		}
	}
	return cost
}

// in is zero when an unrestricted create settles the question, or there is no
// create rule at all. A create that lists "" is only found by walking names, so
// it is charged.
func (c namedCreateScanCost) in(ns string) int {
	if c.unrestricted[""] || c.unrestricted[ns] || (!c.named[""] && !c.named[ns]) {
		return 0
	}
	if ns == "" {
		return c.names[""]
	}
	return c.names[""] + c.names[ns]
}

// bindingExists reports whether a binding of resource called name was
// collected. ns is the RoleBinding's namespace, and "" for a ClusterRoleBinding.
func (idx *Index) bindingExists(resource, ns, name string) bool {
	names := idx.roleBindingNames
	if resource == "clusterrolebindings" {
		names = idx.clusterRoleBindingNames
	}
	_, exists := names[roleKey(ns, name)]
	return exists
}

// bindingRuleApplies reports whether sr is in effect for a binding in ns. A
// cluster-wide rule is in effect everywhere; a namespaced one only in its own
// namespace, and never for a ClusterRoleBinding (ns "").
func bindingRuleApplies(sr ScopedRule, ns string) bool {
	return sr.Namespace == "" || sr.Namespace == ns
}

// isBindingName reports whether a binding could be called name. The API server
// validates RBAC object names only as path segments, so "*" is a valid name and
// matched literally, while "" and names such as "." or "a/b" are not.
func isBindingName(name string) bool {
	return name != "" && len(content.IsPathSegmentName(name)) == 0
}

// clusterRoleBindingPath describes how rules let the subject attach a
// ClusterRole it may bind to itself cluster-wide, or returns "" if they do not.
// The API server makes the same bind check on an update as on a create (see
// Kubernetes' pkg/registry/rbac/clusterrolebinding/policybased), and although a
// binding's roleRef is immutable its subjects are not, so update or patch of an
// existing binding of this role serves as well as creating one.
func (idx *Index) clusterRoleBindingPath(rules []ScopedRule, clusterRole string) (string, *bindingClaim) {
	create, names := idx.bindingCreation(rules, "clusterrolebindings", "")
	if create && names == nil {
		return "a new ClusterRoleBinding", nil
	}
	var editable []string
	for _, binding := range idx.clusterRoleBindingsByRole[clusterRole] {
		if canEditBinding(rules, "clusterrolebindings", "", binding.Name) {
			editable = append(editable, binding.Name)
		}
	}
	// An edit uses up no name, so it is preferred over a named create.
	if len(editable) == 0 && create {
		return "a new ClusterRoleBinding", &bindingClaim{resource: "clusterrolebindings", names: names}
	}
	return bindingEditPath("ClusterRoleBinding", editable), nil
}

// roleBindingPath is clusterRoleBindingPath for a RoleBinding in namespace.
func (idx *Index) roleBindingPath(rules []ScopedRule, namespace string, target RoleTarget) (string, *bindingClaim) {
	create, names := idx.bindingCreation(rules, "rolebindings", namespace)
	if create && names == nil {
		return "a new RoleBinding", nil
	}
	var editable []string
	for _, binding := range idx.roleBindingsByRole[target] {
		if binding.Namespace == namespace && canEditBinding(rules, "rolebindings", namespace, binding.Name) {
			editable = append(editable, binding.Name)
		}
	}
	if len(editable) == 0 && create {
		return "a new RoleBinding", &bindingClaim{resource: "rolebindings", namespace: namespace, names: names}
	}
	return bindingEditPath("RoleBinding", editable), nil
}

// bindingEditPath names the first editable binding, so the explanation does
// not depend on the order the bindings were collected in.
func bindingEditPath(kind string, editable []string) string {
	if len(editable) == 0 {
		return ""
	}
	return "an update to " + kind + " " + slices.Min(editable)
}

func scopeRules(rules []rbacv1.PolicyRule, namespace string) []ScopedRule {
	out := make([]ScopedRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ScopedRule{Rule: r, Namespace: namespace})
	}
	return out
}
