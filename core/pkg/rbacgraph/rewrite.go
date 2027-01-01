package rbacgraph

import (
	"fmt"
	"maps"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
)

// roleRewrite records a reachable identity's ability to rewrite a role. It is
// shared only within one analysis: changing the role can benefit another
// reachable identity, but must not mutate the Index used by later queries.
type roleRewrite struct {
	subject    Subject
	edge       EscalationEdge
	provenance []EscalationEdge
}

// rewriteEdges separates authority to edit a role from authority obtained
// through a binding. Rewriting an unbound role is a risk finding, not a grant.
func (idx *Index) rewriteEdges(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string, held []acquiredBinding) []escalationCandidate {
	return idx.rewriteEdgesInScope(subject, rules, rewrites, additionalNamespaces, bindingNamespaceRestriction{}, held)
}

func (idx *Index) rewriteEdgesInScope(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string, scope bindingNamespaceRestriction, held []acquiredBinding) []escalationCandidate {
	if len(rewrites) == 0 {
		return nil
	}
	var candidates []escalationCandidate
	namespaces := idx.bindingNamespacesInScope(subject, rules, additionalNamespaces, scope)
	createAccess := idx.newRewriteBindingCreateAccess(rules)
	for _, rewrite := range rewrites {
		e := rewrite.edge
		if e.Target != nil && e.Target.Kind == "Role" && e.Target.Namespace != "" && !scope.allows(e.Target.Namespace) {
			continue
		}
		var ownerProv []EscalationEdge
		if rewrite.subject != subject {
			ownerProv = rewrite.provenance
		}
		acquired := false
		add := func(target RoleTarget) {
			for _, bindingScope := range idx.rewriteBindingScopesInNamespaces(subject, rules, target, namespaces, createAccess, scope, held) {
				acquired = true
				candidates = append(candidates, escalationCandidate{
					edge: EscalationEdge{
						Primitive: PrimitiveEscalateVerb,
						Detail:    fmt.Sprintf("%s can rewrite %s %s/%s; %s can acquire its rules through %s", rewrite.subject, target.Kind, target.Namespace, target.Name, subject, bindingScope.via),
						Unbounded: true,
						Scope:     bindingScope.namespace,
						Target:    &target,
						claim:     bindingScope.claim,
					},
					ownerProvenance: ownerProv,
				})
			}
		}
		if e.Target != nil {
			switch e.Target.Kind {
			case "ClusterRole":
				if e.Target.Name != "" {
					if _, ok := idx.clusterRoles[e.Target.Name]; ok {
						add(RoleTarget{Kind: "ClusterRole", Name: e.Target.Name})
					}
					break
				}
				for _, name := range slices.Sorted(maps.Keys(idx.clusterRoles)) {
					if e.Target.Covers("ClusterRole", "", name) {
						add(RoleTarget{Kind: "ClusterRole", Name: name})
					}
				}
			case "Role":
				if e.Target.Namespace != "" && e.Target.Name != "" {
					if !scope.allows(e.Target.Namespace) {
						break
					}
					if role, ok := idx.roles[roleKey(e.Target.Namespace, e.Target.Name)]; ok {
						add(RoleTarget{Kind: "Role", Namespace: role.Namespace, Name: role.Name})
					}
					break
				}
				roleKeys := make([]string, 0, len(idx.roles))
				for key, role := range idx.roles {
					if scope.allows(role.Namespace) {
						roleKeys = append(roleKeys, key)
					}
				}
				slices.Sort(roleKeys)
				for _, key := range roleKeys {
					role := idx.roles[key]
					if e.Target.Covers("Role", role.Namespace, role.Name) {
						add(RoleTarget{Kind: "Role", Namespace: role.Namespace, Name: role.Name})
					}
				}
			}
		}
		// An unrestricted rewrite still covers targets outside the collected
		// binding paths, even when some concrete roles granted permissions.
		if rewrite.subject == subject && (!acquired || (e.Target != nil && e.Target.Name == "")) {
			e.PermissionsUnconfirmed = true
			e.Detail += "; no usable binding to acquire the rewritten permissions was established"
			candidates = append(candidates, escalationCandidate{edge: e})
		}
	}
	return candidates
}

type bindingScope struct {
	namespace string
	via       string
	claim     *bindingClaim // nil when some way in needs no particular name
}

// rewriteBindingCreateAccess answers bindingCreation for many namespaces
// without rescanning every rule for each one. The rules that bear on creating a
// RoleBinding are grouped by namespace, and each answer is kept.
type rewriteBindingCreateAccess struct {
	idx                 *Index
	clusterRoleBindings bool
	clusterRoleNames    []string // set when only named creates are possible
	roleBindingRules    map[string][]ScopedRule
	roleBindingCreates  map[string]bool // namespaces holding any create rule
	roleBindings        map[string]roleBindingCreation
}

type roleBindingCreation struct {
	ok    bool
	names []string
}

func (idx *Index) newRewriteBindingCreateAccess(rules []ScopedRule) rewriteBindingCreateAccess {
	access := rewriteBindingCreateAccess{
		idx:                idx,
		roleBindingRules:   map[string][]ScopedRule{},
		roleBindingCreates: map[string]bool{},
		roleBindings:       map[string]roleBindingCreation{},
	}
	access.clusterRoleBindings, access.clusterRoleNames = idx.bindingCreation(rules, "clusterrolebindings", "")
	for _, scoped := range rules {
		if ruleGrants(scoped.Rule, rbacv1.GroupName, "rolebindings", "create") || ruleGrants(scoped.Rule, rbacv1.GroupName, "rolebindings", "patch") {
			access.roleBindingRules[scoped.Namespace] = append(access.roleBindingRules[scoped.Namespace], scoped)
			if ruleGrants(scoped.Rule, rbacv1.GroupName, "rolebindings", "create") {
				access.roleBindingCreates[scoped.Namespace] = true
			}
		}
	}
	return access
}

func (a rewriteBindingCreateAccess) canCreateRoleBinding(namespace string) bool {
	return a.roleBindingCreation(namespace).ok
}

func (a rewriteBindingCreateAccess) roleBindingCreation(namespace string) roleBindingCreation {
	creation, known := a.roleBindings[namespace]
	if !known {
		if a.roleBindingCreates[""] || a.roleBindingCreates[namespace] {
			creation.ok, creation.names = a.idx.bindingCreation(slices.Concat(a.roleBindingRules[""], a.roleBindingRules[namespace]), "rolebindings", namespace)
		}
		a.roleBindings[namespace] = creation
	}
	return creation
}

func (idx *Index) rewriteBindingScopesInNamespaces(subject Subject, rules []ScopedRule, target RoleTarget, namespaces []string, createAccess rewriteBindingCreateAccess, scope bindingNamespaceRestriction, held []acquiredBinding) []bindingScope {
	scopes := map[string]string{}
	claims := map[string]*bindingClaim{}
	unclaimed := map[string]bool{}
	note := func(namespace, via string) {
		if previous, ok := scopes[namespace]; !ok || via < previous {
			scopes[namespace] = via
		}
	}
	record := func(namespace, via string) {
		unclaimed[namespace] = true
		note(namespace, via)
	}
	recordNew := func(namespace, via, resource string, names []string) {
		if names == nil {
			record(namespace, via)
			return
		}
		claims[namespace] = &bindingClaim{resource: resource, namespace: namespace, names: names}
		note(namespace, via)
	}
	claimFor := func(namespace string) *bindingClaim {
		if unclaimed[namespace] {
			return nil
		}
		return claims[namespace]
	}
	// A binding an earlier step acquired is as good as one in the Index.
	for _, binding := range held {
		if binding.target == target && scope.allows(binding.namespace) {
			record(binding.namespace, "a binding acquired earlier")
		}
	}
	if target.Kind == "ClusterRole" {
		for _, binding := range idx.clusterRoleBindingsByRole[target.Name] {
			if binding.RoleRef.Kind != "ClusterRole" || binding.RoleRef.Name != target.Name {
				continue
			}
			if bindingNamesSubject(binding.Subjects, "", subject) {
				record("", "existing ClusterRoleBinding "+binding.Name)
			} else if canEditBinding(rules, "clusterrolebindings", "", binding.Name) {
				record("", "an editable ClusterRoleBinding "+binding.Name)
			}
		}
		if createAccess.clusterRoleBindings {
			recordNew("", "a new ClusterRoleBinding after clearing the role", "clusterrolebindings", createAccess.clusterRoleNames)
		}
	}
	for _, binding := range idx.roleBindingsByRole[target] {
		if binding.RoleRef.Kind != target.Kind || binding.RoleRef.Name != target.Name ||
			(target.Kind == "Role" && binding.Namespace != target.Namespace) || !scope.allows(binding.Namespace) {
			continue
		}
		if bindingNamesSubject(binding.Subjects, binding.Namespace, subject) {
			record(binding.Namespace, "existing RoleBinding "+binding.Namespace+"/"+binding.Name)
		} else if canEditBinding(rules, "rolebindings", binding.Namespace, binding.Name) {
			record(binding.Namespace, "an editable RoleBinding "+binding.Namespace+"/"+binding.Name)
		}
	}
	for _, namespace := range namespaces {
		if target.Kind == "Role" && namespace != target.Namespace {
			continue
		}
		if creation := createAccess.roleBindingCreation(namespace); creation.ok {
			recordNew(namespace, "a new RoleBinding in "+namespace+" after clearing the role", "rolebindings", creation.names)
		}
	}
	// Cluster-wide acquisition subsumes the namespaced grants for this target,
	// unless it depends on a name that may turn out to be needed elsewhere.
	if via, ok := scopes[""]; ok && claimFor("") == nil {
		return []bindingScope{{via: via}}
	}
	var out []bindingScope
	for _, namespace := range slices.Sorted(maps.Keys(scopes)) {
		out = append(out, bindingScope{namespace: namespace, via: scopes[namespace], claim: claimFor(namespace)})
	}
	return out
}

func canEditBinding(rules []ScopedRule, resource, namespace, name string) bool {
	for _, sr := range rules {
		if sr.Namespace != "" && sr.Namespace != namespace {
			continue
		}
		if len(sr.Rule.ResourceNames) != 0 && !resourceNameMatches(sr.Rule.ResourceNames, name) {
			continue
		}
		if ruleGrants(sr.Rule, rbacv1.GroupName, resource, "update") || ruleGrants(sr.Rule, rbacv1.GroupName, resource, "patch") {
			return true
		}
	}
	return false
}
