package rbacgraph

import (
	"maps"
	"slices"
	"sort"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authentication/user"
)

// Index indexes a cluster's Role, ClusterRole, RoleBinding,
// ClusterRoleBinding, and ServiceAccount objects for repeated escalation
// queries against the same snapshot.
type Index struct {
	roles               map[string]*rbacv1.Role // key: namespace/name
	clusterRoles        map[string]*rbacv1.ClusterRole
	roleBindings        []*rbacv1.RoleBinding
	clusterRoleBindings []*rbacv1.ClusterRoleBinding
	rolesByName         map[string][]*rbacv1.Role
	rolesByNamespace    map[string][]*rbacv1.Role
	knownNamespaceNames []string
	// Binding subject indexes keep direct-permission queries proportional to
	// the queried identity instead of rescanning every unrelated binding.
	roleBindingsBySubject        map[Subject][]*rbacv1.RoleBinding
	clusterRoleBindingsBySubject map[Subject][]*rbacv1.ClusterRoleBinding
	// Binding lookups for concrete rewrite targets avoid rescanning every
	// binding for every role and every reachable identity.
	roleBindingsByRole        map[RoleTarget][]*rbacv1.RoleBinding
	clusterRoleBindingsByRole map[string][]*rbacv1.ClusterRoleBinding
	// The names already taken by a binding, keyed by roleKey (with no namespace
	// for a ClusterRoleBinding). Unlike the lists above these hold every
	// collected binding, whatever its roleRef and with or without subjects.
	roleBindingNames        map[string]struct{}
	clusterRoleBindingNames map[string]struct{}
	// serviceAccountsByNS lists every ServiceAccount name collected per
	// namespace, needed to enumerate targets for assign-serviceaccount and
	// mint-serviceaccount-token edges when the granting rule has no
	// resourceNames restriction.
	serviceAccountsByNS map[string][]string
	// bindingsPartial is set when the bindings may be incomplete, so that a
	// binding name cannot be assumed free. See MarkBindingInventoryPartial.
	bindingsPartial bool
}

// MarkBindingInventoryPartial records that the RoleBindings and
// ClusterRoleBindings given to NewIndex may be missing some, for instance
// because objects were skipped. A new binding that is only possible under a
// name the subject may create, with apply, is then reported as unconfirmed,
// since a skipped binding may already use that name. Plain creates and edits of
// collected bindings are unaffected. Call it before running any analysis.
func (idx *Index) MarkBindingInventoryPartial() {
	idx.bindingsPartial = true
}

// BindingSubjectEntryCountBounded returns the aggregate number of subject
// entries carried by RoleBindings and ClusterRoleBindings when it fits within
// limit. Duplicate subjects are separate entries because each one is work the
// RBAC index and its queries must retain and inspect. The function performs no
// allocation and compares each binding against the remaining budget, avoiding
// integer overflow in an unbounded aggregate sum.
func BindingSubjectEntryCountBounded(roleBindings []rbacv1.RoleBinding, clusterRoleBindings []rbacv1.ClusterRoleBinding, limit int) (int, bool) {
	if limit < 0 {
		return 0, false
	}
	count := 0
	for i := range roleBindings {
		entries := len(roleBindings[i].Subjects)
		if entries > limit-count {
			return 0, false
		}
		count += entries
	}
	for i := range clusterRoleBindings {
		entries := len(clusterRoleBindings[i].Subjects)
		if entries > limit-count {
			return 0, false
		}
		count += entries
	}
	return count, true
}

// NewIndex builds an Index from a cluster's (or a query's) collected
// objects. A nil/empty slice for any parameter is treated as "none
// collected," not an error.
func NewIndex(roles []rbacv1.Role, clusterRoles []rbacv1.ClusterRole, roleBindings []rbacv1.RoleBinding, clusterRoleBindings []rbacv1.ClusterRoleBinding, serviceAccounts []corev1.ServiceAccount) *Index {
	idx := &Index{
		roles:                        make(map[string]*rbacv1.Role, len(roles)),
		rolesByName:                  make(map[string][]*rbacv1.Role),
		rolesByNamespace:             make(map[string][]*rbacv1.Role),
		roleBindingsByRole:           make(map[RoleTarget][]*rbacv1.RoleBinding),
		clusterRoleBindingsByRole:    make(map[string][]*rbacv1.ClusterRoleBinding),
		roleBindingsBySubject:        make(map[Subject][]*rbacv1.RoleBinding),
		clusterRoleBindingsBySubject: make(map[Subject][]*rbacv1.ClusterRoleBinding),
		clusterRoles:                 make(map[string]*rbacv1.ClusterRole, len(clusterRoles)),
		serviceAccountsByNS:          make(map[string][]string),
		roleBindingNames:             make(map[string]struct{}, len(roleBindings)),
		clusterRoleBindingNames:      make(map[string]struct{}, len(clusterRoleBindings)),
	}
	namespaces := make(map[string]struct{})
	for i := range roles {
		r := &roles[i]
		idx.roles[roleKey(r.Namespace, r.Name)] = r
	}
	// Build secondary indexes from the canonical identity map. If collection
	// supplied conflicting versions of one Role, downstream lookups must not
	// retain a superseded definition that the primary map discarded.
	for _, key := range slices.Sorted(maps.Keys(idx.roles)) {
		r := idx.roles[key]
		idx.rolesByName[r.Name] = append(idx.rolesByName[r.Name], r)
		idx.rolesByNamespace[r.Namespace] = append(idx.rolesByNamespace[r.Namespace], r)
	}
	for i := range clusterRoles {
		cr := &clusterRoles[i]
		idx.clusterRoles[cr.Name] = cr
	}
	for i := range roleBindings {
		binding := &roleBindings[i]
		idx.roleBindingNames[roleKey(binding.Namespace, binding.Name)] = struct{}{}
		if binding.Namespace != "" {
			namespaces[binding.Namespace] = struct{}{}
		}
		target := RoleTarget{Kind: binding.RoleRef.Kind, Name: binding.RoleRef.Name}
		if target.Kind == "Role" {
			target.Namespace = binding.Namespace
		}
		idx.roleBindingsByRole[target] = append(idx.roleBindingsByRole[target], binding)
		// Subjectless bindings grant nothing and must not become impersonation
		// targets. They do remain rewrite targets above: an actor that may bind the
		// referenced role and edit this binding can add itself as its first subject.
		if len(binding.Subjects) == 0 {
			continue
		}
		idx.roleBindings = append(idx.roleBindings, binding)
		for _, subject := range binding.Subjects {
			if key, ok := indexedBindingSubject(subject, binding.Namespace); ok {
				idx.roleBindingsBySubject[key] = append(idx.roleBindingsBySubject[key], binding)
			}
		}
	}
	for i := range clusterRoleBindings {
		binding := &clusterRoleBindings[i]
		idx.clusterRoleBindingNames[roleKey("", binding.Name)] = struct{}{}
		if binding.RoleRef.Kind == "ClusterRole" {
			idx.clusterRoleBindingsByRole[binding.RoleRef.Name] = append(idx.clusterRoleBindingsByRole[binding.RoleRef.Name], binding)
		}
		if len(binding.Subjects) == 0 {
			continue
		}
		idx.clusterRoleBindings = append(idx.clusterRoleBindings, binding)
		for _, subject := range binding.Subjects {
			if key, ok := indexedBindingSubject(subject, ""); ok {
				idx.clusterRoleBindingsBySubject[key] = append(idx.clusterRoleBindingsBySubject[key], binding)
			}
		}
	}
	for _, sa := range serviceAccounts {
		idx.serviceAccountsByNS[sa.Namespace] = append(idx.serviceAccountsByNS[sa.Namespace], sa.Name)
	}
	// Sorted so the Index is canonical whatever order its inputs arrived in:
	// these names are enumerated straight into escalation edges, and an
	// escalation report should not depend on collection order.
	for ns := range idx.serviceAccountsByNS {
		sort.Strings(idx.serviceAccountsByNS[ns])
	}
	for name := range idx.rolesByName {
		sort.Slice(idx.rolesByName[name], func(i, j int) bool {
			return roleKey(idx.rolesByName[name][i].Namespace, idx.rolesByName[name][i].Name) < roleKey(idx.rolesByName[name][j].Namespace, idx.rolesByName[name][j].Name)
		})
	}
	for namespace := range idx.serviceAccountsByNS {
		if namespace != "" {
			namespaces[namespace] = struct{}{}
		}
	}
	for _, role := range idx.roles {
		if role.Namespace != "" {
			namespaces[role.Namespace] = struct{}{}
		}
	}
	idx.knownNamespaceNames = make([]string, 0, len(namespaces))
	for namespace := range namespaces {
		idx.knownNamespaceNames = append(idx.knownNamespaceNames, namespace)
	}
	sort.Strings(idx.knownNamespaceNames)
	return idx
}

func indexedBindingSubject(subject rbacv1.Subject, bindingNamespace string) (Subject, bool) {
	switch subject.Kind {
	case "ServiceAccount":
		namespace := subject.Namespace
		if namespace == "" {
			namespace = bindingNamespace
		}
		if namespace == "" || subject.Name == "" {
			return Subject{}, false
		}
		return Subject{Kind: KindServiceAccount, Namespace: namespace, Name: subject.Name}, true
	case "User":
		return Subject{Kind: KindUser, Name: subject.Name}, subject.Name != ""
	case "Group":
		return Subject{Kind: KindGroup, Name: subject.Name}, subject.Name != ""
	default:
		return Subject{}, false
	}
}

// HasServiceAccount reports whether a ServiceAccount named name was among the
// objects the Index was built from. DirectRules and AnalyzeEscalation work from
// bindings that name a subject, so they answer for a ServiceAccount whether or
// not its object was collected; this is how a caller tells the two apart.
func (idx *Index) HasServiceAccount(namespace, name string) bool {
	_, found := slices.BinarySearch(idx.serviceAccountsByNS[namespace], name)
	return found
}

func roleKey(namespace, name string) string {
	return namespace + "/" + name
}

// DirectRules returns every ScopedRule granted to subject by a
// RoleBinding or ClusterRoleBinding that names it as a subject -- the
// rules subject holds without needing any escalation technique.
func (idx *Index) DirectRules(subject Subject) []ScopedRule {
	rules, _, _ := idx.directRules(subject, -1, false)
	return rules
}

// DirectRulesBounded returns the direct rules granted to subject without
// expanding the same role reference repeatedly. maxRules independently bounds
// the number of returned rules, distinct grants, and binding index entries
// visited. The latter two keep empty, duplicate, and dangling-role fanout from
// consuming unbounded query work while preserving maxRules as the
// returned-rule limit.
//
// A ClusterRole granted through RoleBindings in different namespaces remains
// distinct because the effective namespace is part of the grant identity.
func (idx *Index) DirectRulesBounded(subject Subject, maxRules int) ([]ScopedRule, bool) {
	rules, truncated, _ := idx.DirectRulesBoundedWithWork(subject, maxRules)
	return rules, truncated
}

// DirectRulesBoundedWithWork also reports binding visits plus returned rule
// payloads consumed by a successful lookup. Callers that share a larger work
// budget can therefore debit complete empty and deduplicated searches too.
func (idx *Index) DirectRulesBoundedWithWork(subject Subject, maxRules int) ([]ScopedRule, bool, int) {
	return idx.directRulesInScope(subject, maxRules, true, directRuleScope{})
}

// DirectRulesForScopeBounded is DirectRulesBounded with an effective-scope
// filter applied before a matching RoleBinding's rule payload is expanded.
// ClusterRoleBindings remain eligible for namespaced queries; clusterOnly
// excludes every RoleBinding. Binding index visits still consume the budget,
// including visits skipped by the scope filter.
func (idx *Index) DirectRulesForScopeBounded(subject Subject, namespace string, clusterOnly bool, maxRules int) ([]ScopedRule, bool) {
	rules, truncated, _ := idx.DirectRulesForScopeBoundedWithWork(subject, namespace, clusterOnly, maxRules)
	return rules, truncated
}

// DirectRulesForScopeBoundedWithWork is the scoped counterpart of
// DirectRulesBoundedWithWork.
func (idx *Index) DirectRulesForScopeBoundedWithWork(subject Subject, namespace string, clusterOnly bool, maxRules int) ([]ScopedRule, bool, int) {
	return idx.directRulesInScope(subject, maxRules, true, directRuleScope{namespace: namespace, clusterOnly: clusterOnly})
}

// BoundedDirectRules is one subject's result from DirectRulesBatchBounded.
// Truncated is true when the shared traversal budget could not visit every
// indexed binding and rule payload that may grant the subject permissions.
type BoundedDirectRules struct {
	Rules     []ScopedRule
	Truncated bool
}

type directRulesBatchState struct {
	subject Subject
	keys    []Subject
	scope   directRuleScope

	keyIndex            int
	clusterBindingIndex int
	roleBindingIndex    int

	pendingRules     []rbacv1.PolicyRule
	pendingRuleIndex int
	pendingNamespace string

	seen      map[directGrantKey]struct{}
	result    BoundedDirectRules
	completed bool
}

func (state *directRulesBatchState) pendingRuleCount() int {
	return len(state.pendingRules) - state.pendingRuleIndex
}

func (state *directRulesBatchState) pendingRuleCost() int {
	rule := state.pendingRules[state.pendingRuleIndex]
	return 1 + len(rule.Verbs) + len(rule.APIGroups) + len(rule.Resources) + len(rule.ResourceNames)
}

func (state *directRulesBatchState) hasRemainingBinding(idx *Index) bool {
	for keyIndex := state.keyIndex; keyIndex < len(state.keys); keyIndex++ {
		key := state.keys[keyIndex]
		clusterStart := 0
		roleStart := 0
		if keyIndex == state.keyIndex {
			clusterStart = state.clusterBindingIndex
			roleStart = state.roleBindingIndex
		}
		if clusterStart < len(idx.clusterRoleBindingsBySubject[key]) || roleStart < len(idx.roleBindingsBySubject[key]) {
			return true
		}
	}
	return false
}

func (state *directRulesBatchState) visitOneBinding(idx *Index, remaining *int) {
	for state.keyIndex < len(state.keys) {
		key := state.keys[state.keyIndex]
		clusterBindings := idx.clusterRoleBindingsBySubject[key]
		if state.clusterBindingIndex < len(clusterBindings) {
			binding := clusterBindings[state.clusterBindingIndex]
			state.clusterBindingIndex++
			(*remaining)--
			if role, ok := idx.clusterRoles[binding.RoleRef.Name]; ok {
				state.startGrant(directGrantKey{kind: "ClusterRole", name: role.Name}, role.Rules)
			}
			return
		}

		roleBindings := idx.roleBindingsBySubject[key]
		if state.roleBindingIndex < len(roleBindings) {
			binding := roleBindings[state.roleBindingIndex]
			state.roleBindingIndex++
			(*remaining)--
			if !state.scope.allowsRoleBinding(binding.Namespace) {
				return
			}
			switch binding.RoleRef.Kind {
			case "Role":
				if role, ok := idx.roles[roleKey(binding.Namespace, binding.RoleRef.Name)]; ok {
					state.startGrant(directGrantKey{kind: "Role", name: role.Name, namespace: binding.Namespace}, role.Rules)
				}
			case "ClusterRole":
				if role, ok := idx.clusterRoles[binding.RoleRef.Name]; ok {
					state.startGrant(directGrantKey{kind: "ClusterRole", name: role.Name, namespace: binding.Namespace}, role.Rules)
				}
			}
			return
		}

		state.keyIndex++
		state.clusterBindingIndex = 0
		state.roleBindingIndex = 0
	}
	state.completed = true
}

func (state *directRulesBatchState) startGrant(key directGrantKey, rules []rbacv1.PolicyRule) {
	if _, duplicate := state.seen[key]; duplicate {
		return
	}
	state.seen[key] = struct{}{}
	state.pendingRules = rules
	state.pendingRuleIndex = 0
	state.pendingNamespace = key.namespace
}

func (state *directRulesBatchState) visitOneRule(remaining *int) {
	rule := state.pendingRules[state.pendingRuleIndex]
	state.pendingRuleIndex++
	cost := 1 + len(rule.Verbs) + len(rule.APIGroups) + len(rule.Resources) + len(rule.ResourceNames)
	if cost > *remaining {
		// Inspecting the rule's fixed-size slice headers is itself bounded. Keep
		// one unit charged while avoiding the payload walk, allocation, and any
		// later evaluation of an unbudgeted rule.
		(*remaining)--
		state.result.Truncated = true
	} else {
		*remaining -= cost
		state.result.Rules = append(state.result.Rules, ScopedRule{Rule: rule, Namespace: state.pendingNamespace})
	}
	if state.pendingRuleIndex == len(state.pendingRules) {
		state.pendingRules = nil
		state.pendingRuleIndex = 0
		state.pendingNamespace = ""
	}
}

// DirectRulesBatchBounded resolves direct grants for a set of subjects under
// one shared traversal budget. Each round visits at most one indexed binding
// and one rule payload per active subject. Small grants are evaluated before
// wider grants discovered in the same round, so one wide identity cannot make
// the result depend on subject ordering while later identities still fit.
// Binding index entries and rule fields both consume the same budget.
func (idx *Index) DirectRulesBatchBounded(subjects []Subject, maxWork int) map[Subject]BoundedDirectRules {
	return idx.directRulesBatchInScopesBounded(subjects, nil, maxWork)
}

// DirectRulesBatchForNamespacesBounded applies one concrete namespace per
// subject before expanding RoleBinding rule payloads. ClusterRoleBindings stay
// eligible, and the shared visit/work budget has the same meaning as in
// DirectRulesBatchBounded.
func (idx *Index) DirectRulesBatchForNamespacesBounded(subjects []Subject, namespaces map[Subject]string, maxWork int) map[Subject]BoundedDirectRules {
	scopes := make(map[Subject]directRuleScope, len(namespaces))
	for subject, namespace := range namespaces {
		scopes[subject] = directRuleScope{namespace: namespace}
	}
	return idx.directRulesBatchInScopesBounded(subjects, scopes, maxWork)
}

// DirectRulesBatchForScopeBounded applies one shared permission-query scope
// before any RoleBinding payload is expanded.
func (idx *Index) DirectRulesBatchForScopeBounded(subjects []Subject, namespace string, clusterOnly bool, maxWork int) map[Subject]BoundedDirectRules {
	scopes := make(map[Subject]directRuleScope, len(subjects))
	for _, subject := range subjects {
		scopes[subject] = directRuleScope{namespace: namespace, clusterOnly: clusterOnly}
	}
	return idx.directRulesBatchInScopesBounded(subjects, scopes, maxWork)
}

func (idx *Index) directRulesBatchInScopesBounded(subjects []Subject, scopes map[Subject]directRuleScope, maxWork int) map[Subject]BoundedDirectRules {
	results := make(map[Subject]BoundedDirectRules, len(subjects))
	if maxWork <= 0 {
		for _, subject := range subjects {
			results[subject] = BoundedDirectRules{Truncated: true}
		}
		return results
	}

	states := make([]*directRulesBatchState, 0, len(subjects))
	seenSubjects := make(map[Subject]struct{}, len(subjects))
	for _, subject := range subjects {
		if _, duplicate := seenSubjects[subject]; duplicate {
			continue
		}
		seenSubjects[subject] = struct{}{}
		scope := scopes[subject]
		states = append(states, &directRulesBatchState{
			subject: subject,
			keys:    directBindingSubjectKeys(subject),
			scope:   scope,
			seen:    make(map[directGrantKey]struct{}),
		})
	}
	sort.Slice(states, func(i, j int) bool { return subjectLess(states[i].subject, states[j].subject) })
	allStates := append([]*directRulesBatchState(nil), states...)

	remaining := maxWork
	for remaining > 0 && len(states) > 0 {
		active := states[:0]
		pending := make([]*directRulesBatchState, 0, len(states))
		for _, state := range states {
			if state.pendingRuleCount() == 0 && !state.completed && remaining > 0 {
				state.visitOneBinding(idx, &remaining)
				if state.pendingRuleCount() == 0 && !state.hasRemainingBinding(idx) {
					state.completed = true
				}
			}
			if state.pendingRuleCount() > 0 {
				pending = append(pending, state)
			}
			if !state.completed || state.pendingRuleCount() > 0 {
				active = append(active, state)
			}
		}
		sort.SliceStable(pending, func(i, j int) bool {
			if pending[i].pendingRuleCost() != pending[j].pendingRuleCost() {
				return pending[i].pendingRuleCost() < pending[j].pendingRuleCost()
			}
			if pending[i].pendingRuleCount() != pending[j].pendingRuleCount() {
				return pending[i].pendingRuleCount() < pending[j].pendingRuleCount()
			}
			return subjectLess(pending[i].subject, pending[j].subject)
		})
		for _, state := range pending {
			if remaining <= 0 {
				break
			}
			state.visitOneRule(&remaining)
			if state.pendingRuleCount() == 0 && !state.hasRemainingBinding(idx) {
				state.completed = true
			}
		}
		states = active
	}

	for _, state := range allStates {
		if state.pendingRuleCount() == 0 && !state.hasRemainingBinding(idx) {
			state.completed = true
		}
		if !state.completed || state.pendingRuleCount() > 0 {
			state.result.Truncated = true
		}
	}
	for _, state := range allStates {
		results[state.subject] = state.result
	}
	return results
}

type directGrantKey struct {
	kind      string
	name      string
	namespace string
}

type directRuleScope struct {
	namespace   string
	clusterOnly bool
}

func (scope directRuleScope) allowsRoleBinding(namespace string) bool {
	if scope.clusterOnly {
		return false
	}
	return scope.namespace == "" || scope.namespace == namespace
}

func subjectLess(left, right Subject) bool {
	if left.Kind != right.Kind {
		return left.Kind < right.Kind
	}
	if left.Namespace != right.Namespace {
		return left.Namespace < right.Namespace
	}
	return left.Name < right.Name
}

func (idx *Index) directRules(subject Subject, maxRules int, deduplicateGrants bool) ([]ScopedRule, bool, int) {
	return idx.directRulesInScope(subject, maxRules, deduplicateGrants, directRuleScope{})
}

func (idx *Index) directRulesInScope(subject Subject, maxRules int, deduplicateGrants bool, scope directRuleScope) ([]ScopedRule, bool, int) {
	var out []ScopedRule
	var seen map[directGrantKey]struct{}
	var seenRoleBindings map[*rbacv1.RoleBinding]struct{}
	var seenClusterRoleBindings map[*rbacv1.ClusterRoleBinding]struct{}
	bindingEntriesVisited := 0
	if deduplicateGrants {
		seen = make(map[directGrantKey]struct{})
	} else {
		// One binding can be indexed under several keys when it names both the
		// queried identity and one of its implicit groups. DirectRules is
		// unbounded, so expand that binding once without collapsing separate
		// bindings that happen to grant the same role.
		seenRoleBindings = make(map[*rbacv1.RoleBinding]struct{})
		seenClusterRoleBindings = make(map[*rbacv1.ClusterRoleBinding]struct{})
	}
	visitBindingEntry := func() bool {
		if !deduplicateGrants || maxRules < 0 {
			return true
		}
		if bindingEntriesVisited >= maxRules {
			return false
		}
		bindingEntriesVisited++
		return true
	}
	appendGrant := func(key directGrantKey, rules []rbacv1.PolicyRule) bool {
		if deduplicateGrants {
			if _, duplicate := seen[key]; duplicate {
				return true
			}
			if maxRules >= 0 && len(seen) >= maxRules {
				return false
			}
		}
		if maxRules >= 0 && len(rules) > maxRules-len(out) {
			return false
		}
		if deduplicateGrants {
			seen[key] = struct{}{}
		}
		for _, rule := range rules {
			out = append(out, ScopedRule{Rule: rule, Namespace: key.namespace})
		}
		return true
	}
	for _, subjectKey := range directBindingSubjectKeys(subject) {
		for _, crb := range idx.clusterRoleBindingsBySubject[subjectKey] {
			if !visitBindingEntry() {
				return nil, true, bindingEntriesVisited + len(out)
			}
			if !deduplicateGrants {
				if _, duplicate := seenClusterRoleBindings[crb]; duplicate {
					continue
				}
				seenClusterRoleBindings[crb] = struct{}{}
			}
			if cr, ok := idx.clusterRoles[crb.RoleRef.Name]; ok {
				if !appendGrant(directGrantKey{kind: "ClusterRole", name: cr.Name}, cr.Rules) {
					return nil, true, bindingEntriesVisited + len(out)
				}
			}
		}
	}
	for _, subjectKey := range directBindingSubjectKeys(subject) {
		for _, rb := range idx.roleBindingsBySubject[subjectKey] {
			if !visitBindingEntry() {
				return nil, true, bindingEntriesVisited + len(out)
			}
			if !scope.allowsRoleBinding(rb.Namespace) {
				continue
			}
			if !deduplicateGrants {
				if _, duplicate := seenRoleBindings[rb]; duplicate {
					continue
				}
				seenRoleBindings[rb] = struct{}{}
			}
			switch rb.RoleRef.Kind {
			case "Role":
				if r, ok := idx.roles[roleKey(rb.Namespace, rb.RoleRef.Name)]; ok {
					if !appendGrant(directGrantKey{kind: "Role", name: r.Name, namespace: rb.Namespace}, r.Rules) {
						return nil, true, bindingEntriesVisited + len(out)
					}
				}
			case "ClusterRole":
				if cr, ok := idx.clusterRoles[rb.RoleRef.Name]; ok {
					if !appendGrant(directGrantKey{kind: "ClusterRole", name: cr.Name, namespace: rb.Namespace}, cr.Rules) {
						return nil, true, bindingEntriesVisited + len(out)
					}
				}
			}
		}
	}
	return out, false, bindingEntriesVisited + len(out)
}

func directBindingSubjectKeys(subject Subject) []Subject {
	directKey := subject
	if directKey.Kind == KindUser || directKey.Kind == KindGroup {
		// User and Group identities are cluster-scoped. The permission query may
		// still carry a namespace, but binding indexes never do.
		directKey.Namespace = ""
	}
	keys := []Subject{directKey}
	switch subject.Kind {
	case KindServiceAccount:
		keys = append(keys,
			Subject{Kind: KindUser, Name: serviceaccount.MakeUsername(subject.Namespace, subject.Name)},
			Subject{Kind: KindGroup, Name: "system:serviceaccounts"},
			Subject{Kind: KindGroup, Name: "system:serviceaccounts:" + subject.Namespace},
			Subject{Kind: KindGroup, Name: user.AllAuthenticated},
		)
	case KindUser:
		if namespace, name, err := serviceaccount.SplitUsername(subject.Name); err == nil {
			keys = append(keys, Subject{Kind: KindServiceAccount, Namespace: namespace, Name: name})
		}
		group := user.AllAuthenticated
		if subject.Name == user.Anonymous {
			group = user.AllUnauthenticated
		}
		keys = append(keys, Subject{Kind: KindGroup, Name: group})
	}
	return keys
}

// bindingNamesSubject reports whether any of subjects actually authorizes
// subject -- either by naming it directly, or via one of Kubernetes'
// implicit groups every identity of that kind automatically belongs to:
// every ServiceAccount is a member of system:serviceaccounts,
// system:serviceaccounts:<its namespace>, and system:authenticated; every
// non-anonymous User is a member of system:authenticated, while system:anonymous
// belongs to system:unauthenticated. A RoleBinding/ClusterRoleBinding
// naming one of these groups as its subject grants its rules to every
// matching identity, not just to a literally-named Group object (there
// usually isn't one -- these are authenticator-assigned, not RBAC objects).
// Missing this is a real, well-known misconfiguration source: binding a
// privileged ClusterRole to system:serviceaccounts grants it to every
// ServiceAccount in the cluster.
//
// bindingNamespace is the namespace of the RoleBinding the subjects belong
// to, or "" for a ClusterRoleBinding. A ServiceAccount subject may leave its
// namespace out, and the API server then resolves it in the RoleBinding's
// namespace; a ClusterRoleBinding has none to resolve it in, so there such a
// subject matches nobody. The authorizer matches User and ServiceAccount
// subjects on the username alone, and a ServiceAccount's username is
// system:serviceaccount:<namespace>:<name>: a User subject carrying that name
// applies to the ServiceAccount, and a ServiceAccount subject applies to a
// User asked about under that name. All of this follows appliesToUser in
// Kubernetes' pkg/registry/rbac/validation.
func bindingNamesSubject(subjects []rbacv1.Subject, bindingNamespace string, subject Subject) bool {
	for _, s := range subjects {
		switch subject.Kind {
		case KindServiceAccount:
			if s.Kind == "ServiceAccount" && s.Name == subject.Name {
				saNamespace := s.Namespace
				if saNamespace == "" {
					saNamespace = bindingNamespace
				}
				if saNamespace != "" && saNamespace == subject.Namespace {
					return true
				}
			}
			// A ServiceAccount authenticates as the user
			// system:serviceaccount:<namespace>:<name>, and the authorizer
			// compares a User subject with the authenticated username, so a
			// User subject carrying that name is this ServiceAccount.
			if s.Kind == "User" && serviceaccount.MatchesUsername(subject.Namespace, subject.Name, s.Name) {
				return true
			}
			if s.Kind == "Group" && (s.Name == "system:serviceaccounts" ||
				s.Name == "system:serviceaccounts:"+subject.Namespace ||
				s.Name == "system:authenticated") {
				return true
			}
		case KindUser:
			if s.Kind == "User" && s.Name == subject.Name {
				return true
			}
			// The same rule read the other way: a ServiceAccount subject
			// applies to whoever carries that ServiceAccount's username, so it
			// applies to a User asked about under it. Only the username is
			// shared. The ServiceAccount groups are assigned by the
			// authenticator and are not implied by the name, so the Group
			// subjects that the ServiceAccount case above honors do not apply
			// to a User.
			if s.Kind == "ServiceAccount" {
				saNamespace := s.Namespace
				if saNamespace == "" {
					saNamespace = bindingNamespace
				}
				if saNamespace != "" && serviceaccount.MatchesUsername(saNamespace, s.Name, subject.Name) {
					return true
				}
			}
			// Username-only impersonation of system:anonymous receives the
			// unauthenticated group instead of the authenticated group.
			if s.Kind == "Group" && ((subject.Name == user.Anonymous && s.Name == user.AllUnauthenticated) ||
				(subject.Name != user.Anonymous && s.Name == user.AllAuthenticated)) {
				return true
			}
		case KindGroup:
			if s.Kind == "Group" && s.Name == subject.Name {
				return true
			}
		}
	}
	return false
}

// IsClusterAdminEquivalent reports whether rules includes a cluster-wide
// (Namespace == "") rule granting every verb on every resource in every
// API group, without a resourceNames restriction -- the definition of the built-in cluster-admin
// ClusterRole's power, however it was actually reached.
// IsSuperuserGroup reports whether subject is a hardcoded superuser group
// (system:masters), which AnalyzeEscalation counts as cluster-admin when it is
// reached.
func IsSuperuserGroup(subject Subject) bool {
	return subject.Kind == KindGroup && superuserGroups[subject.Name]
}

func IsClusterAdminEquivalent(rules []ScopedRule) bool {
	for _, sr := range rules {
		if sr.Namespace != "" {
			continue
		}
		if len(sr.Rule.ResourceNames) == 0 && ruleGrants(sr.Rule, "*", "*", "*") {
			return true
		}
	}
	return false
}
