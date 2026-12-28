package rbacgraph

import "slices"

// bindingClaim is what a grant needs when the only way to acquire it is a new
// binding under one of a few names: one of those names, for itself. A roleRef
// is immutable, so two grants in one chain cannot both use the same name.
type bindingClaim struct {
	resource  string
	namespace string
	names     []string
}

// bindingClaims assigns a distinct name to every claimed grant of one analysis.
// Which name a grant takes is not fixed: a later grant may move an earlier one
// to another of its names to make room.
type bindingClaims struct {
	claims []*bindingClaim
	held   map[acquisitionKey]bool
	owner  map[string]int // slot -> index into claims
	// searched marks the slots already tried since the last success. A failed
	// search leaves nothing to find behind them, so they are not walked again.
	searched map[string]bool
}

func newBindingClaims() *bindingClaims {
	return &bindingClaims{held: map[acquisitionKey]bool{}, owner: map[string]int{}, searched: map[string]bool{}}
}

// acquisitionKey identifies one binding a subject needs: a binding of target for
// subject, cluster-wide or in one namespace. Binding a role and rewriting it
// both end in such a binding, and one binding serves both.
type acquisitionKey struct {
	subject   Subject
	resource  string
	namespace string
	target    RoleTarget
}

func acquisitionOf(subject Subject, e EscalationEdge) acquisitionKey {
	key := acquisitionKey{subject: subject, resource: e.claim.resource, namespace: e.claim.namespace}
	if e.Target != nil {
		key.target = *e.Target
	}
	return key
}

// blockedWarnings holds, for each role a subject could not be confirmed to bind,
// the positions of the warnings that say so, by the namespace of the binding
// ("" for a ClusterRoleBinding). A blocked grant is held here even when the
// warning it shares was reported earlier, for another reason.
type blockedWarnings map[blockedRole]map[string][]int

type blockedRole struct {
	subject Subject
	target  RoleTarget
}

func (b blockedWarnings) add(key acquisitionKey, warning int) {
	role := blockedRole{subject: key.subject, target: key.target}
	if b[role] == nil {
		b[role] = map[string][]int{}
	}
	if !slices.Contains(b[role][key.namespace], warning) {
		b[role][key.namespace] = append(b[role][key.namespace], warning)
	}
}

// settle returns and forgets the warnings answered by subject acquiring target
// in namespace, or everywhere when namespace is "".
func (b blockedWarnings) settle(subject Subject, target RoleTarget, namespace string) []int {
	role := blockedRole{subject: subject, target: target}
	var settled []int
	for in, warnings := range b[role] {
		if namespace == "" || in == namespace {
			settled = append(settled, warnings...)
			delete(b[role], in)
		}
	}
	if len(b[role]) == 0 {
		delete(b, role)
	}
	return settled
}

// partialBindingsReason is why no name is confirmed in a partial inventory.
const partialBindingsReason = "the collected bindings may be missing one that uses each name it could create"

// unconfirmedAcquisition is e when the binding name it needs is not confirmed.
// The capability stays visible, but none of its rules are granted.
func unconfirmedAcquisition(e EscalationEdge, why string) EscalationEdge {
	e.Unbounded, e.PermissionsUnconfirmed, e.GrantedRules = true, true, nil
	e.Detail += "; not confirmed, as " + why
	return e
}

// oneHopEdge is e as the one-hop queries report it. They weigh no edge against
// another, so only a partial inventory leaves a name unconfirmed.
func (idx *Index) oneHopEdge(e EscalationEdge) EscalationEdge {
	if idx.bindingsPartial && e.claim != nil && !e.PermissionsUnconfirmed {
		return unconfirmedAcquisition(e, partialBindingsReason)
	}
	return e
}

// acquiredBinding is a binding of target an earlier step of the analysis gave
// the subject, cluster-wide (namespace "") or in one namespace. It is not in the
// Index, which holds the cluster as collected.
type acquiredBinding struct {
	target    RoleTarget
	namespace string
}

// hasAcquired reports whether one of held is a binding of target that is in
// effect in namespace.
func hasAcquired(held []acquiredBinding, target RoleTarget, namespace string) bool {
	return slices.ContainsFunc(held, func(b acquiredBinding) bool {
		return b.target == target && (b.namespace == "" || b.namespace == namespace)
	})
}

// reserve reports whether the binding identified by key can have a name of its
// own alongside every binding reserved so far.
func (b *bindingClaims) reserve(key acquisitionKey, claim *bindingClaim) bool {
	if b.held[key] {
		return true
	}
	b.claims = append(b.claims, claim)
	if !b.assign(len(b.claims) - 1) {
		b.claims = b.claims[:len(b.claims)-1]
		return false
	}
	clear(b.searched)
	b.held[key] = true
	return true
}

// assign looks for an augmenting path from claim i to a free name.
func (b *bindingClaims) assign(i int) bool {
	claim := b.claims[i]
	for _, name := range claim.names {
		slot := claim.resource + "/" + roleKey(claim.namespace, name)
		if b.searched[slot] {
			continue
		}
		b.searched[slot] = true
		if other, taken := b.owner[slot]; !taken || b.assign(other) {
			b.owner[slot] = i
			return true
		}
	}
	return false
}
