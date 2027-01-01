# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Creating a CertificateSigningRequest and approving it (update on the
# approval subresource plus approve on signers) lets a subject mint an
# arbitrary client certificate, including one that authenticates as
# cluster-admin. Nodes already hold create/retrieve rights, so only the
# full chain is reported — any missing leg is ordinary and not enough on
# its own. See:
# https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/
deny contains msga if {
	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	binds_cluster_scoped(role, rolebinding)

	# A role with no CSR grant of its own cannot be part of the chain. Testing it
	# first keeps the search through the subject's other roles to the few that can.
	some own_rule in role.rules
	csr_related_or_patch(own_rule)
	chain := csr_chain(subjectVector, role)
	names := usable_names(chain)

	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject)

	# Verbs and resources are collected across every CSR-related entry in the
	# role rather than within a single one, because RBAC unions the entries:
	# create in one rule and approve in another is the same effective grant.
	verb_path := sort([sprintf("relatedObjects[%d].rules[%d].verbs[%d]", [i, p, l]) |
		some p
		rule := role.rules[p]
		csr_evidence(chain, names, rule)
		verb := rule.verbs[l]
		verb in {"create", "get", "list", "watch", "update", "patch", "approve", "*"}
	])

	resources_path := sort([sprintf("relatedObjects[%d].rules[%d].resources[%d]", [i, p, l]) |
		some p
		rule := role.rules[p]
		csr_evidence(chain, names, rule)
		resource := rule.resources[l]
		resource in {
			"certificatesigningrequests",
			"certificatesigningrequests/approval",
			"*/approval",
			"signers",
			"*",
		}
	])

	api_groups_path := sort([sprintf("relatedObjects[%d].rules[%d].apiGroups[%d]", [i, p, a]) |
		some p
		rule := role.rules[p]
		csr_evidence(chain, names, rule)
		apiGroup := rule.apiGroups[a]
		apiGroup in {"certificates.k8s.io", "*"}
	])

	# The chain may be completed by roles this one adds nothing to.
	count(verb_path) > 0

	path := array.concat(resources_path, verb_path)
	path2 := array.concat(path, api_groups_path)
	finalpath := array.concat(path2, [
		sprintf("relatedObjects[%d].roleRef.name", [j]),
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
	])

	msga := {
		"alertMessage": sprintf("Subject: %s-%s can create and approve CertificateSigningRequests, and so mint arbitrary client certificates", [subjectVector.kind, subjectVector.name]),
		"alertScore": 9,
		"packagename": "armo_builtins",
		"reviewPaths": finalpath,
		"failedPaths": finalpath,
		"fixPaths": [],
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": subjectVector,
		},
	}
}

# csr_chain is the set of rules that gives the subject the whole chain, in the
# shape of a role: this role when it is enough on its own, otherwise everything
# the subject holds cluster-wide. RBAC is additive, so creating a CSR through one
# binding and approving it through another is the same grant as both in one role.
# When some role is already enough on its own, the finding for that role covers
# the chain and the subject's other roles are not reported beside it.
csr_chain(subjectVector, role) := role if {
	can_create_and_approve_csrs(role)
} else := held if {
	roles := cluster_roles_held(subjectVector)
	every other in roles {
		not can_create_and_approve_csrs(other)
	}
	held := {"rules": [rule | some other in roles; some rule in other.rules]}
	can_create_and_approve_csrs(held)
}

# The aggregator emits one input element per (binding, role, subject) triple, so
# the subject's other roles are in the other elements that describe it.
cluster_roles_held(subjectVector) := {role |
	some other in input
	is_same_subject_vector(subjectVector, other)
	some role in other.relatedObjects
	some rolebinding in other.relatedObjects
	binds_cluster_scoped(role, rolebinding)
}

# Comparing two elements needs the namespace as well: is_same_subjects also
# accepts a shared apiGroup, which is empty for every ServiceAccount, so it would
# join accounts of the same name from different namespaces. A subject's kind
# already decides its apiGroup.
is_same_subject_vector(subjectVector, other) if {
	subjectVector.kind == other.kind
	subjectVector.name == other.name
	object.get(subjectVector, "namespace", "") == object.get(other, "namespace", "")
}

# All four legs must be present, in one role or across the roles a subject holds.
can_create_and_approve_csrs(role) if {
	count(usable_names(role)) > 0
	can_approve_signers(role)
}

# The CSR names the role can take through the whole chain: it has to create,
# retrieve and approve the same object, so legs narrowed to different names do
# not add up. null stands for a name no rule mentions, which only unnarrowed
# rules reach.
usable_names(role) := {name |
	some name in candidate_names(role)
	can_create_csr(role, name)
	can_retrieve_csr(role, name)
	can_update_csr_approval(role, name)
}

candidate_names(role) := {null} | {name |
	rule := role.rules[_]
	name := resource_names(rule)[_]
	name != ""
}

reaches(rule, _) if unnamed(rule)

reaches(rule, name) if name in rule.resourceNames

# A plain create carries no object name when the authorizer runs, and
# ResourceNameMatches compares a non-empty resourceNames list with that empty
# name, so an entry narrowed to real names does not authorize it at all.
# Server-side apply is the exception: it creates a missing object through a
# patch, and the API server authorizes that create with the object's name, so
# create and patch on CSRs reach a named CSR even when both are narrowed (the
# same route issue-token-secrets-v1 accepts for secrets).
# A plain create lets the subject pick the name, so it serves any of them.
can_create_csr(role, _) if plain_create(role)

can_create_csr(role, name) if ssa_create(role, name)

plain_create(role) if {
	rule := role.rules[_]
	csr_create_rule(rule)
	grants_unnamed_requests(rule)
}

# Apply creates the object it names, so the create and the patch both have to
# reach that name: create on "a" and patch on "b" cannot create either object.
# The names are literal: RBAC has no wildcard form for resourceNames. Unlike a
# Secret, a CSR's name is not validated as a DNS subdomain
# (ValidateCertificateRequestName accepts any name), so a CSR can be called "*".
ssa_create(role, name) if {
	create_rule := role.rules[_]
	csr_create_rule(create_rule)
	reaches(create_rule, name)
	patch_rule := role.rules[_]
	csr_patch_rule(patch_rule)
	reaches(patch_rule, name)
}

csr_create_rule(rule) if {
	certificates_api_group(rule)
	targets(rule, "certificatesigningrequests")
	verb_or_wildcard(rule.verbs, "create")
}

csr_patch_rule(rule) if {
	certificates_api_group(rule)
	targets(rule, "certificatesigningrequests")
	verb_or_wildcard(rule.verbs, "patch")
}

# Kubernetes treats an absent and an empty resourceNames alike: neither narrows.
unnamed(rule) if count(resource_names(rule)) == 0

# An omitted or empty resourceNames list is unrestricted, and "" is the name a
# plain create is authorized with.
grants_unnamed_requests(rule) if unnamed(rule)

grants_unnamed_requests(rule) if "" in rule.resourceNames

can_retrieve_csr(role, name) if {
	rule := role.rules[_]
	retrieves(rule, name)
}

# A named get, or a list or watch filtered to one name, reaches that object. An
# unfiltered list or watch has an empty request name, which an entry that lists
# "" authorizes, and it returns every object whatever its name.
retrieves(rule, name) if {
	csr_retrieve_rule(rule)
	reaches(rule, name)
}

retrieves(rule, _) if {
	csr_retrieve_rule(rule)
	rule.verbs[_] in {"list", "watch", "*"}
	"" in rule.resourceNames
}

csr_retrieve_rule(rule) if {
	certificates_api_group(rule)
	targets(rule, "certificatesigningrequests")
	rule.verbs[_] in {"get", "list", "watch", "*"}
}

# Admission accepts update or patch on the approval subresource.
# https://github.com/kubernetes/kubernetes/blob/442a69c3bdf6fe8e525b05887e57d89db1e2f3a5/plugin/pkg/admission/certificates/approval/admission.go#L77
can_update_csr_approval(role, name) if {
	rule := role.rules[_]
	csr_approval_rule(rule)
	reaches(rule, name)
}

csr_approval_rule(rule) if {
	certificates_api_group(rule)
	targets_subresource(rule, "certificatesigningrequests/approval")
	update_patch_or_wildcard(rule.verbs)
}

can_approve_signers(role) if {
    rule := role.rules[_]
    certificates_api_group(rule)
    targets(rule, "signers")
    verb_or_wildcard(rule.verbs, "approve")
    dangerous_signer_names(rule)
}

dangerous_signer_names(rule) if {
    count(resource_names(rule)) == 0
}

dangerous_signer_names(rule) if {
    signer := resource_names(rule)[_]
    signer in {
        "kubernetes.io/kube-apiserver-client",
        "kubernetes.io/*",
    }
}
# An entry is reported only when it takes part in the chain on one of the usable
# names, so the alert does not point at a grant that leads nowhere.

# A plain create serves whichever name the other legs reach.
csr_evidence(_, _, rule) if {
	csr_create_rule(rule)
	grants_unnamed_requests(rule)
}

# Without one, the create is reached through apply, by the create and the patch
# together. With one, neither a narrowed create nor a patch adds anything.
csr_evidence(role, names, rule) if {
	not plain_create(role)
	some name in names
	apply_pair_member(rule)
	reaches(rule, name)
	ssa_create(role, name)
}

csr_evidence(_, names, rule) if {
	some name in names
	retrieves(rule, name)
}

csr_evidence(_, names, rule) if {
	some name in names
	csr_approval_rule(rule)
	reaches(rule, name)
}

csr_evidence(_, _, rule) if csr_signer_rule(rule)

apply_pair_member(rule) if csr_create_rule(rule)

apply_pair_member(rule) if csr_patch_rule(rule)

csr_signer_rule(rule) if {
	certificates_api_group(rule)
	targets(rule, "signers")
	verb_or_wildcard(rule.verbs, "approve")
	dangerous_signer_names(rule)
}

csr_related_or_patch(rule) if apply_pair_member(rule)

csr_related_or_patch(rule) if csr_retrieve_rule(rule)

csr_related_or_patch(rule) if csr_approval_rule(rule)

csr_related_or_patch(rule) if csr_signer_rule(rule)

certificates_api_group(rule) if rule.apiGroups[_] in {"certificates.k8s.io", "*"}

targets(rule, resource) if rule.resources[_] in {resource, "*"}

# RBAC has no "certificatesigningrequests/*" form that expands to every
# subresource, so a wildcard reaching a subresource is either a bare "*" or
# "*/<subresource>".
targets_subresource(rule, combined) if rule.resources[_] == combined

targets_subresource(rule, combined) if {
	subresource := split(combined, "/")[1]
	rule.resources[_] == sprintf("*/%s", [subresource])
}

targets_subresource(rule, _) if rule.resources[_] == "*"

verb_or_wildcard(verbs, verb) if verbs[_] in {verb, "*"}

update_patch_or_wildcard(verbs) if verbs[_] in {"update", "patch", "*"}

# CertificateSigningRequests and signers are cluster scoped. A RoleBinding —
# even one that points at a ClusterRole that lists those resources — grants
# nothing over them.
binds_cluster_scoped(role, rolebinding) if {
	role.kind == "ClusterRole"
	rolebinding.kind == "ClusterRoleBinding"

	rolebinding.roleRef.kind == role.kind
	rolebinding.roleRef.name == role.metadata.name
}

is_same_subjects(subjectVector, subject) if {
	subjectVector.kind == subject.kind
	subjectVector.name == subject.name
	subjectVector.namespace == subject.namespace
}

is_same_subjects(subjectVector, subject) if {
	subjectVector.kind == subject.kind
	subjectVector.name == subject.name
	subjectVector.apiGroup == subject.apiGroup
}

# A subject can carry neither qualifier. A ServiceAccount subject of a
# RoleBinding may leave out its namespace, which the authorizer then reads as
# the binding's own, and its apiGroup is empty, so the API server returns the
# subject with neither field set. A User or Group manifest may also leave out
# apiGroup, which the API server defaults. Both clauses above need one of the
# fields to be present, so read them with a default here instead.
is_same_subjects(subjectVector, subject) if {
	subjectVector.kind == subject.kind
	subjectVector.name == subject.name
	object.get(subjectVector, "namespace", "") == object.get(subject, "namespace", "")
	object.get(subjectVector, "apiGroup", "") == object.get(subject, "apiGroup", "")
}

# resource_names is a rule's resourceNames with an absent or null list read as
# the empty list. Kubernetes treats all three alike: ResourceNameMatches matches
# as soon as the list is empty, so the rule is not narrowed to named objects.
# Counting a null list directly is undefined and would drop the rule instead.
resource_names(rule) := names if {
	names := object.get(rule, "resourceNames", [])
	names != null
} else := []
