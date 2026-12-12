# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Removing pods from a privileged namespace while making other nodes
# unschedulable forces those pods to reschedule onto a node the subject already
# controls, where their service account tokens can be read off disk. Neither
# half is alarming on its own — both are ordinary node maintenance rights — so
# only the combination is reported.
deny contains msga if {
	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	pairs_with(role, rolebinding)
	affects_privileged_namespace(rolebinding)

	can_remove_pods(role, rolebinding)

	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject)

	# Second half of the chain. The aggregator emits one input element per
	# (binding, role, subject) triple, so a subject holding the two halves
	# through two different bindings shows up as two elements and the partner
	# has to be looked up across the input rather than inside relatedObjects.
	# The same element satisfies both halves when one role grants everything.
	cordon_vector := input[_]
	is_same_subject_vector(subjectVector, cordon_vector)
	cordon_role := cordon_vector.relatedObjects[_]
	cordon_binding := cordon_vector.relatedObjects[_]
	pairs_with(cordon_role, cordon_binding)

	# Nodes are cluster scoped, so a RoleBinding grants nothing over them no
	# matter which role it points at.
	cordon_binding.kind == "ClusterRoleBinding"
	can_cordon_nodes(cordon_role)

	# Paths are built only from this element's own role, so the alert is a
	# function of subjectVector alone and the deny set collapses the duplicates
	# that several qualifying partners would otherwise produce.
	removal_paths := sort([sprintf("relatedObjects[%d].rules[%d].%s[%d]", [i, p, field, l]) |
		some p
		rule := role.rules[p]
		removes_pods(rule, rolebinding)
		some field, values in {
			"resources": {"pods", "pods/eviction", "pods/status", "nodes", "*/eviction", "*/status", "*"},
			"verbs": {"create", "delete", "deletecollection", "update", "patch", "*"},
			"apiGroups": {"", "*"},
		}
		value := rule[field][l]
		value in values
	])

	# Only meaningful when this element is itself the cluster-wide half;
	# otherwise the cordon rights sit in a role this alert does not point at.
	cordon_paths := sort([sprintf("relatedObjects[%d].rules[%d].%s[%d]", [i, p, field, l]) |
		rolebinding.kind == "ClusterRoleBinding"
		some p
		rule := role.rules[p]
		cordons_nodes(rule)
		some field, values in {
			"resources": {"nodes", "nodes/status", "*/status", "*"},
			"verbs": {"update", "patch", "*"},
			"apiGroups": {"", "*"},
		}
		value := rule[field][l]
		value in values
	])

	rule_paths := array.concat(removal_paths, [p | some p in cordon_paths; not p in removal_paths])
	finalpath := array.concat(rule_paths, [
		sprintf("relatedObjects[%d].roleRef.name", [j]),
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
	])

	msga := {
		"alertMessage": sprintf("Subject: %s-%s can remove pods from privileged namespaces and make nodes unschedulable, and so steal pods onto a node it controls", [subjectVector.kind, subjectVector.name]),
		"alertScore": 7,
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

can_remove_pods(role, rolebinding) if {
	rule := role.rules[_]
	removes_pods(rule, rolebinding)
}

# update/patch on pods: rewrite a pod's labels so its controller treats it as
# lost and schedules a replacement elsewhere. resourceNames does not blunt this
# — the labels being rewritten belong to the named pod itself — as long as it
# names a pod at all (see names_an_object).
removes_pods(rule, _) if {
	core_api_group(rule)
	targets(rule, "pods")
	update_patch_or_wildcard(rule.verbs)
	names_an_object(rule)
}

# update/patch on pods/status reaches the same labels through the subresource.
removes_pods(rule, _) if {
	core_api_group(rule)
	targets_subresource(rule, "pods/status")
	update_patch_or_wildcard(rule.verbs)
	names_an_object(rule)
}

# delete a pod outright. A delete is authorized with the name of the pod it
# removes, so an entry narrowed to a real pod still removes that pod, and its
# controller schedules the replacement just as it does after the relabeling
# above. The same goes for the eviction and node clauses below, which name the
# pod or node they act on.
removes_pods(rule, _) if {
	core_api_group(rule)
	names_an_object(rule)
	targets(rule, "pods")
	verb_or_wildcard(rule.verbs, "delete")
}

# deletecollection on pods removes every pod the request selects. The request
# carries an empty name, and resourceNames is matched literally, so an entry
# listing "" admits it just as an unrestricted one does.
removes_pods(rule, _) if {
	core_api_group(rule)
	admits_unnamed_requests(rule)
	targets(rule, "pods")
	verb_or_wildcard(rule.verbs, "deletecollection")
}

# evict a pod through the eviction subresource.
removes_pods(rule, _) if {
	core_api_group(rule)
	names_an_object(rule)
	targets_subresource(rule, "pods/eviction")
	verb_or_wildcard(rule.verbs, "create")
}

# delete a node, evicting every pod on it. Cluster scoped, so a RoleBinding into
# a privileged namespace does not carry it.
removes_pods(rule, rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
	core_api_group(rule)
	names_an_object(rule)
	targets(rule, "nodes")
	verb_or_wildcard(rule.verbs, "delete")
}

# deletecollection on nodes deletes every node the request selects, and with
# them the pods they run. As with pods, the request carries an empty name, so an
# entry listing "" admits it just as an unrestricted one does.
removes_pods(rule, rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
	core_api_group(rule)
	admits_unnamed_requests(rule)
	targets(rule, "nodes")
	verb_or_wildcard(rule.verbs, "deletecollection")
}

# taint a node NoExecute, which evicts the pods already on it.
removes_pods(rule, rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
	core_api_group(rule)
	names_an_object(rule)
	targets(rule, "nodes")
	update_patch_or_wildcard(rule.verbs)
}

can_cordon_nodes(role) if {
	rule := role.rules[_]
	cordons_nodes(rule)
}

# cordon a node via spec.unschedulable, or taint it through either the object or
# its status subresource.
cordons_nodes(rule) if {
	core_api_group(rule)
	unrestricted_rule(rule)
	node_or_node_status(rule)
	update_patch_or_wildcard(rule.verbs)
}

node_or_node_status(rule) if targets(rule, "nodes")

node_or_node_status(rule) if targets_subresource(rule, "nodes/status")

targets(rule, resource) if rule.resources[_] in {resource, "*"}

# RBAC has no "pods/*" form, so a wildcard reaching a subresource is either a
# bare "*" or "*/<subresource>".
targets_subresource(rule, combined) if rule.resources[_] == combined

targets_subresource(rule, combined) if {
	subresource := split(combined, "/")[1]
	rule.resources[_] == sprintf("*/%s", [subresource])
}

targets_subresource(rule, _) if rule.resources[_] == "*"

core_api_group(rule) if rule.apiGroups[_] in {"", "*"}

verb_or_wildcard(verbs, verb) if verbs[_] in {verb, "*"}

update_patch_or_wildcard(verbs) if verbs[_] in {"update", "patch", "*"}

# Kubernetes draws no distinction between an absent resourceNames and an
# explicitly empty one: ResourceNameMatches returns true as soon as the list is
# empty, so both mean the entry is not narrowed to named objects. Testing
# definedness alone would read resourceNames: [] as scoped and skip a subject
# that in fact holds unrestricted access.
unrestricted_rule(rule) if {
	count(resource_names(rule)) == 0
}

# Every removal above is authorized with the name of the pod or node it acts on,
# which is never empty, and resourceNames is matched literally, with no
# wildcard, so "*" only names an object called "*", which no pod or node can be.
# An entry narrowed to those two alone reaches no object.
names_an_object(rule) if unrestricted_rule(rule)

names_an_object(rule) if {
	some name in resource_names(rule)
	not name in {"", "*"}
}

admits_unnamed_requests(rule) if unrestricted_rule(rule)

admits_unnamed_requests(rule) if "" in resource_names(rule)

pairs_with(role, rolebinding) if {
	endswith(role.kind, "Role")
	endswith(rolebinding.kind, "Binding")

	rolebinding.roleRef.kind == role.kind
	rolebinding.roleRef.name == role.metadata.name
	is_same_namespace(role, rolebinding)
}

# A ClusterRoleBinding grants the role in every namespace, a RoleBinding only in
# its own. Namespaces are listed inline because a package level constant would
# be evaluated as a rule response by the rego processor.
affects_privileged_namespace(rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
}

affects_privileged_namespace(rolebinding) if {
	rolebinding.kind == "RoleBinding"
	rolebinding.metadata.namespace in {"kube-system"}
}

is_same_namespace(role, rolebinding) if {
	role.kind == "ClusterRole"
}

is_same_namespace(role, rolebinding) if {
	role.kind == "Role"
	role.metadata.namespace == rolebinding.metadata.namespace
}

# A manifest meant for "kubectl apply -n" may leave out the namespace, and the
# subject aggregator pairs it with either side; comparing the fields would drop it.
is_same_namespace(role, rolebinding) if {
	role.kind == "Role"
	not has_namespace(role)
	not release_namespace(role)
}

is_same_namespace(role, rolebinding) if {
	role.kind == "Role"
	not has_namespace(role)
	not has_namespace(rolebinding)
}

is_same_namespace(role, rolebinding) if {
	role.kind == "Role"
	not has_namespace(role)
	rolebinding.metadata.namespace == release_namespace(role)
}

is_same_namespace(role, rolebinding) if {
	role.kind == "Role"
	not has_namespace(rolebinding)
}

has_namespace(obj) if {
	is_string(obj.metadata.namespace)
	obj.metadata.namespace != ""
}

release_namespace(obj) := ns if {
	is_string(obj.metadata.annotations["meta.helm.sh/release-namespace"])
	obj.metadata.annotations["meta.helm.sh/release-namespace"] != ""
	ns := obj.metadata.annotations["meta.helm.sh/release-namespace"]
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

# Unlike is_same_subjects above, this compares two aggregated elements rather
# than an element against a subject entry, so it cannot fall back to matching on
# apiGroup alone: two ServiceAccounts of the same name in different namespaces
# share an apiGroup and would be merged into one identity. Both qualifiers are
# read with a default instead, which keeps namespace-less subjects such as users
# and groups comparable without conflating namespaced ones. An unqualified
# ServiceAccount subject of a RoleBinding takes that binding's namespace.
is_same_subject_vector(subjectVector, other) if {
	subjectVector.kind == other.kind
	subjectVector.name == other.name
	subject_namespace(subjectVector) == subject_namespace(other)
	object.get(subjectVector, "apiGroup", "") == object.get(other, "apiGroup", "")
}

subject_namespace(vector) := ns if {
	ns := vector.namespace
	is_string(ns)
	ns != ""
} else := ns if {
	vector.kind == "ServiceAccount"
	binding := vector.relatedObjects[_]
	binding.kind == "RoleBinding"
	ns := binding.metadata.namespace
	is_string(ns)
	ns != ""
} else := ""

# resource_names is a rule's resourceNames with an absent or null list read as
# the empty list. Kubernetes treats all three alike: ResourceNameMatches matches
# as soon as the list is empty, so the rule is not narrowed to named objects.
# Counting a null list directly is undefined and would drop the rule instead.
resource_names(rule) := names if {
	names := object.get(rule, "resourceNames", [])
	names != null
} else := []
