# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# creating a pod or job in a privileged namespace lets the subject set
# spec.serviceAccountName to any SA in that namespace and inherit its token
deny contains msga if {
	workload := [
		{"name": "pods", "api_groups": ["", "*"], "resources": ["pods", "*"]},
		{"name": "jobs", "api_groups": ["batch", "*"], "resources": ["jobs", "*"]},
	][_]
	verbs := ["create", "*"]
	api_groups := workload.api_groups
	resources := workload.resources

	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	binds_privileged_namespace(role, rolebinding)

	rule := role.rules[p]

	# A top-level create is authorized with the empty name, since the object has
	# no name at authorization time, so an entry narrowed to other names grants no
	# plain creation. Server-side apply is the exception (see creates_workload).
	# Updating an existing Pod or Job is no substitute: a Pod's serviceAccountName
	# and a Job's pod template are immutable once created.
	creates_workload(role, rule, workload)

	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject)

	create_paths := matched_paths(rule, i, j, k, p, verbs, api_groups, resources)
	finalpath := array.concat(create_paths, [path |
		some path in apply_patch_paths(role, rule, i, workload)
		not path in create_paths
	])

	msga := {
		"alertMessage": sprintf("Subject: %s-%s can create %s in privileged namespaces and assign them any service account", [subjectVector.kind, subjectVector.name, workload.name]),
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

# writing a pod controller in a privileged namespace reaches the same pod
# template indirectly, so it grants the same service account assignment
deny contains msga if {
	# each API group is paired with the pod controllers it actually owns, so a
	# rule such as apiGroups:[apps] + resources:[cronjobs] is not matched
	controller := [
		{"api_groups": ["batch", "*"], "resources": ["cronjobs", "*"]},
		{"api_groups": ["apps", "*"], "resources": ["daemonsets", "statefulsets", "deployments", "replicasets", "*"]},
		{"api_groups": ["", "*"], "resources": ["replicationcontrollers", "*"]},
	][_]

	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	binds_privileged_namespace(role, rolebinding)

	rule := role.rules[p]
	verbs := controller_write_verbs(rule)

	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject)

	finalpath := matched_paths(rule, i, j, k, p, verbs, controller.api_groups, controller.resources)

	msga := {
		"alertMessage": sprintf("Subject: %s-%s can control pod templates in privileged namespaces and assign them any service account", [subjectVector.kind, subjectVector.name]),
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

# A Pod or Job is created either by a plain create, which needs an entry that admits
# the empty name, or through server-side apply. Apply creates a missing object
# with a patch request, and the API server authorizes that create with the
# object's own name, so create and patch on Pods or Jobs reach a named object even
# when both are narrowed with resourceNames. The new Pod or Job can then name any
# service account in the namespace. issue-token-secrets-v1, approve-csr-v1 and
# create-persistentvolumes-v1 accept the same route. Only entries of this role
# are paired, the same limitation those rules accept.
creates_workload(_, rule, _) if grants_unnamed_requests(rule)

creates_workload(role, rule, workload) if {
	some patch_rule in role.rules
	workload_patch_rule(patch_rule, workload)
	names_overlap(rule, patch_rule)
}

workload_patch_rule(rule, workload) if {
	rule.apiGroups[_] in workload.api_groups
	rule.resources[_] in workload.resources
	rule.verbs[_] in {"patch", "*"}
}

# The patch entries that make a narrowed create reachable are evidence too. A
# plain create needs no patch, so none is reported then.
apply_patch_paths(role, rule, i, workload) := [] if {
	grants_unnamed_requests(rule)
} else := paths if {
	paths := sort([path |
		some q
		patch_rule := role.rules[q]
		workload_patch_rule(patch_rule, workload)
		names_overlap(rule, patch_rule)
		some field, values in {
			"resources": workload.resources,
			"verbs": {"patch", "*"},
			"apiGroups": workload.api_groups,
		}
		value := patch_rule[field][l]
		value in values
		path := sprintf("relatedObjects[%d].rules[%d].%s[%d]", [i, q, field, l])
	])
}

# The create and the patch have to reach one common object name: create on "a" and
# patch on "b" cannot create either object. An unrestricted patch reaches whatever
# valid name the create admits. Names are literal, as RBAC has no wildcard
# form for resourceNames. Candidate names must be valid RFC 1123 DNS subdomains
# (e.g. not wildcard patterns like "debug-*", empty string, or uppercase), as
# invalid names can never correspond to a Pod or Job created via server-side apply.
names_overlap(create_rule, patch_rule) if {
	unrestricted_rule(patch_rule)
	some name in create_rule.resourceNames
	is_valid_object_name(name)
}

names_overlap(create_rule, patch_rule) if {
	some name in create_rule.resourceNames
	is_valid_object_name(name)
	name in patch_rule.resourceNames
}

# A valid Kubernetes Pod or Job name must conform to RFC 1123 DNS subdomain format:
# lower-case alphanumeric characters, '-' or '.', up to 253 characters,
# and must start and end with an alphanumeric character.
is_valid_object_name(name) if {
	is_string(name)
	count(name) > 0
	count(name) <= 253
	regex.match("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", name)
}

# Which write verbs on a pod controller are reachable for this rule entry.
#
# Narrowing an entry with resourceNames does not protect the named controller:
# update/patch on it still reach spec.template.spec.serviceAccountName, so the
# subject can repoint an existing Deployment/DaemonSet/CronJob at an
# admin-equivalent SA. create is reachable only when the entry admits the empty
# name a top-level create is authorized with, and update/patch only when it
# admits the name of an object, which is never empty.
controller_write_verbs(rule) := {verb |
	some verb in ["create", "update", "patch", "*"]
	controller_verb_reachable(rule, verb)
}

controller_verb_reachable(rule, "create") if grants_unnamed_requests(rule)

controller_verb_reachable(rule, "update") if names_any_object(rule)

controller_verb_reachable(rule, "patch") if names_any_object(rule)

controller_verb_reachable(rule, "*") if grants_unnamed_requests(rule)

controller_verb_reachable(rule, "*") if names_any_object(rule)

# Kubernetes draws no distinction between an absent resourceNames, a null one,
# and an explicitly empty one: ResourceNameMatches returns true as soon as the
# list is empty or absent, so all mean the rule is not narrowed to named objects.
# Testing definedness alone (not rule.resourceNames) would treat resourceNames: []
# as scoped and skip a subject that in fact holds unrestricted access.
unrestricted_rule(rule) if object.get(rule, "resourceNames", null) == null

unrestricted_rule(rule) if {
	names := rule.resourceNames
	names != null
	count(names) == 0
}

# A create, like a list or watch across a collection, is authorized with the
# empty name, so resourceNames: [""] grants it as an unrestricted entry does.
grants_unnamed_requests(rule) if unrestricted_rule(rule)

grants_unnamed_requests(rule) if {
	names := rule.resourceNames
	names != null
	"" in names
}

# Requests on an existing object carry its name, which is never empty and never
# a wildcard (RBAC does not expand wildcards in resourceNames).
names_any_object(rule) if unrestricted_rule(rule)

names_any_object(rule) if {
	names := rule.resourceNames
	names != null
	some name in names
	not name in {"", "*"}
}

# A ClusterRoleBinding grants the role in every namespace, a RoleBinding only in
# its own. Namespaces are listed inline because a package level constant would
# be evaluated as a rule response.
binds_privileged_namespace(role, rolebinding) if {
	endswith(role.kind, "Role")
	endswith(rolebinding.kind, "Binding")

	rolebinding.roleRef.kind == role.kind
	rolebinding.roleRef.name == role.metadata.name
	is_same_namespace(role, rolebinding)

	affects_privileged_namespace(rolebinding)
}

affects_privileged_namespace(rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
}

affects_privileged_namespace(rolebinding) if {
	rolebinding.kind == "RoleBinding"
	rolebinding.metadata.namespace in {"kube-system"}
}

matched_paths(rule, i, j, k, p, verbs, api_groups, resources) := finalpath if {
	rule_path := sprintf("relatedObjects[%d].rules[%d]", [i, p])

	verb_path := [sprintf("%s.verbs[%d]", [rule_path, l]) | verb = rule.verbs[l]; verb in verbs]
	count(verb_path) > 0

	api_groups_path := [sprintf("%s.apiGroups[%d]", [rule_path, a]) | apiGroup = rule.apiGroups[a]; apiGroup in api_groups]
	count(api_groups_path) > 0

	resources_path := [sprintf("%s.resources[%d]", [rule_path, l]) | resource = rule.resources[l]; resource in resources]
	count(resources_path) > 0

	path := array.concat(resources_path, verb_path)
	path2 := array.concat(path, api_groups_path)
	finalpath := array.concat(path2, [
		sprintf("relatedObjects[%d].roleRef.name", [j]),
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
	])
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
