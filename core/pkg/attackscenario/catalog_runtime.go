package attackscenario

import (
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
)

const maxAttackScenarioCatalogNodes = 16384

var (
	mutatingPolicyRequirement        = gvrRequirement{"admissionregistration.k8s.io", "mutatingadmissionpolicies"}
	mutatingPolicyBindingRequirement = gvrRequirement{"admissionregistration.k8s.io", "mutatingadmissionpolicybindings"}
	mutatingWebhookRequirement       = gvrRequirement{"admissionregistration.k8s.io", "mutatingwebhookconfigurations"}
	deploymentRequirement            = gvrRequirement{"apps", "deployments"}
	statefulSetRequirement           = gvrRequirement{"apps", "statefulsets"}
	daemonSetRequirement             = gvrRequirement{"apps", "daemonsets"}
	replicaSetRequirement            = gvrRequirement{"apps", "replicasets"}
	cronJobRequirement               = gvrRequirement{"batch", "cronjobs"}
	jobRequirement                   = gvrRequirement{"batch", "jobs"}
	apiServiceRequirement            = gvrRequirement{"apiregistration.k8s.io", "apiservices"}
)

func (r *KubescapeRuntime) requireCatalogScope() *FactResult {
	if complete, reason := r.scopeComplete(); !complete {
		result := unknownFact(reason, map[string]any{})
		return &result
	}
	if len(r.resources) > maxAttackScenarioCatalogNodes {
		result := unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		return &result
	}
	return nil
}

func (r *KubescapeRuntime) requireCatalogResources(provider string, requirements ...gvrRequirement) *FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return result
	}
	if readiness := r.require(provider, requirements...); readiness.Status != ProviderReady {
		result := unknownFact(readiness.Reason, map[string]any{"fact": provider})
		return &result
	}
	return nil
}

func (r *KubescapeRuntime) evaluateAnySubjectAllows(args map[string]any) FactResult {
	query, ok := parseRBACPermissionQuery(args)
	if !ok {
		return invalidFact("invalid_rbac_query")
	}
	subjects := map[string]rbacgraph.Subject{}
	add := func(kind, namespace, name string) bool {
		subject, ok := parseSubject(map[string]any{"kind": kind, "namespace": namespace, "name": name})
		if !ok {
			return true
		}
		subjects[subject.String()] = subject
		return len(subjects) <= maxAttackScenarioCatalogNodes
	}
	for _, binding := range r.inputs.RoleBindings {
		for _, subject := range binding.Subjects {
			namespace := subject.Namespace
			if subject.Kind == "ServiceAccount" && namespace == "" {
				namespace = binding.Namespace
			}
			if !add(subject.Kind, namespace, subject.Name) {
				return unknownFact("rbac_subject_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
			}
		}
	}
	for _, binding := range r.inputs.ClusterRoleBindings {
		for _, subject := range binding.Subjects {
			if !add(subject.Kind, subject.Namespace, subject.Name) {
				return unknownFact("rbac_subject_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
			}
		}
	}
	keys := make([]string, 0, len(subjects))
	for key := range subjects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var nameLimited bool
	for _, key := range keys {
		subject := subjects[key]
		for _, scoped := range r.rbac.DirectRules(subject) {
			if query.scope == "cluster" && scoped.Namespace != "" {
				continue
			}
			if query.namespace != "" && scoped.Namespace != "" && scoped.Namespace != query.namespace {
				continue
			}
			baseMatch, nameMatch := policyRuleAllows(
				scoped.Rule.Verbs, scoped.Rule.APIGroups, scoped.Rule.Resources, scoped.Rule.ResourceNames,
				query.verb, query.group, query.resource, query.resourceName,
			)
			if baseMatch && nameMatch {
				return trueFact("rbac_subject_rule_allows", []any{map[string]any{
					"subject": subject.String(), "verb": query.verb, "apiGroup": query.group,
					"resource": query.resource, "namespace": scoped.Namespace,
				}})
			}
			if baseMatch && query.resourceName == "" && len(scoped.Rule.ResourceNames) > 0 {
				nameLimited = true
			}
		}
	}
	if nameLimited {
		return unknownFact("rbac_resource_name_required", map[string]any{})
	}
	return falseFact("rbac_subject_rule_not_found")
}

func (r *KubescapeRuntime) evaluateAdmissionMutationConfigured(args map[string]any) FactResult {
	mechanism, ok := stringArg(args, "mechanism")
	if !ok {
		return invalidFact("invalid_admission_mechanism")
	}
	switch mechanism {
	case "native-policy":
		if result := r.requireCatalogResources("admission.mutationConfigured", mutatingPolicyRequirement, mutatingPolicyBindingRequirement); result != nil {
			return *result
		}
		policies := map[string]workloadinterface.IMetadata{}
		for _, resource := range r.catalogResources("MutatingAdmissionPolicy", "admissionregistration.k8s.io") {
			mutations, found, err := unstructured.NestedSlice(resource.GetObject(), "spec", "mutations")
			if err == nil && found && len(mutations) > 0 {
				policies[resource.GetName()] = resource
			}
		}
		for _, binding := range r.catalogResources("MutatingAdmissionPolicyBinding", "admissionregistration.k8s.io") {
			name, found, err := unstructured.NestedString(binding.GetObject(), "spec", "policyName")
			if err != nil || !found {
				continue
			}
			if policy := policies[name]; policy != nil {
				return trueFact("native_mutation_policy_bound", []any{catalogEvidence(policy), catalogEvidence(binding)})
			}
		}
		return falseFact("native_mutation_policy_not_bound")
	case "webhook":
		if result := r.requireCatalogResources("admission.mutationConfigured", mutatingWebhookRequirement); result != nil {
			return *result
		}
		for _, resource := range r.catalogResources("MutatingWebhookConfiguration", "admissionregistration.k8s.io") {
			webhooks, found, err := unstructured.NestedSlice(resource.GetObject(), "webhooks")
			if err != nil || !found {
				continue
			}
			for _, rawWebhook := range webhooks {
				webhook, ok := rawWebhook.(map[string]any)
				if !ok {
					continue
				}
				rules, _, _ := unstructured.NestedSlice(webhook, "rules")
				for _, rawRule := range rules {
					rule, ok := rawRule.(map[string]any)
					if !ok {
						continue
					}
					operations := stringValues(rule["operations"])
					groups := stringValues(rule["apiGroups"])
					resources := stringValues(rule["apiResources"])
					if containsAny(operations, "*", "CREATE", "UPDATE") && containsAny(groups, "*", "") && containsAny(resources, "*", "pods") {
						return trueFact("mutating_webhook_targets_workloads", []any{catalogEvidence(resource)})
					}
				}
			}
		}
		return falseFact("mutating_webhook_not_found")
	default:
		return invalidFact("invalid_admission_mechanism")
	}
}

func (r *KubescapeRuntime) evaluateWorkloadTemplateCapability(args map[string]any) FactResult {
	mode, ok := stringArg(args, "mode")
	if !ok {
		return invalidFact("invalid_workload_capability_mode")
	}
	var requirements []gvrRequirement
	var kinds []string
	switch mode {
	case "scheduled", "scheduled-secret-reader":
		requirements, kinds = []gvrRequirement{cronJobRequirement}, []string{"CronJob"}
	case "multinode", "multinode-secret-reader":
		requirements, kinds = []gvrRequirement{daemonSetRequirement}, []string{"DaemonSet"}
	case "controller-secret-reader":
		requirements = []gvrRequirement{deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement}
		kinds = []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}
	case "static-manifest-writer", "host-control":
		requirements = []gvrRequirement{podRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement, jobRequirement}
		kinds = []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "CronJob", "Job"}
	default:
		return invalidFact("invalid_workload_capability_mode")
	}
	if strings.Contains(mode, "secret-reader") {
		requirements = append(requirements, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	}
	if result := r.requireCatalogResources("workload.templateCapability", requirements...); result != nil {
		return *result
	}
	for _, kind := range kinds {
		for _, resource := range r.resourcesByKind(kind) {
			spec, ok := workloadPodSpec(resource)
			if !ok {
				continue
			}
			matched := false
			switch mode {
			case "scheduled", "multinode":
				matched = true
			case "scheduled-secret-reader", "multinode-secret-reader", "controller-secret-reader":
				matched = r.templateServiceAccountReadsSecrets(resource.GetNamespace(), spec)
			case "static-manifest-writer":
				matched = templateWritesStaticManifest(spec)
			case "host-control":
				matched = templateHasHostControl(spec)
			}
			if matched {
				return trueFact("workload_template_capability_present", []any{catalogEvidence(resource)})
			}
		}
	}
	return falseFact("workload_template_capability_not_found")
}

func (r *KubescapeRuntime) evaluateExposedServiceWithBackend(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("exposure.serviceWithBackend", serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement); result != nil {
		return *result
	}
	if !r.podInventoryComplete {
		return unknownFact("pod_inventory_completeness_unverified", map[string]any{})
	}
	pods := r.corePods()
	var exposureUnknown bool
	for _, service := range r.catalogResources("Service", "") {
		exposed := r.evaluateExposure(map[string]any{"service": resourceValue(service)})
		if exposed.Value == Unknown {
			exposureUnknown = true
			continue
		}
		if exposed.Value != True {
			continue
		}
		selector, found, err := unstructured.NestedStringMap(service.GetObject(), "spec", "selector")
		if err != nil || !found || len(selector) == 0 {
			continue
		}
		for _, pod := range pods {
			if pod.GetNamespace() != service.GetNamespace() {
				continue
			}
			labels, _, _ := unstructured.NestedStringMap(pod.GetObject(), "metadata", "labels")
			if labelsContain(labels, selector) {
				return trueFact("exposed_service_has_selected_backend", []any{catalogEvidence(service), catalogEvidence(pod)})
			}
		}
	}
	if exposureUnknown {
		return unknownFact("service_exposure_incomplete", map[string]any{})
	}
	return falseFact("exposed_service_backend_not_found")
}

func (r *KubescapeRuntime) evaluateAPIServiceBackend(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("apiregistration.serviceBackend", apiServiceRequirement, serviceRequirement); result != nil {
		return *result
	}
	services := map[string]workloadinterface.IMetadata{}
	for _, service := range r.catalogResources("Service", "") {
		services[service.GetNamespace()+"/"+service.GetName()] = service
	}
	for _, apiService := range r.catalogResources("APIService", "apiregistration.k8s.io") {
		namespace, namespaceFound, namespaceErr := unstructured.NestedString(apiService.GetObject(), "spec", "service", "namespace")
		name, nameFound, nameErr := unstructured.NestedString(apiService.GetObject(), "spec", "service", "name")
		if namespaceErr != nil || nameErr != nil || !namespaceFound || !nameFound || namespace == "" || name == "" {
			continue
		}
		if service := services[namespace+"/"+name]; service != nil {
			return trueFact("aggregated_api_service_backend_resolved", []any{catalogEvidence(apiService), catalogEvidence(service)})
		}
	}
	return falseFact("aggregated_api_service_backend_not_found")
}

func (r *KubescapeRuntime) evaluateCrossNamespaceReference(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("reference.crossNamespaceWithoutGrant", referenceGrantRequirement); result != nil {
		return *result
	}
	grants := r.catalogResources("ReferenceGrant", "gateway.networking.k8s.io")
	remaining := maxAttackScenarioCatalogNodes
	for _, resource := range r.sortedResources() {
		if resource.GetNamespace() == "" || !catalogCustomOrGateway(resource) {
			continue
		}
		spec, found, err := unstructured.NestedMap(resource.GetObject(), "spec")
		if err != nil || !found {
			continue
		}
		references, complete := crossNamespaceReferences(spec, resource.GetNamespace(), &remaining)
		if !complete {
			return unknownFact("reference_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		for _, reference := range references {
			if !referenceGranted(grants, resource, reference) {
				evidence := catalogEvidence(resource)
				evidence["targetNamespace"] = reference.namespace
				if reference.kind != "" {
					evidence["targetKind"] = reference.kind
				}
				return trueFact("cross_namespace_reference_has_no_grant", []any{evidence})
			}
		}
	}
	return falseFact("cross_namespace_reference_without_grant_not_found")
}

func (r *KubescapeRuntime) evaluateGeneratedIdentity(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("controller.generatedIdentity", append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...); result != nil {
		return *result
	}
	for _, serviceAccount := range r.catalogResources("ServiceAccount", "") {
		owners, found, err := unstructured.NestedSlice(serviceAccount.GetObject(), "metadata", "ownerReferences")
		if err != nil || !found || !hasCustomControllerOwner(owners) {
			continue
		}
		subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: serviceAccount.GetNamespace(), Name: serviceAccount.GetName()}
		for _, rule := range r.rbac.DirectRules(subject) {
			base, name := policyRuleAllows(rule.Rule.Verbs, rule.Rule.APIGroups, rule.Rule.Resources, rule.Rule.ResourceNames, "get", "", "secrets", "")
			if base && name {
				return trueFact("controller_owned_identity_reads_secrets", []any{catalogEvidence(serviceAccount)})
			}
		}
	}
	return falseFact("controller_generated_privileged_identity_not_found")
}

func (r *KubescapeRuntime) evaluateLocalResourceReference(_ map[string]any) FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	for _, resource := range r.sortedResources() {
		if !catalogCustomOrGateway(resource) {
			continue
		}
		spec, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec")
		if err != nil || !found {
			continue
		}
		path, risky, complete := localReferencePath(spec, "spec", &remaining)
		if !complete {
			return unknownFact("local_reference_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		if risky {
			evidence := catalogEvidence(resource)
			evidence["field"] = path
			return trueFact("controller_input_contains_local_resource_reference", []any{evidence})
		}
	}
	return falseFact("controller_local_resource_reference_not_found")
}

func (r *KubescapeRuntime) catalogResources(kind, group string) []workloadinterface.IMetadata {
	var resources []workloadinterface.IMetadata
	for _, resource := range r.resources {
		if resource != nil && resource.GetKind() == kind && isAPIGroup(resource, group) {
			resources = append(resources, resource)
		}
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].GetID() < resources[j].GetID() })
	return resources
}

func (r *KubescapeRuntime) sortedResources() []workloadinterface.IMetadata {
	resources := make([]workloadinterface.IMetadata, 0, len(r.resources))
	for _, resource := range r.resources {
		if resource != nil {
			resources = append(resources, resource)
		}
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].GetID() < resources[j].GetID() })
	return resources
}

func catalogEvidence(resource workloadinterface.IMetadata) map[string]any {
	return map[string]any{"kind": resource.GetKind(), "namespace": resource.GetNamespace(), "name": resource.GetName(), "id": resource.GetID()}
}

func stringValues(value any) []string {
	values, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func containsAny(values []string, candidates ...string) bool {
	for _, value := range values {
		for _, candidate := range candidates {
			if value == candidate {
				return true
			}
		}
	}
	return false
}

func workloadPodSpec(resource workloadinterface.IMetadata) (map[string]any, bool) {
	object := resource.GetObject()
	var fields []string
	switch resource.GetKind() {
	case "Pod":
		fields = []string{"spec"}
	case "CronJob":
		fields = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	case "Job", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		fields = []string{"spec", "template", "spec"}
	default:
		return nil, false
	}
	spec, found, err := unstructured.NestedMap(object, fields...)
	return spec, err == nil && found
}

func (r *KubescapeRuntime) templateServiceAccountReadsSecrets(namespace string, spec map[string]any) bool {
	name, _, _ := unstructured.NestedString(spec, "serviceAccountName")
	if name == "" {
		name = "default"
	}
	subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: namespace, Name: name}
	for _, rule := range r.rbac.DirectRules(subject) {
		base, nameMatch := policyRuleAllows(rule.Rule.Verbs, rule.Rule.APIGroups, rule.Rule.Resources, rule.Rule.ResourceNames, "get", "", "secrets", "")
		if base && nameMatch {
			return true
		}
	}
	return false
}

func templateHasHostControl(spec map[string]any) bool {
	for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if value, found, _ := unstructured.NestedBool(spec, field); found && value {
			return true
		}
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		containers, _, _ := unstructured.NestedSlice(spec, field)
		for _, raw := range containers {
			container, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if privileged, found, _ := unstructured.NestedBool(container, "securityContext", "privileged"); found && privileged {
				return true
			}
		}
	}
	volumes, _, _ := unstructured.NestedSlice(spec, "volumes")
	for _, raw := range volumes {
		volume, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if _, found, _ := unstructured.NestedString(volume, "hostPath", "path"); found {
			return true
		}
	}
	return false
}

func templateWritesStaticManifest(spec map[string]any) bool {
	staticVolumes := map[string]bool{}
	volumes, _, _ := unstructured.NestedSlice(spec, "volumes")
	for _, raw := range volumes {
		volume, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		path, found, _ := unstructured.NestedString(volume, "hostPath", "path")
		name, nameFound, _ := unstructured.NestedString(volume, "name")
		if found && nameFound && (path == "/etc/kubernetes/manifests" || strings.HasPrefix(path, "/etc/kubernetes/manifests/")) {
			staticVolumes[name] = true
		}
	}
	if len(staticVolumes) == 0 {
		return false
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		containers, _, _ := unstructured.NestedSlice(spec, field)
		for _, raw := range containers {
			container, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			mounts, _, _ := unstructured.NestedSlice(container, "volumeMounts")
			for _, rawMount := range mounts {
				mount, ok := rawMount.(map[string]any)
				if !ok {
					continue
				}
				name, _, _ := unstructured.NestedString(mount, "name")
				readOnly, found, _ := unstructured.NestedBool(mount, "readOnly")
				if staticVolumes[name] && (!found || !readOnly) {
					return true
				}
			}
		}
	}
	return false
}

func labelsContain(labels, selector map[string]string) bool {
	for key, value := range selector {
		if labels[key] != value {
			return false
		}
	}
	return true
}

type crossNamespaceReference struct {
	namespace string
	name      string
	kind      string
	group     string
}

func crossNamespaceReferences(value any, sourceNamespace string, remaining *int) ([]crossNamespaceReference, bool) {
	if !consumeCatalogNodes(remaining, 1) {
		return nil, false
	}
	var references []crossNamespaceReference
	switch value := value.(type) {
	case map[string]any:
		// Every entry requires at least one subsequent traversal node. Reject the
		// container before allocating and sorting its key list when it cannot fit.
		if len(value) > *remaining {
			return nil, false
		}
		namespace, _ := value["namespace"].(string)
		name, _ := value["name"].(string)
		if name == "" {
			name, _ = value["secretName"].(string)
		}
		if name == "" {
			name, _ = value["serviceName"].(string)
		}
		if namespace != "" && namespace != sourceNamespace && name != "" {
			kind, _ := value["kind"].(string)
			group, _ := value["group"].(string)
			references = append(references, crossNamespaceReference{namespace: namespace, name: name, kind: kind, group: group})
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			children, complete := crossNamespaceReferences(value[key], sourceNamespace, remaining)
			if !complete {
				return nil, false
			}
			references = append(references, children...)
		}
	case []any:
		if len(value) > *remaining {
			return nil, false
		}
		for _, child := range value {
			children, complete := crossNamespaceReferences(child, sourceNamespace, remaining)
			if !complete {
				return nil, false
			}
			references = append(references, children...)
		}
	}
	return references, true
}

func referenceGranted(grants []workloadinterface.IMetadata, source workloadinterface.IMetadata, reference crossNamespaceReference) bool {
	sourceGV, err := schema.ParseGroupVersion(stringValue(source.GetObject()["apiVersion"]))
	if err != nil {
		return false
	}
	for _, grant := range grants {
		if grant.GetNamespace() != reference.namespace {
			continue
		}
		from, _, _ := unstructured.NestedSlice(grant.GetObject(), "spec", "from")
		to, _, _ := unstructured.NestedSlice(grant.GetObject(), "spec", "to")
		fromMatches := false
		for _, raw := range from {
			row, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			group, _ := row["group"].(string)
			kind, _ := row["kind"].(string)
			namespace, _ := row["namespace"].(string)
			if group == sourceGV.Group && kind == source.GetKind() && namespace == source.GetNamespace() {
				fromMatches = true
				break
			}
		}
		if !fromMatches {
			continue
		}
		for _, raw := range to {
			row, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			group, _ := row["group"].(string)
			kind, _ := row["kind"].(string)
			name, hasName := row["name"].(string)
			if (reference.group == "" || group == reference.group) && (reference.kind == "" || kind == reference.kind) && (!hasName || name == "" || name == reference.name) {
				return true
			}
		}
	}
	return false
}

func hasCustomControllerOwner(owners []any) bool {
	for _, raw := range owners {
		owner, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		apiVersion, _ := owner["apiVersion"].(string)
		controller, _, _ := unstructured.NestedBool(owner, "controller")
		groupVersion, err := schema.ParseGroupVersion(apiVersion)
		if err == nil && controller && customAPIGroup(groupVersion.Group) {
			return true
		}
	}
	return false
}

func catalogCustomOrGateway(resource workloadinterface.IMetadata) bool {
	apiVersion, _ := resource.GetObject()["apiVersion"].(string)
	groupVersion, err := schema.ParseGroupVersion(apiVersion)
	return err == nil && (customAPIGroup(groupVersion.Group) || groupVersion.Group == "gateway.networking.k8s.io")
}

func customAPIGroup(group string) bool {
	switch group {
	case "", "apps", "batch", "autoscaling", "policy", "rbac.authorization.k8s.io", "admissionregistration.k8s.io",
		"apiextensions.k8s.io", "apiregistration.k8s.io", "authentication.k8s.io", "authorization.k8s.io",
		"certificates.k8s.io", "coordination.k8s.io", "discovery.k8s.io", "events.k8s.io", "networking.k8s.io",
		"node.k8s.io", "scheduling.k8s.io", "storage.k8s.io", "flowcontrol.apiserver.k8s.io":
		return false
	default:
		return group != ""
	}
}

func localReferencePath(value any, path string, remaining *int) (string, bool, bool) {
	if !consumeCatalogNodes(remaining, 1) {
		return "", false, false
	}
	switch value := value.(type) {
	case string:
		lower := strings.ToLower(strings.TrimSpace(value))
		if strings.Contains(lower, "../") || strings.Contains(lower, "..\\") || strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "/etc/") || strings.HasPrefix(lower, "/var/run/") {
			return path, true, true
		}
	case map[string]any:
		// Bound before allocating a key slice; a single wide object must not
		// bypass the advertised traversal limit through allocation or sorting.
		if len(value) > *remaining {
			return "", false, false
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			foundPath, found, complete := localReferencePath(value[key], path+"."+key, remaining)
			if !complete || found {
				return foundPath, found, complete
			}
		}
	case []any:
		if len(value) > *remaining {
			return "", false, false
		}
		for _, child := range value {
			foundPath, found, complete := localReferencePath(child, path+"[]", remaining)
			if !complete || found {
				return foundPath, found, complete
			}
		}
	}
	return "", false, true
}

func consumeCatalogNodes(remaining *int, count int) bool {
	if remaining == nil || count < 0 || count > *remaining {
		return false
	}
	*remaining -= count
	return true
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}
