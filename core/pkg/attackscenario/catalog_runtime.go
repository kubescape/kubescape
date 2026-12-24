package attackscenario

import (
	"maps"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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
	secretRequirement                = gvrRequirement{"", "secrets"}
	configMapRequirement             = gvrRequirement{"", "configmaps"}
	gatewayRequirement               = gvrRequirement{"gateway.networking.k8s.io", "gateways"}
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
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	type grant struct {
		roleRef   rbacv1.RoleRef
		namespace string
		subject   rbacgraph.Subject
	}
	grants := map[string]grant{}
	add := func(bindingNamespace string, roleRef rbacv1.RoleRef, raw rbacv1.Subject) {
		if query.scope == "cluster" && bindingNamespace != "" {
			return
		}
		if query.namespace != "" && bindingNamespace != "" && bindingNamespace != query.namespace {
			return
		}
		namespace := raw.Namespace
		if raw.Kind == "ServiceAccount" && namespace == "" {
			namespace = bindingNamespace
		}
		subject, ok := parseSubject(map[string]any{"kind": raw.Kind, "namespace": namespace, "name": raw.Name})
		if !ok {
			return
		}
		key := roleRef.Kind + "/" + bindingNamespace + "/" + roleRef.Name
		if _, exists := grants[key]; !exists {
			grants[key] = grant{roleRef: roleRef, namespace: bindingNamespace, subject: subject}
		}
	}
	subjectInventoryIncomplete := !r.visitCatalogRBACSubjectEntries(func(bindingNamespace string, roleRef rbacv1.RoleRef, subject rbacv1.Subject) {
		add(bindingNamespace, roleRef, subject)
	})
	keys := make([]string, 0, len(grants))
	for key := range grants {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	roles := make(map[string]*rbacv1.Role, len(r.inputs.Roles))
	for i := range r.inputs.Roles {
		role := &r.inputs.Roles[i]
		roles[role.Namespace+"/"+role.Name] = role
	}
	clusterRoles := make(map[string]*rbacv1.ClusterRole, len(r.inputs.ClusterRoles))
	for i := range r.inputs.ClusterRoles {
		role := &r.inputs.ClusterRoles[i]
		clusterRoles[role.Name] = role
	}
	var nameLimited bool
	remaining := maxAttackScenarioCatalogNodes
	rulesIncomplete := false
	for i, key := range keys {
		grant := grants[key]
		var rules []rbacv1.PolicyRule
		switch grant.roleRef.Kind {
		case "Role":
			if role := roles[grant.namespace+"/"+grant.roleRef.Name]; role != nil {
				rules = role.Rules
			}
		case "ClusterRole":
			if role := clusterRoles[grant.roleRef.Name]; role != nil {
				rules = role.Rules
			}
		}
		quota := fairCatalogQuota(remaining, len(keys)-i)
		used := 0
		for _, rule := range rules {
			cost := 1 + len(rule.Verbs) + len(rule.APIGroups) + len(rule.Resources) + len(rule.ResourceNames)
			if cost > quota-used {
				rulesIncomplete = true
				used = quota
				break
			}
			used += cost
			if query.scope == "cluster" && grant.namespace != "" {
				continue
			}
			if query.namespace != "" && grant.namespace != "" && grant.namespace != query.namespace {
				continue
			}
			baseMatch, nameMatch := policyRuleAllows(
				rule.Verbs, rule.APIGroups, rule.Resources, rule.ResourceNames,
				query.verb, query.group, query.resource, query.resourceName,
			)
			if baseMatch && nameMatch {
				return trueFact("rbac_subject_rule_allows", []any{map[string]any{
					"subject": grant.subject.String(), "verb": query.verb, "apiGroup": query.group,
					"resource": query.resource, "namespace": grant.namespace,
				}})
			}
			if ruleNameLimited(baseMatch, rule.ResourceNames, query.resourceName) {
				nameLimited = true
			}
		}
		remaining -= used
	}
	if subjectInventoryIncomplete {
		return unknownFact("rbac_subject_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if nameLimited {
		return unknownFact("rbac_resource_name_required", map[string]any{})
	}
	if rulesIncomplete {
		return unknownFact("rbac_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	return falseFact("rbac_subject_rule_not_found")
}

type catalogRBACSubjectBinding struct {
	key       string
	namespace string
	roleRef   rbacv1.RoleRef
	subjects  []rbacv1.Subject
}

// visitCatalogRBACSubjectEntries bounds actual binding-entry traversal and
// deduplication work, not only the number of unique subjects retained. A
// deterministic fair share keeps one early wide binding from hiding later
// bindings that can conclusively satisfy an existential query.
func (r *KubescapeRuntime) visitCatalogRBACSubjectEntries(visit func(string, rbacv1.RoleRef, rbacv1.Subject)) bool {
	if len(r.inputs.RoleBindings) > maxAttackScenarioCatalogNodes ||
		len(r.inputs.ClusterRoleBindings) > maxAttackScenarioCatalogNodes-len(r.inputs.RoleBindings) {
		return false
	}
	bindingCount := len(r.inputs.RoleBindings) + len(r.inputs.ClusterRoleBindings)
	bindings := make([]catalogRBACSubjectBinding, 0, bindingCount)
	for i := range r.inputs.RoleBindings {
		binding := &r.inputs.RoleBindings[i]
		bindings = append(bindings, catalogRBACSubjectBinding{
			key: "RoleBinding/" + binding.Namespace + "/" + binding.Name, namespace: binding.Namespace, roleRef: binding.RoleRef, subjects: binding.Subjects,
		})
	}
	for i := range r.inputs.ClusterRoleBindings {
		binding := &r.inputs.ClusterRoleBindings[i]
		bindings = append(bindings, catalogRBACSubjectBinding{
			key: "ClusterRoleBinding//" + binding.Name, roleRef: binding.RoleRef, subjects: binding.Subjects,
		})
	}
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].key < bindings[j].key })

	total := 0
	complete := true
	for _, binding := range bindings {
		if len(binding.subjects) > maxAttackScenarioCatalogNodes-total {
			complete = false
			break
		}
		total += len(binding.subjects)
	}
	remaining := maxAttackScenarioCatalogNodes
	for i, binding := range bindings {
		count := len(binding.subjects)
		if !complete {
			quota := fairCatalogQuota(remaining, len(bindings)-i)
			if count > quota {
				count = quota
			}
		}
		for _, subject := range binding.subjects[:count] {
			visit(binding.namespace, binding.roleRef, subject)
		}
		remaining -= count
	}
	return complete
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
		remaining := maxAttackScenarioCatalogNodes
		policyResources, complete := r.catalogResourcesBounded("MutatingAdmissionPolicy", "admissionregistration.k8s.io", &remaining)
		if !complete {
			return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		bindings, complete := r.catalogResourcesBounded("MutatingAdmissionPolicyBinding", "admissionregistration.k8s.io", &remaining)
		if !complete {
			return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		type nativeMutationPolicy struct {
			resource workloadinterface.IMetadata
			rules    []admissionWorkloadRule
		}
		policies := make(map[string]nativeMutationPolicy, len(policyResources))
		policyTargetUnknown := make(map[string]bool, len(policyResources))
		inventoryIncomplete := false
		for _, resource := range policyResources {
			mutations, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec", "mutations")
			if err == nil && found {
				values, ok := mutations.([]any)
				if !ok || len(values) == 0 {
					continue
				}
				applies, conclusive, withinBudget := admissionMatchConditionsApply(resource.GetObject(), &remaining, "spec", "matchConditions")
				if !withinBudget {
					inventoryIncomplete = true
					continue
				}
				if !applies {
					if !conclusive {
						policyTargetUnknown[resource.GetName()] = true
					}
					continue
				}
				rules, conclusive, withinBudget := admissionResourceRulesWorkloadConstraints(
					resource.GetObject(), &remaining, false, "spec", "matchConstraints", "resourceRules",
				)
				if !withinBudget {
					inventoryIncomplete = true
					continue
				}
				if len(rules) > 0 && conclusive {
					policies[resource.GetName()] = nativeMutationPolicy{resource: resource, rules: rules}
				} else if !conclusive {
					policyTargetUnknown[resource.GetName()] = true
				}
			}
		}
		targetUnknown := false
		parameterLookup := admissionParameterLookup{}
		for _, binding := range bindings {
			name, found, err := unstructured.NestedString(binding.GetObject(), "spec", "policyName")
			if err != nil || !found {
				continue
			}
			policy, found := policies[name]
			if !found {
				targetUnknown = targetUnknown || policyTargetUnknown[name]
				continue
			}
			bindingRules, conclusive, withinBudget := admissionResourceRulesWorkloadConstraints(
				binding.GetObject(), &remaining, true, "spec", "matchResources", "resourceRules",
			)
			if !withinBudget {
				inventoryIncomplete = true
				continue
			}
			selectors, selectorsConclusive, selectorsComplete := admissionSelectorConstraintsForPair(policy.resource.GetObject(), binding.GetObject(), &remaining)
			if !selectorsComplete {
				inventoryIncomplete = true
				continue
			}
			if !selectorsConclusive {
				targetUnknown = true
				continue
			}
			parametersMatch, parametersConclusive, parametersComplete := r.admissionParametersAvailable(
				policy.resource, binding, selectors, &parameterLookup, &remaining,
			)
			if !parametersComplete {
				inventoryIncomplete = true
				continue
			}
			if !parametersConclusive {
				targetUnknown = true
				continue
			}
			if !parametersMatch {
				continue
			}
			overlap, overlapComplete := admissionWorkloadRulesOverlapWithSelectors(policy.rules, bindingRules, selectors, &remaining)
			if !overlapComplete {
				inventoryIncomplete = true
				continue
			}
			if len(bindingRules) > 0 && conclusive && overlap {
				return trueFact("native_mutation_policy_bound", []any{catalogEvidence(policy.resource), catalogEvidence(binding)})
			}
			targetUnknown = targetUnknown || !conclusive
		}
		if inventoryIncomplete {
			return unknownFact("admission_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		if targetUnknown {
			return unknownFact("admission_workload_target_unverified", map[string]any{"mechanism": mechanism})
		}
		return falseFact("native_mutation_policy_not_bound")
	case "webhook":
		if result := r.requireCatalogResources("admission.mutationConfigured", mutatingWebhookRequirement); result != nil {
			return *result
		}
		remaining := maxAttackScenarioCatalogNodes
		resources, complete := r.catalogResourcesBounded("MutatingWebhookConfiguration", "admissionregistration.k8s.io", &remaining)
		if !complete {
			return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		inventoryIncomplete := false
		targetUnknown := false
		for i, resource := range resources {
			quota := fairCatalogQuota(remaining, len(resources)-i)
			resourceRemaining := quota
			webhooks, found, complete := nestedSliceNoCopyBounded(resource.GetObject(), &resourceRemaining, "webhooks")
			if !complete {
				remaining -= quota
				inventoryIncomplete = true
				continue
			}
			if !found {
				remaining -= quota - resourceRemaining
				continue
			}
			resourceComplete := true
			for _, rawWebhook := range webhooks {
				webhook, ok := rawWebhook.(map[string]any)
				if !ok {
					continue
				}
				applies, conclusive, complete := admissionMatchConditionsApply(webhook, &resourceRemaining, "matchConditions")
				if !complete {
					resourceComplete = false
					break
				}
				if !applies {
					if !conclusive {
						targetUnknown = true
					}
					continue
				}
				matchPolicy := "Equivalent"
				if rawMatchPolicy, present := webhook["matchPolicy"]; present {
					text, ok := rawMatchPolicy.(string)
					if !ok || (text != "Exact" && text != "Equivalent") {
						targetUnknown = true
						continue
					}
					matchPolicy = text
				}
				rules, _, complete := nestedSliceNoCopyBounded(webhook, &resourceRemaining, "rules")
				if !complete {
					resourceComplete = false
					break
				}
				for _, rawRule := range rules {
					rule, ok := rawRule.(map[string]any)
					if !ok {
						continue
					}
					operations, ok := stringValuesBounded(rule["operations"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					groups, ok := stringValuesBounded(rule["apiGroups"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					versions, ok := stringValuesBounded(rule["apiVersions"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					if len(versions) == 0 {
						targetUnknown = true
						continue
					}
					apiResources, ok := stringValuesBounded(rule["resources"], &resourceRemaining)
					if !ok {
						resourceComplete = false
						break
					}
					if scope, present := rule["scope"]; present {
						text, ok := scope.(string)
						if !ok || (text != "" && text != "*" && text != "Namespaced" && text != "Cluster") {
							targetUnknown = true
							continue
						}
						if text == "Cluster" {
							continue
						}
					}
					matches, conclusive := r.admissionWebhookRuleTargetsWorkload(operations, groups, versions, apiResources, matchPolicy)
					if matches {
						return trueFact("mutating_webhook_targets_workloads", []any{catalogEvidence(resource)})
					}
					targetUnknown = targetUnknown || !conclusive
				}
				if !resourceComplete {
					break
				}
			}
			if !resourceComplete {
				remaining -= quota
				inventoryIncomplete = true
				continue
			}
			remaining -= quota - resourceRemaining
		}
		if inventoryIncomplete {
			return unknownFact("admission_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		if targetUnknown {
			return unknownFact("admission_workload_target_unverified", map[string]any{"mechanism": mechanism})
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
	kindGroups := make(map[string]string, len(kinds))
	for i, kind := range kinds {
		kindGroups[kind] = requirements[i].group
	}
	if strings.Contains(mode, "secret-reader") {
		requirements = append(requirements, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	}
	if result := r.requireCatalogResources("workload.templateCapability", requirements...); result != nil {
		return *result
	}
	if strings.Contains(mode, "secret-reader") && !r.providerReady("rbac.directlyAllows") {
		state := r.readiness["rbac.directlyAllows"]
		return unknownFact(state.Reason, map[string]any{"fact": "rbac.directlyAllows"})
	}
	remaining := maxAttackScenarioCatalogNodes
	resources, complete := r.catalogResourcesByKindGroupsBounded(kindGroups, &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	rulesIncomplete := false
	var podSpecUncertainty *FactResult
	var scheduleUncertainty *FactResult
	staticManifestMountUnresolved := false
	for i, resource := range resources {
		if mode == "scheduled" || mode == "scheduled-secret-reader" {
			suspended, found, err := unstructured.NestedBool(resource.GetObject(), "spec", "suspend")
			if err != nil {
				if scheduleUncertainty == nil {
					result := unknownFact("workload_schedule_state_invalid", map[string]any{"workload": resourceValue(resource)})
					scheduleUncertainty = &result
				}
				continue
			}
			if found && suspended {
				continue
			}
		}
		spec, ok := workloadPodSpec(resource)
		if !ok {
			if podSpecUncertainty == nil {
				result := unknownFact("workload_pod_spec_unavailable", map[string]any{"workload": resourceValue(resource)})
				podSpecUncertainty = &result
			}
			continue
		}
		matched := false
		switch mode {
		case "scheduled", "multinode":
			matched = true
		case "scheduled-secret-reader", "multinode-secret-reader", "controller-secret-reader":
			quota := fairCatalogQuota(remaining, len(resources)-i)
			var used int
			var complete bool
			matched, used, complete = r.templateServiceAccountReadsSecrets(resource.GetNamespace(), spec, quota)
			if !complete {
				remaining -= quota
				rulesIncomplete = true
				continue
			}
			remaining -= used
		case "static-manifest-writer":
			var unresolved bool
			matched, unresolved = templateWritesStaticManifest(spec)
			staticManifestMountUnresolved = staticManifestMountUnresolved || unresolved
		case "host-control":
			matched = templateHasHostControl(spec)
		}
		if matched {
			return trueFact("workload_template_capability_present", []any{catalogEvidence(resource)})
		}
	}
	if rulesIncomplete {
		return unknownFact("rbac_rule_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if podSpecUncertainty != nil {
		return *podSpecUncertainty
	}
	if scheduleUncertainty != nil {
		return *scheduleUncertainty
	}
	if staticManifestMountUnresolved {
		return unknownFact("static_manifest_mount_subpath_unresolved", map[string]any{})
	}
	if (mode == "static-manifest-writer" || mode == "host-control") && !r.podInventoryComplete {
		return unknownFact("pod_inventory_completeness_unverified", map[string]any{})
	}
	if mode == "controller-secret-reader" {
		return unknownFact("replicaset_inventory_may_be_filtered", map[string]any{})
	}
	return falseFact("workload_template_capability_not_found")
}

func (r *KubescapeRuntime) evaluateExposedServiceWithBackend(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("exposure.serviceWithBackend", serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	pods, complete := r.catalogResourcesBounded("Pod", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	podsByNamespace := make(map[string][]workloadinterface.IMetadata)
	for _, pod := range pods {
		podsByNamespace[pod.GetNamespace()] = append(podsByNamespace[pod.GetNamespace()], pod)
	}
	var exposureUnknown bool
	services, complete := r.catalogResourcesBounded("Service", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	directServices := make([]workloadinterface.IMetadata, 0, len(services))
	routedServices := make([]workloadinterface.IMetadata, 0, len(services))
	for _, service := range services {
		serviceType, _, _ := unstructured.NestedString(service.GetObject(), "spec", "type")
		if serviceType == string(corev1.ServiceTypeExternalName) {
			continue
		}
		if serviceDirectlyExposed(service.GetObject()) {
			directServices = append(directServices, service)
		} else {
			routedServices = append(routedServices, service)
		}
	}
	selectorInventoryIncomplete := false
	for i, service := range directServices {
		quota := fairCatalogQuota(remaining, len(directServices)-i)
		serviceRemaining := quota
		pod, complete := serviceSelectedCollectedPod(service, podsByNamespace[service.GetNamespace()], &serviceRemaining)
		if !complete {
			remaining -= quota
			selectorInventoryIncomplete = true
			continue
		}
		remaining -= quota - serviceRemaining
		if pod != nil {
			return trueFact("exposed_service_has_selected_backend", []any{catalogEvidence(service), catalogEvidence(pod)})
		}
	}
	if len(routedServices) > 0 {
		backendEntries, complete := exposureBackendEntryCountBounded(r.resources, &remaining)
		if !complete || backendEntries > remaining/len(routedServices) {
			return unknownFact("service_exposure_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
		}
		remaining -= len(routedServices) * backendEntries
	}
	for i, service := range routedServices {
		exposed := r.evaluateExposure(map[string]any{"service": resourceValue(service)})
		if exposed.Value == Unknown {
			exposureUnknown = true
			continue
		}
		if exposed.Value != True {
			continue
		}
		quota := fairCatalogQuota(remaining, len(routedServices)-i)
		serviceRemaining := quota
		pod, complete := serviceSelectedCollectedPod(service, podsByNamespace[service.GetNamespace()], &serviceRemaining)
		if !complete {
			remaining -= quota
			selectorInventoryIncomplete = true
			continue
		}
		remaining -= quota - serviceRemaining
		if pod != nil {
			return trueFact("exposed_service_has_selected_backend", []any{catalogEvidence(service), catalogEvidence(pod)})
		}
	}
	if exposureUnknown {
		return unknownFact("service_exposure_incomplete", map[string]any{})
	}
	if selectorInventoryIncomplete {
		return unknownFact("service_selector_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if !r.podInventoryComplete {
		return unknownFact("pod_inventory_completeness_unverified", map[string]any{})
	}
	return falseFact("exposed_service_backend_not_found")
}

func serviceDirectlyExposed(service map[string]any) bool {
	serviceType, _, _ := unstructured.NestedString(service, "spec", "type")
	if serviceType == string(corev1.ServiceTypeLoadBalancer) || serviceType == string(corev1.ServiceTypeNodePort) {
		return true
	}
	clusterIP, _, _ := unstructured.NestedString(service, "spec", "clusterIP")
	externalIPs, _, _ := unstructured.NestedStringSlice(service, "spec", "externalIPs")
	return len(externalIPs) > 0 && clusterIP != corev1.ClusterIPNone
}

func serviceSelectedCollectedPod(service workloadinterface.IMetadata, pods []workloadinterface.IMetadata, remaining *int) (workloadinterface.IMetadata, bool) {
	selector, found, complete := nestedStringMapNoCopyBounded(service.GetObject(), remaining, "spec", "selector")
	if !complete {
		return nil, false
	}
	if !found || len(selector) == 0 {
		return nil, true
	}
	for _, pod := range pods {
		if !consumeCatalogNodes(remaining, 1) {
			return nil, false
		}
		labels, _, complete := nestedStringMapNoCopyBounded(pod.GetObject(), remaining, "metadata", "labels")
		if !complete {
			return nil, false
		}
		if labelsContain(labels, selector) {
			return pod, true
		}
	}
	return nil, true
}

func exposureBackendEntryCountBounded(resources map[string]workloadinterface.IMetadata, remaining *int) (int, bool) {
	count := 0
	for _, resource := range resources {
		if resource == nil {
			continue
		}
		switch {
		case resource.GetKind() == "Ingress" && isAPIGroup(resource, "networking.k8s.io"):
			added, complete := ingressBackendEntryCountBounded(resource.GetObject(), remaining)
			if !complete || added > maxAttackScenarioCatalogNodes-count {
				return 0, false
			}
			count += added
		case (resource.GetKind() == "HTTPRoute" || resource.GetKind() == "GRPCRoute") && isAPIGroup(resource, "gateway.networking.k8s.io"):
			added, complete := gatewayBackendEntryCountBounded(resource.GetObject(), remaining)
			// ServiceExposure visits every route for every queried Service before
			// walking the route's rules. Charge the route itself as well as the
			// rule/backend work so redirect-only routes cannot evade the product
			// bound merely because they have no backendRefs.
			if !complete || count == maxAttackScenarioCatalogNodes || added > maxAttackScenarioCatalogNodes-count-1 {
				return 0, false
			}
			count += 1 + added
		}
	}
	return count, true
}

func ingressBackendEntryCountBounded(object map[string]any, remaining *int) (int, bool) {
	count := 0
	if backend, found, err := unstructured.NestedFieldNoCopy(object, "spec", "defaultBackend"); err != nil {
		return 0, false
	} else if found && backend != nil {
		if _, ok := backend.(map[string]any); !ok {
			return 0, false
		}
		count++
	}
	rules, found, complete := nestedSliceNoCopyBounded(object, remaining, "spec", "rules")
	if !complete || !found {
		return count, complete
	}
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			return 0, false
		}
		paths, found, complete := nestedSliceNoCopyBounded(rule, remaining, "http", "paths")
		if !complete {
			return 0, false
		}
		if found {
			count += len(paths)
		}
	}
	return count, true
}

func gatewayBackendEntryCountBounded(object map[string]any, remaining *int) (int, bool) {
	rules, found, complete := nestedSliceNoCopyBounded(object, remaining, "spec", "rules")
	if !complete || !found {
		return 0, complete
	}
	// routeReferencesService visits each rule even when it has no backendRefs.
	count := len(rules)
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			return 0, false
		}
		backends, found, complete := nestedSliceNoCopyBounded(rule, remaining, "backendRefs")
		if !complete {
			return 0, false
		}
		if found {
			count += len(backends)
			for _, rawBackend := range backends {
				backend, ok := rawBackend.(map[string]any)
				if !ok {
					return 0, false
				}
				mirrors, complete := requestMirrorEntryCountBounded(backend["filters"], remaining)
				if !complete {
					return 0, false
				}
				count += mirrors
			}
		}
		mirrors, complete := requestMirrorEntryCountBounded(rule["filters"], remaining)
		if !complete {
			return 0, false
		}
		count += mirrors
	}
	return count, true
}

func requestMirrorEntryCountBounded(raw any, remaining *int) (int, bool) {
	if raw == nil {
		return 0, true
	}
	filters, ok := raw.([]any)
	if !ok || !consumeCatalogNodes(remaining, len(filters)) {
		return 0, false
	}
	count := 0
	for _, rawFilter := range filters {
		filter, ok := rawFilter.(map[string]any)
		if !ok {
			return 0, false
		}
		filterType, _ := filter["type"].(string)
		if filterType != "RequestMirror" {
			continue
		}
		requestMirror, ok := filter["requestMirror"].(map[string]any)
		if !ok {
			return 0, false
		}
		if _, ok := requestMirror["backendRef"].(map[string]any); !ok {
			return 0, false
		}
		count++
	}
	return count, true
}

func (r *KubescapeRuntime) evaluateAPIServiceBackend(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("apiregistration.serviceBackend", apiServiceRequirement, serviceRequirement); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	serviceResources, complete := r.catalogResourcesBounded("Service", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	apiServices, complete := r.catalogResourcesBounded("APIService", "apiregistration.k8s.io", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	services := make(map[string]workloadinterface.IMetadata, len(serviceResources))
	for _, service := range serviceResources {
		services[service.GetNamespace()+"/"+service.GetName()] = service
	}
	portLookups := make(map[string]apiServicePortLookup)
	backendUnknown := false
	for _, apiService := range apiServices {
		namespace, namespaceFound, namespaceErr := unstructured.NestedString(apiService.GetObject(), "spec", "service", "namespace")
		name, nameFound, nameErr := unstructured.NestedString(apiService.GetObject(), "spec", "service", "name")
		if namespaceErr != nil || nameErr != nil || !namespaceFound || !nameFound || namespace == "" || name == "" {
			continue
		}
		if service := services[namespace+"/"+name]; service != nil {
			key := namespace + "/" + name
			ports, cached := portLookups[key]
			if !cached {
				var complete bool
				ports, complete = apiServiceTCPPortLookup(service.GetObject(), &remaining)
				if !complete {
					return unknownFact("aggregated_api_service_backend_port_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
				}
				portLookups[key] = ports
			}
			matches, conclusive := apiServiceBackendPortMatches(apiService.GetObject(), ports)
			if !conclusive {
				backendUnknown = true
				continue
			}
			if matches {
				return trueFact("aggregated_api_service_backend_resolved", []any{catalogEvidence(apiService), catalogEvidence(service)})
			}
		}
	}
	if backendUnknown {
		return unknownFact("aggregated_api_service_backend_port_unverified", map[string]any{})
	}
	return falseFact("aggregated_api_service_backend_not_found")
}

type apiServicePortLookup struct {
	ports      map[int64]struct{}
	conclusive bool
}

func apiServiceTCPPortLookup(service map[string]any, remaining *int) (apiServicePortLookup, bool) {
	clusterIP, _, err := unstructured.NestedString(service, "spec", "clusterIP")
	if err != nil {
		return apiServicePortLookup{}, true
	}
	if clusterIP == corev1.ClusterIPNone {
		return apiServicePortLookup{}, true
	}
	rawPorts, found, err := unstructured.NestedFieldNoCopy(service, "spec", "ports")
	if err != nil || !found {
		return apiServicePortLookup{conclusive: err == nil}, true
	}
	ports, ok := rawPorts.([]any)
	if !ok {
		return apiServicePortLookup{}, true
	}
	if !consumeCatalogNodes(remaining, len(ports)) {
		return apiServicePortLookup{}, false
	}
	lookup := apiServicePortLookup{ports: make(map[int64]struct{}, len(ports)), conclusive: true}
	for _, raw := range ports {
		row, ok := raw.(map[string]any)
		if !ok {
			return apiServicePortLookup{}, true
		}
		value, ok := integralValue(row["port"])
		if !ok {
			return apiServicePortLookup{}, true
		}
		protocol := "TCP"
		if rawProtocol, present := row["protocol"]; present {
			protocol, ok = rawProtocol.(string)
			if !ok {
				return apiServicePortLookup{}, true
			}
		}
		if protocol == "TCP" {
			lookup.ports[value] = struct{}{}
		}
	}
	return lookup, true
}

func apiServiceBackendPortMatches(apiService map[string]any, servicePorts apiServicePortLookup) (bool, bool) {
	port := int64(443)
	if rawPort, found, err := unstructured.NestedFieldNoCopy(apiService, "spec", "service", "port"); err != nil {
		return false, false
	} else if found {
		value, ok := integralValue(rawPort)
		if !ok || value <= 0 || value > 65535 {
			return false, false
		}
		port = value
	}
	if !servicePorts.conclusive {
		return false, false
	}
	_, found := servicePorts.ports[port]
	return found, true
}

func integralValue(value any) (int64, bool) {
	switch value := value.(type) {
	case int:
		return int64(value), true
	case int32:
		return int64(value), true
	case int64:
		return value, true
	case float64:
		converted := int64(value)
		return converted, float64(converted) == value
	default:
		return 0, false
	}
}

func (r *KubescapeRuntime) evaluateCrossNamespaceReference(_ map[string]any) FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	var grants []workloadinterface.IMetadata
	grantsByNamespace := make(map[string][]workloadinterface.IMetadata)
	grantInventoryReady := false
	remaining := maxAttackScenarioCatalogNodes
	grantInventoryIncomplete := false
	referenceInventoryIncomplete := false
	targetInventoryIncompleteReason := ""
	var targetInventoryIncompleteDetails map[string]any
	resources, complete := r.sortedResourcesBounded(&remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	var targetIndex map[referenceTargetKey]struct{}
	targetIndexReady := false
	targetIndexRemaining := maxAttackScenarioCatalogNodes
	grantInventoryRemaining := maxAttackScenarioCatalogNodes
	for i, resource := range resources {
		if resource.GetNamespace() == "" || !catalogCustomOrGateway(resource) {
			continue
		}
		quota := fairCatalogQuota(remaining, len(resources)-i)
		resourceRemaining := quota
		rawSpec, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec")
		if err != nil || !found {
			continue
		}
		spec, ok := rawSpec.(map[string]any)
		if !ok {
			continue
		}
		references, complete := crossNamespaceReferencesForSource(
			spec, resource.GetNamespace(), &resourceRemaining, isAPIGroup(resource, "gateway.networking.k8s.io"),
		)
		if !complete {
			remaining -= quota
			referenceInventoryIncomplete = true
			continue
		}
		resourceComplete := true
		for _, reference := range references {
			if reference.kind == "" {
				if targetInventoryIncompleteReason == "" {
					targetInventoryIncompleteReason = "reference_target_type_unknown"
					targetInventoryIncompleteDetails = map[string]any{
						"targetNamespace": reference.namespace, "targetName": reference.name,
					}
				}
				continue
			}
			requirement, supported := referenceTargetRequirement(reference)
			if !supported {
				if targetInventoryIncompleteReason == "" {
					targetInventoryIncompleteReason = "reference_target_inventory_unsupported"
					targetInventoryIncompleteDetails = map[string]any{
						"targetGroup": reference.group, "targetKind": reference.kind,
					}
				}
				continue
			}
			if state := r.require("reference.target", requirement); state.Status != ProviderReady {
				if targetInventoryIncompleteReason == "" {
					targetInventoryIncompleteReason = state.Reason
					targetInventoryIncompleteDetails = map[string]any{
						"targetGroup": reference.group, "targetKind": reference.kind,
					}
				}
				continue
			}
			if !targetIndexReady {
				targetIndex, complete = referenceTargetIndexBounded(resources, &targetIndexRemaining)
				if !complete {
					return unknownFact("reference_target_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
				}
				targetIndexReady = true
			}
			targetExists := referenceTargetExists(targetIndex, reference)
			if !targetExists {
				continue
			}
			if !grantInventoryReady {
				if readiness := r.require("reference.crossNamespaceWithoutGrant", referenceGrantRequirement); readiness.Status != ProviderReady {
					return unknownFact(readiness.Reason, map[string]any{"fact": "reference.crossNamespaceWithoutGrant"})
				}
				grants, complete = filterSortedResourcesBounded(resources, &grantInventoryRemaining, func(resource workloadinterface.IMetadata) bool {
					return resource.GetKind() == "ReferenceGrant" && isAPIGroup(resource, "gateway.networking.k8s.io")
				})
				if !complete {
					return unknownFact("reference_grant_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
				}
				for _, grant := range grants {
					grantsByNamespace[grant.GetNamespace()] = append(grantsByNamespace[grant.GetNamespace()], grant)
				}
				grantInventoryReady = true
			}
			granted, complete := referenceGranted(grantsByNamespace[reference.namespace], resource, reference, &resourceRemaining)
			if !complete {
				grantInventoryIncomplete = true
				resourceComplete = false
				continue
			}
			if !granted {
				evidence := catalogEvidence(resource)
				evidence["targetNamespace"] = reference.namespace
				if reference.kind != "" {
					evidence["targetKind"] = reference.kind
				}
				return trueFact("cross_namespace_reference_has_no_grant", []any{evidence})
			}
		}
		if !resourceComplete {
			remaining -= quota
			continue
		}
		remaining -= quota - resourceRemaining
	}
	if targetInventoryIncompleteReason != "" {
		return unknownFact(targetInventoryIncompleteReason, targetInventoryIncompleteDetails)
	}
	if grantInventoryIncomplete {
		return unknownFact("reference_grant_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if referenceInventoryIncomplete {
		return unknownFact("reference_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if complete, reason := r.referenceSourceCoverageComplete(resources, true); !complete {
		return unknownFact(reason, map[string]any{"fact": "reference.crossNamespaceWithoutGrant"})
	}
	return falseFact("cross_namespace_reference_without_grant_not_found")
}

func (r *KubescapeRuntime) referenceSourceCoverageComplete(resources []workloadinterface.IMetadata, namespacedOnly bool) (bool, string) {
	if complete, reason := r.gatewayRouteCoverageComplete(); !complete {
		return false, reason
	}
	if complete, reason := r.collectionComplete(crdRequirement); !complete {
		return false, reason
	}
	requirements := make(map[gvrRequirement]struct{})
	for _, resource := range resources {
		if resource.GetKind() != "CustomResourceDefinition" || !isAPIGroup(resource, "apiextensions.k8s.io") {
			continue
		}
		scope, scopeFound, scopeErr := unstructured.NestedString(resource.GetObject(), "spec", "scope")
		group, groupFound, groupErr := unstructured.NestedString(resource.GetObject(), "spec", "group")
		plural, pluralFound, pluralErr := unstructured.NestedString(resource.GetObject(), "spec", "names", "plural")
		if scopeErr != nil || groupErr != nil || pluralErr != nil || !scopeFound || !groupFound || !pluralFound || group == "" || plural == "" {
			return false, "reference_source_inventory_invalid"
		}
		switch scope {
		case "Namespaced":
			requirements[gvrRequirement{group: group, resource: plural}] = struct{}{}
		case "Cluster":
			if !namespacedOnly {
				requirements[gvrRequirement{group: group, resource: plural}] = struct{}{}
			}
		default:
			return false, "reference_source_inventory_invalid"
		}
	}
	ordered := make([]gvrRequirement, 0, len(requirements))
	for requirement := range requirements {
		ordered = append(ordered, requirement)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].group != ordered[j].group {
			return ordered[i].group < ordered[j].group
		}
		return ordered[i].resource < ordered[j].resource
	})
	for _, requirement := range ordered {
		if complete, reason := r.collectionComplete(requirement); !complete {
			return false, reason
		}
	}
	return true, ""
}

func referenceTargetRequirement(reference crossNamespaceReference) (gvrRequirement, bool) {
	var requirement gvrRequirement
	switch {
	case reference.group == "" && reference.kind == "Service":
		requirement = serviceRequirement
	case reference.group == "" && reference.kind == "Secret":
		requirement = secretRequirement
	case reference.group == "" && reference.kind == "ConfigMap":
		requirement = configMapRequirement
	case reference.group == "gateway.networking.k8s.io" && reference.kind == "Gateway":
		requirement = gatewayRequirement
	default:
		return gvrRequirement{}, false
	}
	return requirement, true
}

func (r *KubescapeRuntime) evaluateGeneratedIdentity(_ map[string]any) FactResult {
	if result := r.requireCatalogResources("controller.generatedIdentity", append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...); result != nil {
		return *result
	}
	if !r.providerReady("rbac.directlyAllows") {
		state := r.readiness["rbac.directlyAllows"]
		return unknownFact(state.Reason, map[string]any{"fact": "rbac.directlyAllows"})
	}
	remaining := maxAttackScenarioCatalogNodes
	serviceAccounts, complete := r.catalogResourcesBounded("ServiceAccount", "", &remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	resolverRemaining := remaining
	ownerResolver, ownerResolverComplete := r.customControllerOwnerResolver(&resolverRemaining)
	if ownerResolverComplete {
		remaining = resolverRemaining
	}
	inventoryIncomplete := false
	ownerInventoryIncompleteReason := ""
	nameLimited := false
	for i, serviceAccount := range serviceAccounts {
		quota := fairCatalogQuota(remaining, len(serviceAccounts)-i)
		serviceAccountRemaining := quota
		owners, found, complete := nestedSliceNoCopyBounded(serviceAccount.GetObject(), &serviceAccountRemaining, "metadata", "ownerReferences")
		if !complete {
			remaining -= quota
			inventoryIncomplete = true
			continue
		}
		if !found {
			remaining -= quota - serviceAccountRemaining
			continue
		}
		if !hasCustomControllerOwnerReference(owners) {
			remaining -= quota - serviceAccountRemaining
			continue
		}
		subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: serviceAccount.GetNamespace(), Name: serviceAccount.GetName()}
		rules, used, complete := catalogDirectRulesBounded(r.rbac, subject, serviceAccountRemaining)
		if !complete {
			remaining -= quota
			inventoryIncomplete = true
			continue
		}
		serviceAccountRemaining -= used
		readsSecrets := false
		for _, rule := range rules {
			base, name := policyRuleAllows(rule.Rule.Verbs, rule.Rule.APIGroups, rule.Rule.Resources, rule.Rule.ResourceNames, "get", "", "secrets", "")
			if base && (name || len(objectResourceNames(rule.Rule.ResourceNames)) > 0) {
				readsSecrets = true
				break
			}
			if ruleNameLimited(base, rule.Rule.ResourceNames, "") {
				nameLimited = true
			}
		}
		if readsSecrets {
			if !ownerResolverComplete {
				if ownerInventoryIncompleteReason == "" {
					ownerInventoryIncompleteReason = "controller_owner_inventory_too_wide"
				}
			} else {
				owned, conclusive, reason := ownerResolver.resolvesCustomControllerOwner(r, owners, serviceAccount.GetNamespace())
				if owned {
					return trueFact("controller_owned_identity_reads_secrets", []any{catalogEvidence(serviceAccount)})
				}
				if !conclusive && ownerInventoryIncompleteReason == "" {
					ownerInventoryIncompleteReason = reason
				}
			}
		}
		remaining -= quota - serviceAccountRemaining
	}
	if inventoryIncomplete {
		return unknownFact("controller_identity_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if ownerInventoryIncompleteReason != "" {
		return unknownFact(ownerInventoryIncompleteReason, map[string]any{"fact": "controller.generatedIdentity"})
	}
	if nameLimited {
		return unknownFact("rbac_resource_name_required", map[string]any{"fact": "controller.generatedIdentity"})
	}
	return falseFact("controller_generated_privileged_identity_not_found")
}

func (r *KubescapeRuntime) evaluateLocalResourceReference(_ map[string]any) FactResult {
	if result := r.requireCatalogScope(); result != nil {
		return *result
	}
	remaining := maxAttackScenarioCatalogNodes
	inventoryIncomplete := false
	resources, complete := r.sortedResourcesBounded(&remaining)
	if !complete {
		return unknownFact("catalog_resource_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	for i, resource := range resources {
		if !catalogCustomOrGateway(resource) {
			continue
		}
		quota := fairCatalogQuota(remaining, len(resources)-i)
		resourceRemaining := quota
		spec, found, err := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec")
		if err != nil || !found {
			continue
		}
		path, risky, complete := localReferencePath(spec, "spec", &resourceRemaining)
		if !complete {
			remaining -= quota
			inventoryIncomplete = true
			continue
		}
		if risky {
			evidence := catalogEvidence(resource)
			evidence["field"] = path
			return trueFact("controller_input_contains_local_resource_reference", []any{evidence})
		}
		remaining -= quota - resourceRemaining
	}
	if inventoryIncomplete {
		return unknownFact("local_reference_inventory_too_wide", map[string]any{"limit": maxAttackScenarioCatalogNodes})
	}
	if complete, reason := r.referenceSourceCoverageComplete(resources, false); !complete {
		return unknownFact(reason, map[string]any{"fact": "reference.localResource"})
	}
	return falseFact("controller_local_resource_reference_not_found")
}

func (r *KubescapeRuntime) catalogResourcesBounded(kind, group string, remaining *int) ([]workloadinterface.IMetadata, bool) {
	return r.filteredResourcesBounded(remaining, func(resource workloadinterface.IMetadata) bool {
		return resource.GetKind() == kind && isAPIGroup(resource, group)
	})
}

func (r *KubescapeRuntime) catalogResourcesByKindGroupsBounded(wanted map[string]string, remaining *int) ([]workloadinterface.IMetadata, bool) {
	return r.filteredResourcesBounded(remaining, func(resource workloadinterface.IMetadata) bool {
		group, ok := wanted[resource.GetKind()]
		return ok && isAPIGroup(resource, group)
	})
}

func (r *KubescapeRuntime) sortedResourcesBounded(remaining *int) ([]workloadinterface.IMetadata, bool) {
	return r.filteredResourcesBounded(remaining, func(workloadinterface.IMetadata) bool { return true })
}

func (r *KubescapeRuntime) filteredResourcesBounded(remaining *int, include func(workloadinterface.IMetadata) bool) ([]workloadinterface.IMetadata, bool) {
	if remaining == nil || *remaining < 0 {
		return nil, false
	}
	count := 0
	for _, resource := range r.resources {
		if resource != nil && include(resource) {
			count++
			if count > *remaining {
				return nil, false
			}
		}
	}
	resources := make([]workloadinterface.IMetadata, 0, count)
	for _, resource := range r.resources {
		if resource != nil && include(resource) {
			resources = append(resources, resource)
		}
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].GetID() < resources[j].GetID() })
	*remaining -= count
	return resources, true
}

func filterSortedResourcesBounded(resources []workloadinterface.IMetadata, remaining *int, include func(workloadinterface.IMetadata) bool) ([]workloadinterface.IMetadata, bool) {
	if remaining == nil || *remaining < 0 {
		return nil, false
	}
	count := 0
	for _, resource := range resources {
		if resource != nil && include(resource) {
			count++
			if count > *remaining {
				return nil, false
			}
		}
	}
	filtered := make([]workloadinterface.IMetadata, 0, count)
	for _, resource := range resources {
		if resource != nil && include(resource) {
			filtered = append(filtered, resource)
		}
	}
	*remaining -= count
	return filtered, true
}

type referenceTargetKey struct {
	group, kind, namespace, name string
}

func referenceTargetIndexBounded(resources []workloadinterface.IMetadata, remaining *int) (map[referenceTargetKey]struct{}, bool) {
	if remaining == nil || *remaining < 0 {
		return nil, false
	}
	count := 0
	for _, resource := range resources {
		if resource != nil && isSupportedReferenceTarget(resource) {
			count++
			if count > *remaining {
				return nil, false
			}
		}
	}
	index := make(map[referenceTargetKey]struct{}, count)
	for _, target := range resources {
		if target == nil {
			continue
		}
		group, supported := referenceTargetResourceGroup(target)
		if supported {
			index[referenceTargetKey{group: group, kind: target.GetKind(), namespace: target.GetNamespace(), name: target.GetName()}] = struct{}{}
		}
	}
	*remaining -= count
	return index, true
}

func isSupportedReferenceTarget(resource workloadinterface.IMetadata) bool {
	_, supported := referenceTargetResourceGroup(resource)
	return supported
}

func referenceTargetExists(index map[referenceTargetKey]struct{}, reference crossNamespaceReference) bool {
	_, exists := index[referenceTargetKey{group: reference.group, kind: reference.kind, namespace: reference.namespace, name: reference.name}]
	return exists
}

func referenceTargetResourceGroup(resource workloadinterface.IMetadata) (string, bool) {
	if resource == nil {
		return "", false
	}
	apiVersion, ok := resource.GetObject()["apiVersion"].(string)
	if !ok {
		return "", false
	}
	groupVersion, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || groupVersion.Version == "" {
		return "", false
	}
	_, supported := referenceTargetRequirement(crossNamespaceReference{group: groupVersion.Group, kind: resource.GetKind()})
	return groupVersion.Group, supported
}

func catalogEvidence(resource workloadinterface.IMetadata) map[string]any {
	return map[string]any{"kind": resource.GetKind(), "namespace": resource.GetNamespace(), "name": resource.GetName(), "id": resource.GetID()}
}

func fairCatalogQuota(remaining, targets int) int {
	if remaining <= 0 || targets <= 0 {
		return 0
	}
	return remaining / targets
}

func catalogDirectRulesBounded(index *rbacgraph.Index, subject rbacgraph.Subject, maxWork int) ([]rbacgraph.ScopedRule, int, bool) {
	if maxWork < 0 {
		return nil, 0, false
	}
	rules, truncated, used := index.DirectRulesBoundedWithWork(subject, maxWork)
	if truncated {
		return nil, maxWork, false
	}
	if used > maxWork {
		return nil, maxWork, false
	}
	for _, scoped := range rules {
		cost := len(scoped.Rule.Verbs) + len(scoped.Rule.APIGroups) + len(scoped.Rule.Resources) + len(scoped.Rule.ResourceNames)
		if cost > maxWork-used {
			return nil, maxWork, false
		}
		used += cost
	}
	return rules, used, true
}

func nestedSliceNoCopyBounded(object map[string]any, remaining *int, fields ...string) ([]any, bool, bool) {
	value, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil || !found {
		return nil, false, true
	}
	values, ok := value.([]any)
	if !ok {
		return nil, false, true
	}
	if !consumeCatalogNodes(remaining, len(values)) {
		return nil, true, false
	}
	return values, true, true
}

func nestedStringMapNoCopyBounded(object map[string]any, remaining *int, fields ...string) (map[string]string, bool, bool) {
	value, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil || !found {
		return nil, false, true
	}
	switch values := value.(type) {
	case map[string]string:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, true, false
		}
		return values, true, true
	case map[string]any:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, true, false
		}
		out := make(map[string]string, len(values))
		for key, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, false, true
			}
			out[key] = text
		}
		return out, true, true
	default:
		return nil, false, true
	}
}

func stringValuesBounded(value any, remaining *int) ([]string, bool) {
	switch values := value.(type) {
	case []string:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, false
		}
		return values, true
	case []any:
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, false
		}
		out := make([]string, 0, len(values))
		for _, value := range values {
			if text, ok := value.(string); ok {
				out = append(out, text)
			}
		}
		return out, true
	default:
		return nil, true
	}
}

func admissionMatchConditionsApply(object map[string]any, remaining *int, fields ...string) (bool, bool, bool) {
	raw, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil {
		return false, false, true
	}
	if !found {
		return true, true, true
	}
	conditions, ok := raw.([]any)
	if !ok {
		return false, false, true
	}
	if !consumeCatalogNodes(remaining, len(conditions)) {
		return false, false, false
	}
	unresolved := false
	for _, rawCondition := range conditions {
		condition, ok := rawCondition.(map[string]any)
		if !ok {
			unresolved = true
			continue
		}
		expression, ok := condition["expression"].(string)
		if !ok {
			unresolved = true
			continue
		}
		switch strings.TrimSpace(expression) {
		case "false":
			return false, true, true
		case "true":
		default:
			unresolved = true
		}
	}
	if unresolved {
		return false, false, true
	}
	return true, true, true
}

type admissionSelectorConstraints struct {
	namespaceDisjoint       bool
	objectDisjoint          bool
	policyNamespaceLabels   map[string]string
	bindingNamespaceLabels  map[string]string
	policyNamespacePresent  bool
	bindingNamespacePresent bool
}

func admissionSelectorConstraintsForPair(policy, binding map[string]any, remaining *int) (admissionSelectorConstraints, bool, bool) {
	constraints := admissionSelectorConstraints{}
	for _, field := range []string{"namespaceSelector", "objectSelector"} {
		left, leftFound, leftConclusive, complete := admissionSelectorMatchLabels(policy, remaining, "spec", "matchConstraints", field)
		if !complete {
			return admissionSelectorConstraints{}, false, false
		}
		right, rightFound, rightConclusive, complete := admissionSelectorMatchLabels(binding, remaining, "spec", "matchResources", field)
		if !complete {
			return admissionSelectorConstraints{}, false, false
		}
		if !leftConclusive || !rightConclusive {
			return admissionSelectorConstraints{}, false, true
		}
		if !leftFound || !rightFound {
			if field == "namespaceSelector" {
				constraints.policyNamespaceLabels = left
				constraints.bindingNamespaceLabels = right
				constraints.policyNamespacePresent = leftFound
				constraints.bindingNamespacePresent = rightFound
			}
		} else if field == "namespaceSelector" {
			constraints.policyNamespaceLabels = left
			constraints.bindingNamespaceLabels = right
			constraints.policyNamespacePresent = true
			constraints.bindingNamespacePresent = true
		}
		for key, leftValue := range left {
			if rightValue, ok := right[key]; ok && rightValue != leftValue {
				if field == "namespaceSelector" {
					constraints.namespaceDisjoint = true
				} else {
					constraints.objectDisjoint = true
				}
				break
			}
		}
	}
	return constraints, true, true
}

func admissionSelectorMatchLabels(object map[string]any, remaining *int, fields ...string) (map[string]string, bool, bool, bool) {
	raw, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil {
		return nil, false, false, true
	}
	if !found || raw == nil {
		return nil, false, true, true
	}
	selector, ok := raw.(map[string]any)
	if !ok {
		return nil, true, false, true
	}
	if !consumeCatalogNodes(remaining, len(selector)) {
		return nil, true, false, false
	}
	if expressions, present := selector["matchExpressions"]; present {
		values, ok := expressions.([]any)
		if !ok {
			return nil, true, false, true
		}
		if !consumeCatalogNodes(remaining, len(values)) {
			return nil, true, false, false
		}
		if len(values) > 0 {
			return nil, true, false, true
		}
	}
	rawLabels, present := selector["matchLabels"]
	if !present {
		return map[string]string{}, true, true, true
	}
	labels, ok := rawLabels.(map[string]any)
	if !ok {
		return nil, true, false, true
	}
	if !consumeCatalogNodes(remaining, len(labels)) {
		return nil, true, false, false
	}
	out := make(map[string]string, len(labels))
	for key, rawValue := range labels {
		value, ok := rawValue.(string)
		if !ok {
			return nil, true, false, true
		}
		out[key] = value
	}
	return out, true, true, true
}

type admissionParameterKey struct {
	group string
	kind  string
	name  string
}

type admissionParameterLookup struct {
	initialized bool
	candidates  map[admissionParameterKey][]workloadinterface.IMetadata
	namespaces  map[string]workloadinterface.IMetadata
}

func (r *KubescapeRuntime) initializeAdmissionParameterLookup(lookup *admissionParameterLookup, remaining *int) bool {
	if lookup.initialized {
		return true
	}
	if !consumeCatalogNodes(remaining, len(r.resources)) {
		return false
	}
	lookup.initialized = true
	lookup.candidates = make(map[admissionParameterKey][]workloadinterface.IMetadata)
	lookup.namespaces = make(map[string]workloadinterface.IMetadata)
	for _, resource := range r.resources {
		if resource == nil {
			continue
		}
		apiVersion, ok := resource.GetObject()["apiVersion"].(string)
		if !ok {
			continue
		}
		groupVersion, err := schema.ParseGroupVersion(apiVersion)
		if err != nil || groupVersion.Version == "" {
			continue
		}
		key := admissionParameterKey{group: groupVersion.Group, kind: resource.GetKind(), name: resource.GetName()}
		lookup.candidates[key] = append(lookup.candidates[key], resource)
		if key.group == "" && key.kind == "Namespace" && resource.GetName() != "" {
			current := lookup.namespaces[resource.GetName()]
			if current == nil || resource.GetID() < current.GetID() {
				lookup.namespaces[resource.GetName()] = resource
			}
		}
	}
	return true
}

func (r *KubescapeRuntime) admissionParametersAvailable(
	policy, binding workloadinterface.IMetadata,
	selectors admissionSelectorConstraints,
	lookup *admissionParameterLookup,
	remaining *int,
) (bool, bool, bool) {
	rawKind, found, err := unstructured.NestedFieldNoCopy(policy.GetObject(), "spec", "paramKind")
	if err != nil {
		return false, false, true
	}
	if !found {
		return true, true, true
	}
	paramKind, ok := rawKind.(map[string]any)
	if !ok {
		return false, false, true
	}
	apiVersion, apiOK := paramKind["apiVersion"].(string)
	kind, kindOK := paramKind["kind"].(string)
	groupVersion, parseErr := schema.ParseGroupVersion(apiVersion)
	if !apiOK || !kindOK || kind == "" || parseErr != nil {
		return false, false, true
	}
	rawRef, found, err := unstructured.NestedFieldNoCopy(binding.GetObject(), "spec", "paramRef")
	if err != nil || !found {
		return false, false, true
	}
	paramRef, ok := rawRef.(map[string]any)
	if !ok {
		return false, false, true
	}
	name, nameOK := paramRef["name"].(string)
	if !nameOK || name == "" {
		return false, false, true
	}
	namespace, _ := paramRef["namespace"].(string)
	if !r.initializeAdmissionParameterLookup(lookup, remaining) {
		return false, false, false
	}
	candidates := lookup.candidates[admissionParameterKey{group: groupVersion.Group, kind: kind, name: name}]
	if !consumeCatalogNodes(remaining, len(candidates)) {
		return false, false, false
	}
	for _, resource := range candidates {
		if namespace != "" {
			if resource.GetNamespace() == namespace {
				return true, true, true
			}
			continue
		}
		if resource.GetNamespace() == "" {
			return true, true, true
		}
		if !selectors.policyNamespacePresent && !selectors.bindingNamespacePresent {
			return true, true, true
		}
		if complete, _ := r.collectionComplete(namespaceRequirement); !complete {
			return false, false, true
		}
		namespaceResource := lookup.namespaces[resource.GetNamespace()]
		if namespaceResource == nil {
			return false, false, true
		}
		labels, found, err := unstructured.NestedStringMap(namespaceResource.GetObject(), "metadata", "labels")
		if err != nil || (!found && (len(selectors.policyNamespaceLabels) > 0 || len(selectors.bindingNamespaceLabels) > 0)) {
			return false, false, true
		}
		if labelsContainAll(labels, selectors.policyNamespaceLabels) && labelsContainAll(labels, selectors.bindingNamespaceLabels) {
			return true, true, true
		}
	}
	return false, false, true
}

func labelsContainAll(labels, required map[string]string) bool {
	return labelsContain(labels, required)
}

func admissionRuleTargetsWorkload(operations, groups, resources []string) bool {
	operationMatches := false
	for _, operation := range operations {
		switch strings.ToUpper(operation) {
		case "*", "CREATE", "UPDATE":
			operationMatches = true
		}
	}
	if !operationMatches {
		return false
	}
	for _, group := range groups {
		for _, resource := range resources {
			if admissionResourceTargetsWorkload(group, resource) {
				return true
			}
		}
	}
	return false
}

func (r *KubescapeRuntime) admissionWebhookRuleTargetsWorkload(operations, groups, versions, resources []string, matchPolicy string) (bool, bool) {
	if !admissionRuleTargetsWorkload(operations, groups, resources) {
		return false, true
	}
	if matchPolicy != "Exact" && matchPolicy != "Equivalent" {
		return false, false
	}
	for gvr, listed := range r.session.ListedGVRs {
		if !listed {
			continue
		}
		group, version, resource, ok := parseCatalogGVR(gvr)
		if !ok || !admissionResourceTargetsWorkload(group, resource) {
			continue
		}
		for _, ruleGroup := range groups {
			for _, ruleResource := range resources {
				if matchPolicy == "Exact" {
					if admissionValueMatches([]string{ruleGroup}, group) &&
						admissionWebhookResourceServed(ruleResource, resource) &&
						admissionValueMatches(versions, version) {
						return true, true
					}
					continue
				}
				if admissionEquivalentWorkloadResource(ruleGroup, ruleResource, group, resource) &&
					r.admissionWebhookRuleVersionServed(ruleGroup, ruleResource, versions) {
					return true, true
				}
			}
		}
	}
	// ListedGVRs records APIs that were actually queried, not the complete API
	// discovery document. Absence therefore cannot prove that an otherwise
	// workload-targeting version is not served.
	return false, false
}

func (r *KubescapeRuntime) admissionWebhookRuleVersionServed(group, resource string, versions []string) bool {
	for gvr, listed := range r.session.ListedGVRs {
		if !listed {
			continue
		}
		servedGroup, servedVersion, servedResource, ok := parseCatalogGVR(gvr)
		if ok && admissionValueMatches([]string{group}, servedGroup) &&
			admissionWebhookResourceServed(resource, servedResource) &&
			admissionValueMatches(versions, servedVersion) &&
			admissionResourceTargetsWorkload(servedGroup, servedResource) {
			return true
		}
	}
	return false
}

func parseCatalogGVR(value string) (string, string, string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(value, "/") {
		parts := strings.Split(strings.TrimPrefix(value, "/"), "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return "", parts[0], parts[1], true
		}
		return "", "", "", false
	}
	parts := strings.Split(value, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

func admissionEquivalentWorkloadResource(ruleGroup, ruleResource, actualGroup, actualResource string) bool {
	if !admissionWebhookResourceServed(ruleResource, actualResource) {
		return false
	}
	if ruleGroup == "*" || ruleGroup == actualGroup {
		return true
	}
	if (ruleGroup == "apps" || ruleGroup == "extensions") &&
		(actualGroup == "apps" || actualGroup == "extensions") {
		return slices.Contains([]string{"deployments", "replicasets", "statefulsets", "daemonsets"}, actualResource)
	}
	return false
}

func admissionWebhookResourceServed(ruleResource, servedResource string) bool {
	return admissionResourcePatternMatches(ruleResource, servedResource) ||
		(servedResource == "pods" && admissionResourcePatternMatches(ruleResource, "pods/ephemeralcontainers"))
}

type admissionWorkloadRule struct {
	operations []string
	groups     []string
	versions   []string
	resources  []string
	names      []string
	exclusions []admissionWorkloadRule
}

type admissionWorkloadResourceGroup struct {
	group     string
	resources []string
}

var admissionWorkloadResourceGroups = []admissionWorkloadResourceGroup{
	{group: "", resources: []string{"pods", "pods/ephemeralcontainers", "replicationcontrollers"}},
	{group: "apps", resources: []string{"deployments", "replicasets", "statefulsets", "daemonsets"}},
	{group: "extensions", resources: []string{"deployments", "replicasets", "statefulsets", "daemonsets"}},
	{group: "batch", resources: []string{"jobs", "cronjobs"}},
}

func admissionWorkloadRulesOverlap(left, right []admissionWorkloadRule, remaining *int) (bool, bool) {
	return admissionWorkloadRulesOverlapWithSelectors(left, right, admissionSelectorConstraints{}, remaining)
}

func admissionWorkloadRulesOverlapWithSelectors(left, right []admissionWorkloadRule, selectors admissionSelectorConstraints, remaining *int) (bool, bool) {
	if selectors.namespaceDisjoint {
		return false, true
	}
	for _, a := range left {
		for _, b := range right {
			if !consumeCatalogNodes(remaining, 1) {
				return false, false
			}
			versions, complete := admissionVersionIntersection(a.versions, b.versions, remaining)
			if !complete {
				return false, false
			}
			if len(versions) == 0 {
				continue
			}
			for _, operation := range []string{"CREATE", "UPDATE"} {
				// Admission object selectors are tested against either oldObject or
				// the new object. Conflicting selectors therefore remain compatible
				// for an UPDATE that transitions between the two label sets, but not
				// for CREATE, which has only the new object.
				if selectors.objectDisjoint && operation != "UPDATE" {
					continue
				}
				leftMatches, complete := admissionValueMatchesBounded(a.operations, operation, remaining)
				if !complete {
					return false, false
				}
				rightMatches, complete := admissionValueMatchesBounded(b.operations, operation, remaining)
				if !complete {
					return false, false
				}
				if !leftMatches || !rightMatches {
					continue
				}
				for _, workloadGroup := range admissionWorkloadResourceGroups {
					for _, resource := range workloadGroup.resources {
						for _, version := range versions {
							if !consumeCatalogNodes(remaining, 1) {
								return false, false
							}
							leftMatches, complete := admissionRuleMatchesRequest(a, operation, workloadGroup.group, version, resource, remaining)
							if !complete {
								return false, false
							}
							rightMatches, complete := admissionRuleMatchesRequest(b, operation, workloadGroup.group, version, resource, remaining)
							if !complete {
								return false, false
							}
							if leftMatches && rightMatches {
								nameExists, complete := admissionRequestNameExists(a, b, operation, workloadGroup.group, version, resource, remaining)
								if !complete {
									return false, false
								}
								if nameExists {
									return true, true
								}
							}
						}
					}
				}
			}
		}
	}
	return false, true
}

func admissionRequestNameExists(a, b admissionWorkloadRule, operation, group, version, resource string, remaining *int) (bool, bool) {
	if len(a.names) == 0 && len(b.names) == 0 {
		leftExcludesAll, complete := admissionRequestNameExcluded(a.exclusions, operation, group, version, resource, "", remaining)
		if !complete {
			return false, false
		}
		rightExcludesAll, complete := admissionRequestNameExcluded(b.exclusions, operation, group, version, resource, "", remaining)
		if !complete {
			return false, false
		}
		// Finite named exclusions cannot exhaust the unbounded object-name domain.
		return !leftExcludesAll && !rightExcludesAll, true
	}
	candidates, other := a.names, b.names
	if len(candidates) == 0 || (len(other) > 0 && len(other) < len(candidates)) {
		candidates, other = other, candidates
	}
	for _, name := range candidates {
		if !consumeCatalogNodes(remaining, 1) {
			return false, false
		}
		if len(other) > 0 {
			if !consumeCatalogNodes(remaining, len(other)) {
				return false, false
			}
			if !slices.Contains(other, name) {
				continue
			}
		}
		leftExcluded, complete := admissionRequestNameExcluded(a.exclusions, operation, group, version, resource, name, remaining)
		if !complete {
			return false, false
		}
		rightExcluded, complete := admissionRequestNameExcluded(b.exclusions, operation, group, version, resource, name, remaining)
		if !complete {
			return false, false
		}
		if !leftExcluded && !rightExcluded {
			return true, true
		}
	}
	return false, true
}

func admissionVersionIntersection(left, right []string, remaining *int) ([]string, bool) {
	if !consumeCatalogNodes(remaining, len(left)+len(right)) {
		return nil, false
	}
	leftWildcard := slices.Contains(left, "*")
	rightWildcard := slices.Contains(right, "*")
	if leftWildcard && rightWildcard {
		return []string{"v1"}, true
	}
	seen := map[string]bool{}
	rightValues := make(map[string]struct{}, len(right))
	for _, version := range right {
		rightValues[version] = struct{}{}
	}
	for _, version := range left {
		_, inRight := rightValues[version]
		if version != "*" && (rightWildcard || inRight) {
			seen[version] = true
		}
	}
	if leftWildcard {
		for _, version := range right {
			if version != "*" {
				seen[version] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen)), true
}

func admissionRuleMatchesRequest(rule admissionWorkloadRule, operation, group, version, resource string, remaining *int) (bool, bool) {
	if !consumeCatalogNodes(remaining, len(rule.operations)+len(rule.groups)+len(rule.versions)+len(rule.resources)) {
		return false, false
	}
	return admissionValueMatches(rule.operations, operation) &&
		admissionValueMatches(rule.groups, group) &&
		admissionValueMatches(rule.versions, version) &&
		admissionResourceValueMatches(rule.resources, resource), true
}

func admissionRequestNameExcluded(exclusions []admissionWorkloadRule, operation, group, version, resource, name string, remaining *int) (bool, bool) {
	for _, exclusion := range exclusions {
		if !consumeCatalogNodes(remaining, 1) {
			return false, false
		}
		matches, complete := admissionRuleMatchesRequest(exclusion, operation, group, version, resource, remaining)
		if !complete {
			return false, false
		}
		if !matches {
			continue
		}
		if len(exclusion.names) == 0 {
			return true, true
		}
		if name != "" {
			if !consumeCatalogNodes(remaining, len(exclusion.names)) {
				return false, false
			}
			if slices.Contains(exclusion.names, name) {
				return true, true
			}
		}
	}
	return false, true
}

func admissionValueMatches(values []string, candidate string) bool {
	return slices.Contains(values, "*") || slices.Contains(values, candidate)
}

func admissionValueMatchesBounded(values []string, candidate string, remaining *int) (bool, bool) {
	if !consumeCatalogNodes(remaining, len(values)) {
		return false, false
	}
	return admissionValueMatches(values, candidate), true
}

func admissionResourceValueMatches(values []string, candidate string) bool {
	for _, value := range values {
		if admissionResourcePatternMatches(value, candidate) {
			return true
		}
	}
	return false
}

func admissionResourceTargetsWorkload(group, resource string) bool {
	for _, resourceGroup := range admissionWorkloadResourceGroups {
		if group != "*" && group != resourceGroup.group {
			continue
		}
		for _, workloadResource := range resourceGroup.resources {
			if admissionResourcePatternMatches(resource, workloadResource) {
				return true
			}
		}
	}
	return false
}

func admissionResourcePatternMatches(pattern, candidate string) bool {
	if pattern == "*/*" {
		return true
	}
	if pattern == "*" {
		return !strings.Contains(candidate, "/")
	}
	if pattern == candidate {
		return true
	}
	patternResource, patternSubresource, patternHasSubresource := strings.Cut(pattern, "/")
	candidateResource, candidateSubresource, candidateHasSubresource := strings.Cut(candidate, "/")
	if !patternHasSubresource || !candidateHasSubresource {
		return false
	}
	return (patternResource == "*" || patternResource == candidateResource) &&
		(patternSubresource == "*" || patternSubresource == candidateSubresource)
}

func admissionStringList(rule map[string]any, field string, remaining *int) ([]string, bool, bool) {
	raw, present := rule[field]
	if !present {
		return nil, true, false
	}
	var values []string
	switch typed := raw.(type) {
	case []string:
		if !consumeCatalogNodes(remaining, len(typed)) {
			return nil, false, false
		}
		values = typed
	case []any:
		if !consumeCatalogNodes(remaining, len(typed)) {
			return nil, false, false
		}
		values = make([]string, 0, len(typed))
		for _, value := range typed {
			text, ok := value.(string)
			if !ok {
				return nil, true, false
			}
			values = append(values, text)
		}
	default:
		return nil, true, false
	}
	return values, true, true
}

func admissionOptionalStringList(rule map[string]any, field string, remaining *int) ([]string, bool, bool) {
	if _, present := rule[field]; !present {
		return nil, true, true
	}
	return admissionStringList(rule, field, remaining)
}

func admissionResourceRulesWorkloadConstraints(object map[string]any, remaining *int, missingMatchesAll bool, fields ...string) ([]admissionWorkloadRule, bool, bool) {
	raw, found, err := unstructured.NestedFieldNoCopy(object, fields...)
	if err != nil {
		return nil, false, true
	}
	var matched []admissionWorkloadRule
	conclusive := true
	if !found {
		if missingMatchesAll {
			matched = []admissionWorkloadRule{{operations: []string{"*"}, groups: []string{"*"}, versions: []string{"*"}, resources: []string{"*"}}}
		} else {
			return nil, false, true
		}
	} else {
		rules, ok := raw.([]any)
		if !ok || len(rules) == 0 {
			return nil, false, true
		}
		if !consumeCatalogNodes(remaining, len(rules)) {
			return nil, false, false
		}
		for _, rawRule := range rules {
			rule, ok := rawRule.(map[string]any)
			if !ok {
				conclusive = false
				continue
			}
			operations, complete, valid := admissionStringList(rule, "operations", remaining)
			if !complete {
				return nil, false, false
			}
			groups, complete, groupsValid := admissionStringList(rule, "apiGroups", remaining)
			if !complete {
				return nil, false, false
			}
			resources, complete, resourcesValid := admissionStringList(rule, "resources", remaining)
			if !complete {
				return nil, false, false
			}
			versions, complete, versionsValid := admissionStringList(rule, "apiVersions", remaining)
			if !complete {
				return nil, false, false
			}
			if _, present := rule["apiVersions"]; !present {
				versions, versionsValid = []string{"*"}, true
			}
			names, complete, namesValid := admissionOptionalStringList(rule, "resourceNames", remaining)
			if !complete {
				return nil, false, false
			}
			if !valid || !groupsValid || !resourcesValid || !versionsValid || !namesValid {
				conclusive = false
				continue
			}
			if scope, present := rule["scope"]; present {
				text, ok := scope.(string)
				if !ok {
					conclusive = false
					continue
				}
				if text == "Cluster" {
					continue
				}
				if text != "" && text != "*" && text != "Namespaced" {
					conclusive = false
					continue
				}
			}
			if admissionRuleTargetsWorkload(operations, groups, resources) {
				matched = append(matched, admissionWorkloadRule{operations: operations, groups: groups, versions: versions, resources: resources, names: names})
			}
		}
	}
	if len(matched) == 0 {
		return nil, conclusive, true
	}
	excludeFields := append([]string(nil), fields...)
	excludeFields[len(excludeFields)-1] = "excludeResourceRules"
	rawExcluded, excludedFound, excludedErr := unstructured.NestedFieldNoCopy(object, excludeFields...)
	if excludedErr != nil {
		return nil, false, true
	}
	if !excludedFound {
		return matched, conclusive, true
	}
	excluded, ok := rawExcluded.([]any)
	if !ok {
		return nil, false, true
	}
	if !consumeCatalogNodes(remaining, len(excluded)) {
		return nil, false, false
	}
	var exclusions []admissionWorkloadRule
	for _, rawRule := range excluded {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			return nil, false, true
		}
		operations, complete, valid := admissionStringList(rule, "operations", remaining)
		if !complete {
			return nil, false, false
		}
		groups, complete, groupsValid := admissionStringList(rule, "apiGroups", remaining)
		if !complete {
			return nil, false, false
		}
		resources, complete, resourcesValid := admissionStringList(rule, "resources", remaining)
		if !complete {
			return nil, false, false
		}
		versions, complete, versionsValid := admissionStringList(rule, "apiVersions", remaining)
		if !complete {
			return nil, false, false
		}
		if _, present := rule["apiVersions"]; !present {
			versions, versionsValid = []string{"*"}, true
		}
		names, complete, namesValid := admissionOptionalStringList(rule, "resourceNames", remaining)
		if !complete {
			return nil, false, false
		}
		if !valid || !groupsValid || !resourcesValid || !versionsValid || !namesValid {
			return matched, false, true
		}
		if scope, present := rule["scope"]; present {
			text, ok := scope.(string)
			if !ok {
				return matched, false, true
			}
			if text == "Cluster" {
				continue
			}
			if text != "" && text != "*" && text != "Namespaced" {
				return matched, false, true
			}
		}
		if admissionRuleTargetsWorkload(operations, groups, resources) {
			exclusions = append(exclusions, admissionWorkloadRule{operations: operations, groups: groups, versions: versions, resources: resources, names: names})
		}
	}
	for i := range matched {
		matched[i].exclusions = exclusions
	}
	return matched, conclusive, true
}

func workloadPodSpec(resource workloadinterface.IMetadata) (*corev1.PodSpec, bool) {
	workload, ok := resource.(workloadinterface.IBasicWorkload)
	if !ok {
		return nil, false
	}
	spec, err := workload.GetPodSpec()
	return spec, err == nil && spec != nil
}

func (r *KubescapeRuntime) templateServiceAccountReadsSecrets(namespace string, spec *corev1.PodSpec, maxWork int) (bool, int, bool) {
	name := spec.ServiceAccountName
	if name == "" {
		name = "default"
	}
	if !r.rbac.HasServiceAccount(namespace, name) {
		return false, 0, true
	}
	subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: namespace, Name: name}
	rules, used, complete := catalogDirectRulesBounded(r.rbac, subject, maxWork)
	if !complete {
		return false, maxWork, false
	}
	for _, rule := range rules {
		base, nameMatch := policyRuleAllows(rule.Rule.Verbs, rule.Rule.APIGroups, rule.Rule.Resources, rule.Rule.ResourceNames, "get", "", "secrets", "")
		if base && (nameMatch || len(objectResourceNames(rule.Rule.ResourceNames)) > 0) {
			return true, used, true
		}
	}
	return false, used, true
}

func templateHasHostControl(spec *corev1.PodSpec) bool {
	if spec.HostNetwork || spec.HostPID || spec.HostIPC {
		return true
	}
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for i := range containers {
			securityContext := containers[i].SecurityContext
			if securityContext != nil && securityContext.Privileged != nil && *securityContext.Privileged {
				return true
			}
		}
	}
	for i := range spec.EphemeralContainers {
		securityContext := spec.EphemeralContainers[i].SecurityContext
		if securityContext != nil && securityContext.Privileged != nil && *securityContext.Privileged {
			return true
		}
	}
	for i := range spec.Volumes {
		if spec.Volumes[i].HostPath != nil {
			return true
		}
	}
	return false
}

func templateWritesStaticManifest(spec *corev1.PodSpec) (bool, bool) {
	hostPaths := map[string]string{}
	for i := range spec.Volumes {
		volume := spec.Volumes[i]
		if volume.HostPath != nil {
			hostPaths[volume.Name] = volume.HostPath.Path
		}
	}
	if len(hostPaths) == 0 {
		return false, false
	}
	unresolved := false
	checkMount := func(mount corev1.VolumeMount) bool {
		hostPath, found := hostPaths[mount.Name]
		if !found || mount.ReadOnly {
			return false
		}
		if mount.SubPathExpr != "" {
			unresolved = unresolved || pathContainsStaticManifestDirectory(hostPath)
			return false
		}
		effective, ok := literalSubPath(hostPath, mount.SubPath)
		if !ok {
			unresolved = true
			return false
		}
		return pathContainsStaticManifestDirectory(effective)
	}
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for i := range containers {
			for _, mount := range containers[i].VolumeMounts {
				if checkMount(mount) {
					return true, unresolved
				}
			}
		}
	}
	for i := range spec.EphemeralContainers {
		for _, mount := range spec.EphemeralContainers[i].VolumeMounts {
			if checkMount(mount) {
				return true, unresolved
			}
		}
	}
	return false, unresolved
}

func literalSubPath(hostPath, subPath string) (string, bool) {
	if subPath == "" {
		return path.Clean(hostPath), true
	}
	if path.IsAbs(subPath) {
		return "", false
	}
	for _, element := range strings.Split(subPath, "/") {
		if element == ".." {
			return "", false
		}
	}
	return path.Join(hostPath, subPath), true
}

func pathContainsStaticManifestDirectory(hostPath string) bool {
	clean := path.Clean(hostPath)
	const manifests = "/etc/kubernetes/manifests"
	return clean == manifests || clean == "/" || strings.HasPrefix(manifests, clean+"/") || strings.HasPrefix(clean, manifests+"/")
}

func labelsContain(labels, selector map[string]string) bool {
	for key, value := range selector {
		actual, found := labels[key]
		if !found || actual != value {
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
	return crossNamespaceReferencesForSource(value, sourceNamespace, remaining, false)
}

func crossNamespaceReferencesForSource(value any, sourceNamespace string, remaining *int, _ bool) ([]crossNamespaceReference, bool) {
	return crossNamespaceReferencesAt(value, sourceNamespace, "", remaining)
}

func crossNamespaceReferencesAt(value any, sourceNamespace, field string, remaining *int) ([]crossNamespaceReference, bool) {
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
		if referenceField(field) {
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
				kind, group = referenceDefaults(field, kind, group)
				if kind != "" || !referenceUsesNonGrantAuthorization(field) {
					references = append(references, crossNamespaceReference{namespace: namespace, name: name, kind: kind, group: group})
				}
			}
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			children, complete := crossNamespaceReferencesAt(value[key], sourceNamespace, key, remaining)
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
			children, complete := crossNamespaceReferencesAt(child, sourceNamespace, field, remaining)
			if !complete {
				return nil, false
			}
			references = append(references, children...)
		}
	}
	return references, true
}

func referenceField(field string) bool {
	field = strings.ToLower(strings.TrimSpace(field))
	return strings.HasSuffix(field, "ref") || strings.HasSuffix(field, "refs") ||
		field == "backends" || field == "parents"
}

func referenceDefaults(field, kind, group string) (string, string) {
	field = strings.ToLower(strings.TrimSpace(field))
	// Gateway parentRefs are authorized by the target Gateway listener's
	// allowedRoutes policy, not by ReferenceGrant.
	if referenceUsesNonGrantAuthorization(field) {
		return "", group
	}
	if kind != "" {
		return kind, group
	}
	switch field {
	case "backendref", "backendrefs", "backends", "serviceref", "servicerefs":
		return "Service", group
	case "certificateref", "certificaterefs", "secretref", "secretrefs":
		return "Secret", group
	case "configmapref", "configmaprefs":
		return "ConfigMap", group
	default:
		return "", group
	}
}

func referenceUsesNonGrantAuthorization(field string) bool {
	field = strings.ToLower(strings.TrimSpace(field))
	return field == "parentref" || field == "parentrefs" || field == "parents"
}

func referenceGranted(grants []workloadinterface.IMetadata, source workloadinterface.IMetadata, reference crossNamespaceReference, remaining *int) (bool, bool) {
	sourceGV, err := schema.ParseGroupVersion(stringValue(source.GetObject()["apiVersion"]))
	if err != nil {
		return false, true
	}
	for _, grant := range grants {
		if grant.GetNamespace() != reference.namespace {
			continue
		}
		from, _, complete := nestedSliceNoCopyBounded(grant.GetObject(), remaining, "spec", "from")
		if !complete {
			return false, false
		}
		to, _, complete := nestedSliceNoCopyBounded(grant.GetObject(), remaining, "spec", "to")
		if !complete {
			return false, false
		}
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
			if group == reference.group && kind == reference.kind && (!hasName || name == "" || name == reference.name) {
				return true, true
			}
		}
	}
	return false, true
}

type customOwnerDefinition struct {
	requirement gvrRequirement
	namespaced  bool
}

type customOwnerObjectKey struct {
	group, kind, namespace, name, uid string
}

type customControllerOwnerResolver struct {
	definitions map[string]customOwnerDefinition
	objects     map[customOwnerObjectKey]struct{}
}

func hasCustomControllerOwnerReference(owners []any) bool {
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

func (r *KubescapeRuntime) customControllerOwnerResolver(remaining *int) (*customControllerOwnerResolver, bool) {
	crds, complete := r.catalogResourcesBounded("CustomResourceDefinition", "apiextensions.k8s.io", remaining)
	if !complete {
		return nil, false
	}
	resolver := &customControllerOwnerResolver{
		definitions: make(map[string]customOwnerDefinition, len(crds)),
		objects:     map[customOwnerObjectKey]struct{}{},
	}
	for _, crd := range crds {
		group, groupFound, groupErr := unstructured.NestedString(crd.GetObject(), "spec", "group")
		kind, kindFound, kindErr := unstructured.NestedString(crd.GetObject(), "spec", "names", "kind")
		plural, pluralFound, pluralErr := unstructured.NestedString(crd.GetObject(), "spec", "names", "plural")
		scope, scopeFound, scopeErr := unstructured.NestedString(crd.GetObject(), "spec", "scope")
		if groupErr != nil || kindErr != nil || pluralErr != nil || scopeErr != nil ||
			!groupFound || !kindFound || !pluralFound || !scopeFound || group == "" || kind == "" || plural == "" {
			continue
		}
		var namespaced bool
		switch scope {
		case "Namespaced":
			namespaced = true
		case "Cluster":
			namespaced = false
		default:
			continue
		}
		resolver.definitions[group+"\x00"+kind] = customOwnerDefinition{
			requirement: gvrRequirement{group: group, resource: plural}, namespaced: namespaced,
		}
	}
	resources, complete := r.filteredResourcesBounded(remaining, func(resource workloadinterface.IMetadata) bool {
		apiVersion, ok := resource.GetObject()["apiVersion"].(string)
		groupVersion, err := schema.ParseGroupVersion(apiVersion)
		return ok && err == nil && customAPIGroup(groupVersion.Group)
	})
	if !complete {
		return nil, false
	}
	resolver.objects = make(map[customOwnerObjectKey]struct{}, len(resources))
	for _, resource := range resources {
		apiVersion, _ := resource.GetObject()["apiVersion"].(string)
		groupVersion, err := schema.ParseGroupVersion(apiVersion)
		if err != nil {
			continue
		}
		definition, found := resolver.definitions[groupVersion.Group+"\x00"+resource.GetKind()]
		if !found {
			continue
		}
		namespace := resource.GetNamespace()
		if definition.namespaced != (namespace != "") {
			continue
		}
		uid, found, err := unstructured.NestedString(resource.GetObject(), "metadata", "uid")
		if err != nil || !found || uid == "" || resource.GetName() == "" {
			continue
		}
		resolver.objects[customOwnerObjectKey{
			group: groupVersion.Group, kind: resource.GetKind(), namespace: namespace,
			name: resource.GetName(), uid: uid,
		}] = struct{}{}
	}
	return resolver, true
}

func (r *customControllerOwnerResolver) resolvesCustomControllerOwner(runtime *KubescapeRuntime, owners []any, childNamespace string) (bool, bool, string) {
	incompleteReason := ""
	for _, raw := range owners {
		owner, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		controller, found, err := unstructured.NestedBool(owner, "controller")
		if err != nil || !found || !controller {
			continue
		}
		apiVersion, apiVersionOK := owner["apiVersion"].(string)
		kind, kindOK := owner["kind"].(string)
		name, nameOK := owner["name"].(string)
		uid, uidOK := owner["uid"].(string)
		groupVersion, parseErr := schema.ParseGroupVersion(apiVersion)
		if !apiVersionOK || parseErr != nil || !customAPIGroup(groupVersion.Group) {
			continue
		}
		if !kindOK || !nameOK || !uidOK || kind == "" || name == "" || uid == "" {
			if incompleteReason == "" {
				incompleteReason = "controller_owner_reference_invalid"
			}
			continue
		}
		definition, exists := r.definitions[groupVersion.Group+"\x00"+kind]
		if !exists {
			// Only a complete CRD inventory proves that an absent definition is
			// stale. A partial CRD snapshot cannot establish the owner's scope/GVR.
			if complete, reason := runtime.collectionComplete(crdRequirement); !complete {
				if incompleteReason == "" {
					incompleteReason = reason
				}
			}
			continue
		}
		namespace := ""
		if definition.namespaced {
			namespace = childNamespace
		}
		if _, exists := r.objects[customOwnerObjectKey{
			group: groupVersion.Group, kind: kind, namespace: namespace, name: name, uid: uid,
		}]; exists {
			return true, true, ""
		}
		if complete, reason := runtime.collectionComplete(definition.requirement); !complete {
			if incompleteReason == "" {
				incompleteReason = reason
			}
		}
	}
	if incompleteReason != "" {
		return false, false, incompleteReason
	}
	return false, true, ""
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
