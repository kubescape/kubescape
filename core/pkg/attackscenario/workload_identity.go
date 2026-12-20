package attackscenario

import (
	"sort"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
)

const (
	maxAttackScenarioWorkloadIdentityResources      = 16384
	maxWorkloadIdentityNameLimitedEvidence          = 16
	maxWorkloadIdentityResourceNamesPerEvidenceItem = 16
)

var workloadIdentityRequirements = map[string]gvrRequirement{
	"CronJob":     {group: "batch", resource: "cronjobs"},
	"DaemonSet":   {group: "apps", resource: "daemonsets"},
	"Deployment":  {group: "apps", resource: "deployments"},
	"ReplicaSet":  {group: "apps", resource: "replicasets"},
	"StatefulSet": {group: "apps", resource: "statefulsets"},
}

// evaluateWorkloadTemplateServiceAccount reports whether one collected
// workload template selects a ServiceAccount whose already-indexed direct RBAC
// rules allow the requested operation. It composes objects from the completed
// scan session and performs no API request or mutation.
func (r *KubescapeRuntime) evaluateWorkloadTemplateServiceAccount(args map[string]any) FactResult {
	return r.evaluateWorkloadTemplateServiceAccountWithRuleBudget(args, maxAttackScenarioRBACEscalationNodes)
}

func (r *KubescapeRuntime) evaluateWorkloadTemplateServiceAccountWithRuleBudget(args map[string]any, ruleBudget int) FactResult {
	allowSuspended := false
	if raw, present := args["allow_suspended"]; present {
		value, ok := raw.(bool)
		if !ok {
			return invalidFact("invalid_allow_suspended")
		}
		allowSuspended = value
	}
	kind, kindOK := optionalStringArg(args, "kind")
	_, kindPresent := args["kind"]
	if kindPresent && !kindOK {
		return invalidFact("invalid_workload_kind")
	}
	workloadValue, workloadPresent := args["workload"]
	workload := r.findResource(workloadValue)
	if workloadPresent && workload == nil {
		return invalidFact("invalid_workload_reference")
	}
	if workload != nil {
		if kindOK && kind != "" && workload.GetKind() != kind {
			return invalidFact("workload_kind_mismatch")
		}
		kind = workload.GetKind()
	} else if !kindOK || kind == "" {
		return invalidFact("invalid_workload_kind")
	}
	requirement, supported := workloadIdentityRequirements[kind]
	if !supported {
		return invalidFact("unsupported_workload_kind")
	}
	if workload != nil && !isAPIGroup(workload, requirement.group) {
		return invalidFact("unsupported_workload_group")
	}
	query, ok := parseRBACPermissionQuery(args)
	if !ok || query.scope == "cluster" {
		return invalidFact("invalid_workload_identity_query")
	}
	if complete, reason := r.scopeComplete(); !complete {
		return unknownFact(reason, map[string]any{"fact": "workload.templateServiceAccountAllows"})
	}
	requirements := append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)
	if workload == nil {
		// A kind-wide search needs a complete LIST for that kind. A pinned
		// workload has already been resolved from the retained snapshot and can
		// be evaluated without claiming coverage of the unobserved remainder.
		requirements = append([]gvrRequirement{requirement}, requirements...)
	}
	if readiness := r.require("workload.templateServiceAccountAllows", requirements...); readiness.Status != ProviderReady {
		return unknownFact(readiness.Reason, map[string]any{"fact": "workload.templateServiceAccountAllows"})
	}
	if len(r.resources) > maxAttackScenarioWorkloadIdentityResources {
		return unknownFact("workload_identity_input_too_wide", map[string]any{"limit": maxAttackScenarioWorkloadIdentityResources})
	}

	resources := make([]workloadinterface.IMetadata, 0)
	serviceAccounts := map[string]struct{}{}
	for _, resource := range r.resources {
		if resource != nil && resource.GetKind() == kind && isAPIGroup(resource, requirement.group) &&
			(workload == nil || resource.GetID() == workload.GetID()) {
			resources = append(resources, resource)
		}
		if isCoreServiceAccount(resource) {
			serviceAccounts[resource.GetNamespace()+"/"+resource.GetName()] = struct{}{}
		}
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].GetID() < resources[j].GetID() })

	type workloadIdentityCandidate struct {
		resource workloadinterface.IMetadata
		subject  rbacgraph.Subject
		query    rbacPermissionQuery
	}
	candidates := make([]workloadIdentityCandidate, 0, len(resources))
	candidatesBySubject := make(map[rbacgraph.Subject]workloadIdentityCandidate)
	var candidateUncertainty *FactResult
	rememberCandidateUncertainty := func(reason string, resource workloadinterface.IMetadata) {
		if candidateUncertainty != nil {
			return
		}
		result := unknownFact(reason, map[string]any{"workload": resourceValue(resource)})
		candidateUncertainty = &result
	}
	for _, resource := range resources {
		if query.namespace != "" && resource.GetNamespace() != query.namespace {
			continue
		}
		if kind == "CronJob" && !allowSuspended {
			suspended, found, err := unstructured.NestedBool(resource.GetObject(), "spec", "suspend")
			if err != nil {
				rememberCandidateUncertainty("workload_schedule_state_invalid", resource)
				continue
			}
			if found && suspended {
				continue
			}
		}
		workload, ok := resource.(workloadinterface.IBasicWorkload)
		if !ok {
			rememberCandidateUncertainty("workload_pod_spec_unavailable", resource)
			continue
		}
		spec, err := workload.GetPodSpec()
		if err != nil || spec == nil {
			rememberCandidateUncertainty("workload_pod_spec_unavailable", resource)
			continue
		}
		serviceAccountName := spec.ServiceAccountName
		if serviceAccountName == "" {
			serviceAccountName = "default"
		}
		if _, exists := serviceAccounts[resource.GetNamespace()+"/"+serviceAccountName]; !exists {
			continue
		}
		subject := rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: resource.GetNamespace(), Name: serviceAccountName}
		workloadQuery := query
		workloadQuery.namespace = resource.GetNamespace()
		candidate := workloadIdentityCandidate{resource: resource, subject: subject, query: workloadQuery}
		candidates = append(candidates, candidate)
		if current, exists := candidatesBySubject[subject]; !exists || resource.GetID() < current.resource.GetID() {
			candidatesBySubject[subject] = candidate
		}
	}
	subjectCandidates := make([]workloadIdentityCandidate, 0, len(candidatesBySubject))
	for _, candidate := range candidatesBySubject {
		subjectCandidates = append(subjectCandidates, candidate)
	}
	sort.Slice(subjectCandidates, func(i, j int) bool {
		return subjectCandidates[i].subject.String() < subjectCandidates[j].subject.String()
	})

	var nameLimited []any
	nameLimitedFound := false
	nameLimitedTruncated := false
	type directRuleObservation struct {
		rules     []rbacgraph.ScopedRule
		truncated bool
	}
	directRulesBySubject := make(map[rbacgraph.Subject]directRuleObservation, len(subjectCandidates))
	ruleBudgetReached := false
	truncatedSubject := ""
	subjects := make([]rbacgraph.Subject, len(subjectCandidates))
	subjectNamespaces := make(map[rbacgraph.Subject]string, len(subjectCandidates))
	for i := range subjectCandidates {
		subjects[i] = subjectCandidates[i].subject
		subjectNamespaces[subjectCandidates[i].subject] = subjectCandidates[i].query.namespace
	}
	batch := r.rbac.DirectRulesBatchForNamespacesBounded(subjects, subjectNamespaces, ruleBudget)
	for _, candidate := range subjectCandidates {
		subject := candidate.subject
		observation := batch[subject]
		if observation.Truncated {
			ruleBudgetReached = true
			if truncatedSubject == "" {
				truncatedSubject = subject.String()
			}
		}
		directRulesBySubject[subject] = directRuleObservation{rules: observation.Rules, truncated: observation.Truncated}
	}

	type directRuleEvaluation struct {
		truncated       bool
		allows          bool
		nameLimited     [][]any
		nameLimitedSeen bool
	}
	evaluations := make(map[rbacgraph.Subject]directRuleEvaluation, len(directRulesBySubject))
	for _, candidate := range subjectCandidates {
		observation := directRulesBySubject[candidate.subject]
		evaluation := directRuleEvaluation{truncated: observation.truncated}
		for _, scoped := range observation.rules {
			workloadQuery := candidate.query
			if scoped.Namespace != "" && scoped.Namespace != workloadQuery.namespace {
				continue
			}
			baseMatch, nameMatch := policyRuleAllows(
				scoped.Rule.Verbs, scoped.Rule.APIGroups, scoped.Rule.Resources, scoped.Rule.ResourceNames,
				workloadQuery.verb, workloadQuery.group, workloadQuery.resource, workloadQuery.resourceName,
			)
			if baseMatch && nameMatch {
				evaluation.allows = true
				break
			}
			if ruleNameLimited(baseMatch, scoped.Rule.ResourceNames, workloadQuery.resourceName) {
				evaluation.nameLimitedSeen = true
				if len(evaluation.nameLimited) >= maxWorkloadIdentityNameLimitedEvidence {
					nameLimitedTruncated = true
					continue
				}
				objectNames := objectResourceNames(scoped.Rule.ResourceNames)
				nameLimit := min(len(objectNames), maxWorkloadIdentityResourceNamesPerEvidenceItem)
				resourceNames := make([]any, nameLimit)
				for i := 0; i < nameLimit; i++ {
					resourceNames[i] = objectNames[i]
				}
				if nameLimit < len(objectNames) {
					nameLimitedTruncated = true
				}
				evaluation.nameLimited = append(evaluation.nameLimited, resourceNames)
			}
		}
		evaluations[candidate.subject] = evaluation
	}

	for _, candidate := range candidates {
		evaluation := evaluations[candidate.subject]
		if evaluation.allows {
			return trueFact("workload_service_account_rule_allows", []any{map[string]any{
				"workload": resourceValue(candidate.resource), "subject": candidate.subject.String(), "verb": candidate.query.verb,
				"apiGroup": candidate.query.group, "resource": candidate.query.resource, "namespace": candidate.query.namespace,
			}})
		}
		if evaluation.truncated {
			continue
		}
		nameLimitedFound = nameLimitedFound || evaluation.nameLimitedSeen
		for _, resourceNames := range evaluation.nameLimited {
			if len(nameLimited) >= maxWorkloadIdentityNameLimitedEvidence {
				nameLimitedTruncated = true
				break
			}
			nameLimited = append(nameLimited, map[string]any{
				"workload": resourceValue(candidate.resource), "subject": candidate.subject.String(), "namespace": candidate.query.namespace,
				"resourceNames": resourceNames,
			})
		}
	}
	if ruleBudgetReached {
		return unknownFact("workload_identity_rule_budget_reached", map[string]any{"subject": truncatedSubject})
	}
	if candidateUncertainty != nil {
		return *candidateUncertainty
	}
	if nameLimitedFound {
		return FactResult{
			Value: Unknown, Status: StatusInputMissing, Reason: "rbac_resource_name_required", Evidence: nameLimited,
			Details: map[string]any{"providerEvidenceTruncated": nameLimitedTruncated},
		}
	}
	return falseFact("workload_service_account_rule_not_found")
}

func (r *KubescapeRuntime) controllerWorkloadDomain(limit int) Domain {
	if complete, reason := r.scopeComplete(); !complete {
		return Domain{Complete: false, Reason: reason}
	}
	requirements := []gvrRequirement{deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement}
	incompleteReason := ""
	for _, requirement := range requirements {
		if complete, reason := r.collectionComplete(requirement); !complete && incompleteReason == "" {
			incompleteReason = reason
		}
	}
	if len(r.resources) > maxAttackScenarioWorkloadIdentityResources {
		return Domain{Complete: false, Reason: "workload_identity_input_too_wide"}
	}
	values := make([]any, 0)
	for _, resource := range r.resources {
		if resource == nil {
			continue
		}
		requirement, supported := workloadIdentityRequirements[resource.GetKind()]
		if !supported || !isAPIGroup(resource, requirement.group) {
			continue
		}
		values = append(values, map[string]any{
			"workload": resourceValue(resource),
			"resource": map[string]any{"group": requirement.group, "resource": requirement.resource},
		})
	}
	domain := completeDomain(values, limit)
	if domain.Complete {
		domain.Complete = false
		if incompleteReason != "" {
			domain.Reason = incompleteReason
		} else {
			domain.Reason = "replicaset_inventory_may_be_filtered"
		}
	}
	return domain
}
