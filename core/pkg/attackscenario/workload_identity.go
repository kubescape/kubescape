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
	"CronJob":   {group: "batch", resource: "cronjobs"},
	"DaemonSet": {group: "apps", resource: "daemonsets"},
}

// evaluateWorkloadTemplateServiceAccount reports whether one collected
// workload template selects a ServiceAccount whose already-indexed direct RBAC
// rules allow the requested operation. It composes objects from the completed
// scan session and performs no API request or mutation.
func (r *KubescapeRuntime) evaluateWorkloadTemplateServiceAccount(args map[string]any) FactResult {
	return r.evaluateWorkloadTemplateServiceAccountWithRuleBudget(args, maxAttackScenarioRBACEscalationNodes)
}

func (r *KubescapeRuntime) evaluateWorkloadTemplateServiceAccountWithRuleBudget(args map[string]any, ruleBudget int) FactResult {
	kind, ok := stringArg(args, "kind")
	if !ok {
		return invalidFact("invalid_workload_kind")
	}
	requirement, supported := workloadIdentityRequirements[kind]
	if !supported {
		return invalidFact("unsupported_workload_kind")
	}
	query, ok := parseRBACPermissionQuery(args)
	if !ok || query.scope == "cluster" {
		return invalidFact("invalid_workload_identity_query")
	}
	if complete, reason := r.scopeComplete(); !complete {
		return unknownFact(reason, map[string]any{"fact": "workload.templateServiceAccountAllows"})
	}
	requirements := append([]gvrRequirement{requirement, serviceAccountRequirement}, rbacRequirements...)
	if readiness := r.require("workload.templateServiceAccountAllows", requirements...); readiness.Status != ProviderReady {
		return unknownFact(readiness.Reason, map[string]any{"fact": "workload.templateServiceAccountAllows"})
	}
	if len(r.resources) > maxAttackScenarioWorkloadIdentityResources {
		return unknownFact("workload_identity_input_too_wide", map[string]any{"limit": maxAttackScenarioWorkloadIdentityResources})
	}

	resources := make([]workloadinterface.IMetadata, 0)
	serviceAccounts := map[string]struct{}{}
	for _, resource := range r.resources {
		if resource != nil && resource.GetKind() == kind && isAPIGroup(resource, requirement.group) {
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
	remainingSubjects := make(map[rbacgraph.Subject]struct{})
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
		if kind == "CronJob" {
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
		candidates = append(candidates, workloadIdentityCandidate{resource: resource, subject: subject, query: workloadQuery})
		remainingSubjects[subject] = struct{}{}
	}

	var nameLimited []any
	nameLimitedFound := false
	nameLimitedTruncated := false
	type directRuleObservation struct {
		rules     []rbacgraph.ScopedRule
		truncated bool
	}
	directRulesBySubject := map[rbacgraph.Subject]directRuleObservation{}
	remainingRuleBudget := ruleBudget
	ruleBudgetReached := false
	truncatedSubject := ""
	for _, candidate := range candidates {
		resource := candidate.resource
		subject := candidate.subject
		workloadQuery := candidate.query
		observation, cached := directRulesBySubject[subject]
		if !cached {
			subjectBudget := 0
			if len(remainingSubjects) > 0 {
				subjectBudget = remainingRuleBudget / len(remainingSubjects)
			}
			delete(remainingSubjects, subject)
			observation.rules, observation.truncated = r.rbac.DirectRulesBounded(subject, subjectBudget)
			if !observation.truncated && !scopedRulesWithinBudget(observation.rules, subjectBudget) {
				observation.rules = nil
				observation.truncated = true
			}
			if observation.truncated {
				remainingRuleBudget -= subjectBudget
			} else {
				remainingRuleBudget -= scopedRuleWork(observation.rules)
			}
			directRulesBySubject[subject] = observation
		}
		if observation.truncated {
			ruleBudgetReached = true
			if truncatedSubject == "" {
				truncatedSubject = subject.String()
			}
			continue
		}
		for _, scoped := range observation.rules {
			if scoped.Namespace != "" && scoped.Namespace != workloadQuery.namespace {
				continue
			}
			baseMatch, nameMatch := policyRuleAllows(
				scoped.Rule.Verbs, scoped.Rule.APIGroups, scoped.Rule.Resources, scoped.Rule.ResourceNames,
				workloadQuery.verb, workloadQuery.group, workloadQuery.resource, workloadQuery.resourceName,
			)
			if baseMatch && nameMatch {
				return trueFact("workload_service_account_rule_allows", []any{map[string]any{
					"workload": resourceValue(resource), "subject": subject.String(), "verb": workloadQuery.verb,
					"apiGroup": workloadQuery.group, "resource": workloadQuery.resource, "namespace": workloadQuery.namespace,
				}})
			}
			if baseMatch && workloadQuery.resourceName == "" && len(scoped.Rule.ResourceNames) > 0 {
				nameLimitedFound = true
				if len(nameLimited) >= maxWorkloadIdentityNameLimitedEvidence {
					nameLimitedTruncated = true
					continue
				}
				nameLimit := min(len(scoped.Rule.ResourceNames), maxWorkloadIdentityResourceNamesPerEvidenceItem)
				resourceNames := make([]any, nameLimit)
				for i := 0; i < nameLimit; i++ {
					resourceNames[i] = scoped.Rule.ResourceNames[i]
				}
				if nameLimit < len(scoped.Rule.ResourceNames) {
					nameLimitedTruncated = true
				}
				nameLimited = append(nameLimited, map[string]any{
					"workload": resourceValue(resource), "subject": subject.String(), "namespace": workloadQuery.namespace,
					"resourceNames": resourceNames,
				})
			}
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
