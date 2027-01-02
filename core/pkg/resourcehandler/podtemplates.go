package resourcehandler

import (
	"maps"
	"slices"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
)

// checksPodTemplates reports whether frameworks have a rule that checks the Pod
// of a workload of any kind and is evaluated in scanningScope.
func checksPodTemplates(frameworks []reporthandling.Framework, excludedRules map[string]bool, scanningScope reporthandling.ScanningScopeType) bool {
	warned := map[string]struct{}{}
	for _, framework := range frameworks {
		for _, control := range framework.Controls {
			for _, rule := range control.Rules {
				// As in Policies.Set, a rule in the map is excluded whatever its value.
				if _, excluded := excludedRules[rule.Name]; excluded || !cautils.ChecksPodTemplates(&rule) {
					continue
				}
				if !cautils.ShouldSkipRuleWithWarned(control, rule, scanningScope, warned) {
					return true
				}
			}
		}
	}
	return false
}

// addPodTemplateWorkloads adds the loaded workloads whose kind no rule names, but
// whose Pod template the rules check, to the resources to scan. In a scan of a
// single resource that is at most selected, the resource itself.
func addPodTemplateWorkloads(frameworks []reporthandling.Framework, excludedRules map[string]bool, scanningScope reporthandling.ScanningScopeType, selected workloadinterface.IMetadata, loaded map[string][]workloadinterface.IMetadata, k8sResources cautils.K8SResources, allResources map[string]workloadinterface.IMetadata) {
	if !checksPodTemplates(frameworks, excludedRules, scanningScope) {
		return
	}
	// A workload is loaded under several resource names. allResources doesn't say
	// whether it was added, because a caller can fill it beforehand.
	added := map[string]struct{}{}
	for _, ids := range k8sResources {
		for _, id := range ids {
			added[id] = struct{}{}
		}
	}
	for _, resourceType := range slices.Sorted(maps.Keys(loaded)) {
		for _, workload := range loaded[resourceType] {
			id := workload.GetID()
			if selected != nil && id != selected.GetID() {
				continue
			}
			if _, ok := added[id]; ok || !cautils.HasPodTemplate(workload.GetObject()) {
				continue
			}
			k8sResources[resourceType] = append(k8sResources[resourceType], id)
			allResources[id] = workload
			added[id] = struct{}{}
		}
	}
}

// kindForRule returns the kind by which rule selects the resource of a scan of a
// single resource. In files, that is a Deployment for a workload whose Pod
// template the rule checks without naming its kind.
func kindForRule(resource workloadinterface.IWorkload, rule *reporthandling.PolicyRule, scanningScope reporthandling.ScanningScopeType) string {
	if scanningScope == reporthandling.ScopeFile && cautils.ChecksPodTemplates(rule) &&
		cautils.HasPodTemplate(resource.GetObject()) && !cautils.RuleNamesObject(rule, resource.GetObject()) {
		return "Deployment"
	}
	return resource.GetKind()
}
