package cautils

import (
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/opa-utils/reporthandling"
)

// Policies name the workload kinds they check. A Deployment is on every list, but
// other kinds with the same Pod template at spec.template are not: a
// ReplicationController, a Deployment of an API version that Kubernetes no longer
// serves, or a custom resource such as an Argo Rollout, a Knative Service or an
// OpenShift DeploymentConfig. In a cluster their Pods or ReplicaSets are scanned.
// In a manifest there is only the workload, so the rules have to check that.

// HasPodTemplate reports whether object is such a workload: one that holds a Pod
// at spec.template and is not of a kind policies name themselves.
func HasPodTemplate(object map[string]any) bool {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	if kind == "" || apiVersion == "" || apiVersion == "apps/v1" || apiVersion == "batch/v1" {
		return false
	}
	spec, _ := object["spec"].(map[string]any)
	template, _ := spec["template"].(map[string]any)
	podSpec, _ := template["spec"].(map[string]any)
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if containers, _ := podSpec[field].([]any); len(containers) > 0 {
			return true
		}
	}
	return false
}

// ChecksPodTemplates reports whether rule checks the Pod of a workload, whatever
// the workload is: it matches both Pods and Deployments. A rule that matches
// Deployments alone checks a field of its own, such as the update strategy, which
// other kinds don't have or define differently. A CEL rule is left out, because
// its policy says by itself which kinds it applies to.
func ChecksPodTemplates(rule *reporthandling.PolicyRule) bool {
	return rule.RuleLanguage != reporthandling.CELLanguage &&
		ruleMatchesKind(rule, "apps", "v1", "Deployment") && ruleMatchesKind(rule, "", "v1", "Pod")
}

// RuleNamesObject reports whether rule matches the type of object itself. It then
// gets the object as it is.
func RuleNamesObject(rule *reporthandling.PolicyRule, object map[string]any) bool {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	group, version := k8sinterface.SplitApiVersion(apiVersion)
	return ruleMatchesKind(rule, group, version, kind)
}

func ruleMatchesKind(rule *reporthandling.PolicyRule, group, version, kind string) bool {
	matches := func(values []string, accepted ...string) bool {
		for _, value := range values {
			for _, a := range append(accepted, "*") {
				if strings.EqualFold(value, a) {
					return true
				}
			}
		}
		return false
	}
	groups := []string{group}
	if group == "" {
		groups = append(groups, "core")
	}
	resources := ManifestResourceAliases(kind)
	for i := range rule.Match {
		match := &rule.Match[i]
		if matches(match.APIGroups, groups...) && matches(match.APIVersions, version) && matches(match.Resources, resources...) {
			return true
		}
	}
	return false
}

// ManifestResourceAliases returns comparison keys for file indexing.
// They are never used to construct live API requests, so retaining all common
// candidates is safer than guessing one plural without CRD discovery data.
func ManifestResourceAliases(kind string) []string {
	singular := strings.ToLower(kind)
	aliases := []string{singular}
	if strings.HasSuffix(singular, "s") {
		return append(aliases, singular+"es")
	}

	aliases = append(aliases, singular+"s")
	if strings.HasSuffix(singular, "x") || strings.HasSuffix(singular, "z") ||
		strings.HasSuffix(singular, "ch") || strings.HasSuffix(singular, "sh") {
		aliases = append(aliases, singular+"es")
	}
	if n := len(singular); n >= 2 && singular[n-1] == 'y' &&
		!strings.ContainsRune("aeiou", rune(singular[n-2])) {
		aliases = append(aliases, singular[:n-1]+"ies")
	}
	return aliases
}
