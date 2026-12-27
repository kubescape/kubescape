package opaprocessor

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Kubernetes fills in the rules of a ClusterRole that has an aggregationRule:
// the clusterrole-aggregation controller collects them from the ClusterRoles
// its selectors match. In a cluster scan the rules are already there. A
// manifest has only the selectors, usually with `rules: []`, so a rule that
// joins a binding with its role would find that the role grants nothing.
//
// The functions below collect the same rules from the scanned ClusterRoles.
// They work on copies used only as rule input. The report and `kubescape fix`
// keep the manifest as it was written.

// aggregateRuleInput runs the rule's resource aggregator on resources whose
// aggregated ClusterRoles have their rules filled in.
func aggregateRuleInput(rule *reporthandling.PolicyRule, resources []workloadinterface.IMetadata) ([]workloadinterface.IMetadata, error) {
	if _, ok := rule.Attributes["resourcesAggregator"]; ok {
		resources = withAggregatedClusterRoles(resources)
	}
	return reporthandling.RegoResourcesAggregator(rule, resources)
}

// evaluationInput returns the objects to evaluate a rule on. A Rego rule that
// joins roles and bindings by itself, instead of through a resource
// aggregator, gets the aggregated ClusterRoles with their rules filled in. A
// CEL rule gets the objects as they are, like the API server does when it
// admits them.
func evaluationInput(rule *reporthandling.PolicyRule, objects []map[string]any) []map[string]any {
	if rule.RuleLanguage == reporthandling.CELLanguage {
		return objects
	}
	resolved := aggregatedClusterRoles(objects)
	if len(resolved) == 0 {
		return objects
	}
	input := slices.Clone(objects)
	for i, object := range resolved {
		input[i] = object
	}
	return input
}

// aggregatedClusterRole is a scanned ClusterRole with its rules filled in. It
// keeps the identity of the original.
type aggregatedClusterRole struct {
	workloadinterface.IMetadata
	object map[string]any
}

func (r aggregatedClusterRole) GetObject() map[string]any { return r.object }

func withAggregatedClusterRoles(resources []workloadinterface.IMetadata) []workloadinterface.IMetadata {
	objects := make([]map[string]any, len(resources))
	for i, resource := range resources {
		if resource != nil {
			objects[i] = resource.GetObject()
		}
	}
	resolved := aggregatedClusterRoles(objects)
	if len(resolved) == 0 {
		return resources
	}
	out := slices.Clone(resources)
	for i, object := range resolved {
		out[i] = aggregatedClusterRole{IMetadata: resources[i], object: object}
	}
	return out
}

// aggregatedClusterRoles returns a copy of every ClusterRole in objects that
// gains rules by aggregation, by its index in objects. It returns nothing when
// objects has no binding: without one, a role grants nothing to anyone, and
// each ClusterRole is judged by its own rules.
func aggregatedClusterRoles(objects []map[string]any) map[int]map[string]any {
	var aggregated []int
	hasBinding := false
	for i, object := range objects {
		switch rbacKind(object) {
		case "RoleBinding", "ClusterRoleBinding":
			hasBinding = true
		case "ClusterRole":
			if object["aggregationRule"] != nil {
				aggregated = append(aggregated, i)
			}
		}
	}
	if !hasBinding || len(aggregated) == 0 {
		return nil
	}

	graph := newClusterRoleGraph(objects)
	resolved := make(map[int]map[string]any, len(aggregated))
	for _, i := range aggregated {
		own, _ := objects[i]["rules"].([]any)
		rules := graph.effectiveRules(i)
		if len(rules) == len(own) {
			continue
		}
		object := make(map[string]any, len(objects[i])+1)
		for key, value := range objects[i] {
			object[key] = value
		}
		object["rules"] = rules
		resolved[i] = object
	}
	return resolved
}

// rbacKind returns the kind of an object in the RBAC API group, or "".
func rbacKind(object map[string]any) string {
	apiVersion, _ := object["apiVersion"].(string)
	if group, _, ok := strings.Cut(apiVersion, "/"); !ok || group != rbacv1.GroupName {
		return ""
	}
	kind, _ := object["kind"].(string)
	return kind
}

// clusterRoleNode is a ClusterRole as the aggregation controller sees it.
type clusterRoleNode struct {
	index     int // in the scanned objects
	name      string
	labels    labels.Set
	rules     []any
	selectors []labels.Selector
}

// clusterRoleGraph holds the scanned ClusterRoles in name order, the order in
// which the controller adds their rules.
type clusterRoleGraph []*clusterRoleNode

func newClusterRoleGraph(objects []map[string]any) clusterRoleGraph {
	var graph clusterRoleGraph
	for i, object := range objects {
		if rbacKind(object) != "ClusterRole" {
			continue
		}
		metadata, _ := object["metadata"].(map[string]any)
		name, _ := metadata["name"].(string)
		rules, _ := object["rules"].([]any)
		graph = append(graph, &clusterRoleNode{
			index:     i,
			name:      name,
			labels:    stringLabels(metadata["labels"]),
			rules:     rules,
			selectors: aggregationSelectors(object["aggregationRule"]),
		})
	}
	slices.SortStableFunc(graph, func(a, b *clusterRoleNode) int { return strings.Compare(a.name, b.name) })
	return graph
}

func stringLabels(value any) labels.Set {
	object, _ := value.(map[string]any)
	set := make(labels.Set, len(object))
	for key, v := range object {
		if s, ok := v.(string); ok {
			set[key] = s
		}
	}
	return set
}

// aggregationSelectors parses the clusterRoleSelectors of an aggregationRule.
// It returns none if one of them is invalid, because the controller then
// leaves the role as it is.
func aggregationSelectors(aggregationRule any) []labels.Selector {
	if aggregationRule == nil {
		return nil
	}
	data, err := json.Marshal(aggregationRule)
	if err != nil {
		return nil
	}
	var parsed rbacv1.AggregationRule
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	selectors := make([]labels.Selector, 0, len(parsed.ClusterRoleSelectors))
	for i := range parsed.ClusterRoleSelectors {
		selector, err := metav1.LabelSelectorAsSelector(&parsed.ClusterRoleSelectors[i])
		if err != nil {
			return nil
		}
		selectors = append(selectors, selector)
	}
	return selectors
}

// effectiveRules returns the rules of the ClusterRole at index, followed by
// the ones it gains by aggregation. A selected role can be aggregated itself,
// so its rules are followed too, each role once in case they select each other.
//
// The controller replaces the rules written in the manifest. They are kept
// here and come first: the ClusterRoles that supply them, such as the built-in
// ones, may not be among the scanned files, and a finding on them keeps its
// path.
func (graph clusterRoleGraph) effectiveRules(index int) []any {
	var rules []any
	seen := map[string]struct{}{}
	visited := map[*clusterRoleNode]struct{}{}

	var visit func(node *clusterRoleNode, root bool)
	visit = func(node *clusterRoleNode, root bool) {
		visited[node] = struct{}{}
		for _, rule := range node.rules {
			key, err := json.Marshal(rule)
			if _, duplicate := seen[string(key)]; err == nil && duplicate && !root {
				continue
			}
			seen[string(key)] = struct{}{}
			rules = append(rules, rule)
		}
		for _, selector := range node.selectors {
			for _, selected := range graph {
				if _, ok := visited[selected]; ok || selected.name == node.name || !selector.Matches(selected.labels) {
					continue
				}
				visit(selected, false)
			}
		}
	}
	for _, node := range graph {
		if node.index == index {
			visit(node, true)
		}
	}
	return rules
}
