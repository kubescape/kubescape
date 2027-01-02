package opaprocessor

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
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

// subjectAggregator is the resource aggregator that joins a subject with its
// bindings and roles. The others return the scanned objects themselves, which
// end up in the report, so they must not get the copies.
const subjectAggregator = "subject-role-rolebinding"

// scansManifests reports whether the scan reads files. In a cluster scan the
// rules of a ClusterRole are the ones the API server returned. A session
// without metadata counts as a cluster scan, like the zero ScanningTarget.
func (opap *OPAProcessor) scansManifests() bool {
	return opap.OPASessionObj != nil && opap.Metadata != nil &&
		opap.Metadata.ScanMetadata.ScanningTarget != reporthandlingv2.Cluster
}

// aggregateRuleInput runs the rule's resource aggregator. If the resources come
// from manifests and the aggregator joins roles, their aggregated ClusterRoles
// have their rules filled in first.
func aggregateRuleInput(ctx context.Context, rule *reporthandling.PolicyRule, resources []workloadinterface.IMetadata, manifests bool) ([]workloadinterface.IMetadata, error) {
	if manifests && rule.RuleLanguage != reporthandling.CELLanguage && rule.Attributes["resourcesAggregator"] == subjectAggregator {
		var err error
		if resources, err = withAggregatedClusterRoles(ctx, resources); err != nil {
			return nil, err
		}
	}
	return reporthandling.RegoResourcesAggregator(rule, resources)
}

// collectsRules reports whether a rule would see a ClusterRole in resources with
// the rules of other ones. Its verdict then depends on those too.
func (opap *OPAProcessor) collectsRules(ctx context.Context, rule *reporthandling.PolicyRule, resources []workloadinterface.IMetadata) (bool, error) {
	_, originals, err := evaluationInput(ctx, rule, workloadinterface.ListMetaToMap(resources), opap.scansManifests())
	return len(originals) > 0, err
}

// evaluationInput returns the objects to evaluate a rule on. If they come from
// manifests, a Rego rule that joins roles and bindings by itself, instead of
// through a resource aggregator, gets the aggregated ClusterRoles with their
// rules filled in. A CEL rule gets the objects as they are, like the API server
// does when it admits them. originals holds the manifests of the ClusterRoles
// that were filled in.
func evaluationInput(ctx context.Context, rule *reporthandling.PolicyRule, objects []map[string]any, manifests bool) (input, originals []map[string]any, err error) {
	if !manifests || rule.RuleLanguage == reporthandling.CELLanguage {
		return objects, nil, nil
	}
	resolved, err := aggregatedClusterRoles(ctx, objects)
	if err != nil || len(resolved) == 0 {
		return objects, nil, err
	}
	input = slices.Clone(objects)
	for i, object := range resolved {
		originals = append(originals, objects[i])
		input[i] = object
	}
	return input, originals, nil
}

// withManifests puts the manifests back in place of the ClusterRoles that were
// filled in for the evaluation, so that these do not get into the report.
func withManifests(resources, manifests []workloadinterface.IMetadata) []workloadinterface.IMetadata {
	if len(manifests) == 0 {
		return resources
	}
	byID := make(map[string]workloadinterface.IMetadata, len(manifests))
	for _, manifest := range manifests {
		byID[manifest.GetID()] = manifest
	}
	for i, resource := range resources {
		if manifest, ok := byID[resource.GetID()]; ok {
			resources[i] = manifest
		}
	}
	return resources
}

// aggregatedClusterRole is a scanned ClusterRole with its rules filled in. It
// keeps the identity of the original.
type aggregatedClusterRole struct {
	workloadinterface.IMetadata
	object map[string]any
}

func (r aggregatedClusterRole) GetObject() map[string]any { return r.object }

func withAggregatedClusterRoles(ctx context.Context, resources []workloadinterface.IMetadata) ([]workloadinterface.IMetadata, error) {
	objects := make([]map[string]any, len(resources))
	for i, resource := range resources {
		if resource != nil {
			objects[i] = resource.GetObject()
		}
	}
	resolved, err := aggregatedClusterRoles(ctx, objects)
	if err != nil || len(resolved) == 0 {
		return resources, err
	}
	out := slices.Clone(resources)
	for i, object := range resolved {
		out[i] = aggregatedClusterRole{IMetadata: resources[i], object: object}
	}
	return out, nil
}

// aggregatedClusterRoles returns a copy of every ClusterRole in objects that
// gains rules by aggregation, by its index in objects. It returns nothing when
// objects has no binding: without one, a role grants nothing to anyone, and
// each ClusterRole is judged by its own rules. It stops when ctx is done, such
// as at the control timeout.
func aggregatedClusterRoles(ctx context.Context, objects []map[string]any) (map[int]map[string]any, error) {
	var aggregated []int
	hasBinding := false
	for i, object := range objects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
		return nil, nil
	}

	graph, err := newClusterRoleGraph(ctx, objects)
	if err != nil {
		return nil, err
	}
	resolved := make(map[int]map[string]any, len(aggregated))
	for _, i := range aggregated {
		own, _ := objects[i]["rules"].([]any)
		rules, err := graph.effectiveRules(ctx, i)
		if err != nil {
			return nil, err
		}
		if len(rules) == len(own) {
			continue
		}
		object := make(map[string]any, len(objects[i])+1)
		for key, value := range objects[i] {
			object[key] = value
		}
		// The report masks sensitive values in place, by the role that declares
		// them, so a finding must not share its rules with the scanned roles.
		object["rules"] = copyJSON(rules)
		resolved[i] = object
	}
	return resolved, nil
}

// copyJSON returns a deep copy of a decoded JSON value.
func copyJSON(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = copyJSON(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = copyJSON(item)
		}
		return out
	}
	return value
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

func newClusterRoleGraph(ctx context.Context, objects []map[string]any) (clusterRoleGraph, error) {
	var graph clusterRoleGraph
	for i, object := range objects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slices.SortStableFunc(graph, func(a, b *clusterRoleNode) int { return strings.Compare(a.name, b.name) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return graph, nil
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
// Files can repeat a name. A role with the name of the one that selects it, or
// of the one at index, is another version of that role and adds nothing to it.
//
// The controller replaces the rules written in the manifest. They are kept
// here and come first: the ClusterRoles that supply them, such as the built-in
// ones, may not be among the scanned files, and a finding on them keeps its
// path.
//
// It returns ctx's error if ctx is done.
func (graph clusterRoleGraph) effectiveRules(ctx context.Context, index int) ([]any, error) {
	var rules []any
	seen := map[string]struct{}{}
	visited := map[*clusterRoleNode]struct{}{}

	var visit func(node, root *clusterRoleNode) error
	visit = func(node, root *clusterRoleNode) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		visited[node] = struct{}{}
		for _, rule := range node.rules {
			if err := ctx.Err(); err != nil {
				return err
			}
			key, err := json.Marshal(rule)
			if _, duplicate := seen[string(key)]; err == nil && duplicate && node != root {
				continue
			}
			seen[string(key)] = struct{}{}
			rules = append(rules, rule)
		}
		for _, selector := range node.selectors {
			if err := ctx.Err(); err != nil {
				return err
			}
			for _, selected := range graph {
				if err := ctx.Err(); err != nil {
					return err
				}
				if selected.name == node.name || selected.name == root.name || !selector.Matches(selected.labels) {
					continue
				}
				if _, ok := visited[selected]; !ok {
					if err := visit(selected, root); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	for _, node := range graph {
		if node.index == index {
			if err := visit(node, node); err != nil {
				return nil, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rules, nil
}
