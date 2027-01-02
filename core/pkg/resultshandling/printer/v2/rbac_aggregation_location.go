package printer

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

func isRBACClusterRole(object workloadinterface.IMetadata) bool {
	if object == nil {
		return false
	}
	value := object.GetObject()
	apiVersion, _ := value["apiVersion"].(string)
	if group, _, ok := strings.Cut(apiVersion, "/"); !ok || group != rbacv1.GroupName {
		return false
	}
	kind, _ := value["kind"].(string)
	return kind == "ClusterRole"
}

func isAggregatedClusterRole(object workloadinterface.IMetadata) bool {
	return isRBACClusterRole(object) && object.GetObject()["aggregationRule"] != nil
}

type clusterRoleRuleCandidate struct {
	node  *clusterRoleProvenanceNode
	index int
}

// inheritedClusterRoleLocation resolves a rule of an aggregated ClusterRole in
// the manifest of the ClusterRole that declares it. inherited reports whether
// rest names a rule the aggregate inherits rather than one it declares itself,
// even when no contributor location can be resolved. ok reports whether a
// usable location was found; when it is false the caller points at the
// aggregate as an approximate fallback. precise is false when the resolved
// contributor field went through a YAML alias.
func inheritedClusterRoleLocation(session *cautils.OPASessionObj, cache *fixReportCache, basePath string, aggregate workloadinterface.IMetadata, rest string) (locationresolver.Location, string, string, bool, bool, bool) {
	if session == nil || cache == nil || aggregate == nil {
		return locationresolver.Location{}, "", "", false, false, false
	}
	ruleIndex, suffix, ok := parseClusterRoleRulePath(rest)
	if !ok {
		return locationresolver.Location{}, "", "", false, false, false
	}
	if manifest, found := session.GetResource(aggregate.GetID()); found && manifest != nil {
		own, _ := manifest.GetObject()["rules"].([]any)
		if ruleIndex < len(own) {
			return locationresolver.Location{}, "", "", false, false, false
		}
	}
	inherited := true
	aggregateRules, _ := aggregate.GetObject()["rules"].([]any)
	if ruleIndex >= len(aggregateRules) {
		return locationresolver.Location{}, "", "", false, inherited, false
	}
	targetRule, err := json.Marshal(aggregateRules[ruleIndex])
	if err != nil {
		return locationresolver.Location{}, "", "", false, inherited, false
	}

	root, ok := newClusterRoleProvenanceNode(aggregate.GetID(), aggregate)
	if !ok || len(root.selectors) == 0 {
		return locationresolver.Location{}, "", "", false, inherited, false
	}
	var nodes []*clusterRoleProvenanceNode
	for _, id := range session.GetCatalog().ListIDs() {
		if id == aggregate.GetID() {
			continue
		}
		resource, found := session.GetResource(id)
		if !found {
			continue
		}
		if node, ok := newClusterRoleProvenanceNode(id, resource); ok && (len(node.rules) > 0 || len(node.selectors) > 0) {
			nodes = append(nodes, node)
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].name != nodes[j].name {
			return nodes[i].name < nodes[j].name
		}
		return nodes[i].id < nodes[j].id
	})

	visited := map[string]struct{}{}
	var candidates []clusterRoleRuleCandidate
	var walk func([]labels.Selector, string)
	walk = func(selectors []labels.Selector, currentName string) {
		for _, selector := range selectors {
			for _, node := range nodes {
				if node.name == currentName || node.name == root.name || !selector.Matches(node.labels) {
					continue
				}
				if _, seen := visited[node.id]; seen {
					continue
				}
				visited[node.id] = struct{}{}
				for index, rule := range node.rules {
					data, err := json.Marshal(rule)
					if err == nil && string(data) == string(targetRule) {
						candidates = append(candidates, clusterRoleRuleCandidate{node: node, index: index})
					}
				}
				if len(node.selectors) > 0 {
					walk(node.selectors, node.name)
				}
			}
		}
	}
	walk(root.selectors, root.name)

	for _, candidate := range candidates {
		contributor := candidate.node
		source := session.ResourceSource[contributor.id]
		if source.RelativePath == "" {
			continue
		}
		docIndex, found := getDocIndex(session, contributor.id)
		if !found {
			continue
		}
		rootPath := manifestRoot(session, contributor.id, source, basePath)
		if privateManifestRoot(session, contributor.id, source) != "" {
			continue
		}
		resolver := cache.resolverFor(filepath.Join(rootPath, source.RelativePath), "SARIF", cautils.IsPlainManifestSource(source))
		if resolver == nil {
			continue
		}
		candidatePath := fmt.Sprintf("rules[%d]%s", candidate.index, suffix)
		location, precise, err := resolver.ResolveLocationWithPrecision(candidatePath, docIndex)
		if err != nil || location.Line == 0 {
			continue
		}
		return location, source.RelativePath, contributor.name, precise, inherited, true
	}
	return locationresolver.Location{}, "", "", false, inherited, false
}

func parseClusterRoleRulePath(path string) (int, string, bool) {
	rest, ok := strings.CutPrefix(path, "rules[")
	if !ok {
		return 0, "", false
	}
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return 0, "", false
	}
	index, err := strconv.Atoi(rest[:end])
	if err != nil || index < 0 {
		return 0, "", false
	}
	suffix := rest[end+1:]
	if suffix != "" && !strings.HasPrefix(suffix, ".") {
		return 0, "", false
	}
	return index, suffix, true
}

type clusterRoleProvenanceNode struct {
	id        string
	name      string
	labels    labels.Set
	rules     []any
	selectors []labels.Selector
}

func newClusterRoleProvenanceNode(id string, resource workloadinterface.IMetadata) (*clusterRoleProvenanceNode, bool) {
	if !isRBACClusterRole(resource) {
		return nil, false
	}
	value := resource.GetObject()
	metadata, _ := value["metadata"].(map[string]any)
	name, _ := metadata["name"].(string)
	rules, _ := value["rules"].([]any)
	return &clusterRoleProvenanceNode{
		id:        id,
		name:      name,
		labels:    clusterRoleLabels(metadata["labels"]),
		rules:     rules,
		selectors: clusterRoleAggregationSelectors(value["aggregationRule"]),
	}, true
}

func clusterRoleLabels(value any) labels.Set {
	object, _ := value.(map[string]any)
	set := make(labels.Set, len(object))
	for key, item := range object {
		if text, ok := item.(string); ok {
			set[key] = text
		}
	}
	return set
}

func clusterRoleAggregationSelectors(value any) []labels.Selector {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var parsed rbacv1.AggregationRule
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	selectors := make([]labels.Selector, 0, len(parsed.ClusterRoleSelectors))
	for index := range parsed.ClusterRoleSelectors {
		selector, err := metav1.LabelSelectorAsSelector(&parsed.ClusterRoleSelectors[index])
		if err != nil {
			return nil
		}
		selectors = append(selectors, selector)
	}
	return selectors
}
