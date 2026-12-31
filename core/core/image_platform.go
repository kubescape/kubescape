package core

import (
	"maps"
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	stableOSLabel   = "kubernetes.io/os"
	stableArchLabel = "kubernetes.io/arch"
	betaOSLabel     = "beta.kubernetes.io/os"
	betaArchLabel   = "beta.kubernetes.io/arch"
	nodeNameField   = "metadata.name"
)

// ImageScanTarget is an image plus the OCI platform variant that must be
// resolved from a registry index. Platform is empty only when neither the user
// nor the workload supplies enough information to make a safe choice.
type ImageScanTarget struct {
	Image    string
	Platform string
	// SkipUnavailable is set only for automatically inferred fan-out targets.
	// Explicit and uniquely required platforms remain fail-closed.
	SkipUnavailable bool
}

func (t ImageScanTarget) String() string {
	return imageScanTarget(t.Image, t.Platform)
}

// buildNodePlatformIndex records the concrete platform of Node resources that
// were already collected for the posture scan. No additional Kubernetes API
// request is needed, and scheduled Pods can be tied to the same image variant
// the kubelet actually selected.
func buildNodePlatformIndex(resources map[string]workloadinterface.IMetadata) map[string]string {
	return buildNodePlatformIndexFromCatalog(cautils.NewMapResourceCatalog(resources))
}

// buildNodePlatformIndexFromCatalog records the concrete platform of Node resources
// by iterating over the ResourceCatalog.
func buildNodePlatformIndexFromCatalog(catalog cautils.ResourceCatalog) map[string]string {
	index := make(map[string]string)
	if catalog == nil {
		return index
	}
	catalog.ForEach(func(_ string, resource workloadinterface.IMetadata) bool {
		if resource == nil || resource.GetApiVersion() != "v1" || !strings.EqualFold(resource.GetKind(), "Node") {
			return true
		}
		if platform := platformFromNode(resource); platform != "" {
			index[resource.GetName()] = platform
		}
		return true
	})
	return index
}

func platformFromNode(node workloadinterface.IMetadata) string {
	labels, _, _ := unstructured.NestedStringMap(node.GetObject(), "metadata", "labels")
	osName := firstNonEmpty(labels[stableOSLabel], labels[betaOSLabel])
	architecture := firstNonEmpty(labels[stableArchLabel], labels[betaArchLabel])

	// Kubernetes normally publishes the stable labels, but status.nodeInfo is
	// authoritative enough to recover older or deliberately stripped Nodes.
	if osName == "" {
		osName, _, _ = unstructured.NestedString(node.GetObject(), "status", "nodeInfo", "operatingSystem")
	}
	if architecture == "" {
		architecture, _, _ = unstructured.NestedString(node.GetObject(), "status", "nodeInfo", "architecture")
	}

	return canonicalInferredPlatform(osName, architecture)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func canonicalInferredPlatform(osName, architecture string) string {
	if osName == "" || architecture == "" {
		return ""
	}
	platform, err := imagescan.NormalizePlatform(osName + "/" + architecture)
	if err != nil {
		return ""
	}
	return platform
}

func podOSName(podSpec *corev1.PodSpec) string {
	if podSpec.OS == nil {
		return ""
	}
	return strings.TrimSpace(string(podSpec.OS.Name))
}

// inferWorkloadPlatforms returns every concrete platform allowed by the
// workload's hard scheduling constraints. It deliberately ignores preferred
// affinity because the scheduler may choose a different platform. Partial and
// negative constraints are evaluated against the collected Node inventory.
func inferWorkloadPlatforms(workload *workloadinterface.Workload, nodePlatforms map[string]string) []string {
	return selectWorkloadPlatforms(workload, nodePlatforms).platforms
}

type workloadPlatformSelection struct {
	platforms       []string
	constrained     bool
	skipUnavailable bool
}

func selectWorkloadPlatforms(workload *workloadinterface.Workload, nodePlatforms map[string]string) workloadPlatformSelection {
	if workload == nil {
		return workloadPlatformSelection{}
	}
	podSpec, err := workload.GetPodSpec()
	if err != nil || podSpec == nil {
		return workloadPlatformSelection{}
	}

	if podSpec.NodeName != "" {
		if platform := nodePlatforms[podSpec.NodeName]; platform != "" {
			return workloadPlatformSelection{platforms: []string{platform}, constrained: true}
		}
	}

	platforms := platformsFromSchedulingConstraints(podSpec)
	if len(platforms) > 0 {
		return workloadPlatformSelection{
			platforms: platforms, constrained: true, skipUnavailable: len(platforms) > 1,
		}
	}
	// An explicit nodeName is a hard scheduling decision. If that Node was not
	// collected and the workload does not provide a complete platform fallback,
	// do not substitute every other observed Node platform. With no observed
	// Node platform at all (a file scan, or a scan that collected no labelled
	// Node) there is nothing to substitute: keep the image provider's default
	// platform, as for a Pod without nodeName. A Pod that declares its OS
	// (spec.os.name) without a complete platform is the exception: the default
	// platform may not be that OS, so it stays an error.
	observed := uniqueNodePlatforms(nodePlatforms)
	if podSpec.NodeName != "" && (len(observed) > 0 || podOSName(podSpec) != "") {
		return workloadPlatformSelection{constrained: true}
	}

	filtered, constrained := filterObservedPlatforms(podSpec, nodePlatforms)
	if constrained {
		return workloadPlatformSelection{
			platforms:       filtered,
			constrained:     true,
			skipUnavailable: len(filtered) > 1,
		}
	}

	// An unconstrained workload can land on any node in a heterogeneous
	// cluster. These variants are best-effort because a registry index can omit
	// an architecture that is present in the cluster.
	return workloadPlatformSelection{
		platforms:       observed,
		skipUnavailable: len(observed) > 1,
	}
}

func filterObservedPlatforms(podSpec *corev1.PodSpec, nodePlatforms map[string]string) ([]string, bool) {
	observed := uniqueNodePlatforms(nodePlatforms)
	if podSpec == nil {
		return observed, false
	}

	osName := podOSName(podSpec)
	// A declared OS is a constraint even when no Node platform was observed: the
	// image provider's default platform may be a different OS.
	hasConstraint := osName != ""
	for key := range podSpec.NodeSelector {
		if isPlatformLabel(key) {
			hasConstraint = true
		}
	}
	if required := getRequiredNodeAffinity(podSpec); required != nil {
		for _, term := range required.NodeSelectorTerms {
			for _, expression := range term.MatchExpressions {
				if isFilterablePlatformExpression(expression) {
					hasConstraint = true
				}
			}
			for _, field := range term.MatchFields {
				if isFilterableNodeField(field) {
					hasConstraint = true
				}
			}
		}
	}
	if !hasConstraint {
		return observed, false
	}

	platformSet := make(map[string]struct{}, len(observed))
	for nodeName, platform := range nodePlatforms {
		parts := strings.Split(platform, "/")
		if len(parts) < 2 || (osName != "" && parts[0] != osName) {
			continue
		}
		labels := map[string]string{
			stableOSLabel: parts[0], betaOSLabel: parts[0],
			stableArchLabel: parts[1], betaArchLabel: parts[1],
		}
		if platformMatchesSchedulingConstraints(podSpec, nodeName, labels) {
			platformSet[platform] = struct{}{}
		}
	}
	filtered := make([]string, 0, len(platformSet))
	for platform := range platformSet {
		filtered = append(filtered, platform)
	}
	sort.Strings(filtered)
	return filtered, true
}

func platformMatchesSchedulingConstraints(podSpec *corev1.PodSpec, nodeName string, labels map[string]string) bool {
	for key, expected := range podSpec.NodeSelector {
		if isPlatformLabel(key) && labels[key] != expected {
			return false
		}
	}

	required := getRequiredNodeAffinity(podSpec)
	if required == nil {
		return true
	}
	for _, term := range required.NodeSelectorTerms {
		matches := true
		for _, expression := range term.MatchExpressions {
			if isFilterablePlatformExpression(expression) && !platformExpressionMatches(expression, labels) {
				matches = false
				break
			}
		}
		for _, field := range term.MatchFields {
			if isFilterableNodeField(field) && !nodeFieldMatches(field, nodeName) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func isFilterableNodeField(requirement corev1.NodeSelectorRequirement) bool {
	if requirement.Key != nodeNameField {
		return false
	}
	return requirement.Operator == corev1.NodeSelectorOpIn || requirement.Operator == corev1.NodeSelectorOpNotIn
}

func nodeFieldMatches(requirement corev1.NodeSelectorRequirement, nodeName string) bool {
	contains := false
	for _, candidate := range requirement.Values {
		if nodeName == candidate {
			contains = true
			break
		}
	}

	switch requirement.Operator {
	case corev1.NodeSelectorOpIn:
		return contains
	case corev1.NodeSelectorOpNotIn:
		return !contains
	default:
		return false
	}
}

func isFilterablePlatformExpression(expression corev1.NodeSelectorRequirement) bool {
	if !isPlatformLabel(expression.Key) {
		return false
	}
	return expression.Operator == corev1.NodeSelectorOpIn || expression.Operator == corev1.NodeSelectorOpNotIn
}

func getRequiredNodeAffinity(podSpec *corev1.PodSpec) *corev1.NodeSelector {
	if podSpec == nil || podSpec.Affinity == nil || podSpec.Affinity.NodeAffinity == nil {
		return nil
	}
	return podSpec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
}

func isPlatformLabel(key string) bool {
	switch key {
	case stableOSLabel, betaOSLabel, stableArchLabel, betaArchLabel:
		return true
	default:
		return false
	}
}

func platformExpressionMatches(expression corev1.NodeSelectorRequirement, labels map[string]string) bool {
	value, exists := labels[expression.Key]
	contains := func() bool {
		for _, candidate := range expression.Values {
			if value == candidate {
				return true
			}
		}
		return false
	}

	switch expression.Operator {
	case corev1.NodeSelectorOpIn:
		return exists && contains()
	case corev1.NodeSelectorOpNotIn:
		return exists && !contains()
	default:
		return false
	}
}

func uniqueNodePlatforms(nodePlatforms map[string]string) []string {
	set := make(map[string]struct{}, len(nodePlatforms))
	for _, platform := range nodePlatforms {
		if platform != "" {
			set[platform] = struct{}{}
		}
	}
	platforms := make([]string, 0, len(set))
	for platform := range set {
		platforms = append(platforms, platform)
	}
	sort.Strings(platforms)
	return platforms
}

type platformConstraint struct {
	operatingSystems map[string]struct{}
	architectures    map[string]struct{}
	// labelValues holds the values allowed for each platform label key. The
	// stable and beta labels are kept apart because a Node can carry different
	// values for them.
	labelValues map[string]map[string]struct{}
	// ambiguous is set when the expressions do not identify a platform, but a
	// Node may still match them.
	ambiguous bool
	// unsatisfiable is set when the expressions leave no value for a platform
	// label key, so no Node can match.
	unsatisfiable bool
}

func newPlatformConstraint() platformConstraint {
	return platformConstraint{
		operatingSystems: make(map[string]struct{}),
		architectures:    make(map[string]struct{}),
		labelValues:      make(map[string]map[string]struct{}),
	}
}

func (c platformConstraint) clone() platformConstraint {
	cloned := newPlatformConstraint()
	cloned.ambiguous = c.ambiguous
	cloned.unsatisfiable = c.unsatisfiable
	for value := range c.operatingSystems {
		cloned.operatingSystems[value] = struct{}{}
	}
	for value := range c.architectures {
		cloned.architectures[value] = struct{}{}
	}
	for key, values := range c.labelValues {
		cloned.labelValues[key] = maps.Clone(values)
	}
	return cloned
}

func (c *platformConstraint) addExact(key, value string) {
	c.addAllowed(key, []string{value})
}

func (c *platformConstraint) addAllowed(key string, values []string) {
	target, relevant := c.valuesForLabel(key)
	if !relevant {
		return
	}

	c.restrictLabel(key, values)

	allowed := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			allowed[value] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		c.ambiguous = true
		return
	}

	if len(target) == 0 {
		for value := range allowed {
			target[value] = struct{}{}
		}
		return
	}

	for value := range target {
		if _, ok := allowed[value]; !ok {
			delete(target, value)
		}
	}
	if len(target) == 0 {
		c.ambiguous = true
	}
}

// restrictLabel intersects the values allowed for one label key, and marks the
// constraint unsatisfiable when none is left.
func (c *platformConstraint) restrictLabel(key string, values []string) {
	previous, restricted := c.labelValues[key]
	allowed := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, ok := previous[value]; ok || !restricted {
			allowed[value] = struct{}{}
		}
	}
	c.labelValues[key] = allowed
	if len(allowed) == 0 {
		c.unsatisfiable = true
	}
}

func (c *platformConstraint) markAmbiguous(key string) {
	if _, relevant := c.valuesForLabel(key); relevant {
		c.ambiguous = true
	}
}

func (c *platformConstraint) valuesForLabel(key string) (map[string]struct{}, bool) {
	switch key {
	case stableOSLabel, betaOSLabel:
		return c.operatingSystems, true
	case stableArchLabel, betaArchLabel:
		return c.architectures, true
	default:
		return nil, false
	}
}

func platformsFromSchedulingConstraints(podSpec *corev1.PodSpec) []string {
	if podSpec == nil {
		return nil
	}

	osName := podOSName(podSpec)
	base := newPlatformConstraint()
	if osName != "" {
		base.addExact(stableOSLabel, osName)
	}
	for key, value := range podSpec.NodeSelector {
		base.addExact(key, value)
	}
	if base.unsatisfiable || base.ambiguous {
		return nil
	}

	terms := []corev1.NodeSelectorTerm{{}}
	if podSpec.Affinity != nil && podSpec.Affinity.NodeAffinity != nil && podSpec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil {
		terms = podSpec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
		if len(terms) == 0 {
			return nil
		}
	}

	platformSet := make(map[string]struct{})
	podOSLabels := map[string]string{stableOSLabel: osName, betaOSLabel: osName}
requiredTerms:
	for _, term := range terms {
		constraint := base.clone()
		for _, expression := range term.MatchExpressions {
			if osName != "" && podOSLabels[expression.Key] != "" && isFilterablePlatformExpression(expression) {
				if !platformExpressionMatches(expression, podOSLabels) {
					continue requiredTerms
				}
				continue
			}
			switch expression.Operator {
			case corev1.NodeSelectorOpIn:
				constraint.addAllowed(expression.Key, expression.Values)
			case corev1.NodeSelectorOpNotIn, corev1.NodeSelectorOpExists, corev1.NodeSelectorOpDoesNotExist, corev1.NodeSelectorOpGt, corev1.NodeSelectorOpLt:
				constraint.markAmbiguous(expression.Key)
			default:
				constraint.markAmbiguous(expression.Key)
			}
		}
		if constraint.unsatisfiable {
			// Terms are ORed, so one that no Node can match does not limit
			// the platforms the other terms allow.
			continue
		}
		if constraint.ambiguous {
			return nil
		}
		if len(constraint.operatingSystems) == 0 || len(constraint.architectures) == 0 {
			// This OR branch could schedule on a platform that is not represented
			// by the other branches, so returning a partial set would be unsafe.
			return nil
		}
		for osName := range constraint.operatingSystems {
			for architecture := range constraint.architectures {
				platform := canonicalInferredPlatform(osName, architecture)
				if platform == "" {
					return nil
				}
				platformSet[platform] = struct{}{}
			}
		}
	}
	if len(platformSet) == 0 {
		return nil
	}

	platforms := make([]string, 0, len(platformSet))
	for platform := range platformSet {
		platforms = append(platforms, platform)
	}
	sort.Strings(platforms)
	return platforms
}
