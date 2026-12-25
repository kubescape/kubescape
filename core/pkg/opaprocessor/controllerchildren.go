package opaprocessor

import (
	"reflect"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// Both the namespace and whole-cluster evaluations have finished. A matching
// template can stand in for a child only if its controls, rules, verdicts and
// remediation agree. Decide all pairs before deleting any link in a rollout.
func (opap *OPAProcessor) representedControllerChildren() map[string]struct{} {
	if len(opap.ControllerCandidates) == 0 {
		return nil
	}
	dropped := make(map[string]struct{})
	for id, parentID := range opap.ControllerCandidates {
		child, parent := opap.ResourcesResult[id], opap.ResourcesResult[parentID]
		if len(child.AssociatedControls) == 0 || len(child.AssociatedControls) != len(parent.AssociatedControls) {
			continue
		}
		childObj, hasChild := opap.GetResource(id)
		parentObj, hasParent := opap.GetResource(parentID)
		if !hasChild || !hasParent {
			continue
		}
		// Passing results usually have no object-specific paths.
		if reflect.DeepEqual(child.AssociatedControls, parent.AssociatedControls) {
			dropped[id] = struct{}{}
			continue
		}
		left, leftValues := templateResults(child.AssociatedControls, childObj)
		right, rightValues := templateResults(parent.AssociatedControls, parentObj)
		if reflect.DeepEqual(left, right) && reflect.DeepEqual(leftValues, rightValues) {
			dropped[id] = struct{}{}
		}
	}
	if len(dropped) == 0 {
		return nil
	}
	// Other findings can refer to a workload even when its own verdicts
	// match. Keep those references resolvable in the report catalog.
	for id, result := range opap.ResourcesResult {
		for _, control := range result.AssociatedControls {
			for _, rule := range control.ResourceAssociatedRules {
				for _, related := range rule.RelatedResourcesIDs {
					delete(dropped, related)
				}
				for _, path := range rule.Paths {
					if path.ResourceID != id {
						delete(dropped, path.ResourceID)
					}
				}
			}
		}
	}
	return dropped
}

// Express self-targeted Pod spec paths relative to the template when comparing
// results. Other evidence (e.g. a remediation on metadata.name) remains tied
// to the actual object. Never rewrite the result used by a printer.
func templateResults(controls []resourcesresults.ResourceAssociatedControl, obj workloadinterface.IMetadata) ([]resourcesresults.ResourceAssociatedControl, []any) {
	prefix := "spec.template.spec."
	switch obj.GetKind() {
	case "Pod":
		prefix = "spec."
	case "CronJob":
		prefix = "spec.jobTemplate.spec.template.spec."
	}
	id := obj.GetID()
	var root map[string]any
	var values []any
	out := slices.Clone(controls)
	for i := range out {
		rules := slices.Clone(out[i].ResourceAssociatedRules)
		out[i].ResourceAssociatedRules = rules
		for j := range rules {
			paths := slices.Clone(rules[j].Paths)
			rules[j].Paths = paths
			for k, path := range paths {
				if path.ResourceID != id || path.FixCommand != "" {
					continue
				}
				if root == nil {
					root = pathparse.NormalizeForPathExtraction(obj.GetObject())
				}
				normalized, evidence, ok := templatePath(root, path, prefix)
				if ok {
					paths[k] = normalized
					values = append(values, evidence...)
				}
			}
		}
	}
	return out, values
}

func templatePath(obj map[string]any, path armotypes.PosturePaths, prefix string) (armotypes.PosturePaths, []any, bool) {
	var values []any
	prefixSteps := strings.Count(prefix, ".")
	for _, field := range []*string{&path.ReviewPath, &path.DeletePath, &path.FailedPath, &path.FixPath.Path} {
		if *field == "" {
			continue
		}
		relative, ok := strings.CutPrefix(*field, prefix)
		if !ok || relative == "" {
			return path, nil, false
		}
		segments, err := pathparse.ParsePath(*field)
		if err != nil || len(segments) <= prefixSteps || scrubbedContainerEvidence(segments[prefixSteps:]) {
			return path, nil, false
		}
		value, found := pathparse.ResolveSegments(obj, segments)
		if !found {
			if field != &path.FixPath.Path {
				return path, nil, false
			}
			missing, ok := absentFixTarget(obj, segments, prefixSteps)
			if !ok {
				return path, nil, false
			}
			value = missing
		}
		values = append(values, value)
		*field = relative
	}
	path.ResourceID = ""
	return path, values, true
}

// Do not compare a whole container or evidence that removePodData may scrub.
// Equal placeholders are not proof that the original evidence agreed.
func scrubbedContainerEvidence(relative []pathparse.Segment) bool {
	switch relative[0].Key {
	case "containers", "initContainers", "ephemeralContainers":
		if relative[0].Index < 0 || len(relative) < 2 {
			return true
		}
		switch relative[1].Key {
		case "env", "envFrom", "command", "args", "lifecycle", "livenessProbe", "readinessProbe", "startupProbe":
			return true
		}
	}
	return false
}

// Track the first absent key relative to the target, so a missing map is not
// confused with a missing leaf in an existing map, or with an explicit null.
type missingFixTarget struct{ remaining int }

func absentFixTarget(obj map[string]any, segments []pathparse.Segment, prefixSteps int) (missingFixTarget, bool) {
	var cur any = obj
	for i, seg := range segments {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return missingFixTarget{}, false
		}
		next, present := m[seg.Key]
		if !present {
			// Compare an absent map path inside the template, not a missing
			// template, or a path through a list whose elements do not exist.
			if i < prefixSteps {
				return missingFixTarget{}, false
			}
			for _, suffix := range segments[i:] {
				if suffix.Index >= 0 {
					return missingFixTarget{}, false
				}
			}
			return missingFixTarget{remaining: len(segments) - i}, true
		}
		if seg.Index >= 0 {
			next, ok = pathparse.IndexList(next, seg.Index)
			if !ok {
				return missingFixTarget{}, false
			}
		}
		cur = next
	}
	return missingFixTarget{}, false
}
