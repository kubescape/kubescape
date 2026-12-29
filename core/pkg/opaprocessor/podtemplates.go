package opaprocessor

import (
	"maps"
	"slices"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
)

// See cautils.HasPodTemplate for the workloads this is about.
//
// The Rego of a rule selects a workload by its kind and then reads its Pod at
// spec.template. A workload whose kind it doesn't know is therefore handed to it
// as a Deployment. Only its type changes, so the paths of a finding are the paths
// in the manifest. The objects in the rule's response get their type back, and
// nothing outside the evaluation sees the Deployment.

// templateTypeKey holds the real type of a workload evaluated as a Deployment. It
// is a top-level field, next to metadata and spec, which no rule reads.
const templateTypeKey = "kubescape.io/template-type"

// podTemplateObjects returns the objects in index with a Pod template that rule
// checks although it doesn't name their kind.
func podTemplateObjects(index resourceGroupIndex, rule *reporthandling.PolicyRule) []workloadinterface.IMetadata {
	if len(index.podTemplates) == 0 || !cautils.ChecksPodTemplates(rule) {
		return nil
	}
	var objects []workloadinterface.IMetadata
	for _, object := range index.podTemplates {
		if !ruleNamesObject(rule, object.GetObject()) {
			objects = append(objects, object)
		}
	}
	return objects
}

func ruleNamesObject(rule *reporthandling.PolicyRule, object map[string]any) bool {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	group, version := k8sinterface.SplitApiVersion(apiVersion)
	return matchesRuleObjects(group, version, kind+"s", kind, rule.Match)
}

// asDeployments returns objects with every workload that rule only knows as a
// Deployment replaced by a copy of that type, and a function that undoes it in
// the responses of the rule.
func asDeployments(rule *reporthandling.PolicyRule, objects []map[string]any) ([]map[string]any, func([]reporthandling.RuleResponse)) {
	unchanged := func([]reporthandling.RuleResponse) {}
	if !cautils.ChecksPodTemplates(rule) {
		return objects, unchanged
	}
	input := objects
	kinds := templateKinds{}
	for i, object := range objects {
		if !cautils.HasPodTemplate(object) || ruleNamesObject(rule, object) {
			continue
		}
		if len(kinds) == 0 {
			input = slices.Clone(objects)
		}
		deployment := maps.Clone(object)
		deployment[templateTypeKey] = map[string]any{"apiVersion": object["apiVersion"], "kind": object["kind"]}
		deployment["apiVersion"], deployment["kind"] = "apps/v1", "Deployment"
		input[i] = deployment

		metadata, _ := object["metadata"].(map[string]any)
		kind, _ := object["kind"].(string)
		kinds.add(metadata, kind)
	}
	if len(kinds) == 0 {
		return objects, unchanged
	}
	for _, object := range objects {
		if object["kind"] == "Deployment" {
			metadata, _ := object["metadata"].(map[string]any)
			kinds.add(metadata, "Deployment")
		}
	}
	return input, kinds.restore
}

// templateKinds holds the real kinds of the workloads evaluated as Deployments,
// by namespace and name. A kind is empty if several workloads share the name.
type templateKinds map[[2]string]string

func workloadName(metadata map[string]any) [2]string {
	namespace, _ := metadata["namespace"].(string)
	name, _ := metadata["name"].(string)
	return [2]string{namespace, name}
}

func (kinds templateKinds) add(metadata map[string]any, kind string) {
	key := workloadName(metadata)
	if other, ok := kinds[key]; ok && other != kind {
		kind = ""
	}
	kinds[key] = kind
}

func (kinds templateKinds) restore(responses []reporthandling.RuleResponse) {
	for i := range responses {
		response := &responses[i]
		for _, object := range response.AlertObject.K8SApiObjects {
			kinds.restoreObject(object)
		}
		kinds.restoreObject(response.AlertObject.ExternalObjects)
		for _, related := range response.RelatedObjects {
			kinds.restoreObject(related.Object)
		}
	}
}

func (kinds templateKinds) restoreObject(object map[string]any) {
	if original, ok := object[templateTypeKey].(map[string]any); ok {
		object["apiVersion"], object["kind"] = original["apiVersion"], original["kind"]
		delete(object, templateTypeKey)
	}
	if !objectsenvelopes.IsTypeRegoResponseVector(object) {
		return
	}
	// Some rules report an object of their own instead of the workload. It has
	// the workload's kind, name and namespace, and may hold the workload.
	if kind := kinds[workloadName(object)]; kind != "" && object["kind"] == "Deployment" {
		object["kind"] = kind
	}
	related, _ := object[objectsenvelopes.RelatedObjectsKey].([]any)
	for _, item := range related {
		if nested, ok := item.(map[string]any); ok {
			kinds.restoreObject(nested)
		}
	}
}
