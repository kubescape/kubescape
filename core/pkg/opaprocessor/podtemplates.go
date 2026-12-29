package opaprocessor

import (
	"fmt"
	"maps"
	"slices"
	"strings"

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
	return slices.ContainsFunc(cautils.ManifestResourceAliases(kind), func(resource string) bool {
		return matchesRuleObjects(group, version, resource, kind, rule.Match)
	})
}

// asDeployments returns objects with every workload that rule only knows as a
// Deployment replaced by a copy of that type, and a function that undoes it in
// the responses of the rule.
func asDeployments(rule *reporthandling.PolicyRule, objects []map[string]any) ([]map[string]any, func([]reporthandling.RuleResponse)) {
	unchanged := func([]reporthandling.RuleResponse) {}
	if !cautils.ChecksPodTemplates(rule) {
		return objects, unchanged
	}
	var templates []int
	names := map[workloadName]int{}
	for i, object := range objects {
		isTemplate := cautils.HasPodTemplate(object) && !ruleNamesObject(rule, object)
		if isTemplate {
			templates = append(templates, i)
		}
		if isTemplate || object["kind"] == "Deployment" {
			names[nameOf(object)]++
		}
	}
	if len(templates) == 0 {
		return objects, unchanged
	}

	input := slices.Clone(objects)
	evaluated := templateWorkloads{originals: map[workloadName]map[string]any{}}
	var renamed []string
	for _, i := range templates {
		object := objects[i]
		deployment := maps.Clone(object)
		deployment[templateTypeKey] = map[string]any{"apiVersion": object["apiVersion"], "kind": object["kind"]}
		deployment["apiVersion"], deployment["kind"] = "apps/v1", "Deployment"

		name := nameOf(object)
		if names[name] > 1 {
			// A finding can name a workload without holding it. Another workload
			// has the same name, so this one needs a name of its own. A slash
			// can't be part of a real name.
			unique := fmt.Sprintf("%s/template-%d/", name.name, i)
			metadata, _ := object["metadata"].(map[string]any)
			metadata = maps.Clone(metadata)
			if metadata == nil {
				metadata = map[string]any{}
			}
			metadata["name"] = unique
			deployment["metadata"] = metadata
			renamed = append(renamed, unique, name.name)
			name.name = unique
		}
		evaluated.originals[name] = object
		input[i] = deployment
	}
	if len(renamed) > 0 {
		evaluated.names = strings.NewReplacer(renamed...)
	}
	return input, evaluated.restore
}

type workloadName struct{ namespace, name string }

func nameOf(object map[string]any) workloadName {
	metadata, _ := object["metadata"].(map[string]any)
	return nameIn(metadata)
}

func nameIn(fields map[string]any) workloadName {
	namespace, _ := fields["namespace"].(string)
	name, _ := fields["name"].(string)
	return workloadName{namespace, name}
}

// templateWorkloads undoes what asDeployments did to the workloads.
type templateWorkloads struct {
	// originals holds the workloads by the name the rule saw.
	originals map[workloadName]map[string]any
	// names replaces the unique names with the real ones. It is nil if there are none.
	names *strings.Replacer
}

func (workloads templateWorkloads) restore(responses []reporthandling.RuleResponse) {
	for i := range responses {
		response := &responses[i]
		for _, object := range response.AlertObject.K8SApiObjects {
			workloads.restoreObject(object)
		}
		workloads.restoreObject(response.AlertObject.ExternalObjects)
		for _, related := range response.RelatedObjects {
			workloads.restoreObject(related.Object)
		}
		if workloads.names != nil {
			workloads.restoreNames(response)
		}
	}
}

func (workloads templateWorkloads) restoreObject(object map[string]any) {
	if original, ok := object[templateTypeKey].(map[string]any); ok {
		object["apiVersion"], object["kind"] = original["apiVersion"], original["kind"]
		delete(object, templateTypeKey)
	}
	if !objectsenvelopes.IsTypeRegoResponseVector(object) {
		return
	}
	// Some rules report an object of their own instead of the workload. It has
	// the workload's kind, name and namespace, and may hold the workload.
	if original, ok := workloads.originals[nameIn(object)]; ok && object["kind"] == "Deployment" {
		object["kind"] = original["kind"]
		if object["apiVersion"] == "apps/v1" {
			object["apiVersion"] = original["apiVersion"]
		}
	}
	related, _ := object[objectsenvelopes.RelatedObjectsKey].([]any)
	for _, item := range related {
		if nested, ok := item.(map[string]any); ok {
			workloads.restoreObject(nested)
		}
	}
}

// restoreNames replaces the unique names wherever the rule used them.
func (workloads templateWorkloads) restoreNames(response *reporthandling.RuleResponse) {
	replace := workloads.names.Replace
	response.AlertMessage = replace(response.AlertMessage)
	replaceInRemediation(&response.AssistedRemediation, replace)
	for _, object := range response.AlertObject.K8SApiObjects {
		replaceStrings(object, replace)
	}
	replaceStrings(response.AlertObject.ExternalObjects, replace)
	for i := range response.RelatedObjects {
		replaceInRemediation(&response.RelatedObjects[i].AssistedRemediation, replace)
		replaceStrings(response.RelatedObjects[i].Object, replace)
	}
}

func replaceInRemediation(remediation *reporthandling.AssistedRemediation, replace func(string) string) {
	for _, paths := range [][]string{remediation.FailedPaths, remediation.ReviewPaths, remediation.DeletePaths} {
		for i := range paths {
			paths[i] = replace(paths[i])
		}
	}
	for i := range remediation.FixPaths {
		remediation.FixPaths[i].Path = replace(remediation.FixPaths[i].Path)
		remediation.FixPaths[i].Value = replace(remediation.FixPaths[i].Value)
	}
	remediation.FixCommand = replace(remediation.FixCommand)
}

// replaceStrings applies replace to every string value in value, in place.
func replaceStrings(value any, replace func(string) string) any {
	switch v := value.(type) {
	case string:
		return replace(v)
	case map[string]any:
		for key, item := range v {
			v[key] = replaceStrings(item, replace)
		}
	case []any:
		for i, item := range v {
			v[i] = replaceStrings(item, replace)
		}
	}
	return value
}
