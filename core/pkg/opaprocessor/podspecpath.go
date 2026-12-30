package opaprocessor

import (
	"encoding/json"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// podSpecPath is the path of a workload's pod spec. workloadinterface.PodSpec
// puts it at spec.template.spec for any kind it doesn't list, but a
// PodTemplate keeps it at template.spec.
func podSpecPath(kind string) []string {
	if kind == "PodTemplate" {
		return []string{"template", "spec"}
	}
	return workloadinterface.PodSpec(kind)
}

// podMetadataPath is the path of a workload's pod metadata, which a
// PodTemplate keeps at template.metadata.
func podMetadataPath(kind string) []string {
	if kind == "PodTemplate" {
		return []string{"template", "metadata"}
	}
	return workloadinterface.PodMetadata(kind)
}

// podTemplateMetadataPath is podMetadataPath restricted to Kubernetes workload
// kinds that actually contain a Pod template in the matching API group. Arbitrary
// resources may use spec.template for unrelated data, so callers must not treat
// them as Pod templates.
func podTemplateMetadataPath(apiVersion, kind string) ([]string, bool) {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || gv.Version == "" || !hasPodTemplate(kind, gv.Group) {
		return nil, false
	}
	if kind == "PodTemplate" {
		return []string{"template", "metadata"}, true
	}
	return workloadinterface.PodMetadata(kind), true
}

func hasPodTemplate(kind, group string) bool {
	switch kind {
	case "Deployment", "DaemonSet", "ReplicaSet":
		return group == "apps" || group == "extensions"
	case "StatefulSet":
		return group == "apps"
	case "Job", "CronJob":
		return group == "batch"
	case "ReplicationController", "PodTemplate":
		return group == ""
	default:
		return false
	}
}

// podContainers decodes the containers listed under field of a workload's
// pod spec, as Workload.GetContainers does, but at podSpecPath.
func podContainers[T any](obj map[string]any, kind, field string) ([]T, error) {
	raw, _ := workloadinterface.InspectMap(obj, append(podSpecPath(kind), field)...)
	if raw == nil {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var containers []T
	err = json.Unmarshal(data, &containers)
	return containers, err
}
