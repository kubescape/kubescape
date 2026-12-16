package opaprocessor

import (
	"encoding/json"

	"github.com/kubescape/k8s-interface/workloadinterface"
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
