package reportcrypto

import "github.com/kubescape/k8s-interface/workloadinterface"

// PodTemplateLabels returns the labels of the pod template of a workload
// object: spec.template.metadata.labels, spec.jobTemplate.spec.template.metadata.labels
// for a CronJob, or template.metadata.labels for a PodTemplate. It returns nil
// for a Pod, whose labels are in metadata only. Changes to the returned map
// change the object.
//
// The anonymizer and DecryptResourceLabels both use it, so that the labels
// --hide and --encrypt transform are the ones decryption restores.
func PodTemplateLabels(object map[string]any, kind string) map[string]any {
	path := podTemplateMetadataPath(kind)
	if path == nil {
		return nil
	}
	value, ok := workloadinterface.InspectWorkload(object, append(path, "labels")...)
	if !ok {
		return nil
	}
	labels, _ := value.(map[string]any)
	return labels
}

// WorkloadSelector returns the label selector of a workload object as its
// matchLabels and matchExpressions: spec.selector, or
// spec.jobTemplate.spec.selector for a CronJob. The selector of a
// ReplicationController is a plain label map, returned as matchLabels.
// Changes to them change the object.
func WorkloadSelector(object map[string]any, kind string) (matchLabels map[string]any, matchExpressions []any) {
	if kind == "ReplicationController" {
		value, _ := workloadinterface.InspectWorkload(object, "spec", "selector")
		matchLabels, _ = value.(map[string]any)
		return matchLabels, nil
	}
	path := podTemplateMetadataPath(kind)
	if len(path) < 3 {
		// A Pod has no selector, and neither has a PodTemplate.
		return nil, nil
	}
	selectorPath := append(append([]string{}, path[:len(path)-2]...), "selector")
	value, ok := workloadinterface.InspectWorkload(object, selectorPath...)
	if !ok {
		return nil, nil
	}
	selector, _ := value.(map[string]any)
	matchLabels, _ = selector["matchLabels"].(map[string]any)
	matchExpressions, _ = selector["matchExpressions"].([]any)
	return matchLabels, matchExpressions
}

// podTemplateMetadataPath returns the path of the pod template metadata of a
// workload, or nil when its labels are in metadata only.
func podTemplateMetadataPath(kind string) []string {
	if kind == "PodTemplate" {
		return []string{"template", "metadata"}
	}
	path := workloadinterface.PodMetadata(kind)
	if len(path) < 3 {
		return nil
	}
	return append([]string{}, path...)
}
