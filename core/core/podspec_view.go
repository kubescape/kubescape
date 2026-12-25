package core

import "github.com/kubescape/k8s-interface/workloadinterface"

// podSpecView returns wl itself, except for a core/v1 PodTemplate. A
// PodTemplate keeps its pod spec at template.spec, while workloadinterface
// reads the pod spec of every kind but Pod and CronJob at spec.template.spec,
// so its containers, scheduling constraints and imagePullSecrets read as
// empty. For a PodTemplate it returns a Pod with the same metadata and that
// pod spec, which the same getters read correctly.
func podSpecView(wl *workloadinterface.Workload) *workloadinterface.Workload {
	if wl == nil || wl.GetKind() != "PodTemplate" {
		return wl
	}
	spec, ok := workloadinterface.InspectMap(wl.GetObject(), "template", "spec")
	if !ok {
		return wl
	}
	return workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   wl.GetObject()["metadata"],
		"spec":       spec,
	})
}
