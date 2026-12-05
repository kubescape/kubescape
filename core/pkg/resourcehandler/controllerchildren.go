package resourcehandler

import (
	"maps"
	"reflect"
	"slices"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Compare children only after collecting their namespace. During a rollout
// the current Deployment may no longer describe the ReplicaSets it owns.
func dedupeControllerChildren(resources cautils.K8SResources, all map[string]workloadinterface.IMetadata) {
	byUID := make(map[string]workloadinterface.IMetadata)
	for _, obj := range all {
		switch obj.GetKind() {
		case "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicationController":
			if uid := resourceUID(obj); uid != "" {
				byUID[uid] = obj
			}
		}
	}
	for id, obj := range all {
		switch obj.GetKind() {
		case "ReplicaSet", "Job", "Pod":
		default:
			continue
		}
		child := unstructured.Unstructured{Object: obj.GetObject()}
		ref := metav1.GetControllerOfNoCopy(&child)
		if ref == nil {
			continue
		}
		parent := byUID[string(ref.UID)]
		if parent == nil || parent.GetNamespace() != obj.GetNamespace() || parent.GetKind() != ref.Kind ||
			parent.GetApiVersion() != ref.APIVersion || parent.GetName() != ref.Name {
			continue
		}
		if representedByController(child, parent) {
			delete(all, id)
		}
	}
	for gvr, ids := range resources {
		resources[gvr] = slices.DeleteFunc(ids, func(id string) bool { return all[id] == nil })
	}
}

func representedByController(child unstructured.Unstructured, parent workloadinterface.IMetadata) bool {
	parentObj := parent.GetObject()
	switch {
	case child.GetKind() == "Job" && child.GetAPIVersion() == "batch/v1" && parent.GetKind() == "CronJob" && (parent.GetApiVersion() == "batch/v1" || parent.GetApiVersion() == "batch/v1beta1"):
		template, _, _ := unstructured.NestedMap(parentObj, "spec", "jobTemplate", "spec")
		return template != nil && reflect.DeepEqual(child.Object["spec"], template)
	case child.GetKind() == "ReplicaSet" && child.GetAPIVersion() == "apps/v1" && parent.GetKind() == "Deployment" && parent.GetApiVersion() == "apps/v1":
		childTemplate, _, _ := unstructured.NestedMap(child.Object, "spec", "template")
		parentTemplate, _, _ := unstructured.NestedMap(parentObj, "spec", "template")
		// Deployment controllers add pod-template-hash to the copied template.
		for _, template := range []map[string]any{childTemplate, parentTemplate} {
			unstructured.RemoveNestedField(template, "metadata", "labels", "pod-template-hash")
			if labels, found, _ := unstructured.NestedMap(template, "metadata", "labels"); found && len(labels) == 0 {
				unstructured.RemoveNestedField(template, "metadata", "labels")
			}
		}
		return childTemplate != nil && childTemplate["spec"] != nil && reflect.DeepEqual(childTemplate, parentTemplate)
	case child.GetKind() == "Pod" && child.GetAPIVersion() == "v1":
		switch parent.GetApiVersion() + "/" + parent.GetKind() {
		case "apps/v1/ReplicaSet", "apps/v1/DaemonSet", "apps/v1/StatefulSet", "batch/v1/Job", "v1/ReplicationController":
		default:
			return false
		}
		template, _, _ := unstructured.NestedMap(parentObj, "spec", "template")
		pod := unstructured.Unstructured{Object: template}
		return template["spec"] != nil && reflect.DeepEqual(child.Object["spec"], template["spec"]) &&
			maps.Equal(child.GetLabels(), pod.GetLabels()) && maps.Equal(child.GetAnnotations(), pod.GetAnnotations())
	}
	return false
}
