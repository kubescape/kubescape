package resourcehandler

import (
	"maps"
	"reflect"
	"slices"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
)

type workloadRuleCoverage struct {
	matched, unfiltered sets.Set[string]
}

func (q QueryableResources) workloadRules() map[string]workloadRuleCoverage {
	byGVR := make(map[string]workloadRuleCoverage)
	for _, query := range q {
		gvr := query.GroupVersionResourceTriplet
		coverage := byGVR[gvr]
		if coverage.matched == nil {
			coverage = workloadRuleCoverage{sets.New[string](), sets.New[string]()}
		}
		coverage.matched.Insert(query.rules...)
		if !query.RuleFiltered {
			coverage.unfiltered.Insert(query.rules...)
		}
		byGVR[gvr] = coverage
	}
	return byGVR
}

// Only called for built-in workload kinds, all of which have regular plurals.
func workloadGVR(obj workloadinterface.IMetadata) string {
	gvr, _ := meta.UnsafeGuessKindToResource(schema.FromAPIVersionAndKind(obj.GetApiVersion(), obj.GetKind()))
	return k8sinterface.GroupVersionResourceToString(&gvr)
}

// Compare children only after collecting their namespace. During a rollout
// the current Deployment may no longer describe the ReplicaSets it owns.
func dedupeControllerChildren(resources cautils.K8SResources, all map[string]workloadinterface.IMetadata, rules map[string]workloadRuleCoverage) {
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
		childRules := rules[workloadGVR(obj)].matched
		if len(childRules) != 0 && rules[workloadGVR(parent)].unfiltered.IsSuperset(childRules) && representedByController(child, parent) {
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
		return equivalentJobSpec(child, template)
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
		spec, _, _ := unstructured.NestedMap(child.Object, "spec")
		// The scheduler binds the Pod to a node after admission.
		if _, specified, _ := unstructured.NestedString(template, "spec", "nodeName"); !specified {
			delete(spec, "nodeName")
		}
		return spec != nil && reflect.DeepEqual(spec, template["spec"]) &&
			maps.Equal(child.GetLabels(), pod.GetLabels()) && maps.Equal(child.GetAnnotations(), pod.GetAnnotations())
	}
	return false
}

// The Job API generates a selector and matching Pod template labels when
// manualSelector is unset. Ignore only labels bound to this Job's UID/name.
func equivalentJobSpec(job unstructured.Unstructured, template map[string]any) bool {
	spec, _, _ := unstructured.NestedMap(job.Object, "spec")
	if spec == nil || template == nil {
		return false
	}
	manual, _, _ := unstructured.NestedBool(spec, "manualSelector")
	if manual || template["selector"] != nil {
		return reflect.DeepEqual(spec, template)
	}
	if template["manualSelector"] == nil && spec["manualSelector"] == false {
		delete(spec, "manualSelector")
	}

	uid := string(job.GetUID())
	selector, _, _ := unstructured.NestedMap(spec, "selector")
	match, _, _ := unstructured.NestedStringMap(selector, "matchLabels")
	if uid != "" && len(selector) == 1 && len(match) > 0 {
		for _, key := range []string{"controller-uid", "batch.kubernetes.io/controller-uid"} {
			if match[key] == uid {
				delete(match, key)
			}
		}
		if len(match) == 0 {
			delete(spec, "selector")
		}
	}

	labels, _, _ := unstructured.NestedStringMap(spec, "template", "metadata", "labels")
	declared, _, _ := unstructured.NestedStringMap(template, "template", "metadata", "labels")
	for key, value := range map[string]string{
		"controller-uid": uid, "batch.kubernetes.io/controller-uid": uid,
		"job-name": job.GetName(), "batch.kubernetes.io/job-name": job.GetName(),
	} {
		if _, explicit := declared[key]; !explicit && value != "" && labels[key] == value {
			unstructured.RemoveNestedField(spec, "template", "metadata", "labels", key)
		}
	}
	// Generated labels may have created the entire metadata block.
	for _, path := range [][]string{{"template", "metadata", "labels"}, {"template", "metadata"}} {
		value, found, _ := unstructured.NestedMap(spec, path...)
		_, declared, _ := unstructured.NestedFieldNoCopy(template, path...)
		if found && len(value) == 0 && !declared {
			unstructured.RemoveNestedField(spec, path...)
		}
	}
	return reflect.DeepEqual(spec, template)
}
