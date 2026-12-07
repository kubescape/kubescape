package resourcehandler

import (
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
)

type workloadRuleCoverage struct {
	matched, unfiltered sets.Set[int]
}

func (q QueryableResources) workloadRules() map[string]workloadRuleCoverage {
	byGVR := make(map[string]workloadRuleCoverage)
	for _, query := range q {
		gvr := query.GroupVersionResourceTriplet
		coverage := byGVR[gvr]
		if coverage.matched == nil {
			coverage = workloadRuleCoverage{sets.New[int](), sets.New[int]()}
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
func recordControllerCandidates(candidates map[string]string, all map[string]workloadinterface.IMetadata, rules map[string]workloadRuleCoverage) {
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
			candidates[id] = parent.GetID()
		}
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
		templateSpec, _, _ := unstructured.NestedMap(template, "spec")
		if spec == nil || templateSpec == nil {
			return false
		}
		// Ignore known API defaults, but keep other admission mutations
		// such as injected sidecars, volumes and tolerations.
		omitDefault(spec, templateSpec, "schedulerName", "default-scheduler")
		omitDefault(spec, templateSpec, "enableServiceLinks", true)
		omitDefault(spec, templateSpec, "priority", int64(0))
		omitDefault(spec, templateSpec, "preemptionPolicy", "PreemptLowerPriority")
		if _, specified := templateSpec["nodeName"]; !specified {
			delete(spec, "nodeName") // Added when the scheduler binds the Pod.
		}
		labels, templateLabels := child.GetLabels(), pod.GetLabels()
		if parent.GetKind() == "StatefulSet" && !normalizeStatefulSetPod(child, parent, spec, templateSpec, labels, templateLabels) {
			return false
		}
		return reflect.DeepEqual(spec, templateSpec) && maps.Equal(labels, templateLabels) &&
			maps.Equal(child.GetAnnotations(), pod.GetAnnotations())
	}
	return false
}

// Strip only controller-generated identity for a canonical StatefulSet Pod
// name. Preserve user-specified template values and other labels.
func normalizeStatefulSetPod(child unstructured.Unstructured, parent workloadinterface.IMetadata, spec, template map[string]any, labels, templateLabels map[string]string) bool {
	ordinal, ok := strings.CutPrefix(child.GetName(), parent.GetName()+"-")
	if !ok {
		return false
	}
	index, err := strconv.ParseUint(ordinal, 10, 32)
	if err != nil || strconv.FormatUint(index, 10) != ordinal {
		return false
	}
	omitLabel := func(key, expected string) {
		if _, specified := templateLabels[key]; !specified && expected != "" && labels[key] == expected {
			delete(labels, key)
		}
	}
	omitLabel("statefulset.kubernetes.io/pod-name", child.GetName())
	omitLabel("apps.kubernetes.io/pod-index", ordinal)
	for _, field := range []string{"currentRevision", "updateRevision"} {
		revision, _, _ := unstructured.NestedString(parent.GetObject(), "status", field)
		omitLabel("controller-revision-hash", revision)
	}
	omitDefault(spec, template, "hostname", child.GetName())
	if service, _, _ := unstructured.NestedString(parent.GetObject(), "spec", "serviceName"); service != "" {
		omitDefault(spec, template, "subdomain", service)
	}
	return normalizeClaimVolumes(child.GetName(), parent.GetObject(), spec, template)
}

func normalizeClaimVolumes(podName string, parent, spec, template map[string]any) bool {
	// The StatefulSet controller prepends one PVC volume for each claim
	// template, replacing any template volume with the same name. Its order
	// across claims is unspecified. Require every generated claim exactly once.
	claims, _, err := unstructured.NestedSlice(parent, "spec", "volumeClaimTemplates")
	if err != nil {
		return false
	}
	if len(claims) == 0 {
		return true
	}
	expected := sets.New[string]()
	for _, claim := range claims {
		obj, _ := claim.(map[string]any)
		name, _, _ := unstructured.NestedString(obj, "metadata", "name")
		if name == "" || expected.Has(name) {
			return false
		}
		expected.Insert(name)
	}
	volumes, _ := spec["volumes"].([]any)
	seen := sets.New[string]()
	var other []any
	for _, volume := range volumes {
		v, _ := volume.(map[string]any)
		name, _ := v["name"].(string)
		if !expected.Has(name) {
			other = append(other, volume)
			continue
		}
		claim, _ := v["persistentVolumeClaim"].(map[string]any)
		if claim["readOnly"] == false {
			delete(claim, "readOnly") // Explicit false is the API default.
		}
		if len(v) != 2 || len(claim) != 1 || claim["claimName"] != name+"-"+podName || seen.Has(name) {
			return false
		}
		seen.Insert(name)
	}
	if !seen.Equal(expected) {
		return false
	}
	declared, _ := template["volumes"].([]any)
	declared = slices.DeleteFunc(declared, func(value any) bool {
		v, _ := value.(map[string]any)
		name, _ := v["name"].(string)
		return expected.Has(name)
	})
	if len(other) == 0 && len(declared) == 0 {
		delete(spec, "volumes")
		delete(template, "volumes")
	} else {
		spec["volumes"], template["volumes"] = other, declared
	}
	return true
}

func omitDefault(spec, template map[string]any, key string, value any) {
	if _, specified := template[key]; !specified && reflect.DeepEqual(spec[key], value) {
		delete(spec, key)
	}
}

// Set batch/v1 API defaults on private copies. In particular, a Job with
// explicit parallelism and no completions is a work-queue Job, not a
// fixed-completion Job.
func defaultJobSpec(spec map[string]any) {
	if spec["completions"] == nil && spec["parallelism"] == nil {
		spec["completions"] = int64(1)
	}
	defaults := map[string]any{
		"parallelism": int64(1), "backoffLimit": int64(6),
		"completionMode": "NonIndexed", "suspend": false,
		"podReplacementPolicy": "TerminatingOrFailed", "manualSelector": false,
	}
	if spec["backoffLimitPerIndex"] != nil {
		defaults["backoffLimit"] = int64(math.MaxInt32)
	}
	if spec["podFailurePolicy"] != nil {
		defaults["podReplacementPolicy"] = "Failed"
	}
	for field, value := range defaults {
		if spec[field] == nil {
			spec[field] = value
		}
	}
}

// The Job API generates a selector and matching Pod template labels when
// manualSelector is unset. Ignore only labels bound to this Job's UID/name.
func equivalentJobSpec(job unstructured.Unstructured, template map[string]any) bool {
	spec, _, _ := unstructured.NestedMap(job.Object, "spec")
	if spec == nil || template == nil {
		return false
	}
	template = runtime.DeepCopyJSON(template)
	defaultJobSpec(spec)
	defaultJobSpec(template)
	manual, _, _ := unstructured.NestedBool(spec, "manualSelector")
	if manual || template["selector"] != nil {
		return reflect.DeepEqual(spec, template)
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
