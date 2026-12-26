package resourcehandler

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var podGVR = schema.GroupVersionResource{Version: "v1", Resource: "pods"}

func testPod(name string, labels map[string]any, owners ...any) *unstructured.Unstructured {
	metadata := map[string]any{"name": name, "namespace": "default"}
	if labels != nil {
		metadata["labels"] = labels
	}
	if len(owners) > 0 {
		metadata["ownerReferences"] = owners
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   metadata,
		"spec": map[string]any{"containers": []any{map[string]any{
			"name":            "app",
			"image":           "nginx",
			"securityContext": map[string]any{"privileged": true},
		}}},
	}}
}

func ownerRef(apiVersion, kind, name string, controller bool) map[string]any {
	return map[string]any{"apiVersion": apiVersion, "kind": kind, "name": name, "uid": name + "-uid", "controller": controller}
}

func podWithEmptyOwners() *unstructured.Unstructured {
	pod := testPod("empty-owners", hashLabel)
	pod.Object["metadata"].(map[string]any)["ownerReferences"] = []any{}
	return pod
}

var hashLabel = map[string]any{"pod-template-hash": "5d8f7c9b6"}

// ownerlessPodCases pins which pods are left to their owner and which are
// scanned on their own. pod-template-hash is only a label: anyone can set it,
// and it outlives the ReplicaSet when that is deleted with --cascade=orphan,
// so it says nothing about whether the pod still has an owner.
var ownerlessPodCases = []struct {
	name    string
	pod     *unstructured.Unstructured
	skipped bool
}{
	{"ownerless pod", testPod("plain", nil), false},
	{"ownerless pod with pod-template-hash", testPod("hashed", hashLabel), false},
	// Named the way a ReplicaSet names its pods, which also makes
	// workloadinterface.GetOwnerReferences synthesize a ReplicaSet owner.
	{"orphaned pod that kept its pod-template-hash", testPod("web-5d8f7c9b6-x7k2p", map[string]any{"app": "web", "pod-template-hash": "5d8f7c9b6"}), false},
	{"pod with an empty ownerReferences list", podWithEmptyOwners(), false},
	{"ownerless pod with empty pod-template-hash", testPod("empty-hash", map[string]any{"pod-template-hash": ""}), false},
	{"pod owned by a ReplicaSet", testPod("web-5d8f7c9b6-abcde", hashLabel, ownerRef("apps/v1", "ReplicaSet", "web-5d8f7c9b6", true)), true},
	{"pod owned by a ReplicaSet without the hash label", testPod("rs-owned-nohash", nil, ownerRef("apps/v1", "ReplicaSet", "web", true)), true},
	{"pod owned by a Job", testPod("job-owned", nil, ownerRef("batch/v1", "Job", "migrate", true)), true},
	{"pod with several owners led by its ReplicaSet", testPod("multi-owner", hashLabel, ownerRef("apps/v1", "ReplicaSet", "web", true), ownerRef("v1", "ConfigMap", "cfg", false)), true},
	{"static pod owned by its Node", testPod("static", hashLabel, ownerRef("v1", "Node", "node-1", true)), false},
	{"pod owned by a custom resource", testPod("crd-owned", hashLabel, ownerRef("argoproj.io/v1alpha1", "Rollout", "web", true)), false},
	{"pod owned by a StatefulSet", testPod("db-0", nil, ownerRef("apps/v1", "StatefulSet", "db", true)), true},
	{"pod owned by a DaemonSet", testPod("agent-x7k2p", nil, ownerRef("apps/v1", "DaemonSet", "agent", true)), true},
	{"pod whose controller is not the first owner", testPod("second-owner", nil, ownerRef("v1", "ConfigMap", "cfg", false), ownerRef("apps/v1", "ReplicaSet", "web", true)), true},
	// An ownerReference is metadata the pod's creator writes, and the garbage
	// collector keeps the pod while the named owner exists. Unless the owner is
	// the controller that stamps the pod from the template the scan evaluates
	// instead, nothing checks the pod's own spec.
	{"pod with a non-controller ReplicaSet owner", testPod("rs-not-controller", nil, ownerRef("apps/v1", "ReplicaSet", "web", false)), false},
	{"pod with a ReplicaSet owner missing the controller field", testPod("rs-no-controller-field", nil, map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web", "uid": "web-uid"}), false},
	{"pod controlled by a Deployment", testPod("deploy-owned", nil, ownerRef("apps/v1", "Deployment", "web", true)), false},
	{"pod with a non-controller Deployment owner", testPod("deploy-not-controller", nil, ownerRef("apps/v1", "Deployment", "web", false)), false},
	{"pod controlled by a ControllerRevision", testPod("revision-owned", nil, ownerRef("apps/v1", "ControllerRevision", "web-1", true)), false},
	{"pod controlled by a CronJob", testPod("cronjob-owned", nil, ownerRef("batch/v1", "CronJob", "nightly", true)), false},
}

func testWorkload(apiVersion, kind, name string, owners ...any) map[string]any {
	metadata := map[string]any{"name": name, "namespace": "default"}
	if len(owners) > 0 {
		metadata["ownerReferences"] = owners
	}
	return map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata}
}

// TestWorkloadHasParent_Controllers pins the parent links for the kinds other
// than Pod that are left to their owner.
func TestWorkloadHasParent_Controllers(t *testing.T) {
	cases := []struct {
		name    string
		obj     map[string]any
		skipped bool
	}{
		{"ReplicaSet controlled by a Deployment", testWorkload("apps/v1", "ReplicaSet", "web-5d8f7c9b6", ownerRef("apps/v1", "Deployment", "web", true)), true},
		{"ReplicaSet controlled by a custom resource", testWorkload("apps/v1", "ReplicaSet", "web-5d8f7c9b6", ownerRef("argoproj.io/v1alpha1", "Rollout", "web", true)), false},
		{"ReplicaSet with a non-controller Deployment owner", testWorkload("apps/v1", "ReplicaSet", "web-5d8f7c9b6", ownerRef("apps/v1", "Deployment", "web", false)), false},
		{"ReplicaSet controlled by a StatefulSet", testWorkload("apps/v1", "ReplicaSet", "web-5d8f7c9b6", ownerRef("apps/v1", "StatefulSet", "db", true)), false},
		{"Job controlled by a CronJob", testWorkload("batch/v1", "Job", "nightly-29000000", ownerRef("batch/v1", "CronJob", "nightly", true)), true},
		{"Job controlled by a CronJob in batch/v1beta1", testWorkload("batch/v1", "Job", "nightly-29000000", ownerRef("batch/v1beta1", "CronJob", "nightly", true)), true},
		{"Job with a non-controller CronJob owner", testWorkload("batch/v1", "Job", "nightly-29000000", ownerRef("batch/v1", "CronJob", "nightly", false)), false},
		{"Job controlled by a Deployment", testWorkload("batch/v1", "Job", "migrate", ownerRef("apps/v1", "Deployment", "web", true)), false},
		{"Deployment with an owner is never left to it", testWorkload("apps/v1", "Deployment", "web", ownerRef("apps/v1", "Deployment", "other", true)), false},
		{"StatefulSet with an owner is never left to it", testWorkload("apps/v1", "StatefulSet", "db", ownerRef("apps/v1", "StatefulSet", "other", true)), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.skipped, workloadHasParent(tc.obj))
		})
	}
}

func TestWorkloadHasParent_OwnerlessPods(t *testing.T) {
	for _, tc := range ownerlessPodCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.skipped, workloadHasParent(tc.pod.Object))
		})
	}
}

// TestPullSingleResource_OwnerlessPods covers the path both the streaming and
// the non-streaming collectors list through.
func TestPullSingleResource_OwnerlessPods(t *testing.T) {
	objects := make([]runtime.Object, 0, len(ownerlessPodCases))
	want := []string{}
	for _, tc := range ownerlessPodCases {
		objects = append(objects, tc.pod.DeepCopy())
		want = append(want, tc.pod.GetName())
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{podGVR: "PodList"}, objects...)
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}

	result, failures := handler.pullSingleResource(context.Background(), &podGVR, "", "", &EmptySelector{}, nil)
	require.Empty(t, failures)

	got := []string{}
	for _, obj := range result {
		got = append(got, obj.GetName())
	}
	assert.ElementsMatch(t, want, got)
}

func TestFindScanObjectResource_OwnerlessPods(t *testing.T) {
	for _, tc := range ownerlessPodCases {
		t.Run(tc.name, func(t *testing.T) {
			client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{podGVR: "PodList"}, tc.pod.DeepCopy())
			handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
			resolver, failures := newDiscoveryResourceResolver(nil)
			require.Empty(t, failures)

			workload, err := handler.findScanObjectResource(context.Background(), scanObject("v1", "Pod", "default", tc.pod.GetName()), &EmptySelector{}, resolver)
			if tc.skipped {
				assert.ErrorIs(t, err, ErrResourceHasParent)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.pod.GetName(), workload.GetName())
		})
	}
}

func TestPullResourcesDuringDeploymentRollout(t *testing.T) {
	deploy := servedResource("apps/v1", "Deployment", "default", "web", "web-uid")
	template := map[string]any{
		"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx"}}},
	}
	deploy.Object["spec"] = map[string]any{"template": template}
	newRS := servedResource("apps/v1", "ReplicaSet", "default", "new", "new-uid")
	newRS.Object["spec"] = runtime.DeepCopyJSONValue(deploy.Object["spec"])
	newRS.Object["metadata"].(map[string]any)["ownerReferences"] = []any{ownerRef("apps/v1", "Deployment", "web", true)}
	require.NoError(t, unstructured.SetNestedField(newRS.Object, "new-hash", "spec", "template", "metadata", "labels", "pod-template-hash"))
	oldRS := newRS.DeepCopy()
	oldRS.SetName("old")
	oldRS.SetUID("old-uid")
	require.NoError(t, unstructured.SetNestedField(oldRS.Object, "old-hash", "spec", "template", "metadata", "labels", "pod-template-hash"))
	oldSpec := testPod("old", nil).Object["spec"].(map[string]any)
	require.NoError(t, unstructured.SetNestedMap(oldRS.Object, oldSpec, "spec", "template", "spec"))
	oldPod := testPod("old-pod", map[string]any{"app": "web", "pod-template-hash": "old-hash"}, ownerRef("apps/v1", "ReplicaSet", "old", true))
	oldPod.Object["spec"] = runtime.DeepCopyJSON(oldSpec)
	require.NoError(t, unstructured.SetNestedField(oldPod.Object, "worker-1", "spec", "nodeName"))
	mutated := oldPod.DeepCopy()
	mutated.SetName("mutated")
	mutated.Object["spec"] = map[string]any{"hostPID": true, "containers": oldSpec["containers"]}

	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), deploy, newRS, oldRS, oldPod, mutated)
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client, KubernetesClient: fakeclientset.NewClientset()}}
	query := workloadTestQuery(t, []string{"host-pid-ipc-privileges"}, "/v1/pods", "apps/v1/deployments", "apps/v1/replicasets")
	ctx := context.Background()
	gvrs, all, failures := handler.pullResources(ctx, query, &EmptySelector{}, "")
	require.Empty(t, failures)
	var names []string
	for _, ids := range gvrs {
		for _, id := range ids {
			names = append(names, all[id].GetName())
		}
	}
	slices.Sort(names)
	t.Logf("rollout resources: %v", names)
	assert.Len(t, all, 5)
	assert.Equal(t, []string{"mutated", "new", "old", "old-pod", "web"}, names)
	assert.Equal(t, []string{"mutated", "old", "web"}, independentWorkloadNames(query, all))

	scanInfo, session := streamingTestSession(ctx)
	batches := make(chan *cautils.ResourceBatch, 2) // resident plus default namespace
	resolver, _ := newDiscoveryResourceResolver(nil)
	require.NoError(t, handler.collectAndStreamBatches(ctx, query, &EmptySelector{}, session, scanInfo, nil, batches, resolver))
	close(batches)
	var streamed []string
	for batch := range batches {
		for _, ids := range batch.K8SResources {
			for _, id := range ids {
				streamed = append(streamed, batch.AllResources[id].GetName())
			}
		}
	}
	assert.ElementsMatch(t, names, streamed)
	eagerCandidates := make(map[string]string)
	recordControllerCandidates(eagerCandidates, all, query.workloadRules())
	assert.Equal(t, eagerCandidates, session.ControllerCandidates)
}

// Candidate selection only compares the collected workload and its template.
// The processor must still compare both rule results before dropping a child.
func independentWorkloadNames(query QueryableResources, all map[string]workloadinterface.IMetadata) []string {
	candidates := make(map[string]string)
	recordControllerCandidates(candidates, all, query.workloadRules())
	var names []string
	for id, obj := range all {
		if _, candidate := candidates[id]; !candidate {
			names = append(names, obj.GetName())
		}
	}
	slices.Sort(names)
	return names
}

// Use the shipped rule match metadata so the child and controller can both
// be collected even when only one of the controls evaluates the controller.
func workloadTestQuery(t *testing.T, ruleNames []string, gvrs ...string) QueryableResources {
	t.Helper()
	return workloadTestQueryWithNames(t, ruleNames, false, gvrs...)
}

func workloadTestQueryWithNames(t *testing.T, ruleNames []string, sameName bool, gvrs ...string) QueryableResources {
	t.Helper()
	k8sinterface.InitializeMapResourcesMock()
	var controls []reporthandling.Control
	for _, name := range ruleNames {
		path := filepath.Join("..", "opaprocessor", "testdata", "regocelparity", "rules", name, "rule.metadata.json")
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		var rule reporthandling.PolicyRule
		require.NoError(t, json.Unmarshal(data, &rule))
		if sameName {
			rule.Name = "shared-name"
		}
		controls = append(controls, mockControl(name, []reporthandling.PolicyRule{rule}))
	}
	framework := mockFramework("workloads", controls)
	query, _ := getQueryableResourceMapFromPolicies([]reporthandling.Framework{*framework}, nil, reporthandling.ScopeCluster, defaultResourceResolver)
	selected := QueryableResources{}
	for _, gvr := range gvrs {
		require.Contains(t, query, gvr)
		selected[gvr] = query[gvr]
	}
	return selected
}

func TestMixedControlReplicationControllerPod(t *testing.T) {
	rc := servedResource("v1", "ReplicationController", "default", "controller", "controller-uid")
	pod := testPod("child", nil, ownerRef("v1", "ReplicationController", "controller", true))
	require.NoError(t, unstructured.SetNestedField(pod.Object, true, "spec", "hostPID"))
	rc.Object["spec"] = map[string]any{"template": map[string]any{"spec": runtime.DeepCopyJSONValue(pod.Object["spec"])}}
	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), rc, pod)
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
	for _, tc := range []struct {
		name        string
		rules, want []string
		sameName    bool
	}{
		{"C-0295", []string{"duplicate-env-var"}, []string{"controller"}, false},
		{"C-0038 and C-0295", []string{"host-pid-ipc-privileges", "duplicate-env-var"}, []string{"child", "controller"}, false},
		{"distinct controls sharing a rule name", []string{"host-pid-ipc-privileges", "duplicate-env-var"}, []string{"child", "controller"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := workloadTestQueryWithNames(t, tc.rules, tc.sameName, "/v1/pods", "/v1/replicationcontrollers")
			_, all, failures := handler.pullResources(context.Background(), query, &EmptySelector{}, "")
			require.Empty(t, failures)
			names := independentWorkloadNames(query, all)
			t.Logf("workloads without equivalent controller templates: %v", names)
			assert.Equal(t, tc.want, names)
		})
	}
}

func TestCronJobGeneratedSelector(t *testing.T) {
	cron := servedResource("batch/v1", "CronJob", "default", "nightly", "nightly-uid")
	spec := map[string]any{"template": map[string]any{"spec": testPod("template", nil).Object["spec"]}}
	require.NoError(t, unstructured.SetNestedMap(cron.Object, spec, "spec", "jobTemplate", "spec"))
	newJob := func(name string) *unstructured.Unstructured {
		uid := name + "-uid"
		job := servedResource("batch/v1", "Job", "default", name, uid)
		job.Object["metadata"].(map[string]any)["ownerReferences"] = []any{ownerRef("batch/v1", "CronJob", "nightly", true)}
		jobSpec := runtime.DeepCopyJSON(spec)
		jobSpec["backoffLimit"] = int64(6)
		jobSpec["completionMode"] = "NonIndexed"
		jobSpec["completions"] = int64(1)
		jobSpec["parallelism"] = int64(1)
		jobSpec["suspend"] = false
		jobSpec["podReplacementPolicy"] = "TerminatingOrFailed"
		job.Object["spec"] = jobSpec
		require.NoError(t, unstructured.SetNestedStringMap(job.Object, map[string]string{"batch.kubernetes.io/controller-uid": uid}, "spec", "selector", "matchLabels"))
		labels := map[string]string{
			"controller-uid": uid, "batch.kubernetes.io/controller-uid": uid,
			"job-name": name, "batch.kubernetes.io/job-name": name,
		}
		require.NoError(t, unstructured.SetNestedStringMap(job.Object, labels, "spec", "template", "metadata", "labels"))
		return job
	}
	job, changed := newJob("scheduled"), newJob("modified")
	require.NoError(t, unstructured.SetNestedField(changed.Object, true, "spec", "template", "spec", "hostPID"))
	nonDefault := newJob("non-default")
	require.NoError(t, unstructured.SetNestedField(nonDefault.Object, int64(2), "spec", "parallelism"))
	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), cron, job, changed, nonDefault)
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
	query := workloadTestQuery(t, []string{"host-pid-ipc-privileges"}, "batch/v1/jobs", "batch/v1/cronjobs")
	_, all, failures := handler.pullResources(context.Background(), query, &EmptySelector{}, "")
	require.Empty(t, failures)
	names := independentWorkloadNames(query, all)
	t.Logf("workloads without equivalent controller templates: %v", names)
	assert.Equal(t, []string{"modified", "nightly", "non-default"}, names)
}

func TestFindScanObjectResource_PartialListAfterFilteringOwnedPod(t *testing.T) {
	for _, keepEligible := range []bool{false, true} {
		name := "returns API failure when no eligible target remains"
		if keepEligible {
			name = "returns eligible target despite partial API failure"
		}
		t.Run(name, func(t *testing.T) {
			owned := testPod("child", nil, ownerRef("apps/v1", "ReplicaSet", "parent", true))
			objects := []runtime.Object{owned}
			if keepEligible {
				eligible := testPod("child", nil)
				eligible.SetNamespace("allowed")
				objects = append(objects, eligible)
			}
			client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{podGVR: "PodList"}, objects...)
			client.PrependReactor("list", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
				if action.GetNamespace() == "denied" {
					return true, nil, apierrors.NewForbidden(podGVR.GroupResource(), "", errors.New("test list denied"))
				}
				return false, nil, nil
			})
			handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
			resolver, _ := newDiscoveryResourceResolver(nil)
			resource, err := handler.findScanObjectResource(context.Background(), scanObject("v1", "Pod", "", owned.GetName()), NewIncludeSelector("default,denied,allowed"), resolver)
			if !keepEligible {
				require.Error(t, err)
				assert.True(t, apierrors.IsForbidden(err), "expected Kubernetes Forbidden, got %v", err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "allowed", resource.GetNamespace())
		})
	}
}

func TestStatefulSetGeneratedPodFields(t *testing.T) {
	set := servedResource("apps/v1", "StatefulSet", "default", "db", "db-uid")
	template := testPod("template", nil).Object["spec"].(map[string]any)
	set.Object["spec"] = map[string]any{"serviceName": "db-headless", "template": map[string]any{"spec": runtime.DeepCopyJSON(template)}}
	set.Object["spec"].(map[string]any)["volumeClaimTemplates"] = []any{
		map[string]any{"metadata": map[string]any{"name": "data"}},
	}
	set.Object["status"] = map[string]any{"currentRevision": "db-abc", "updateRevision": "db-abc"}
	makePod := func(name, ordinal string) *unstructured.Unstructured {
		pod := testPod(name, map[string]any{
			"statefulset.kubernetes.io/pod-name": name,
			"apps.kubernetes.io/pod-index":       ordinal,
			"controller-revision-hash":           "db-abc",
		}, ownerRef("apps/v1", "StatefulSet", "db", true))
		spec := pod.Object["spec"].(map[string]any)
		spec["volumes"] = []any{map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": "data-" + name}}}
		spec["hostname"] = name
		spec["subdomain"] = "db-headless"
		spec["nodeName"] = "worker-1"
		spec["schedulerName"] = "default-scheduler"
		spec["enableServiceLinks"] = true
		spec["priority"] = int64(0)
		spec["preemptionPolicy"] = "PreemptLowerPriority"
		return pod
	}
	equivalent := makePod("db-0", "0")
	changed := makePod("db-1", "1")
	require.NoError(t, unstructured.SetNestedField(changed.Object, "custom-scheduler", "spec", "schedulerName"))
	injected := makePod("db-2", "2")
	injected.SetAnnotations(map[string]string{"test-injected": "true"})
	withVolume := makePod("db-3", "3")
	volumes, _, err := unstructured.NestedSlice(withVolume.Object, "spec", "volumes")
	require.NoError(t, err)
	require.NoError(t, unstructured.SetNestedSlice(withVolume.Object, append(volumes, map[string]any{"name": "injected", "emptyDir": map[string]any{}}), "spec", "volumes"))
	otherClaim := makePod("db-4", "4")
	otherClaim.Object["spec"].(map[string]any)["volumes"] = []any{map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": "data-db-0"}}}
	missing := makePod("db-5", "5")
	unstructured.RemoveNestedField(missing.Object, "spec", "volumes")
	client := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), set, equivalent, changed, injected, withVolume, otherClaim, missing)
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
	query := workloadTestQuery(t, []string{"host-pid-ipc-privileges"}, "apps/v1/statefulsets", "/v1/pods")
	_, all, failures := handler.pullResources(context.Background(), query, &EmptySelector{}, "")
	require.Empty(t, failures)
	names := independentWorkloadNames(query, all)
	t.Logf("workloads without equivalent controller templates: %v", names)
	assert.Equal(t, []string{"db", "db-1", "db-2", "db-3", "db-4", "db-5"}, names)
}

func TestJobDefaultsPreserveWorkQueueSemantics(t *testing.T) {
	spec := map[string]any{"parallelism": int64(1), "template": map[string]any{"spec": map[string]any{}}}
	template := runtime.DeepCopyJSON(spec)
	job := unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	original := runtime.DeepCopyJSON(template)
	assert.True(t, equivalentJobSpec(job, template))
	assert.Equal(t, original, template, "comparison must not mutate the template")
	assert.Equal(t, original, spec, "comparison must not mutate the Job")
	// Explicit parallelism without completions must not be collapsed with
	// a CronJob that would default to one completion.
	delete(template, "parallelism")
	assert.False(t, equivalentJobSpec(job, template))
}
