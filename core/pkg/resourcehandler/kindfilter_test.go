package resourcehandler

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeResource(kind string) workloadinterface.IMetadata {
	obj := map[string]interface{}{
		"apiVersion": "v1",
		"kind":       kind,
		"metadata": map[string]interface{}{
			"name":      "test-" + kind,
			"namespace": "default",
		},
	}
	return workloadinterface.NewWorkloadObj(obj)
}

func TestParseKindSet(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  map[string]struct{}
	}{
		{
			name:  "empty returns nil",
			input: "",
			want:  nil,
		},
		{
			name:  "single kind",
			input: "Deployment",
			want:  map[string]struct{}{"deployment": {}},
		},
		{
			name:  "multiple kinds normalised to lowercase",
			input: "Deployment,DaemonSet,StatefulSet",
			want:  map[string]struct{}{"deployment": {}, "daemonset": {}, "statefulset": {}},
		},
		{
			name:  "whitespace trimmed",
			input: "  Pod ,  Job  ",
			want:  map[string]struct{}{"pod": {}, "job": {}},
		},
		{
			name:  "only commas returns nil",
			input: ",,,",
			want:  nil,
		},
		{
			name:  "mixed blank and valid",
			input: ",Deployment,",
			want:  map[string]struct{}{"deployment": {}},
		},
		{
			name:  "already lowercase",
			input: "deployment",
			want:  map[string]struct{}{"deployment": {}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseKindSet(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestKindAllowed(t *testing.T) {
	include := map[string]struct{}{"deployment": {}, "daemonset": {}}
	exclude := map[string]struct{}{"job": {}, "cronjob": {}}

	tests := []struct {
		name    string
		kind    string
		include map[string]struct{}
		exclude map[string]struct{}
		want    bool
	}{
		{"no filters allows all", "deployment", nil, nil, true},
		{"include list passes listed kind", "deployment", include, nil, true},
		{"include list blocks unlisted kind", "pod", include, nil, false},
		{"exclude list blocks excluded kind", "job", nil, exclude, false},
		{"exclude list passes non-excluded kind", "deployment", nil, exclude, true},
		{"both filters: kind in include not in exclude", "deployment", include, exclude, true},
		{"both filters: kind in include and in exclude (exclude wins)", "deployment",
			map[string]struct{}{"deployment": {}},
			map[string]struct{}{"deployment": {}},
			false,
		},
		{"both filters: kind not in include", "pod", include, exclude, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := kindAllowed(tt.kind, tt.include, tt.exclude)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestApplyKindFilter_NoOp(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-pod":    makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"v1/pods":             {"id-pod"},
	}

	_, err := applyKindFilter(k8s, allResources, &cautils.ScanInfo{}, nil)
	require.NoError(t, err)

	assert.Len(t, allResources, 2)
	assert.Len(t, k8s["apps/v1/deployments"], 1)
	assert.Len(t, k8s["v1/pods"], 1)
}

func TestApplyKindFilter_IncludeOnly(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-pod":    makeResource("Pod"),
		"id-daemon": makeResource("DaemonSet"),
		"id-job":    makeResource("Job"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"v1/pods":             {"id-pod"},
		"apps/v1/daemonsets":  {"id-daemon"},
		"batch/v1/jobs":       {"id-job"},
	}

	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment,DaemonSet"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	require.Len(t, allResources, 2)
	assert.Contains(t, allResources, "id-deploy")
	assert.Contains(t, allResources, "id-daemon")
	assert.NotContains(t, allResources, "id-pod")
	assert.NotContains(t, allResources, "id-job")

	assert.Len(t, k8s["apps/v1/deployments"], 1)
	assert.Len(t, k8s["apps/v1/daemonsets"], 1)
	assert.NotContains(t, k8s, "v1/pods")
	assert.NotContains(t, k8s, "batch/v1/jobs")
}

func TestApplyKindFilter_ExcludeOnly(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-job":    makeResource("Job"),
		"id-cron":   makeResource("CronJob"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"batch/v1/jobs":       {"id-job"},
		"batch/v1/cronjobs":   {"id-cron"},
	}

	scanInfo := &cautils.ScanInfo{ExcludeKinds: "Job,CronJob"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	require.Len(t, allResources, 1)
	assert.Contains(t, allResources, "id-deploy")
	assert.NotContains(t, k8s, "batch/v1/jobs")
	assert.NotContains(t, k8s, "batch/v1/cronjobs")
	assert.Len(t, k8s["apps/v1/deployments"], 1)
}

func TestApplyKindFilter_BothIncludeAndExclude(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-daemon": makeResource("DaemonSet"),
		"id-pod":    makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"apps/v1/daemonsets":  {"id-daemon"},
		"v1/pods":             {"id-pod"},
	}

	scanInfo := &cautils.ScanInfo{
		IncludeKinds: "Deployment,DaemonSet",
		ExcludeKinds: "DaemonSet",
	}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	require.Len(t, allResources, 1)
	assert.Contains(t, allResources, "id-deploy")
	assert.NotContains(t, allResources, "id-daemon")
	assert.NotContains(t, allResources, "id-pod")
}

func TestApplyKindFilter_CaseInsensitive(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-pod":    makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"v1/pods":             {"id-pod"},
	}

	scanInfo := &cautils.ScanInfo{IncludeKinds: "DEPLOYMENT"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	assert.Len(t, allResources, 1)
	assert.Contains(t, allResources, "id-deploy")
}

func TestApplyKindFilter_EmptyAllResources(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{}
	k8s := cautils.K8SResources{}
	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)
	assert.Empty(t, allResources)
}

func TestApplyKindFilter_MultipleResourcesPerGVR(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy-a": makeResource("Deployment"),
		"id-deploy-b": makeResource("Deployment"),
		"id-pod-a":    makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy-a", "id-deploy-b"},
		"v1/pods":             {"id-pod-a"},
	}

	scanInfo := &cautils.ScanInfo{ExcludeKinds: "Pod"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	assert.Len(t, allResources, 2)
	assert.Len(t, k8s["apps/v1/deployments"], 2)
	assert.NotContains(t, k8s, "v1/pods")
}

func TestApplyKindFilter_WhitespacePaddedKinds(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-pod":    makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"v1/pods":             {"id-pod"},
	}

	scanInfo := &cautils.ScanInfo{IncludeKinds: "  Deployment  ,  "}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	assert.Len(t, allResources, 1)
	assert.Contains(t, allResources, "id-deploy")
}

func TestApplyKindFilter_SingleScanConflict_IncludeKinds(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-pod": makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"v1/pods": {"id-pod"},
	}
	singleScan := makeResource("Pod")

	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, singleScan)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "kind filter excludes the explicitly requested scan target")
	assert.Contains(t, err.Error(), "Pod")
}

func TestApplyKindFilter_SingleScanConflict_ExcludeKinds(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
	}
	singleScan := makeResource("Deployment")

	scanInfo := &cautils.ScanInfo{ExcludeKinds: "Deployment"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, singleScan)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "kind filter excludes the explicitly requested scan target")
	assert.Contains(t, err.Error(), "Deployment")
}

func TestApplyKindFilter_SingleScanAllowed(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-pod":    makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"v1/pods":             {"id-pod"},
	}
	singleScan := makeResource("Deployment")

	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, singleScan)
	require.NoError(t, err)

	assert.Len(t, allResources, 1)
	assert.Contains(t, allResources, "id-deploy")
}

func TestApplyKindFilter_SingleScanNilNoConflict(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-pod": makeResource("Pod"),
	}
	k8s := cautils.K8SResources{
		"v1/pods": {"id-pod"},
	}

	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment"}
	_, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)
	assert.Empty(t, allResources)
}

// A scan narrowed to workloads must still hand controls the RBAC objects that
// grant those workloads permissions (issue #6045). They stay in the resource
// store and GVR index for evaluation, and are returned as context so the
// processor can drop them before building the report.
func TestApplyKindFilter_KeepsRBACContext(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy":    makeResource("Deployment"),
		"id-sa":        makeResource("ServiceAccount"),
		"id-role":      makeResource("Role"),
		"id-cluster":   makeResource("ClusterRole"),
		"id-rb":        makeResource("RoleBinding"),
		"id-clusterrb": makeResource("ClusterRoleBinding"),
		"id-configmap": makeResource("ConfigMap"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments":                              {"id-deploy"},
		"v1/serviceaccounts":                               {"id-sa"},
		"rbac.authorization.k8s.io/v1/roles":               {"id-role"},
		"rbac.authorization.k8s.io/v1/clusterroles":        {"id-cluster"},
		"rbac.authorization.k8s.io/v1/rolebindings":        {"id-rb"},
		"rbac.authorization.k8s.io/v1/clusterrolebindings": {"id-clusterrb"},
		"v1/configmaps":                                    {"id-configmap"},
	}

	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment"}
	context, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	// Requested kind and the RBAC join objects survive collection.
	assert.Contains(t, allResources, "id-deploy")
	for _, id := range []string{"id-sa", "id-role", "id-cluster", "id-rb", "id-clusterrb"} {
		assert.Contains(t, allResources, id)
		assert.Contains(t, context, id)
	}
	assert.NotContains(t, allResources, "id-configmap")
	assert.NotContains(t, k8s, "v1/configmaps")

	// The requested kind is scanned, not evaluation context.
	assert.NotContains(t, context, "id-deploy")
}

// When the RBAC kinds pass the filter themselves they are scanned resources,
// not evaluation context, so they must not be dropped from the report.
func TestApplyKindFilter_RBACIncludedIsNotContext(t *testing.T) {
	allResources := map[string]workloadinterface.IMetadata{
		"id-deploy": makeResource("Deployment"),
		"id-sa":     makeResource("ServiceAccount"),
	}
	k8s := cautils.K8SResources{
		"apps/v1/deployments": {"id-deploy"},
		"v1/serviceaccounts":  {"id-sa"},
	}

	scanInfo := &cautils.ScanInfo{IncludeKinds: "Deployment,ServiceAccount"}
	context, err := applyKindFilter(k8s, allResources, scanInfo, nil)
	require.NoError(t, err)

	assert.Empty(t, context)
	assert.Contains(t, allResources, "id-sa")
}

// Calico also serves a kind named NetworkPolicy. The workload controls match
// networking.k8s.io and cilium.io, so this is an ordinary excluded resource.
func TestKindFilterExcludesUnrelatedNetworkPolicy(t *testing.T) {
	const gvr = "crd.projectcalico.org/v1/networkpolicies"
	info := &cautils.ScanInfo{IncludeKinds: "Deployment"}
	assert.Empty(t, kindFilteredQueries(t, info, queryableResource(gvr, "NetworkPolicy")))

	// A file scan or a live query with an unresolved kind can still collect it.
	policy := labelledObject("crd.projectcalico.org/v1", "NetworkPolicy", "team-a", "web", nil)
	objects := map[string]workloadinterface.IMetadata{policy.GetID(): policy}
	index := cautils.K8SResources{gvr: {policy.GetID()}}
	contextIDs, err := applyKindFilter(index, objects, info, nil)
	require.NoError(t, err)
	assert.Empty(t, contextIDs)
	assert.Empty(t, objects)
	assert.Empty(t, index)
}
