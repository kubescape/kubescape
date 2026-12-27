package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	dsv1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	discoveryfake "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

// policySource is a released framework together with control inputs of its own.
type policySource struct {
	*getter.LoadPolicy
	inputs map[string][]string
}

func (p policySource) GetControlsInputs(context.Context, string) (map[string][]string, error) {
	return p.inputs, nil
}

func (p policySource) GetExceptions(context.Context, string) ([]armotypes.PostureExceptionPolicy, error) {
	return nil, nil
}

func newPolicySource(insecureCapabilities ...string) policySource {
	return policySource{
		LoadPolicy: getter.NewLoadPolicy([]string{filepath.Join("..", "..", "core", "cautils", "getter", "testdata", "NSA.json")}),
		inputs:     map[string][]string{"insecureCapabilities": insecureCapabilities},
	}
}

// deploymentWithCapability is named after the one capability it adds.
func deploymentWithCapability(name, capability string) *unstructured.Unstructured {
	labels := map[string]any{"app": name}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": name, "namespace": "default"},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": labels},
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{"containers": []any{map[string]any{
					"name":            "app",
					"image":           "app:1",
					"securityContext": map[string]any{"capabilities": map[string]any{"add": []any{capability}}},
				}}},
			},
		},
	}}
}

func controlInput(controls map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1",
		"kind":       "ControlInput",
		"metadata":   map[string]any{"name": "default"},
		"spec":       map[string]any{"controls": controls},
	}}
}

func callToolText(t *testing.T, ksServer *KubescapeMcpserver, name string, arguments map[string]any) (string, bool) {
	t.Helper()
	request := mcp.CallToolRequest{}
	request.Params.Arguments = arguments
	result, err := ksServer.toolHandler(name)(context.Background(), request)
	require.NoError(t, err)
	require.Len(t, result.Content, 1)
	content, ok := result.Content[0].(mcp.TextContent)
	require.True(t, ok)
	t.Logf("%s: %s", name, content.Text)
	return content.Text, !result.IsError
}

// listedCapabilities returns the insecureCapabilities that list_controls_config shows.
func listedCapabilities(t *testing.T, ksServer *KubescapeMcpserver) []string {
	t.Helper()
	text, ok := callToolText(t, ksServer, "list_controls_config", map[string]any{"control_id": "C-0046"})
	require.True(t, ok, text)
	var entries []dsv1.ControlConfigEntry
	require.NoError(t, json.Unmarshal([]byte(text), &entries))
	require.Len(t, entries, 1)
	require.Equal(t, "insecureCapabilities", entries[0].Name)
	return entries[0].Values
}

// failedDeployments runs a scan tool and returns the names of the Deployments
// that failed, and whether the scan reports itself as degraded.
func failedDeployments(t *testing.T, ksServer *KubescapeMcpserver, tool string, arguments map[string]any) (names []string, degraded bool) {
	t.Helper()
	text, ok := callToolText(t, ksServer, tool, arguments)
	require.True(t, ok, text)
	var response struct {
		Degraded        bool `json:"degraded"`
		FailedResources []struct {
			ResourceID string `json:"resourceID"`
		} `json:"failed_resources"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &response))
	for _, resource := range response.FailedResources {
		names = append(names, filepath.Base(resource.ResourceID))
	}
	return names, response.Degraded
}

// TestScanControls_UsesTheListedInputs gives the cluster and the policy source
// different insecureCapabilities. C-0046 then fails on a different Deployment
// for each source, which shows the one scan_controls evaluated with. It has to
// be the one list_controls_config shows.
func TestScanControls_UsesTheListedInputs(t *testing.T) {
	defaults, err := getter.DefaultControlInputs()
	require.NoError(t, err)
	require.Contains(t, defaults["insecureCapabilities"], "NET_RAW")
	require.NotContains(t, defaults["insecureCapabilities"], "SETUID")

	tests := []struct {
		name         string
		resource     *unstructured.Unstructured
		policySource string
		listed       []string
		failed       string
		// The scan says so when it falls back to the bundled defaults.
		degraded bool
	}{
		{
			name:         "the resource sets the input",
			resource:     controlInput(map[string]any{"insecureCapabilities": []any{"SETUID"}}),
			policySource: "NET_RAW",
			listed:       []string{"SETUID"},
			failed:       "setuid",
		},
		{
			name:         "the resource is empty",
			resource:     controlInput(map[string]any{}),
			policySource: "SETUID",
			listed:       defaults["insecureCapabilities"],
			failed:       "net-raw",
			degraded:     true,
		},
		{
			name:         "there is no resource",
			policySource: "SETUID",
			listed:       []string{"SETUID"},
			failed:       "setuid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objects := []runtime.Object{
				deploymentWithCapability("setuid", "SETUID"),
				deploymentWithCapability("net-raw", "NET_RAW"),
			}
			if tt.resource != nil {
				objects = append(objects, tt.resource)
			}
			ksServer := &KubescapeMcpserver{
				policyGetter: newPolicySource(tt.policySource),
				k8sClient:    newFakeLiveCluster(t, objects...),
			}

			assert.ElementsMatch(t, tt.listed, listedCapabilities(t, ksServer))
			failed, degraded := failedDeployments(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
			assert.Equal(t, []string{tt.failed}, failed)
			assert.Equal(t, tt.degraded, degraded)
		})
	}
}

// blockedControlInputs is a cluster that never answers for the ControlInput
// resource.
type blockedControlInputs struct {
	dynamic.Interface
}

func (b blockedControlInputs) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	client := b.Interface.Resource(resource)
	if resource.Resource == "controlinputs" {
		return blockedGet{client}
	}
	return client
}

type blockedGet struct {
	dynamic.NamespaceableResourceInterface
}

func (blockedGet) Get(ctx context.Context, _ string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// blockedDiscovery is a cluster that never says which resources it has.
type blockedDiscovery struct {
	*discoveryfake.FakeDiscovery
}

func (blockedDiscovery) ServerResourcesForGroupVersionWithContext(ctx context.Context, _ string) (*metav1.APIResourceList, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A resource that cannot be read does not stop a scan, as in the CLI, but the
// response says that the scan is degraded.
func TestScanControls_ControlInputCannotBeRead(t *testing.T) {
	defaultTimeout := controlInputsTimeout
	controlInputsTimeout = 20 * time.Millisecond
	t.Cleanup(func() { controlInputsTimeout = defaultTimeout })

	forbid := func(cluster *k8sinterface.KubernetesApi) {
		cluster.DynamicClient.(*dynamicfake.FakeDynamicClient).PrependReactor("get", "controlinputs", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "kubescape.io", Resource: "controlinputs"}, "default", nil)
		})
	}
	tests := []struct {
		name     string
		served   string // the resource that discovery shows in kubescape.io/v1
		breakIt  func(*k8sinterface.KubernetesApi)
		degraded bool
	}{
		{"no permission", "controlinputs", forbid, true},
		// The API server answers the same, but there is nothing to read.
		{"no permission and no CRD", "", forbid, false},
		{"no permission and only another CRD", "controlconfigurations", forbid, false},
		{"no permission and no answer about the CRD", "", func(cluster *k8sinterface.KubernetesApi) {
			forbid(cluster)
			cluster.DiscoveryClient = blockedDiscovery{cluster.DiscoveryClient.(*discoveryfake.FakeDiscovery)}
		}, true},
		{"no answer", "controlinputs", func(cluster *k8sinterface.KubernetesApi) {
			cluster.DynamicClient = blockedControlInputs{cluster.DynamicClient}
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := newFakeLiveCluster(t, deploymentWithCapability("setuid", "SETUID"), deploymentWithCapability("net-raw", "NET_RAW"))
			if tt.served != "" {
				discovery := cluster.DiscoveryClient.(*discoveryfake.FakeDiscovery)
				discovery.Resources = append(discovery.Resources, &metav1.APIResourceList{
					GroupVersion: "kubescape.io/v1",
					APIResources: []metav1.APIResource{{Name: tt.served, Verbs: []string{"get", "list"}}},
				})
			}
			tt.breakIt(cluster)
			ksServer := &KubescapeMcpserver{policyGetter: newPolicySource("NET_RAW"), k8sClient: cluster}

			failed, degraded := failedDeployments(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
			assert.Equal(t, []string{"net-raw"}, failed)
			assert.Equal(t, tt.degraded, degraded)
			if !tt.degraded {
				assert.Equal(t, []string{"NET_RAW"}, listedCapabilities(t, ksServer))
			}
		})
	}
}

// A caller that gives up ends the scan instead of getting other inputs.
func TestScanControls_CanceledWhileReadingTheControlInput(t *testing.T) {
	cluster := newFakeLiveCluster(t)
	cluster.DynamicClient = blockedControlInputs{cluster.DynamicClient}
	ksServer := &KubescapeMcpserver{policyGetter: newPolicySource("NET_RAW"), k8sClient: cluster}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := runControlScan(ctx, ksServer, "", []string{"C-0046"}, "Controls")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "failed to read the control inputs")
}

// Files are not part of the cluster: their scan keeps the inputs of the policy
// source, as in the CLI.
func TestIaCScanControls_IgnoresTheControlInputResource(t *testing.T) {
	dir := t.TempDir()
	for name, capability := range map[string]string{"setuid": "SETUID", "net-raw": "NET_RAW"} {
		manifest, err := json.Marshal(deploymentWithCapability(name, capability).Object)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".json"), manifest, 0o600))
	}
	ksServer := &KubescapeMcpserver{
		policyGetter: newPolicySource("NET_RAW"),
		k8sClient:    newFakeLiveCluster(t, controlInput(map[string]any{"insecureCapabilities": []any{"SETUID"}})),
	}

	failed, _ := failedDeployments(t, ksServer, "scan_local_iac_controls", map[string]any{"path": dir, "control_ids": "C-0046"})
	assert.Equal(t, []string{"net-raw"}, failed)
}
