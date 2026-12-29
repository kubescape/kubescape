package mcpserver

import (
	"context"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/k8sinterface"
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
// response says that the scan is degraded. It uses the inputs of the policy
// source, not the bundled defaults, which would fail net-raw instead.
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
			ksServer := &KubescapeMcpserver{policyGetter: newPolicySource("SETUID"), k8sClient: cluster}

			failed, degraded := failedDeployments(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
			assert.Equal(t, []string{"setuid"}, failed)
			assert.Equal(t, tt.degraded, degraded)
			if !tt.degraded {
				assert.Equal(t, []string{"SETUID"}, listedCapabilities(t, ksServer))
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
