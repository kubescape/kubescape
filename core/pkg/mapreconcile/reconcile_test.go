package mapreconcile

import (
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func discoveryServing(versions ...string) *discoveryfake.FakeDiscovery {
	client := &discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{}}
	for _, version := range versions {
		client.Resources = append(client.Resources, &metav1.APIResourceList{
			GroupVersion: mapGroup + "/" + version,
			APIResources: []metav1.APIResource{
				{Name: mapResource, Kind: "MutatingAdmissionPolicy"},
				{Name: mapBindingResource, Kind: "MutatingAdmissionPolicyBinding"},
			},
		})
	}
	return client
}

func dynamicServing(version string, objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	listKinds := map[schema.GroupVersionResource]string{
		{Group: mapGroup, Version: version, Resource: mapResource}:        "MutatingAdmissionPolicyList",
		{Group: mapGroup, Version: version, Resource: mapBindingResource}: "MutatingAdmissionPolicyBindingList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)
}

func unstructuredMAP(name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": mapGroup + "/v1alpha1",
		"kind":       "MutatingAdmissionPolicy",
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"matchConstraints": map[string]any{
				"resourceRules": []any{
					map[string]any{
						"apiGroups":   []any{""},
						"apiVersions": []any{"v1"},
						"resources":   []any{"pods"},
						"operations":  []any{"CREATE"},
					},
				},
			},
			"mutations": []any{
				map[string]any{
					"patchType": "JSONPatch",
					"jsonPatch": map[string]any{"expression": `[JSONPatch{op: "add", path: "/metadata/labels/x", value: "y"}]`},
				},
			},
			"reinvocationPolicy": "Never",
		},
	}}
	return u
}

func unstructuredMAPBinding(name, policyName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": mapGroup + "/v1alpha1",
		"kind":       "MutatingAdmissionPolicyBinding",
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"policyName": policyName,
		},
	}}
}

func TestResolveVersion_PrefersNewestServedVersion(t *testing.T) {
	version, err := resolveVersion(discoveryServing("v1", "v1beta1", "v1alpha1"))

	require.NoError(t, err)
	assert.Equal(t, "v1", version)
}

// A live cluster (kind v1.36.1) was found during manual verification to
// serve MutatingAdmissionPolicy directly under v1, skipping v1beta1
// entirely -- unlike ValidatingAdmissionPolicy's v1alpha1 -> v1beta1 -> v1
// path. A single hardcoded version was not future-proof against that; this
// covers every version this package now probes for, individually.
func TestResolveVersion_FallsBackToOlderVersions(t *testing.T) {
	for _, served := range []string{"v1beta1", "v1alpha1"} {
		t.Run(served, func(t *testing.T) {
			version, err := resolveVersion(discoveryServing(served))

			require.NoError(t, err)
			assert.Equal(t, served, version)
		})
	}
}

func TestResolveVersion_UnservedGroupIsUnsupported(t *testing.T) {
	_, err := resolveVersion(&discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{}})

	assert.ErrorIs(t, err, ErrUnsupported)
}

func TestResolveVersion_GroupWithoutBindingsIsUnsupported(t *testing.T) {
	client := &discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{}}
	client.Resources = []*metav1.APIResourceList{{
		GroupVersion: mapGroup + "/v1",
		APIResources: []metav1.APIResource{{Name: mapResource, Kind: "MutatingAdmissionPolicy"}},
	}}

	_, err := resolveVersion(client)

	assert.ErrorIs(t, err, ErrUnsupported)
}

func TestResolveVersion_WithoutDiscoveryClientReturnsError(t *testing.T) {
	_, err := resolveVersion(nil)

	assert.ErrorIs(t, err, ErrDiscoveryRequired, "a version must never be guessed without confirming what the cluster actually serves")
}

func TestCollect_ReadsFromServedVersion(t *testing.T) {
	k8s := &k8sinterface.KubernetesApi{
		DiscoveryClient: discoveryServing("v1alpha1"),
		DynamicClient:   dynamicServing("v1alpha1", unstructuredMAP("policy-a"), unstructuredMAPBinding("binding-a", "policy-a")),
	}

	policies, bindings, decodeErrs, err := Collect(context.Background(), k8s)

	require.NoError(t, err)
	require.Empty(t, decodeErrs)
	require.Len(t, policies, 1)
	assert.Equal(t, "policy-a", policies[0].Name)
	require.Len(t, policies[0].Spec.Mutations, 1)
	assert.Equal(t, admissionregistrationv1alpha1.PatchTypeJSONPatch, policies[0].Spec.Mutations[0].PatchType)
	require.Len(t, bindings, 1)
	assert.Equal(t, "policy-a", bindings[0].Spec.PolicyName)
}

func TestCollect_UnsupportedClusterIsNotAFailure(t *testing.T) {
	k8s := &k8sinterface.KubernetesApi{
		DiscoveryClient: &discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{}},
		DynamicClient:   dynamicServing("v1alpha1"),
	}

	policies, bindings, decodeErrs, err := Collect(context.Background(), k8s)

	assert.ErrorIs(t, err, ErrUnsupported)
	assert.Nil(t, policies)
	assert.Nil(t, bindings)
	assert.Nil(t, decodeErrs)
}

func TestCollect_MalformedPolicyIsSkippedNotFatal(t *testing.T) {
	bad := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": mapGroup + "/v1alpha1",
		"kind":       "MutatingAdmissionPolicy",
		"metadata":   map[string]any{"name": "bad"},
		"spec": map[string]any{
			// reinvocationPolicy must decode to a string; a nested object here
			// makes the whole object fail its JSON round-trip.
			"reinvocationPolicy": map[string]any{"not": "a string"},
		},
	}}
	good := unstructuredMAP("good")

	k8s := &k8sinterface.KubernetesApi{
		DiscoveryClient: discoveryServing("v1alpha1"),
		DynamicClient:   dynamicServing("v1alpha1", bad, good),
	}

	policies, _, decodeErrs, err := Collect(context.Background(), k8s)

	require.NoError(t, err)
	require.Len(t, decodeErrs, 1)
	require.Len(t, policies, 1)
	assert.Equal(t, "good", policies[0].Name)
}

func TestCollect_WithoutClientsReturnsErrorWithoutPanic(t *testing.T) {
	tests := []struct {
		name    string
		k8s     *k8sinterface.KubernetesApi
		wantErr error
	}{
		{name: "nil KubernetesApi", wantErr: ErrDiscoveryRequired},
		{name: "nil DynamicClient with DiscoveryClient", k8s: &k8sinterface.KubernetesApi{DiscoveryClient: discoveryServing("v1alpha1")}, wantErr: ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				policies   []admissionregistrationv1alpha1.MutatingAdmissionPolicy
				bindings   []admissionregistrationv1alpha1.MutatingAdmissionPolicyBinding
				decodeErrs []error
				err        error
			)
			require.NotPanics(t, func() {
				policies, bindings, decodeErrs, err = Collect(context.Background(), tt.k8s)
			})
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, policies)
			assert.Nil(t, bindings)
			assert.Nil(t, decodeErrs)
		})
	}
}
