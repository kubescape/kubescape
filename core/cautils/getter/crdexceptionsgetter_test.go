package getter

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/go-logger/prettylogger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestCRDExceptionsGetter_GetExceptions(t *testing.T) {
	scheme := runtime.NewScheme()
	client := fake.NewSimpleDynamicClient(scheme,
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata": map[string]any{
					"name":      "se-a",
					"namespace": "team-a",
					"uid":       "uid-se-a",
				},
				"spec": map[string]any{
					"reason": "maintenance",
					"posture": []any{
						map[string]any{"controlID": "C-0001", "action": "ignore"},
					},
				},
			},
		},
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "ClusterSecurityException",
				"metadata": map[string]any{
					"name": "cse-a",
					"uid":  "uid-cse-a",
				},
				"spec": map[string]any{
					"posture": []any{
						map[string]any{"controlID": "C-0002", "action": "alert_only"},
					},
				},
			},
		},
	)

	getter := &CRDExceptionsGetter{client: client}
	exceptions, err := getter.GetExceptions(context.TODO(), "cluster-a")
	require.NoError(t, err)
	require.Len(t, exceptions, 2)

	assert.Equal(t, string(armotypes.PostureExceptionPolicyType), exceptions[0].PolicyType)
	assert.Equal(t, "C-0001", exceptions[0].PosturePolicies[0].ControlID)
	assert.True(t, exceptions[0].IsDisable())
	assert.Equal(t, "team-a", exceptions[0].Resources[0].Attributes[identifiers.AttributeNamespace])
	assert.Equal(t, "SecurityException", exceptions[0].Attributes["securityExceptionKind"])
	assert.Equal(t, "se-a", exceptions[0].Attributes["securityExceptionName"])
	assert.Equal(t, "team-a", exceptions[0].Attributes["securityExceptionNamespace"])

	assert.Equal(t, "C-0002", exceptions[1].PosturePolicies[0].ControlID)
	assert.True(t, exceptions[1].IsAlertOnly())
	assert.Equal(t, "ClusterSecurityException", exceptions[1].Attributes["securityExceptionKind"])
	assert.Equal(t, "cse-a", exceptions[1].Attributes["securityExceptionName"])
}

func TestCRDExceptionsGetter_NilClient(t *testing.T) {
	getter := &CRDExceptionsGetter{}
	exceptions, err := getter.GetExceptions(context.TODO(), "cluster-a")
	require.NoError(t, err)
	assert.Empty(t, exceptions)
}

func TestCRDExceptionsGetter_GetExceptionsResolvesClusterNamespaceSelector(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	k8sClient := crfake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "staging", Labels: map[string]string{"env": "staging"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod", Labels: map[string]string{"env": "prod"}}},
	).Build()

	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}
	dynamicClient := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "ClusterSecurityException",
				"metadata": map[string]any{
					"name": "cse-staging",
					"uid":  "uid-cse-staging",
				},
				"spec": map[string]any{
					"match": map[string]any{
						"namespaceSelector": map[string]any{
							"matchLabels": map[string]any{"env": "staging"},
						},
					},
					"posture": []any{
						map[string]any{"controlID": "C-0003", "action": "alert_only"},
					},
				},
			},
		},
	)

	getter := &CRDExceptionsGetter{client: dynamicClient, k8sClient: k8sClient}
	exceptions, err := getter.GetExceptions(context.TODO(), "cluster-a")
	require.NoError(t, err)
	require.Len(t, exceptions, 1)
	require.Len(t, exceptions[0].Resources, 1)
	assert.Equal(t, "staging", exceptions[0].Resources[0].Attributes[identifiers.AttributeNamespace])
	assert.Equal(t, "ClusterSecurityException", exceptions[0].Attributes["securityExceptionKind"])
}

func TestCRDExceptionsGetter_CachesIdenticalNamespaceSelectors(t *testing.T) {
	selector := map[string]any{"matchLabels": map[string]any{"env": "staging"}}
	dynamicClient := namespaceSelectorDynamicClient(
		clusterNamespaceException("cse-a", "C-0003", selector),
		clusterNamespaceException("cse-b", "C-0004", selector),
	)
	k8sClient := newNamespaceSelectorCountingClient(t, nil)
	getter := &CRDExceptionsGetter{client: dynamicClient, k8sClient: k8sClient}

	exceptions, err := getter.GetExceptions(context.Background(), "cluster-a")
	require.NoError(t, err)
	require.Len(t, exceptions, 2)
	for _, exception := range exceptions {
		require.Len(t, exception.Resources, 1)
		assert.Equal(t, "staging", exception.Resources[0].Attributes[identifiers.AttributeNamespace])
	}
	assert.Equal(t, 1, k8sClient.namespaceListCalls, "identical selectors should share one namespace list")
}

func TestCRDExceptionsGetter_CachesCanonicalEquivalentNamespaceSelectors(t *testing.T) {
	selector := map[string]any{"matchExpressions": []any{
		map[string]any{"key": "env", "operator": "In", "values": []any{"staging"}},
		map[string]any{"key": "team", "operator": "In", "values": []any{"blue"}},
	}}
	selectorWithReorderedRequirements := map[string]any{"matchExpressions": []any{
		map[string]any{"key": "team", "operator": "In", "values": []any{"blue"}},
		map[string]any{"key": "env", "operator": "In", "values": []any{"staging"}},
	}}
	dynamicClient := namespaceSelectorDynamicClient(
		clusterNamespaceException("cse-a", "C-0003", selector),
		clusterNamespaceException("cse-b", "C-0004", selectorWithReorderedRequirements),
	)
	k8sClient := newNamespaceSelectorCountingClient(t, nil)
	getter := &CRDExceptionsGetter{client: dynamicClient, k8sClient: k8sClient}

	exceptions, err := getter.GetExceptions(context.Background(), "cluster-a")
	require.NoError(t, err)
	require.Len(t, exceptions, 2)
	for _, exception := range exceptions {
		require.Len(t, exception.Resources, 1)
		assert.Equal(t, "staging", exception.Resources[0].Attributes[identifiers.AttributeNamespace])
	}
	assert.Equal(t, 1, k8sClient.namespaceListCalls, "equivalent selectors with reordered requirements should share one namespace list")
}

func TestCRDExceptionsGetter_NamespaceSelectorCacheIsPerInvocation(t *testing.T) {
	selector := map[string]any{"matchLabels": map[string]any{"env": "staging"}}
	dynamicClient := namespaceSelectorDynamicClient(
		clusterNamespaceException("cse-a", "C-0003", selector),
		clusterNamespaceException("cse-b", "C-0004", selector),
	)
	k8sClient := newNamespaceSelectorCountingClient(t, nil)
	getter := &CRDExceptionsGetter{client: dynamicClient, k8sClient: k8sClient}

	for invocation := 0; invocation < 2; invocation++ {
		exceptions, err := getter.GetExceptions(context.Background(), "cluster-a")
		require.NoError(t, err)
		require.Len(t, exceptions, 2)
		for _, exception := range exceptions {
			require.Len(t, exception.Resources, 1)
			assert.Equal(t, "staging", exception.Resources[0].Attributes[identifiers.AttributeNamespace])
		}
	}
	assert.Equal(t, 2, k8sClient.namespaceListCalls, "each GetExceptions invocation should perform a fresh lookup")
}

func TestNamespaceSelectorCacheResolveReturnsCancellationOnCacheHit(t *testing.T) {
	k8sClient := newNamespaceSelectorCountingClient(t, nil)
	cache := namespaceSelectorCache{
		client: k8sClient,
		values: make(map[string][]string),
	}
	ctx, cancel := context.WithCancel(context.Background())
	selector := metav1.LabelSelector{MatchLabels: map[string]string{"env": "staging"}}

	names, err := cache.resolve(ctx, selector)
	require.NoError(t, err)
	assert.Equal(t, []string{"staging"}, names)
	assert.Equal(t, 1, k8sClient.namespaceListCalls)

	cancel()
	names, err = cache.resolve(ctx, selector)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, names)
	assert.Equal(t, 1, k8sClient.namespaceListCalls, "a cancelled cache hit should not issue another namespace list")
}

func TestCRDExceptionsGetter_RetriesFailedNamespaceSelectorLookup(t *testing.T) {
	selector := map[string]any{"matchLabels": map[string]any{"env": "staging"}}
	dynamicClient := namespaceSelectorDynamicClient(
		clusterNamespaceException("cse-fails", "C-0003", selector),
		clusterNamespaceException("cse-retries", "C-0004", selector),
	)
	k8sClient := newNamespaceSelectorCountingClient(t, []error{errors.New("temporary namespace list failure")})
	getter := &CRDExceptionsGetter{client: dynamicClient, k8sClient: k8sClient}

	exceptions, err := getter.GetExceptions(context.Background(), "cluster-a")
	require.NoError(t, err, "a failed CRD conversion is skipped while later CRDs continue")
	require.Len(t, exceptions, 1)
	assert.Contains(t, []string{"C-0003", "C-0004"}, exceptions[0].PosturePolicies[0].ControlID)
	assert.Equal(t, 2, k8sClient.namespaceListCalls, "a failed namespace lookup must not populate the cache")
}

func namespaceSelectorDynamicClient(objects ...runtime.Object) dynamic.Interface {
	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)
}

func clusterNamespaceException(name, controlID string, selector map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1beta1",
		"kind":       "ClusterSecurityException",
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"match":   map[string]any{"namespaceSelector": selector},
			"posture": []any{map[string]any{"controlID": controlID, "action": "alert_only"}},
		},
	}}
}

type namespaceSelectorCountingClient struct {
	client.Client
	namespaceListCalls int
	listErrors         []error
}

func newNamespaceSelectorCountingClient(t *testing.T, listErrors []error) *namespaceSelectorCountingClient {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	base := crfake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "staging", Labels: map[string]string{"env": "staging", "team": "blue"}}},
	).Build()
	return &namespaceSelectorCountingClient{Client: base, listErrors: listErrors}
}

func (c *namespaceSelectorCountingClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.NamespaceList); ok {
		c.namespaceListCalls++
		if c.namespaceListCalls <= len(c.listErrors) && c.listErrors[c.namespaceListCalls-1] != nil {
			return c.listErrors[c.namespaceListCalls-1]
		}
	}
	return c.Client.List(ctx, list, opts...)
}

type mockDynamicClient struct {
	dynamic.Interface
}

func (m *mockDynamicClient) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &mockNamespaceableResource{NamespaceableResourceInterface: m.Interface.Resource(resource)}
}

type mockNamespaceableResource struct {
	dynamic.NamespaceableResourceInterface
}

func (m *mockNamespaceableResource) Namespace(s string) dynamic.ResourceInterface {
	return &mockResource{ResourceInterface: m.NamespaceableResourceInterface.Namespace(s)}
}

func (m *mockNamespaceableResource) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return m.NamespaceableResourceInterface.List(ctx, opts)
}

type mockResource struct {
	dynamic.ResourceInterface
}

func (m *mockResource) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return m.ResourceInterface.List(ctx, opts)
}

func TestCRDExceptionsGetter_ContextCancellation(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	k8sClient := crfake.NewClientBuilder().WithScheme(scheme).Build()

	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}
	fakeClient := fake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds)
	mockClient := &mockDynamicClient{Interface: fakeClient}

	// Create a canceled context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	getter := &CRDExceptionsGetter{client: mockClient, k8sClient: k8sClient}
	_, err := getter.GetExceptions(ctx, "cluster-a")
	require.ErrorIs(t, err, context.Canceled)
}

type mockListClient struct {
	client.Client
}

func (m *mockListClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.Client.List(ctx, list, opts...)
}

func TestCRDExceptionsGetter_ContextCancellationOnConversion(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	k8sClient := crfake.NewClientBuilder().WithScheme(scheme).Build()

	mockClient := &mockListClient{Client: k8sClient}

	// Create a canceled context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}
	dynamicClient := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "ClusterSecurityException",
				"metadata": map[string]any{
					"name": "cse-staging",
				},
				"spec": map[string]any{
					"match": map[string]any{
						"namespaceSelector": map[string]any{
							"matchLabels": map[string]any{"env": "staging"},
						},
					},
					"posture": []any{
						map[string]any{"controlID": "C-0003", "action": "alert_only"},
					},
				},
			},
		},
	)

	getter := &CRDExceptionsGetter{client: dynamicClient, k8sClient: mockClient}
	_, err := getter.GetExceptions(ctx, "cluster-a")
	require.ErrorIs(t, err, context.Canceled)
}

func TestCRDExceptionsGetter_PartialApplicationOnConversionError(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1beta1",
			"kind":       "SecurityException",
			"metadata":   map[string]any{"name": "se-good", "namespace": "team-a", "uid": "uid-good"},
			"spec": map[string]any{
				"posture": []any{map[string]any{"controlID": "C-0001", "action": "ignore"}},
			},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1beta1",
			"kind":       "SecurityException",
			"metadata":   map[string]any{"name": "se-bad", "namespace": "team-a", "uid": "uid-bad"},
			"spec": map[string]any{
				// objectSelector is a string instead of an object -> conversion fails.
				"match":   map[string]any{"objectSelector": "not-a-map"},
				"posture": []any{map[string]any{"controlID": "C-0002", "action": "ignore"}},
			},
		}},
	)

	getter := &CRDExceptionsGetter{client: client}
	exceptions, err := getter.GetExceptions(context.TODO(), "cluster-a")
	require.NoError(t, err, "a single malformed CRD must not fail the whole getter")
	require.Len(t, exceptions, 1, "the valid CRD must still be applied when another one fails to convert")
	assert.Equal(t, "C-0001", exceptions[0].PosturePolicies[0].ControlID)
}

func TestConvertCRDObjectToPosturePolicies_ObjectSelectorWithNamespaceSelector(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	k8sClient := crfake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "staging", Labels: map[string]string{"env": "staging"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "staging-2", Labels: map[string]string{"env": "staging"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod", Labels: map[string]string{"env": "prod"}}},
	).Build()

	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1beta1",
		"kind":       "ClusterSecurityException",
		"metadata":   map[string]any{"name": "cse-all"},
		"spec": map[string]any{
			"match": map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"env": "staging"}},
				"objectSelector":    map[string]any{"matchLabels": map[string]any{"app": "nginx"}},
				"resources":         []any{map[string]any{"kind": "Deployment", "name": "web"}},
			},
			"posture": []any{map[string]any{"controlID": "C-0001", "action": "ignore"}},
		},
	}}

	// namespaceSelector x resources builds the designator cross product; objectSelector
	// is carried separately as a policy-level LabelSelector (not flattened into the
	// designators) and ANDed against it by the exception processor.
	policies, err := convertCRDObjectToPosturePolicies(context.TODO(), obj, "ClusterSecurityException", k8sClient)
	require.NoError(t, err)
	require.Len(t, policies, 1)

	designators := make([]map[string]string, 0, len(policies[0].Resources))
	for _, d := range policies[0].Resources {
		designators = append(designators, d.Attributes)
	}
	assert.ElementsMatch(t, []map[string]string{
		{identifiers.AttributeNamespace: "staging", identifiers.AttributeKind: "Deployment", identifiers.AttributeName: "web"},
		{identifiers.AttributeNamespace: "staging-2", identifiers.AttributeKind: "Deployment", identifiers.AttributeName: "web"},
	}, designators)
	require.NotNil(t, policies[0].ObjectSelector)
	assert.Equal(t, map[string]string{"app": "nginx"}, policies[0].ObjectSelector.MatchLabels)
	assert.Empty(t, policies[0].ObjectSelector.MatchExpressions)
}

func TestConvertCRDObjectToPosturePolicies_DefaultScope(t *testing.T) {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(schema.GroupVersionKind{Group: "kubescape.io", Version: "v1beta1", Kind: "ClusterSecurityException"})
	obj.SetName("cse-empty")
	obj.SetUID("uid-cse")
	obj.Object["spec"] = map[string]any{
		"posture": []any{
			map[string]any{"controlID": "C-0099"},
		},
	}

	policies, err := convertCRDObjectToPosturePolicies(context.TODO(), obj, "ClusterSecurityException", nil)
	require.NoError(t, err)
	require.Len(t, policies, 1)
	assert.Equal(t, "*", policies[0].Resources[0].Attributes[identifiers.AttributeKind])
}

func TestConvertCRDObjectToPosturePolicies_FrameworkName(t *testing.T) {
	tests := []struct {
		name          string
		postureItem   map[string]any
		wantFramework string
	}{
		{
			name:          "frameworkName is carried into the posture policy",
			postureItem:   map[string]any{"controlID": "C-0034", "frameworkName": "NSA", "action": "alert_only"},
			wantFramework: "NSA",
		},
		{
			name:          "omitted frameworkName scopes the exception framework-wide",
			postureItem:   map[string]any{"controlID": "C-0034", "action": "alert_only"},
			wantFramework: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata":   map[string]any{"name": "se-fw", "namespace": "team-a"},
				"spec":       map[string]any{"posture": []any{tc.postureItem}},
			}}

			policies, err := convertCRDObjectToPosturePolicies(context.TODO(), obj, "SecurityException", nil)
			require.NoError(t, err)
			require.Len(t, policies, 1)
			assert.Equal(t, tc.wantFramework, policies[0].PosturePolicies[0].FrameworkName)
		})
	}
}

func TestBuildResourceDesignators_NamespacedScopeIsNotWidened(t *testing.T) {
	tests := []struct {
		name      string
		resources []map[string]any
		want      []map[string]string
	}{
		{
			name:      "resources narrow the scope without a bare-namespace designator",
			resources: []map[string]any{{"kind": "Deployment", "name": "web"}},
			want: []map[string]string{
				{
					identifiers.AttributeNamespace: "team-a",
					identifiers.AttributeKind:      "Deployment",
					identifiers.AttributeName:      "web",
				},
			},
		},
		{
			name: "no narrowing falls back to the whole namespace",
			want: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			match := map[string]any{}
			if len(tc.resources) > 0 {
				resources := make([]any, 0, len(tc.resources))
				for _, res := range tc.resources {
					resources = append(resources, res)
				}
				match["resources"] = resources
			}
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata":   map[string]any{"name": "se-scoped", "namespace": "team-a"},
				"spec": map[string]any{
					"match":   match,
					"posture": []any{map[string]any{"controlID": "C-0034", "action": "ignore"}},
				},
			}}

			got, err := buildResourceDesignators(context.TODO(), obj, "SecurityException", nil)
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestConvertCRDObjectToPosturePolicies_ObjectSelector(t *testing.T) {
	tests := []struct {
		name            string
		kind            string
		namespace       string
		selector        map[string]any
		resources       []map[string]any
		wantDesignators []map[string]string
		wantSelector    *armotypes.LabelSelector
	}{
		{
			name:            "matchLabels are carried on ObjectSelector, not flattened into the namespace scope",
			kind:            "SecurityException",
			namespace:       "team-a",
			selector:        map[string]any{"matchLabels": map[string]any{"app": "nginx"}},
			wantDesignators: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
			wantSelector:    &armotypes.LabelSelector{MatchLabels: map[string]string{"app": "nginx"}},
		},
		{
			name:            "matchLabels alongside a resource keep the designator label-free",
			kind:            "ClusterSecurityException",
			selector:        map[string]any{"matchLabels": map[string]any{"app": "nginx"}},
			resources:       []map[string]any{{"kind": "Deployment", "name": "web"}},
			wantDesignators: []map[string]string{{identifiers.AttributeKind: "Deployment", identifiers.AttributeName: "web"}},
			wantSelector:    &armotypes.LabelSelector{MatchLabels: map[string]string{"app": "nginx"}},
		},
		{
			name:            "label values are not regex-escaped (labels.Selector uses exact match)",
			kind:            "SecurityException",
			namespace:       "team-a",
			selector:        map[string]any{"matchLabels": map[string]any{"version": "1.25"}},
			wantDesignators: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
			wantSelector:    &armotypes.LabelSelector{MatchLabels: map[string]string{"version": "1.25"}},
		},
		{
			name:      "matchExpressions are honored and carried on ObjectSelector",
			kind:      "SecurityException",
			namespace: "team-a",
			selector: map[string]any{
				"matchExpressions": []any{
					map[string]any{"key": "env", "operator": "In", "values": []any{"prod"}},
				},
			},
			wantDesignators: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
			wantSelector: &armotypes.LabelSelector{
				MatchExpressions: []armotypes.LabelSelectorRequirement{
					{Key: "env", Operator: metav1.LabelSelectorOpIn, Values: []string{"prod"}},
				},
			},
		},
		{
			name:      "matchLabels and matchExpressions are both carried on ObjectSelector",
			kind:      "SecurityException",
			namespace: "team-a",
			selector: map[string]any{
				"matchLabels": map[string]any{"app": "nginx"},
				"matchExpressions": []any{
					map[string]any{"key": "env", "operator": "In", "values": []any{"prod"}},
				},
			},
			wantDesignators: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
			wantSelector: &armotypes.LabelSelector{
				MatchLabels: map[string]string{"app": "nginx"},
				MatchExpressions: []armotypes.LabelSelectorRequirement{
					{Key: "env", Operator: metav1.LabelSelectorOpIn, Values: []string{"prod"}},
				},
			},
		},
		{
			name:            "objectSelector on the default cluster-wide scope keeps a bare kind designator",
			kind:            "ClusterSecurityException",
			selector:        map[string]any{"matchLabels": map[string]any{"app": "nginx"}},
			wantDesignators: []map[string]string{{identifiers.AttributeKind: "*"}},
			wantSelector:    &armotypes.LabelSelector{MatchLabels: map[string]string{"app": "nginx"}},
		},
		{
			name:            "empty objectSelector imposes no label constraint (nil ObjectSelector)",
			kind:            "SecurityException",
			namespace:       "team-a",
			selector:        map[string]any{},
			wantDesignators: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
			wantSelector:    nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			match := map[string]any{"objectSelector": tc.selector}
			if len(tc.resources) > 0 {
				resources := make([]any, 0, len(tc.resources))
				for _, res := range tc.resources {
					resources = append(resources, res)
				}
				match["resources"] = resources
			}
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       tc.kind,
				"metadata":   map[string]any{"name": "exception-a", "namespace": tc.namespace},
				"spec": map[string]any{
					"match":   match,
					"posture": []any{map[string]any{"controlID": "C-0001", "action": "ignore"}},
				},
			}}

			policies, err := convertCRDObjectToPosturePolicies(context.TODO(), obj, tc.kind, nil)
			require.NoError(t, err)
			require.Len(t, policies, 1)

			designators := make([]map[string]string, 0, len(policies[0].Resources))
			for _, d := range policies[0].Resources {
				designators = append(designators, d.Attributes)
			}
			assert.ElementsMatch(t, tc.wantDesignators, designators)
			assert.Equal(t, tc.wantSelector, policies[0].ObjectSelector)
		})
	}
}

// The CRD schemas preserve unknown fields under both selectors, so a key that
// metav1.LabelSelector does not have (a typo such as matchLabel) reaches the getter.
// Decoded leniently it is dropped and leaves an empty selector, which selects
// everything; the conversion must fail instead.
func TestConvertCRDObjectToPosturePolicies_RejectsUnknownSelectorFields(t *testing.T) {
	tests := []struct {
		name      string
		kind      string
		namespace string
		selector  string
		match     map[string]any
		wantErr   string
	}{
		{
			name:      "misspelled matchLabels in objectSelector",
			kind:      "SecurityException",
			namespace: "team-a",
			selector:  "objectSelector",
			match: map[string]any{
				"objectSelector": map[string]any{"matchLabel": map[string]any{"app": "nginx"}},
			},
			wantErr: `unknown field "matchLabel"`,
		},
		{
			name:      "misspelled matchExpressions next to valid matchLabels in objectSelector",
			kind:      "SecurityException",
			namespace: "team-a",
			selector:  "objectSelector",
			match: map[string]any{
				"objectSelector": map[string]any{
					"matchLabels": map[string]any{"app": "nginx"},
					"matchExpression": []any{
						map[string]any{"key": "tier", "operator": "In", "values": []any{"frontend"}},
					},
				},
			},
			wantErr: `unknown field "matchExpression"`,
		},
		{
			name:      "misspelled operator inside an objectSelector requirement",
			kind:      "SecurityException",
			namespace: "team-a",
			selector:  "objectSelector",
			match: map[string]any{
				"objectSelector": map[string]any{
					"matchExpressions": []any{
						map[string]any{"key": "tier", "operater": "In", "values": []any{"frontend"}},
					},
				},
			},
			wantErr: `unknown field "matchExpressions[0].operater"`,
		},
		{
			name:     "misspelled matchLabels in namespaceSelector",
			kind:     "ClusterSecurityException",
			selector: "namespaceSelector",
			match: map[string]any{
				"namespaceSelector": map[string]any{"matchLabel": map[string]any{"env": "staging"}},
			},
			wantErr: `unknown field "matchLabel"`,
		},
		{
			name:     "misspelled operator inside a namespaceSelector requirement",
			kind:     "ClusterSecurityException",
			selector: "namespaceSelector",
			match: map[string]any{
				"namespaceSelector": map[string]any{
					"matchExpressions": []any{
						map[string]any{"key": "env", "operater": "In", "values": []any{"staging"}},
					},
				},
			},
			wantErr: `unknown field "matchExpressions[0].operater"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       tc.kind,
				"metadata":   map[string]any{"name": "exception-a", "namespace": tc.namespace},
				"spec": map[string]any{
					"match":   tc.match,
					"posture": []any{map[string]any{"controlID": "C-0001", "action": "ignore"}},
				},
			}}

			resolved := false
			policies, err := convertCRDObjectToPosturePoliciesWithNamespaceResolver(context.TODO(), obj, tc.kind,
				func(context.Context, metav1.LabelSelector) ([]string, error) {
					resolved = true
					return []string{"prod", "staging"}, nil
				})
			require.ErrorContains(t, err, "decode "+tc.selector)
			assert.ErrorContains(t, err, tc.wantErr)
			assert.Empty(t, policies)
			assert.False(t, resolved, "a selector that failed to decode must not be resolved against the cluster")
		})
	}
}

func TestCRDExceptionsGetter_SkipsExceptionWithMisspelledSelector(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1beta1",
			"kind":       "SecurityException",
			"metadata":   map[string]any{"name": "se-good", "namespace": "team-a", "uid": "uid-good"},
			"spec": map[string]any{
				"match":   map[string]any{"objectSelector": map[string]any{"matchLabels": map[string]any{"app": "nginx"}}},
				"posture": []any{map[string]any{"controlID": "C-0001", "action": "ignore"}},
			},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubescape.io/v1beta1",
			"kind":       "SecurityException",
			"metadata":   map[string]any{"name": "se-typo", "namespace": "team-a", "uid": "uid-typo"},
			"spec": map[string]any{
				// matchLabel instead of matchLabels: meant for app=legacy only.
				"match":   map[string]any{"objectSelector": map[string]any{"matchLabel": map[string]any{"app": "legacy"}}},
				"posture": []any{map[string]any{"controlID": "C-0002", "action": "ignore"}},
			},
		}},
	)

	getter := &CRDExceptionsGetter{client: client}
	exceptions, err := getter.GetExceptions(context.TODO(), "cluster-a")
	require.NoError(t, err)
	require.Len(t, exceptions, 1, "an exception whose selector has an unknown field must not be applied without its label constraint")
	assert.Equal(t, "C-0001", exceptions[0].PosturePolicies[0].ControlID)
	require.NotNil(t, exceptions[0].ObjectSelector)
	assert.Equal(t, map[string]string{"app": "nginx"}, exceptions[0].ObjectSelector.MatchLabels)
}

func TestBuildResourceDesignators_NamespaceSelector(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))

	k8sClient := crfake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "staging", Labels: map[string]string{"env": "staging"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "staging-2", Labels: map[string]string{"env": "staging"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod", Labels: map[string]string{"env": "prod"}}},
	).Build()

	tests := []struct {
		name      string
		kind      string
		namespace string
		selector  map[string]any
		resources []map[string]any
		want      []map[string]string
		wantErr   bool
	}{
		{
			name: "namespaceSelector matches one namespace",
			kind: "ClusterSecurityException",
			selector: map[string]any{
				"matchLabels": map[string]any{"env": "prod"},
			},
			want: []map[string]string{{identifiers.AttributeNamespace: "prod"}},
		},
		{
			name: "namespaceSelector matches multiple namespaces",
			kind: "ClusterSecurityException",
			selector: map[string]any{
				"matchLabels": map[string]any{"env": "staging"},
			},
			want: []map[string]string{
				{identifiers.AttributeNamespace: "staging"},
				{identifiers.AttributeNamespace: "staging-2"},
			},
		},
		{
			name: "namespaceSelector with resources combines scope",
			kind: "ClusterSecurityException",
			selector: map[string]any{
				"matchLabels": map[string]any{"env": "staging"},
			},
			resources: []map[string]any{
				{
					"kind":     "Deployment",
					"name":     "frontend",
					"apiGroup": "apps",
				},
			},
			want: []map[string]string{
				{
					identifiers.AttributeNamespace: "staging",
					identifiers.AttributeKind:      "Deployment",
					identifiers.AttributeName:      "frontend",
					identifiers.AttributeApiGroup:  "apps",
				},
				{
					identifiers.AttributeNamespace: "staging-2",
					identifiers.AttributeKind:      "Deployment",
					identifiers.AttributeName:      "frontend",
					identifiers.AttributeApiGroup:  "apps",
				},
			},
		},
		{
			name: "namespaceSelector matches no namespaces",
			kind: "ClusterSecurityException",
			selector: map[string]any{
				"matchLabels": map[string]any{"env": "dev"},
			},
			wantErr: true,
		},
		{
			name: "namespaceSelector matches no namespaces with resources",
			kind: "ClusterSecurityException",
			selector: map[string]any{
				"matchLabels": map[string]any{"env": "dev"},
			},
			resources: []map[string]any{
				{
					"kind":     "Deployment",
					"name":     "frontend",
					"apiGroup": "apps",
				},
			},
			wantErr: true,
		},
		{
			name:     "empty namespaceSelector matches all namespaces",
			kind:     "ClusterSecurityException",
			selector: map[string]any{},
			want: []map[string]string{
				{identifiers.AttributeNamespace: "prod"},
				{identifiers.AttributeNamespace: "staging"},
				{identifiers.AttributeNamespace: "staging-2"},
			},
		},
		{
			name: "nil namespaceSelector skips resolution",
			kind: "ClusterSecurityException",
			want: []map[string]string{{identifiers.AttributeKind: "*"}},
		},
		{
			name:      "namespaceSelector on namespaced SecurityException is ignored",
			kind:      "SecurityException",
			namespace: "team-a",
			selector: map[string]any{
				"matchLabels": map[string]any{"env": "staging"},
			},
			want: []map[string]string{{identifiers.AttributeNamespace: "team-a"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			match := map[string]any{}
			if tc.selector != nil {
				match["namespaceSelector"] = tc.selector
			}
			if len(tc.resources) > 0 {
				resources := make([]any, 0, len(tc.resources))
				for _, res := range tc.resources {
					resources = append(resources, res)
				}
				match["resources"] = resources
			}
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       tc.kind,
				"metadata": map[string]any{
					"name":      "exception-a",
					"namespace": tc.namespace,
				},
				"spec": map[string]any{
					"match": match,
					"posture": []any{
						map[string]any{"controlID": "C-0001", "action": "alert_only"},
					},
				},
			}}

			got, err := buildResourceDesignators(context.TODO(), obj, tc.kind, k8sClient)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

type nilListDynamicClient struct {
	dynamic.Interface
	listFunc func(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

func (c *nilListDynamicClient) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &nilListDynamicResource{listFunc: c.listFunc}
}

type nilListDynamicResource struct {
	dynamic.NamespaceableResourceInterface
	listFunc func(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

func (r *nilListDynamicResource) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return r.listFunc(ctx, opts)
}

func TestCRDExceptionsGetter_NilListPage(t *testing.T) {
	t.Run("initial nil list page returns error", func(t *testing.T) {
		client := &nilListDynamicClient{
			listFunc: func(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
				return nil, nil
			},
		}

		getter := NewCRDExceptionsGetterWithClients(client, nil)
		policies, err := getter.GetExceptions(context.Background(), "cluster-a")
		require.Error(t, err)
		assert.Nil(t, policies)
		assert.Contains(t, err.Error(), "nil list page")
	})

	t.Run("nil continuation page after non-empty first page returns error", func(t *testing.T) {
		calls := 0
		client := &nilListDynamicClient{
			listFunc: func(_ context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
				calls++
				if calls == 1 {
					return &unstructured.UnstructuredList{
						Object: map[string]any{
							"metadata": map[string]any{
								"continue": "page-2",
							},
						},
						Items: []unstructured.Unstructured{
							{
								Object: map[string]any{
									"apiVersion": "kubescape.io/v1beta1",
									"kind":       "SecurityException",
									"metadata": map[string]any{
										"name":      "se-a",
										"namespace": "team-a",
									},
									"spec": map[string]any{
										"posture": []any{
											map[string]any{"controlID": "C-0001", "action": "ignore"},
										},
									},
								},
							},
						},
					}, nil
				}
				assert.Equal(t, "page-2", opts.Continue)
				return nil, nil
			},
		}

		getter := NewCRDExceptionsGetterWithClients(client, nil)
		policies, err := getter.GetExceptions(context.Background(), "cluster-a")
		require.Error(t, err)
		assert.Nil(t, policies)
		assert.Contains(t, err.Error(), `continuation token "page-2"`)
	})

	t.Run("actual empty list without continuation succeeds", func(t *testing.T) {
		client := &nilListDynamicClient{
			listFunc: func(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
				return &unstructured.UnstructuredList{}, nil
			},
		}

		getter := NewCRDExceptionsGetterWithClients(client, nil)
		policies, err := getter.GetExceptions(context.Background(), "cluster-a")
		require.NoError(t, err)
		assert.Empty(t, policies)
	})
}

func captureGetterWarnings(t *testing.T, fn func()) string {
	t.Helper()
	origLogger := logger.L().LoggerName()
	origLevel := logger.L().GetLevel()
	origWriter := logger.L().GetWriter()

	logFile, err := os.CreateTemp(t.TempDir(), "getter-warning-*")
	require.NoError(t, err)

	logger.InitLogger(prettylogger.LoggerName)
	require.NoError(t, logger.L().SetLevel(helpers.WarningLevel.String()))
	logger.L().SetWriter(logFile)
	t.Cleanup(func() {
		logger.InitLogger(origLogger)
		_ = logger.L().SetLevel(origLevel)
		logger.L().SetWriter(origWriter)
		_ = logFile.Close()
	})

	fn()

	require.NoError(t, logFile.Sync())
	b, err := os.ReadFile(logFile.Name())
	require.NoError(t, err)
	return string(b)
}

func TestCRDExceptionsGetter_InvalidActionAndExpiresAt(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		securityExceptionGVR:        "SecurityExceptionList",
		clusterSecurityExceptionGVR: "ClusterSecurityExceptionList",
	}

	t.Run("invalid action skips only bad entry and warns", func(t *testing.T) {
		dynamicClient := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata":   map[string]any{"name": "se-bad-action", "namespace": "team-a"},
				"spec": map[string]any{
					"posture": []any{
						map[string]any{"controlID": "C-0001", "action": "ignre"},
						map[string]any{"controlID": "C-0002", "action": "ignore"},
					},
				},
			}},
		)

		getter := NewCRDExceptionsGetterWithClients(dynamicClient, nil)
		var policies []armotypes.PostureExceptionPolicy
		var err error
		logOutput := captureGetterWarnings(t, func() {
			policies, err = getter.GetExceptions(context.Background(), "cluster-a")
		})

		require.NoError(t, err)
		require.Len(t, policies, 1)
		assert.Equal(t, "C-0002", policies[0].PosturePolicies[0].ControlID)
		assert.True(t, policies[0].IsDisable())
		assert.Contains(t, logOutput, "SecurityException")
		assert.Contains(t, logOutput, "se-bad-action")
		assert.Contains(t, logOutput, "team-a")
		assert.Contains(t, logOutput, "C-0001")
		assert.Contains(t, logOutput, "unknown action")
		assert.Contains(t, logOutput, "ignre")
	})

	t.Run("invalid expiresAt skips SecurityException once and warns", func(t *testing.T) {
		dynamicClient := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata":   map[string]any{"name": "se-bad-expiry", "namespace": "team-a"},
				"spec": map[string]any{
					"expiresAt": "not-a-timestamp",
					"posture": []any{
						map[string]any{"controlID": "C-0001", "action": "ignore"},
						map[string]any{"controlID": "C-0002", "action": "alert_only"},
					},
				},
			}},
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata":   map[string]any{"name": "se-valid", "namespace": "team-a"},
				"spec": map[string]any{
					"posture": []any{
						map[string]any{"controlID": "C-0003", "action": "ignore"},
					},
				},
			}},
		)

		getter := NewCRDExceptionsGetterWithClients(dynamicClient, nil)
		var policies []armotypes.PostureExceptionPolicy
		var err error
		logOutput := captureGetterWarnings(t, func() {
			policies, err = getter.GetExceptions(context.Background(), "cluster-a")
		})

		require.NoError(t, err)
		require.Len(t, policies, 1)
		assert.Equal(t, "C-0003", policies[0].PosturePolicies[0].ControlID)
		assert.Equal(t, 1, strings.Count(logOutput, "invalid expiresAt"), "expected one warning per CRD, got:\n%s", logOutput)
		assert.Contains(t, logOutput, "SecurityException")
		assert.Contains(t, logOutput, "se-bad-expiry")
		assert.Contains(t, logOutput, "team-a")
		assert.Contains(t, logOutput, "not-a-timestamp")
	})

	t.Run("invalid expiresAt skips ClusterSecurityException once and warns", func(t *testing.T) {
		dynamicClient := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "ClusterSecurityException",
				"metadata":   map[string]any{"name": "cse-bad-expiry"},
				"spec": map[string]any{
					"expiresAt": "not-a-timestamp",
					"posture": []any{
						map[string]any{"controlID": "C-0004", "action": "ignore"},
						map[string]any{"controlID": "C-0005", "action": "alert_only"},
					},
				},
			}},
		)

		getter := NewCRDExceptionsGetterWithClients(dynamicClient, nil)
		var policies []armotypes.PostureExceptionPolicy
		var err error
		logOutput := captureGetterWarnings(t, func() {
			policies, err = getter.GetExceptions(context.Background(), "cluster-a")
		})

		require.NoError(t, err)
		assert.Empty(t, policies)
		assert.Equal(t, 1, strings.Count(logOutput, "invalid expiresAt"), "expected one warning per CRD, got:\n%s", logOutput)
		assert.Contains(t, logOutput, "ClusterSecurityException")
		assert.Contains(t, logOutput, "cse-bad-expiry")
		assert.Contains(t, logOutput, "not-a-timestamp")
	})

	t.Run("valid actions and RFC3339 expiresAt convert without warning", func(t *testing.T) {
		const validExpiry = "2030-01-02T03:04:05Z"
		wantExpiry, err := time.Parse(time.RFC3339, validExpiry)
		require.NoError(t, err)

		dynamicClient := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds,
			&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kubescape.io/v1beta1",
				"kind":       "SecurityException",
				"metadata":   map[string]any{"name": "se-valid-all", "namespace": "team-a"},
				"spec": map[string]any{
					"expiresAt": validExpiry,
					"posture": []any{
						map[string]any{"controlID": "C-0010", "action": "ignore"},
						map[string]any{"controlID": "C-0011", "action": "alert_only"},
						map[string]any{"controlID": "C-0012", "action": ""},
					},
				},
			}},
		)

		getter := NewCRDExceptionsGetterWithClients(dynamicClient, nil)
		var policies []armotypes.PostureExceptionPolicy
		logOutput := captureGetterWarnings(t, func() {
			policies, err = getter.GetExceptions(context.Background(), "cluster-a")
		})

		require.NoError(t, err)
		require.Len(t, policies, 3)
		assert.Empty(t, logOutput)

		assert.Equal(t, "C-0010", policies[0].PosturePolicies[0].ControlID)
		assert.True(t, policies[0].IsDisable())
		assert.Equal(t, "C-0011", policies[1].PosturePolicies[0].ControlID)
		assert.True(t, policies[1].IsAlertOnly())
		assert.Equal(t, "C-0012", policies[2].PosturePolicies[0].ControlID)
		assert.True(t, policies[2].IsAlertOnly())
		for _, p := range policies {
			require.NotNil(t, p.ExpirationDate)
			assert.True(t, p.ExpirationDate.Equal(wantExpiry))
		}
	})
}
