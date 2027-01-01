package resourcehandler

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
)

// gvrAwareDynamicClient is a mock dynamic client that can return different
// list results per GVR.
type gvrAwareDynamicClient struct {
	dynamic.Interface
	listFunc func(gvr schema.GroupVersionResource, ns string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

func (m *gvrAwareDynamicClient) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &gvrAwareResourceClient{gvr: resource, ns: "", listFunc: m.listFunc}
}

type gvrAwareResourceClient struct {
	dynamic.NamespaceableResourceInterface
	gvr      schema.GroupVersionResource
	ns       string
	listFunc func(gvr schema.GroupVersionResource, ns string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

func (m *gvrAwareResourceClient) Namespace(s string) dynamic.ResourceInterface {
	return &gvrAwareResourceClient{gvr: m.gvr, ns: s, listFunc: m.listFunc}
}

func (m *gvrAwareResourceClient) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return m.listFunc(m.gvr, m.ns, ctx, opts)
}

func TestEstimateClusterSize_NilClient(t *testing.T) {
	handler := &K8sResourceHandler{}
	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.Error(t, err)
	assert.Equal(t, 0, size)
}

func TestEstimateClusterSize_NilDynamicClient(t *testing.T) {
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{}}
	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.Error(t, err)
	assert.Equal(t, 0, size)
}

func newLimitOneList() *unstructured.UnstructuredList {
	return &unstructured.UnstructuredList{
		Items: []unstructured.Unstructured{{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Example",
			"metadata":   map[string]any{"name": "first"},
		}}},
	}
}

func newLimitOneListWithRemaining(n int64) *unstructured.UnstructuredList {
	list := newLimitOneList()
	list.Object = map[string]any{
		"metadata": map[string]any{
			"remainingItemCount": n,
		},
	}
	return list
}

func TestEstimateClusterSize_CountsReturnedItems(t *testing.T) {
	var requests int
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(_ schema.GroupVersionResource, ns string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			requests++
			assert.Empty(t, ns)
			assert.Equal(t, metav1.ListOptions{Limit: 1}, opts)
			return newLimitOneList(), nil
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{ExcludedNamespaces: " , , "})
	require.NoError(t, err)
	assert.Equal(t, len(namespacedResourcesToEstimate), requests)
	assert.Equal(t, len(namespacedResourcesToEstimate), size,
		"a returned page item must be counted even when remainingItemCount is absent")
}

func TestEstimateClusterSize_SuccessfulEmptyLists(t *testing.T) {
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(_ schema.GroupVersionResource, _ string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			assert.Equal(t, int64(1), opts.Limit)
			return &unstructured.UnstructuredList{}, nil
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)
	assert.Zero(t, size, "successfully listed empty resource types form a valid zero-size estimate")
}

func TestEstimateClusterSize_SmallCluster(t *testing.T) {
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(gvr schema.GroupVersionResource, _ string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			assert.Equal(t, int64(1), opts.Limit)
			var n int64 = 10
			switch gvr.Resource {
			case "pods":
				n = 50
			case "services":
				n = 10
			case "deployments":
				n = 5
			case "configmaps":
				n = 20
			}
			return newLimitOneListWithRemaining(n), nil
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)
	// 50+10+5+20 + (11 other GVRs * 10 each) + 15 returned items = 210
	assert.Equal(t, 210, size)
}

func TestEstimateClusterSize_LargeCluster(t *testing.T) {
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(gvr schema.GroupVersionResource, _ string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			return newLimitOneListWithRemaining(500), nil
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)
	// 15 GVRs * (500 remaining + 1 returned) = 7515
	assert.Equal(t, 7515, size)
}

func TestEstimateClusterSize_ListErrors(t *testing.T) {
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(gvr schema.GroupVersionResource, _ string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			if gvr.Resource == "pods" {
				return nil, errors.New("API server error")
			}
			return newLimitOneListWithRemaining(100), nil
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)
	// 14 GVRs * (100 remaining + 1 returned) = 1414 (pods error is skipped)
	assert.Equal(t, 1414, size)
}

func TestEstimateClusterSize_AllListErrors(t *testing.T) {
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(gvr schema.GroupVersionResource, _ string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			return nil, errors.New("API server error")
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.Error(t, err, "an estimate where no type could be listed must be reported as a failure, not read as a small cluster")
	assert.Equal(t, 0, size)
}

func TestCountNamespaces_AppliesNamespaceFilters(t *testing.T) {
	ns := func(name string) *corev1.Namespace {
		return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	}

	tests := []struct {
		name    string
		include string
		exclude string
		want    int
	}{
		{name: "no filters", want: 4},
		{name: "include only", include: "prod-a,prod-b", want: 2},
		{name: "exclude only", exclude: "kube-system,default", want: 2},
		{name: "include takes precedence over exclude", include: "prod-a", exclude: "prod-a", want: 1},
		{name: "include takes precedence when both filters contain namespaces", include: "default,prod-a", exclude: "default,kube-system", want: 2},
		{name: "duplicate include entries", include: "prod-a,prod-a,prod-b", want: 2},
		{name: "duplicate exclude entries", exclude: "default,default", want: 3},
		{name: "empty include entries mean no include filter", include: " , , ", want: 4},
		{name: "whitespace and empty include entries", include: " , prod-a ,, prod-a , ", want: 1},
		{name: "whitespace and empty exclude entries", exclude: " , default ,, default , ", want: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := fakeclientset.NewSimpleClientset(ns("default"), ns("kube-system"), ns("prod-a"), ns("prod-b"))
			handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{KubernetesClient: client}}
			scanInfo := &cautils.ScanInfo{IncludeNamespaces: tt.include, ExcludedNamespaces: tt.exclude}

			assert.Equal(t, tt.want, handler.countNamespaces(context.Background(), scanInfo))
		})
	}
}

var namespaceFilterBenchmarkSink int

// BenchmarkNamespaceFilterLookup isolates namespace filter parsing and
// membership checks. Namespace names and filter strings are generated before
// either timed implementation runs; map construction remains part of the map
// implementation's measured operation, as it is in countNamespaces.
func BenchmarkNamespaceFilterLookup(b *testing.B) {
	sizes := []struct {
		namespaces int
		filters    int
	}{
		{namespaces: 1000, filters: 10},
		{namespaces: 10000, filters: 100},
		{namespaces: 10000, filters: 1000},
	}

	for _, size := range sizes {
		size := size
		for _, mode := range []string{"include_precedence", "exclude"} {
			mode := mode
			b.Run(fmt.Sprintf("%s/namespaces_%d/filters_%d", mode, size.namespaces, size.filters), func(b *testing.B) {
				namespaces := make([]string, size.namespaces)
				for i := range namespaces {
					namespaces[i] = fmt.Sprintf("namespace-%05d", i)
				}

				selected := make([]string, size.filters)
				for i := 0; i < size.filters; i++ {
					index := i * size.namespaces / size.filters
					selected[i] = namespaces[index]
				}

				includeFilter, excludeFilter := "", ""
				if mode == "include_precedence" {
					includeFilter = strings.Join(selected, ",")
					// Overlap the filters to exercise that a non-empty include list
					// takes precedence over exclude filtering.
					excludeFilter = strings.Join(selected, ",")
				} else {
					excludeFilter = strings.Join(selected, ",")
				}

				want := size.namespaces - size.filters
				if mode == "include_precedence" {
					want = size.filters
				}
				sliceResult := namespaceFilterCountSlice(namespaces, includeFilter, excludeFilter)
				mapResult := namespaceFilterCountMap(namespaces, includeFilter, excludeFilter)
				if sliceResult != want || mapResult != want || sliceResult != mapResult {
					b.Fatalf("filter results differ: want %d, slice %d, map %d", want, sliceResult, mapResult)
				}

				b.Run("slices.Contains", func(b *testing.B) {
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						namespaceFilterBenchmarkSink = namespaceFilterCountSlice(namespaces, includeFilter, excludeFilter)
					}
				})
				b.Run("map_set", func(b *testing.B) {
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						namespaceFilterBenchmarkSink = namespaceFilterCountMap(namespaces, includeFilter, excludeFilter)
					}
				})
			})
		}
	}
}

func namespaceFilterCountSlice(namespaces []string, includeFilter, excludeFilter string) int {
	include := splitNamespaces(includeFilter)
	exclude := splitNamespaces(excludeFilter)
	count := 0
	for _, namespace := range namespaces {
		if len(include) > 0 {
			if !slices.Contains(include, namespace) {
				continue
			}
		} else if slices.Contains(exclude, namespace) {
			continue
		}
		count++
	}
	return count
}

func namespaceFilterCountMap(namespaces []string, includeFilter, excludeFilter string) int {
	include := splitNamespaces(includeFilter)
	exclude := splitNamespaces(excludeFilter)
	var includeSet map[string]struct{}
	if len(include) > 0 {
		includeSet = make(map[string]struct{}, len(include))
		for _, namespace := range include {
			includeSet[namespace] = struct{}{}
		}
	}
	var excludeSet map[string]struct{}
	if len(include) == 0 && len(exclude) > 0 {
		excludeSet = make(map[string]struct{}, len(exclude))
		for _, namespace := range exclude {
			excludeSet[namespace] = struct{}{}
		}
	}

	count := 0
	for _, namespace := range namespaces {
		if len(include) > 0 {
			if _, included := includeSet[namespace]; !included {
				continue
			}
		} else if _, excluded := excludeSet[namespace]; excluded {
			continue
		}
		count++
	}
	return count
}

func TestEstimateClusterSize_NilRemainingItemCount(t *testing.T) {
	mockClient := &gvrAwareDynamicClient{
		listFunc: func(gvr schema.GroupVersionResource, _ string, ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			if gvr.Resource == "pods" {
				// A complete one-item page has no remainingItemCount.
				return newLimitOneList(), nil
			}
			return newLimitOneListWithRemaining(200), nil
		},
	}

	handler := &K8sResourceHandler{
		k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient},
	}

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)
	// 14 GVRs * (200 remaining + 1 returned) + 1 returned pod = 2815.
	assert.Equal(t, 2815, size)
}

func TestEstimateClusterSize_RespectsIncludeNamespaces(t *testing.T) {
	for _, excluded := range []string{"", "default,other"} {
		var queriedNamespaces []string
		mockClient := &gvrAwareDynamicClient{
			listFunc: func(_ schema.GroupVersionResource, ns string, _ context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
				queriedNamespaces = append(queriedNamespaces, ns)
				assert.Equal(t, metav1.ListOptions{Limit: 1}, opts)
				return estimatePage(10), nil
			},
		}
		handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: mockClient}}
		size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{
			IncludeNamespaces:  " default , kube-system, default ",
			ExcludedNamespaces: excluded,
		})
		require.NoError(t, err)
		assert.Equal(t, 330, size)
		require.Len(t, queriedNamespaces, len(namespacedResourcesToEstimate)*2)
		for i := 0; i < len(queriedNamespaces); i += 2 {
			assert.Equal(t, []string{"default", "kube-system"}, queriedNamespaces[i:i+2])
		}
	}
}

func TestEstimateClusterSize_ExcludedNamespacesStreaming(t *testing.T) {
	t.Setenv("LARGE_CLUSTER_SIZE", "2500")
	var scopedRequests []string
	client := &gvrAwareDynamicClient{
		listFunc: func(gvr schema.GroupVersionResource, ns string, _ context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			assert.Equal(t, int64(1), opts.Limit)
			assert.Empty(t, opts.Continue)
			assert.Empty(t, opts.FieldSelector)
			if gvr.Resource != "pods" {
				assert.Empty(t, ns, "empty cluster-wide lists need no subtraction")
				return &unstructured.UnstructuredList{}, nil
			}
			var remaining int64
			switch ns {
			case "":
				remaining = 3000 // 3001 overall, of which only 100 are in scope.
			case "kube-system":
				remaining = 1999
			case "monitoring":
				remaining = 900
			default:
				t.Fatalf("unexpected namespace %q", ns)
			}
			if ns != "" {
				scopedRequests = append(scopedRequests, ns)
				assert.Equal(t, "42", opts.ResourceVersion)
				assert.Equal(t, metav1.ResourceVersionMatchExact, opts.ResourceVersionMatch)
			}
			return estimatePage(remaining), nil
		},
	}
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}

	overall, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)
	require.Equal(t, 3001, overall)
	require.True(t, cautils.IsLargeCluster(overall))
	require.Empty(t, scopedRequests)

	size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{
		ExcludedNamespaces: " kube-system, monitoring, kube-system, ",
	})
	require.NoError(t, err)
	assert.Equal(t, 100, size)
	assert.False(t, cautils.IsLargeCluster(size), "automatic streaming must use the selected scan size")
	assert.Equal(t, []string{"kube-system", "monitoring"}, scopedRequests)
}

func estimatePage(remaining int64) *unstructured.UnstructuredList {
	list := newLimitOneListWithRemaining(remaining)
	list.SetResourceVersion("42")
	list.SetContinue("next")
	return list
}

func TestEstimateClusterSize_ExcludedNamespacesConservativeFallback(t *testing.T) {
	tests := []struct {
		name          string
		updateCluster func(*unstructured.UnstructuredList)
		updateScoped  func(*unstructured.UnstructuredList)
		denyScoped    bool
		want          int
		wantScoped    int
	}{
		{name: "forbidden scoped list", denyScoped: true, want: 11, wantScoped: 2},
		{
			name:         "missing scoped remainder",
			updateScoped: func(list *unstructured.UnstructuredList) { list.SetRemainingItemCount(nil) },
			want:         11, wantScoped: 2,
		},
		{
			name:         "different snapshot",
			updateScoped: func(list *unstructured.UnstructuredList) { list.SetResourceVersion("43") },
			want:         11, wantScoped: 2,
		},
		{
			name: "exclusions exceed cluster count",
			updateScoped: func(list *unstructured.UnstructuredList) {
				count := int64(10)
				list.SetRemainingItemCount(&count)
			},
			want: 11, wantScoped: 2,
		},
		{
			name:          "missing cluster remainder",
			updateCluster: func(list *unstructured.UnstructuredList) { list.SetRemainingItemCount(nil) },
			want:          1,
		},
		{
			name:          "missing cluster snapshot",
			updateCluster: func(list *unstructured.UnstructuredList) { list.SetResourceVersion("") },
			want:          11,
		},
		{name: "all resources excluded", want: 0, wantScoped: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var scoped int
			client := &gvrAwareDynamicClient{
				listFunc: func(gvr schema.GroupVersionResource, ns string, _ context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
					assert.Equal(t, int64(1), opts.Limit)
					assert.Empty(t, opts.Continue)
					if gvr.Resource != "pods" {
						assert.Empty(t, ns, "a denied cluster-wide list must not cause scoped probes")
						return nil, apierrors.NewForbidden(gvr.GroupResource(), "", errors.New("denied"))
					}
					switch ns {
					case "":
						list := estimatePage(10)
						if tt.updateCluster != nil {
							tt.updateCluster(list)
						}
						return list, nil
					case "first":
						scoped++
						return estimatePage(6), nil
					case "second":
						scoped++
						if tt.denyScoped {
							return nil, apierrors.NewForbidden(gvr.GroupResource(), "", errors.New("denied"))
						}
						list := estimatePage(3)
						if tt.updateScoped != nil {
							tt.updateScoped(list)
						}
						return list, nil
					default:
						t.Fatalf("unexpected namespace %q", ns)
						return nil, nil
					}
				},
			}
			handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
			size, err := handler.EstimateClusterSize(context.Background(), &cautils.ScanInfo{
				ExcludedNamespaces: "first,second",
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, size)
			assert.Equal(t, tt.wantScoped, scoped)
		})
	}
}

func TestEstimateClusterSize_ExcludedNamespacesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests []string
	client := &gvrAwareDynamicClient{
		listFunc: func(_ schema.GroupVersionResource, ns string, requestCtx context.Context, _ metav1.ListOptions) (*unstructured.UnstructuredList, error) {
			require.Same(t, ctx, requestCtx)
			requests = append(requests, ns)
			if ns == "first" {
				cancel()
				return nil, requestCtx.Err()
			}
			return estimatePage(5), nil
		},
	}
	handler := &K8sResourceHandler{k8s: &k8sinterface.KubernetesApi{DynamicClient: client}}
	size, err := handler.EstimateClusterSize(ctx, &cautils.ScanInfo{ExcludedNamespaces: "first,second"})
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, size)
	assert.Equal(t, []string{"", "first"}, requests)
}
