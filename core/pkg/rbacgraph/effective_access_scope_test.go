package rbacgraph

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
)

type staticDiscovery struct {
	discovery.DiscoveryInterface
	resources []*metav1.APIResourceList
}

func (d staticDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return d.resources, nil
}

// installLargeDiscoveryInventory populates k8s-interface's process-global
// discovery table with all standard mock Kubernetes resources plus extraCRDs
// synthetic custom resources (half namespaced, half cluster-scoped) and
// optional extra built-in APIResourceLists. It restores the default mock
// snapshot when the test or benchmark finishes.
func installLargeDiscoveryInventory(tb testing.TB, extraCRDs int, extraLists ...*metav1.APIResourceList) {
	tb.Helper()
	base, err := k8sinterface.GetResourceListMock()
	if err != nil {
		tb.Fatalf("GetResourceListMock: %v", err)
	}
	resources := make([]*metav1.APIResourceList, 0, len(base)+len(extraLists)+1)
	byGV := make(map[string]*metav1.APIResourceList, len(base))
	for _, list := range base {
		if list == nil {
			continue
		}
		cp := &metav1.APIResourceList{
			GroupVersion: list.GroupVersion,
			APIResources: append([]metav1.APIResource(nil), list.APIResources...),
		}
		resources = append(resources, cp)
		byGV[cp.GroupVersion] = cp
	}
	for _, extra := range extraLists {
		if extra == nil {
			continue
		}
		if existing, ok := byGV[extra.GroupVersion]; ok {
			existing.APIResources = append(existing.APIResources, extra.APIResources...)
		} else {
			cp := &metav1.APIResourceList{
				GroupVersion: extra.GroupVersion,
				APIResources: append([]metav1.APIResource(nil), extra.APIResources...),
			}
			resources = append(resources, cp)
			byGV[cp.GroupVersion] = cp
		}
	}

	if extraCRDs > 0 {
		crdList := &metav1.APIResourceList{
			GroupVersion: "custom.example.io/v1",
			APIResources: make([]metav1.APIResource, 0, extraCRDs),
		}
		for i := 0; i < extraCRDs; i++ {
			crdList.APIResources = append(crdList.APIResources, metav1.APIResource{
				Name:       fmt.Sprintf("widgets%04d", i),
				Kind:       fmt.Sprintf("Widget%04d", i),
				Namespaced: i%2 == 0,
				Verbs:      metav1.Verbs{"get", "list", "watch"},
			})
		}
		resources = append(resources, crdList)
	}

	k8sinterface.InitializeMapResources(staticDiscovery{resources: resources})
	if got := len(k8sinterface.GetResourceNamesapcedScope()); got < extraCRDs/2 {
		tb.Fatalf("expected at least %d namespaced resources in discovery, got %d", extraCRDs/2, got)
	}
	tb.Cleanup(func() {
		k8sinterface.InitializeMapResourcesMock()
	})
}

func TestDefaultResourceScopeResolver_MatchesMockBuiltinsAndPreservesSafety(t *testing.T) {
	installLargeDiscoveryInventory(t, 500, &metav1.APIResourceList{
		GroupVersion: "apps/v1",
		APIResources: []metav1.APIResource{
			{Name: "futureworkloads", Kind: "FutureWorkload", Namespaced: true, Verbs: metav1.Verbs{"get", "list"}},
		},
	}, &metav1.APIResourceList{
		GroupVersion: "storage.k8s.io/v1",
		APIResources: []metav1.APIResource{
			{Name: "futureclasses", Kind: "FutureClass", Namespaced: false, Verbs: metav1.Verbs{"get", "list"}},
		},
	})

	t.Run("matches every built-in resource in k8s-interface mock inventory", func(t *testing.T) {
		mockLists, err := k8sinterface.GetResourceListMock()
		if err != nil {
			t.Fatalf("GetResourceListMock: %v", err)
		}
		for _, list := range mockLists {
			if list == nil || len(list.APIResources) == 0 {
				continue
			}
			gv, err := schema.ParseGroupVersion(list.GroupVersion)
			if err != nil || !builtinAPIGroups[gv.Group] {
				continue
			}
			for _, res := range list.APIResources {
				if len(res.Verbs) == 0 {
					continue
				}
				want := ResourceScopeCluster
				if res.Namespaced {
					want = ResourceScopeNamespaced
				}
				if got := DefaultResourceScopeResolver(gv.Group, res.Name); got != want {
					t.Errorf("DefaultResourceScopeResolver(%q, %q) = %v, want %v", gv.Group, res.Name, got, want)
				}
				// Subresources inherit their parent resource scope.
				if got := DefaultResourceScopeResolver(gv.Group, res.Name+"/status"); got != want {
					t.Errorf("DefaultResourceScopeResolver(%q, %q) = %v, want %v", gv.Group, res.Name+"/status", got, want)
				}
			}
		}
	})

	t.Run("non-builtin CRDs in discovery remain ResourceScopeUnknown", func(t *testing.T) {
		for _, name := range []string{"widgets0000", "widgets0001", "widgets0499"} {
			if got := DefaultResourceScopeResolver("custom.example.io", name); got != ResourceScopeUnknown {
				t.Errorf("CRD custom.example.io/%s got %v, want ResourceScopeUnknown", name, got)
			}
		}
		if got := DefaultResourceScopeResolver("extensions", "ingresses"); got != ResourceScopeUnknown {
			t.Errorf("non-builtin group extensions/ingresses got %v, want ResourceScopeUnknown", got)
		}
	})

	t.Run("unlisted built-in resources in discovery resolve via indexed fallback", func(t *testing.T) {
		if got := DefaultResourceScopeResolver("apps", "futureworkloads"); got != ResourceScopeNamespaced {
			t.Errorf("apps/futureworkloads got %v, want ResourceScopeNamespaced", got)
		}
		if got := DefaultResourceScopeResolver("storage.k8s.io", "futureclasses"); got != ResourceScopeCluster {
			t.Errorf("storage.k8s.io/futureclasses got %v, want ResourceScopeCluster", got)
		}
		if got := DefaultResourceScopeResolver("apps", "nonexistentbuiltins"); got != ResourceScopeUnknown {
			t.Errorf("apps/nonexistentbuiltins got %v, want ResourceScopeUnknown", got)
		}
		if got := DefaultResourceScopeResolver("apps", "pods"); got != ResourceScopeUnknown {
			t.Errorf("wrong built-in group apps/pods got %v, want ResourceScopeUnknown", got)
		}
	})

	t.Run("wildcards and blank inputs remain ResourceScopeUnknown", func(t *testing.T) {
		for _, tc := range [][2]string{{"*", "pods"}, {"", "*"}, {"", ""}, {"", "   "}} {
			if got := DefaultResourceScopeResolver(tc[0], tc[1]); got != ResourceScopeUnknown {
				t.Errorf("DefaultResourceScopeResolver(%q, %q) = %v, want ResourceScopeUnknown", tc[0], tc[1], got)
			}
		}
	})
}

func TestEffectiveAccess_CancelsMidRuleDuringScopeResolution(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resources := make([]string, 32)
	for i := range resources {
		resources[i] = fmt.Sprintf("res-%02d", i)
	}
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "wide-role", rule([]string{"", "apps", "batch"}, resources, []string{"get"}, nil))},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "rb-wide", "Role", "wide-role", saSubject("prod", "api"))},
		nil,
		nil,
	)

	var calls atomic.Int32
	resolver := func(apiGroup, resource string) ResourceScope {
		if calls.Add(1) == 3 {
			cancel()
		}
		return ResourceScopeNamespaced
	}

	res := idx.EffectiveAccessWithOptions(ctx, sa("prod", "api"), EffectiveAccessOptions{
		ResourceScope: resolver,
	})
	if !res.Truncation.Truncated {
		t.Fatalf("expected Truncated=true after mid-rule context cancellation")
	}
	var sawCanceled bool
	for _, r := range res.Truncation.Reasons {
		if r == TruncationReasonContextCanceled {
			sawCanceled = true
		}
	}
	if !sawCanceled {
		t.Fatalf("expected TruncationReasonContextCanceled in %v", res.Truncation.Reasons)
	}
	if got := calls.Load(); got > 4 {
		t.Errorf("resolver called %d times after canceling on call 3; expected prompt stop inside classifyRuleChunks", got)
	}
}

func TestEffectiveAccess_ConcurrentLargeDiscoveryInventory(t *testing.T) {
	installLargeDiscoveryInventory(t, 2000, &metav1.APIResourceList{
		GroupVersion: "apps/v1",
		APIResources: []metav1.APIResource{
			{Name: "futureworkloads", Kind: "FutureWorkload", Namespaced: true, Verbs: metav1.Verbs{"get"}},
		},
	})

	idx := NewIndex(
		[]rbacv1.Role{role("prod", "multi",
			rule([]string{""}, []string{"pods", "secrets", "configmaps", "nodes", "persistentvolumes"}, []string{"get"}, nil),
			rule([]string{"apps"}, []string{"deployments", "daemonsets", "statefulsets", "futureworkloads"}, []string{"get"}, nil),
			rule([]string{"custom.example.io"}, []string{"widgets0000", "widgets0001"}, []string{"get"}, nil),
		)},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "rb-multi", "Role", "multi", saSubject("prod", "api"))},
		nil,
		nil,
	)

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				res := idx.EffectiveAccessWithOptions(context.Background(), sa("prod", "api"), EffectiveAccessOptions{})
				if len(res.Permissions) != 2 {
					errs <- fmt.Sprintf("expected 2 applicable permissions (core + apps), got %d", len(res.Permissions))
					return
				}
				if len(res.InapplicablePermissions) != 1 {
					errs <- fmt.Sprintf("expected 1 inapplicable permission (nodes + persistentvolumes), got %d", len(res.InapplicablePermissions))
					return
				}
				if len(res.UnknownPermissions) != 1 {
					errs <- fmt.Sprintf("expected 1 unknown-scope permission (CRDs), got %d", len(res.UnknownPermissions))
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

var benchmarkBuiltinPairs = [][2]string{
	{"", "pods"},
	{"", "pods/log"},
	{"", "secrets"},
	{"", "configmaps"},
	{"", "services"},
	{"", "serviceaccounts"},
	{"", "endpoints"},
	{"", "events"},
	{"", "persistentvolumeclaims"},
	{"", "nodes"},
	{"", "persistentvolumes"},
	{"", "componentstatuses"},
	{"apps", "deployments"},
	{"apps", "daemonsets"},
	{"apps", "statefulsets"},
	{"apps", "replicasets"},
	{"apps", "controllerrevisions"},
	{"batch", "jobs"},
	{"batch", "cronjobs"},
	{"rbac.authorization.k8s.io", "roles"},
	{"rbac.authorization.k8s.io", "rolebindings"},
	{"rbac.authorization.k8s.io", "clusterroles"},
	{"rbac.authorization.k8s.io", "clusterrolebindings"},
	{"networking.k8s.io", "ingresses"},
	{"networking.k8s.io", "networkpolicies"},
	{"networking.k8s.io", "ingressclasses"},
	{"storage.k8s.io", "storageclasses"},
	{"storage.k8s.io", "csinodes"},
	{"storage.k8s.io", "csidrivers"},
	{"storage.k8s.io", "volumeattachments"},
	{"admissionregistration.k8s.io", "validatingwebhookconfigurations"},
	{"admissionregistration.k8s.io", "mutatingwebhookconfigurations"},
	{"apiextensions.k8s.io", "customresourcedefinitions"},
	{"coordination.k8s.io", "leases"},
	{"discovery.k8s.io", "endpointslices"},
	{"policy", "poddisruptionbudgets"},
	{"scheduling.k8s.io", "priorityclasses"},
	{"node.k8s.io", "runtimeclasses"},
	{"certificates.k8s.io", "certificatesigningrequests"},
	{"flowcontrol.apiserver.k8s.io", "flowschemas"},
}

func buildScopeBenchmarkIndex() *Index {
	byGroup := map[string][]string{}
	for _, pair := range benchmarkBuiltinPairs {
		byGroup[pair[0]] = append(byGroup[pair[0]], pair[1])
	}
	var rules []rbacv1.PolicyRule
	for g, rs := range byGroup {
		rules = append(rules, rule([]string{g}, rs, []string{"get", "list"}, nil))
	}
	// Include a non-built-in CRD group to verify stale-CRD unknown handling stays fast too.
	rules = append(rules, rule([]string{"custom.example.io"}, []string{"widgets0000", "widgets0001"}, []string{"get"}, nil))

	return NewIndex(
		[]rbacv1.Role{role("prod", "broad-reader", rules...)},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "rb-broad-reader", "Role", "broad-reader", saSubject("prod", "api"))},
		nil,
		nil,
	)
}

func BenchmarkDefaultResourceScopeResolver_LargeDiscovery(b *testing.B) {
	for _, extraCRDs := range []int{0, 500, 2000} {
		b.Run(fmt.Sprintf("extraCRDs=%d", extraCRDs), func(b *testing.B) {
			installLargeDiscoveryInventory(b, extraCRDs)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, pair := range benchmarkBuiltinPairs {
					if DefaultResourceScopeResolver(pair[0], pair[1]) == ResourceScopeUnknown {
						b.Fatalf("expected known scope for %s/%s", pair[0], pair[1])
					}
				}
			}
		})
	}
}

func BenchmarkEffectiveAccess_LargeDiscovery(b *testing.B) {
	for _, extraCRDs := range []int{0, 500, 2000} {
		b.Run(fmt.Sprintf("extraCRDs=%d", extraCRDs), func(b *testing.B) {
			installLargeDiscoveryInventory(b, extraCRDs)
			idx := buildScopeBenchmarkIndex()
			target := sa("prod", "api")
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				res := idx.EffectiveAccessWithOptions(context.Background(), target, EffectiveAccessOptions{})
				if len(res.Permissions) == 0 || len(res.InapplicablePermissions) == 0 || len(res.UnknownPermissions) == 0 {
					b.Fatalf("unexpected classification buckets: app=%d inapp=%d unk=%d",
						len(res.Permissions), len(res.InapplicablePermissions), len(res.UnknownPermissions))
				}
			}
		})
	}
}

func BenchmarkEffectiveAccess_LargeDiscoveryParallel(b *testing.B) {
	installLargeDiscoveryInventory(b, 2000)
	idx := buildScopeBenchmarkIndex()
	target := sa("prod", "api")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			res := idx.EffectiveAccessWithOptions(context.Background(), target, EffectiveAccessOptions{})
			if len(res.Permissions) == 0 || !strings.Contains(res.Subject.String(), "api") {
				b.Fatalf("unexpected effective access result")
			}
		}
	})
}
