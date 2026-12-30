package networkpolicy

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestCollectUnsupportedPolicies(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int
		state         SourceState
		count         int
	}{
		{"complete", 200, 200, SourceChecked, 1}, {"denied", 403, 0, SourceForbidden, 0}, {"failed", 500, 0, SourceFailed, 0}, {"partial", 200, 403, SourceIncomplete, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/apis/projectcalico.org/v3/namespaces/team/networkpolicies" {
					t.Errorf("unexpected list %s", r.URL)
					w.WriteHeader(404)
					return
				}
				code := tc.first
				items := "[]"
				next := ""
				if r.URL.Query().Get("continue") == "" {
					next = "page2"
					items = `[{"metadata":{"name":"policy","namespace":"team"}}]`
				} else {
					code = tc.second
				}
				w.WriteHeader(code)
				if code == 200 {
					fmt.Fprintf(w, `{"apiVersion":"projectcalico.org/v3","kind":"NetworkPolicyList","metadata":{"continue":%q},"items":%s}`, next, items)
				}
			}))
			defer server.Close()
			client := dynamic.NewForConfigOrDie(&rest.Config{Host: server.URL})
			lists := []*metav1.APIResourceList{{GroupVersion: "projectcalico.org/v3", APIResources: []metav1.APIResource{{Name: "networkpolicies", Kind: "NetworkPolicy", Namespaced: true, Verbs: metav1.Verbs{"list"}}}}}
			err := &discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{{Group: "cilium.io", Version: "v2"}: errors.New("discovery unavailable")}}
			got := CollectUnsupportedPolicies(t.Context(), client, lists, err, "team")
			require.Len(t, got.Sources, len(knownSources))
			require.Contains(t, got.Sources, SourceStatus{Source: adminNP, State: SourceAbsent})
			require.Contains(t, got.Sources, SourceStatus{Source: calicoNP, State: tc.state})
			require.Contains(t, got.Sources, SourceStatus{Source: calicoGNP, State: SourceAbsent})
			require.Contains(t, got.Sources, SourceStatus{Source: ciliumNP, State: SourceFailed})
			require.Len(t, got.Policies, tc.count)
			if tc.count > 0 {
				require.Equal(t, UnsupportedPolicy{Source: calicoNP, Name: "policy", Namespace: "team"}, got.Policies[0])
			}
		})
	}
}

func TestCollectUnsupportedPolicies_AdminNetworkPolicyIsListedClusterWide(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A namespace restriction must not narrow a cluster-scoped kind.
		if r.URL.Path != "/apis/policy.networking.k8s.io/v1alpha1/adminnetworkpolicies" {
			t.Errorf("unexpected list %s", r.URL)
			w.WriteHeader(404)
			return
		}
		fmt.Fprint(w, `{"apiVersion":"policy.networking.k8s.io/v1alpha1","kind":"AdminNetworkPolicyList","metadata":{},"items":[{"metadata":{"name":"cluster-control"}}]}`)
	}))
	defer server.Close()
	client := dynamic.NewForConfigOrDie(&rest.Config{Host: server.URL})
	lists := []*metav1.APIResourceList{{GroupVersion: "policy.networking.k8s.io/v1alpha1", APIResources: []metav1.APIResource{{Name: "adminnetworkpolicies", Kind: "AdminNetworkPolicy", Namespaced: false, Verbs: metav1.Verbs{"list"}}}}}
	got := CollectUnsupportedPolicies(t.Context(), client, lists, nil, "team")
	require.Contains(t, got.Sources, SourceStatus{Source: adminNP, State: SourceChecked})
	require.Contains(t, got.Sources, SourceStatus{Source: baselineNP, State: SourceAbsent})
	require.Contains(t, got.Sources, SourceStatus{Source: clusterNP, State: SourceAbsent})
	require.Equal(t, []UnsupportedPolicy{{Source: adminNP, Name: "cluster-control"}}, got.Policies)
}
