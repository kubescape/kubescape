package networkpolicy

import (
	"strings"
	"sync"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	ciliumNP   = PolicySource{Provider: ProviderCilium, Group: "cilium.io", Kind: "CiliumNetworkPolicy"}
	ciliumCCNP = PolicySource{Provider: ProviderCilium, Group: "cilium.io", Kind: "CiliumClusterwideNetworkPolicy", ClusterScoped: true}
	calicoNP   = PolicySource{Provider: ProviderCalico, Group: "projectcalico.org", Kind: "NetworkPolicy"}
	calicoGNP  = PolicySource{Provider: ProviderCalico, Group: "projectcalico.org", Kind: "GlobalNetworkPolicy", ClusterScoped: true}
	adminNP    = PolicySource{Provider: ProviderNetworkPolicyAPI, Group: "policy.networking.k8s.io", Kind: "AdminNetworkPolicy", ClusterScoped: true}
	baselineNP = PolicySource{Provider: ProviderNetworkPolicyAPI, Group: "policy.networking.k8s.io", Kind: "BaselineAdminNetworkPolicy", ClusterScoped: true}
	clusterNP  = PolicySource{Provider: ProviderNetworkPolicyAPI, Group: "policy.networking.k8s.io", Kind: "ClusterNetworkPolicy", ClusterScoped: true}
)

func denyAllIngress(ns string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all", Namespace: ns},
		Spec:       networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}},
	}
}

func rawResource(apiVersion, kind, ns, name string) workloadinterface.IMetadata {
	meta := map[string]any{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	return workloadinterface.NewWorkloadObj(map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": meta})
}

func resourceMap(rs ...workloadinterface.IMetadata) map[string]workloadinterface.IMetadata {
	m := make(map[string]workloadinterface.IMetadata)
	for _, r := range rs {
		m[r.GetID()] = r
	}
	return m
}

// ---- A. detection ----

func TestUnsupportedPoliciesFromResources_Detection(t *testing.T) {
	tests := []struct {
		name string
		res  workloadinterface.IMetadata
		want []UnsupportedPolicy
	}{
		{"cilium namespaced", rawResource("cilium.io/v2", "CiliumNetworkPolicy", "prod", "p"), []UnsupportedPolicy{{ciliumNP, "prod", "p"}}},
		{"cilium clusterwide", rawResource("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "", "c"), []UnsupportedPolicy{{ciliumCCNP, "", "c"}}},
		{"calico namespaced", rawResource("projectcalico.org/v3", "NetworkPolicy", "prod", "p"), []UnsupportedPolicy{{calicoNP, "prod", "p"}}},
		{"calico global", rawResource("projectcalico.org/v3", "GlobalNetworkPolicy", "", "g"), []UnsupportedPolicy{{calicoGNP, "", "g"}}},
		{"calico CRD group", rawResource("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "p"),
			[]UnsupportedPolicy{{PolicySource{Provider: ProviderCalico, Group: "crd.projectcalico.org", Kind: "NetworkPolicy"}, "prod", "p"}}},
		{"kubernetes NetworkPolicy is not Calico", rawResource("networking.k8s.io/v1", "NetworkPolicy", "prod", "p"), nil},
		{"unrelated group with Cilium-like kind name", rawResource("example.com/v1", "CiliumNetworkPolicy", "prod", "p"), nil},
		{"cluster scoped kind ignores a stray namespace", rawResource("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "prod", "c"), []UnsupportedPolicy{{ciliumCCNP, "", "c"}}},
		{"admin network policy", rawResource("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "", "a"), []UnsupportedPolicy{{adminNP, "", "a"}}},
		{"baseline admin network policy", rawResource("policy.networking.k8s.io/v1alpha1", "BaselineAdminNetworkPolicy", "", "default"), []UnsupportedPolicy{{baselineNP, "", "default"}}},
		{"cluster network policy", rawResource("policy.networking.k8s.io/v1alpha2", "ClusterNetworkPolicy", "", "c"), []UnsupportedPolicy{{clusterNP, "", "c"}}},
		{"admin network policy ignores a stray namespace", rawResource("policy.networking.k8s.io/v1alpha1", "AdminNetworkPolicy", "prod", "a"), []UnsupportedPolicy{{adminNP, "", "a"}}},
		{"antrea ClusterNetworkPolicy is a different API", rawResource("crd.antrea.io/v1beta1", "ClusterNetworkPolicy", "", "c"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errs := UnsupportedPoliciesFromResources(resourceMap(tt.res))
			if len(errs) != 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
			if len(got.Sources) != 0 {
				t.Errorf("a resource map must not claim source status, got %+v", got.Sources)
			}
			if len(got.Policies) != len(tt.want) {
				t.Fatalf("policies = %+v, want %+v", got.Policies, tt.want)
			}
			for i := range tt.want {
				if got.Policies[i] != tt.want[i] {
					t.Errorf("policy %d = %+v, want %+v", i, got.Policies[i], tt.want[i])
				}
			}
		})
	}
}

func TestUnsupportedPoliciesFromResources_MultipleProvidersAndEmpty(t *testing.T) {
	got, _ := UnsupportedPoliciesFromResources(resourceMap(
		rawResource("cilium.io/v2", "CiliumNetworkPolicy", "a", "x"),
		rawResource("projectcalico.org/v3", "GlobalNetworkPolicy", "", "y"),
	))
	if len(got.Policies) != 2 {
		t.Fatalf("want both providers detected, got %+v", got.Policies)
	}
	empty, errs := UnsupportedPoliciesFromResources(nil)
	if len(empty.Policies) != 0 || len(errs) != 0 {
		t.Errorf("empty input must detect nothing: %+v %v", empty, errs)
	}
}

func TestUnsupportedPoliciesFromResources_CiliumWithoutGroupIsReported(t *testing.T) {
	got, errs := UnsupportedPoliciesFromResources(resourceMap(rawResource("", "CiliumNetworkPolicy", "prod", "p")))
	if len(got.Policies) != 0 || len(errs) != 1 {
		t.Fatalf("a Cilium kind with no group must be reported, not dropped or guessed: %+v %v", got, errs)
	}
}

func TestUnsupportedPoliciesFromResources_AdminPolicyWithoutGroupIsReported(t *testing.T) {
	for _, kind := range []string{"AdminNetworkPolicy", "BaselineAdminNetworkPolicy"} {
		got, errs := UnsupportedPoliciesFromResources(resourceMap(rawResource("", kind, "", "a")))
		if len(got.Policies) != 0 || len(errs) != 1 {
			t.Errorf("%s with no group must be reported, not dropped or guessed: %+v %v", kind, got, errs)
		}
	}
	// Antrea also defines ClusterNetworkPolicy, so the kind alone claims nothing.
	got, errs := UnsupportedPoliciesFromResources(resourceMap(rawResource("", "ClusterNetworkPolicy", "", "c")))
	if len(got.Policies) != 0 || len(errs) != 0 {
		t.Errorf("a group-less ClusterNetworkPolicy must be ignored: %+v %v", got, errs)
	}
}

func TestFromResources_IgnoresNonKubernetesNetworkPolicy(t *testing.T) {
	// A Calico NetworkPolicy decoded as a Kubernetes one would read its spec
	// as an empty podSelector, selecting every pod in the namespace.
	calico := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "projectcalico.org/v3", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "c", "namespace": "prod"},
		"spec":     map[string]any{"selector": "app == 'db'", "types": []any{"Ingress"}},
	})
	k8s := rawResource("networking.k8s.io/v1", "NetworkPolicy", "prod", "k")
	policies, _, errs := FromResources(resourceMap(calico, k8s))
	if len(errs) != 0 || len(policies) != 1 || policies[0].Name != "k" {
		t.Fatalf("only the Kubernetes policy must be decoded, got %v %v", policies, errs)
	}
}

// ---- B. applicability / C. verdicts ----

var (
	prodDst  = Endpoint{Namespace: "prod", Name: "db", Labels: map[string]string{"app": "db"}}
	prodSrc  = Endpoint{Namespace: "prod", Name: "web"}
	otherSrc = Endpoint{Namespace: "dev", Name: "web"}
	otherDst = Endpoint{Namespace: "dev", Name: "db"}
	port80   = &PortSpec{Port: 80}
)

func build(t *testing.T, policies []*networkingv1.NetworkPolicy, u UnsupportedPolicies) *Index {
	t.Helper()
	idx, errs := NewIndex(policies, nil)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	return idx.WithUnsupportedPolicies(u)
}

func TestWithUnsupportedPolicies_NoUnsupportedPolicyChangesNothing(t *testing.T) {
	base, _ := NewIndex([]*networkingv1.NetworkPolicy{denyAllIngress("prod")}, nil)
	for _, u := range []UnsupportedPolicies{
		{},
		{Sources: []SourceStatus{{ciliumNP, SourceChecked}, {calicoGNP, SourceAbsent}}},
	} {
		idx := base.WithUnsupportedPolicies(u)
		for _, dst := range []Endpoint{prodDst, otherDst} {
			v1, e1, i1 := base.Reaches(prodSrc, dst, port80)
			v2, e2, i2 := idx.Reaches(prodSrc, dst, port80)
			if v1 != v2 || e1 != e2 || i1 != i2 {
				t.Errorf("verdict changed without unsupported policy: %v/%v", v1, v2)
			}
		}
	}
}

func TestReaches_RelevantUnsupportedPolicyWidensAllowedAndDenied(t *testing.T) {
	u := UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}}}
	wantUnc := Uncertainty{Code: UncertaintyUnsupportedPolicy, Providers: "cilium"}

	t.Run("otherwise allowed", func(t *testing.T) {
		idx := build(t, nil, u) // no K8s policy: default allow
		v, egress, ingress := idx.Reaches(prodSrc, prodDst, port80)
		if v != Unknown {
			t.Fatalf("verdict = %v, want unknown", v)
		}
		for _, d := range []Decision{egress, ingress} {
			if d.Uncertainty != wantUnc {
				t.Errorf("uncertainty = %+v, want %+v", d.Uncertainty, wantUnc)
			}
		}
		const want = "unsupported policy that may affect this endpoint was detected and its semantics are not modelled (cilium.io/CiliumNetworkPolicy prod/p); NetworkPolicy evaluation alone gave allowed: destination is not ingress-isolated by any NetworkPolicy (default allow)"
		if ingress.Reason != want {
			t.Errorf("ingress reason = %q\nwant %q", ingress.Reason, want)
		}
	})

	t.Run("otherwise denied", func(t *testing.T) {
		idx := build(t, []*networkingv1.NetworkPolicy{denyAllIngress("prod")}, u)
		v, _, ingress := idx.Reaches(prodSrc, prodDst, port80)
		if v != Unknown || ingress.Uncertainty != wantUnc {
			t.Fatalf("verdict = %v, uncertainty = %+v", v, ingress.Uncertainty)
		}
		if ingress.Reason == "" || ingress.MatchedPolicy != "" {
			t.Errorf("reason must keep the NetworkPolicy outcome and drop the matched policy: %+v", ingress)
		}
	})

	t.Run("nil port", func(t *testing.T) {
		idx := build(t, nil, u)
		if v, _, _ := idx.Reaches(prodSrc, prodDst, nil); v != Unknown {
			t.Errorf("nil-port verdict = %v, want unknown", v)
		}
	})
}

func TestReaches_NamespacedPolicyInUnrelatedNamespaceKeepsVerdict(t *testing.T) {
	idx := build(t, []*networkingv1.NetworkPolicy{denyAllIngress("dev")},
		UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}}})
	v, _, ingress := idx.Reaches(otherSrc, otherDst, port80)
	if v != Denied || ingress.Uncertainty != (Uncertainty{}) {
		t.Fatalf("confirmed non-applicability must keep the definitive verdict, got %v %+v", v, ingress.Uncertainty)
	}
}

func TestReaches_ClusterScopedPolicyAppliesToEveryNamespace(t *testing.T) {
	for _, src := range []PolicySource{ciliumCCNP, calicoGNP, adminNP, baselineNP, clusterNP} {
		idx := build(t, nil, UnsupportedPolicies{Policies: []UnsupportedPolicy{{src, "", "c"}}})
		for _, dst := range []Endpoint{prodDst, otherDst} {
			if v, _, _ := idx.Reaches(prodSrc, dst, port80); v != Unknown {
				t.Errorf("%s: verdict to %s = %v, want unknown", src, dst.Namespace, v)
			}
		}
	}
}

func TestReaches_AdminNetworkPolicyNamesItsProvider(t *testing.T) {
	// A deny-all NetworkPolicy can be overridden by an AdminNetworkPolicy Allow,
	// so the Denied verdict must not stay definitive.
	idx := build(t, []*networkingv1.NetworkPolicy{denyAllIngress("prod")},
		UnsupportedPolicies{Policies: []UnsupportedPolicy{{adminNP, "", "allow-monitoring"}}})
	v, _, ingress := idx.Reaches(prodSrc, prodDst, port80)
	want := Uncertainty{Code: UncertaintyUnsupportedPolicy, Providers: "network-policy-api"}
	if v != Unknown || ingress.Uncertainty != want {
		t.Fatalf("verdict = %v, uncertainty = %+v, want unknown with %+v", v, ingress.Uncertainty, want)
	}
	if !strings.Contains(ingress.Reason, "policy.networking.k8s.io/AdminNetworkPolicy allow-monitoring") {
		t.Errorf("reason must name the policy: %q", ingress.Reason)
	}
}

func TestReaches_UnknownNamespaceIsNotAnEmptyNamespace(t *testing.T) {
	idx := build(t, nil, UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}}})
	if v, _, _ := idx.Reaches(Endpoint{Name: "src"}, Endpoint{Name: "dst"}, port80); v != Unknown {
		t.Errorf("endpoints with unknown namespaces: verdict = %v, want unknown", v)
	}
}

func TestReaches_NamespacedPolicyWithoutNamespaceIsPossiblyEverywhere(t *testing.T) {
	idx := build(t, nil, UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "", "p"}}})
	if v, _, _ := idx.Reaches(otherSrc, otherDst, port80); v != Unknown {
		t.Errorf("verdict = %v, want unknown", v)
	}
}

func TestReaches_SelectorsAreNotInterpreted(t *testing.T) {
	// Endpoints with no labels, or labels that look unrelated, are still
	// affected: applicability within a namespace is never ruled out by labels.
	idx := build(t, nil, UnsupportedPolicies{Policies: []UnsupportedPolicy{{calicoNP, "prod", "p"}}})
	for _, labels := range []map[string]string{nil, {}, {"unrelated": "x"}} {
		dst := Endpoint{Namespace: "prod", Name: "db", Labels: labels}
		if v, _, _ := idx.Reaches(prodSrc, dst, port80); v != Unknown {
			t.Errorf("labels %v: verdict = %v, want unknown", labels, v)
		}
	}
}

func TestReaches_EachSideIsScopedIndependently(t *testing.T) {
	// The policy affects only the source's namespace; the destination is
	// unaffected and Denied by NetworkPolicy, which stays definitive.
	idx := build(t, []*networkingv1.NetworkPolicy{denyAllIngress("dev")},
		UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}}})
	v, egress, ingress := idx.Reaches(prodSrc, otherDst, port80)
	if v != Denied {
		t.Fatalf("verdict = %v, want denied (the destination side is unaffected)", v)
	}
	if egress.Verdict != Unknown || ingress.Verdict != Denied {
		t.Errorf("egress = %v, ingress = %v", egress.Verdict, ingress.Verdict)
	}
}

func TestReaches_SamePodStaysDefinitive(t *testing.T) {
	idx := build(t, nil, UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumCCNP, "", "c"}}})
	if v, _, _ := idx.Reaches(prodDst, prodDst, port80); v != Allowed {
		t.Errorf("a pod can always reach itself, got %v", v)
	}
}

func TestReaches_PreexistingUnknownKeepsItsReason(t *testing.T) {
	hostDst := Endpoint{Namespace: "prod", Name: "h", HostNetwork: true}
	policies := []*networkingv1.NetworkPolicy{denyAllIngress("prod")}
	base := build(t, policies, UnsupportedPolicies{})
	idx := build(t, policies, UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumCCNP, "", "c"}}})

	_, _, before := base.Reaches(prodSrc, hostDst, port80)
	_, _, after := idx.Reaches(prodSrc, hostDst, port80)
	if before.Verdict != Unknown || after.Verdict != Unknown {
		t.Fatalf("both must be unknown, got %v and %v", before.Verdict, after.Verdict)
	}
	const note = "; unsupported policy that may affect this endpoint was detected and its semantics are not modelled (cilium.io/CiliumClusterwideNetworkPolicy c)"
	if after.Reason != before.Reason+note {
		t.Errorf("existing reason must be kept and extended:\n got %q\nwant %q", after.Reason, before.Reason+note)
	}
}

func TestReaches_MultipleSourcesGiveOneDeterministicReason(t *testing.T) {
	u := UnsupportedPolicies{Policies: []UnsupportedPolicy{
		{calicoGNP, "", "g"}, {ciliumNP, "prod", "p"}, {ciliumNP, "prod", "p"}, {ciliumCCNP, "", "c"}, {calicoNP, "prod", "n"},
	}}
	idx := build(t, nil, u)
	_, _, ingress := idx.Reaches(prodSrc, prodDst, port80)
	wantUnc := Uncertainty{Code: UncertaintyUnsupportedPolicy, Providers: "calico,cilium"}
	if ingress.Uncertainty != wantUnc {
		t.Errorf("uncertainty = %+v, want %+v", ingress.Uncertainty, wantUnc)
	}
	const want = "unsupported policy that may affect this endpoint was detected and its semantics are not modelled (cilium.io/CiliumClusterwideNetworkPolicy c, cilium.io/CiliumNetworkPolicy prod/p, projectcalico.org/GlobalNetworkPolicy g and 1 more); NetworkPolicy evaluation alone gave allowed: destination is not ingress-isolated by any NetworkPolicy (default allow)"
	if ingress.Reason != want {
		t.Errorf("reason = %q\nwant %q", ingress.Reason, want)
	}
}

// ---- collection completeness ----

func TestSourceStatus_UnverifiedSourceMakesEveryVerdictUnknown(t *testing.T) {
	for _, state := range []SourceState{SourceNotVerified, SourceForbidden, SourceFailed, SourceIncomplete} {
		t.Run(state.String(), func(t *testing.T) {
			idx := build(t, nil, UnsupportedPolicies{Sources: []SourceStatus{{ciliumNP, state}, {calicoNP, SourceAbsent}}})
			v, _, ingress := idx.Reaches(otherSrc, otherDst, port80)
			if v != Unknown {
				t.Fatalf("verdict = %v, want unknown", v)
			}
			want := Uncertainty{Code: UncertaintySourceNotVerified, Providers: "cilium"}
			if ingress.Uncertainty != want {
				t.Errorf("uncertainty = %+v, want %+v", ingress.Uncertainty, want)
			}
			const wantReason = "policy source could not be fully checked, so policies that affect this endpoint cannot be ruled out (cilium.io/CiliumNetworkPolicy); NetworkPolicy evaluation alone gave allowed: destination is not ingress-isolated by any NetworkPolicy (default allow)"
			if ingress.Reason != wantReason {
				t.Errorf("reason = %q\nwant %q", ingress.Reason, wantReason)
			}
		})
	}
}

func TestSourceStatus_CheckedAndAbsentSourcesAreDefinitive(t *testing.T) {
	idx := build(t, nil, UnsupportedPolicies{Sources: []SourceStatus{{ciliumNP, SourceChecked}, {ciliumCCNP, SourceAbsent}}})
	if v, _, _ := idx.Reaches(prodSrc, prodDst, port80); v != Allowed {
		t.Errorf("verdict = %v, want allowed", v)
	}
}

func TestSourceStatus_PolicyAndUnverifiedSourceReportBoth(t *testing.T) {
	idx := build(t, nil, UnsupportedPolicies{
		Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}},
		Sources:  []SourceStatus{{calicoGNP, SourceForbidden}},
	})
	_, _, ingress := idx.Reaches(prodSrc, prodDst, port80)
	want := Uncertainty{Code: UncertaintyUnsupportedPolicy, Providers: "calico,cilium"}
	if ingress.Uncertainty != want {
		t.Errorf("uncertainty = %+v, want %+v", ingress.Uncertainty, want)
	}
}

// ---- exposure, nil receiver, concurrency ----

func TestExposure_CarriesUncertaintyWithoutChangingLevel(t *testing.T) {
	u := UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}}}
	base, _ := NewIndex([]*networkingv1.NetworkPolicy{denyAllIngress("prod")}, nil)
	idx := base.WithUnsupportedPolicies(u)

	got, want := idx.IngressExposure(prodDst), base.IngressExposure(prodDst)
	if got.Level != want.Level || got.AdmitsNothing != want.AdmitsNothing {
		t.Errorf("level changed: %+v vs %+v", got, want)
	}
	if got.Uncertainty.Code != UncertaintyUnsupportedPolicy {
		t.Errorf("ingress uncertainty = %+v", got.Uncertainty)
	}
	if e := idx.EgressExposure(prodDst); e.Uncertainty.Code != UncertaintyUnsupportedPolicy {
		t.Errorf("egress uncertainty = %+v", e.Uncertainty)
	}
	if e := idx.IngressExposure(otherDst); e.Uncertainty != (Uncertainty{}) {
		t.Errorf("unrelated namespace must be unaffected, got %+v", e.Uncertainty)
	}
}

func TestWithUnsupportedPolicies_NilIndexAndNoMutation(t *testing.T) {
	var nilIdx *Index
	idx := nilIdx.WithUnsupportedPolicies(UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumCCNP, "", "c"}}})
	if v, _, _ := idx.Reaches(prodSrc, prodDst, port80); v != Unknown {
		t.Errorf("nil index with unsupported policy: verdict = %v, want unknown", v)
	}
	if v, _, _ := nilIdx.Reaches(prodSrc, prodDst, port80); v != Allowed {
		t.Errorf("the nil receiver must be untouched, got %v", v)
	}
	base, _ := NewIndex(nil, nil)
	_ = base.WithUnsupportedPolicies(UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumCCNP, "", "c"}}})
	if v, _, _ := base.Reaches(prodSrc, prodDst, port80); v != Allowed {
		t.Errorf("the original index must be untouched, got %v", v)
	}
}

func TestReaches_ConcurrentUseIsRaceFree(t *testing.T) {
	idx := build(t, []*networkingv1.NetworkPolicy{denyAllIngress("prod")},
		UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "p"}, {calicoGNP, "", "g"}}})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				if v, _, _ := idx.Reaches(prodSrc, prodDst, nil); v != Unknown {
					t.Errorf("verdict = %v", v)
				}
				idx.IngressExposure(prodDst)
			}
		})
	}
	wg.Wait()
}
