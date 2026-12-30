package networkpolicy

import (
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ---- helpers ----

type m = map[string]any
type l = []any

func ciliumObj(kind, ns, name string, spec m) workloadinterface.IMetadata {
	meta := m{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	return workloadinterface.NewWorkloadObj(m{"apiVersion": "cilium.io/v2", "kind": kind, "metadata": meta, "spec": spec})
}

func cnp(ns, name string, spec m) workloadinterface.IMetadata {
	return ciliumObj("CiliumNetworkPolicy", ns, name, spec)
}

func ccnp(name string, spec m) workloadinterface.IMetadata {
	return ciliumObj("CiliumClusterwideNetworkPolicy", "", name, spec)
}

func matchLabels(kv ...string) m {
	ml := m{}
	for i := 0; i+1 < len(kv); i += 2 {
		ml[kv[i]] = kv[i+1]
	}
	return m{"matchLabels": ml}
}

func ports(proto string, ps ...string) l {
	entries := l{}
	for _, p := range ps {
		e := m{"port": p}
		if proto != "" {
			e["protocol"] = proto
		}
		entries = append(entries, e)
	}
	return l{m{"ports": entries}}
}

// ciliumIndex builds an Index from Kubernetes policies and Cilium objects.
func buildCilium(t *testing.T, k8s []*networkingv1.NetworkPolicy, namespaces []NamespaceInfo, objs ...workloadinterface.IMetadata) *Index {
	t.Helper()
	idx, errs := NewIndex(k8s, namespaces)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	c, errs := CiliumPoliciesFromResources(resourceMap(objs...))
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	return idx.WithCiliumPolicies(c)
}

var (
	web  = Endpoint{Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}}
	bad  = Endpoint{Namespace: "prod", Name: "bad", Labels: map[string]string{"app": "bad"}}
	db   = Endpoint{Namespace: "prod", Name: "db", Labels: map[string]string{"app": "db"}}
	mon  = Endpoint{Namespace: "prod", Name: "mon", Labels: map[string]string{"app": "mon"}}
	dev  = Endpoint{Namespace: "dev", Name: "web", Labels: map[string]string{"app": "web"}}
	devD = Endpoint{Namespace: "dev", Name: "db", Labels: map[string]string{"app": "db"}}
)

func tcp(p int32) *PortSpec { return &PortSpec{Port: p} }

func wantVerdict(t *testing.T, idx *Index, src, dst Endpoint, port *PortSpec, want Verdict) (Decision, Decision) {
	t.Helper()
	got, eg, ing := idx.Reaches(src, dst, port)
	if got != want {
		t.Fatalf("Reaches(%s/%s -> %s/%s, %v) = %s, want %s\n egress:  %+v\n ingress: %+v", src.Namespace, src.Name, dst.Namespace, dst.Name, port, got, want, eg, ing)
	}
	return eg, ing
}

var ingressFromWeb80 = m{
	"endpointSelector": matchLabels("app", "db"),
	"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "web")}, "toPorts": ports("TCP", "80")}},
}

// ---- 1, 2, 4: namespaced policy, ingress ----

func TestCilium_NamespacedIngress(t *testing.T) {
	idx := buildCilium(t, nil, nil, cnp("prod", "db-ingress", ingressFromWeb80))

	_, ing := wantVerdict(t, idx, web, db, tcp(80), Allowed)
	if ing.MatchedPolicy != "cilium.io/CiliumNetworkPolicy prod/db-ingress" {
		t.Errorf("MatchedPolicy = %q", ing.MatchedPolicy)
	}
	if ing.Uncertainty != (Uncertainty{}) {
		t.Errorf("a modelled policy must not add uncertainty: %+v", ing.Uncertainty)
	}
	wantVerdict(t, idx, web, db, tcp(81), Denied)                                      // port not allowed
	wantVerdict(t, idx, web, db, &PortSpec{Port: 80, Protocol: "UDP"}, Denied)         // protocol not allowed
	wantVerdict(t, idx, bad, db, tcp(80), Denied)                                      // peer labels differ
	wantVerdict(t, idx, dev, db, tcp(80), Denied)                                      // fromEndpoints is confined to the policy's namespace
	wantVerdict(t, idx, web, devD, tcp(81), Allowed)                                   // other namespace is not selected: default allow
	wantVerdict(t, idx, web, Endpoint{Namespace: "prod", Name: "x"}, tcp(81), Allowed) // different labels: not selected
}

func TestCilium_PolicyThatDoesNotSelectChangesNothing(t *testing.T) {
	base := buildCilium(t, nil, nil)
	idx := buildCilium(t, nil, nil, cnp("prod", "cache", m{
		"endpointSelector": matchLabels("app", "cache"),
		"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "x")}}},
		"egress":           l{m{"toEndpoints": l{matchLabels("app", "x")}}},
	}))
	for _, ep := range []Endpoint{web, db, dev} {
		for _, other := range []Endpoint{web, db, dev} {
			if ep.Namespace == other.Namespace && ep.Name == other.Name {
				continue
			}
			v1, e1, i1 := base.Reaches(ep, other, tcp(80))
			v2, e2, i2 := idx.Reaches(ep, other, tcp(80))
			if v1 != v2 || e1 != e2 || i1 != i2 {
				t.Fatalf("%s->%s changed: %v/%v/%v vs %v/%v/%v", ep.Name, other.Name, v1, e1, i1, v2, e2, i2)
			}
		}
	}
}

// ---- 5: egress ----

func TestCilium_NamespacedEgress(t *testing.T) {
	idx := buildCilium(t, nil, nil, cnp("prod", "web-egress", m{
		"endpointSelector": matchLabels("app", "web"),
		"egress":           l{m{"toEndpoints": l{matchLabels("app", "db")}, "toPorts": ports("TCP", "5432")}},
	}))
	eg, _ := wantVerdict(t, idx, web, db, tcp(5432), Allowed)
	if eg.MatchedPolicy != "cilium.io/CiliumNetworkPolicy prod/web-egress" {
		t.Errorf("MatchedPolicy = %q", eg.MatchedPolicy)
	}
	wantVerdict(t, idx, web, db, tcp(80), Denied)
	wantVerdict(t, idx, web, mon, tcp(5432), Denied)
	// The policy has no ingress section: db is not ingress-isolated by it.
	_, ing := wantVerdict(t, idx, mon, db, tcp(80), Allowed)
	if !strings.Contains(ing.Reason, "default allow") {
		t.Errorf("reason = %q", ing.Reason)
	}
	// Other pods are not egress-isolated.
	wantVerdict(t, idx, db, mon, tcp(80), Allowed)
}

// ---- 3: clusterwide ----

func TestCilium_Clusterwide(t *testing.T) {
	t.Run("selects every namespace and peers match any namespace", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, ccnp("all-db", m{
			"endpointSelector": matchLabels("app", "db"),
			"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "web")}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, dev, db, tcp(80), Allowed) // clusterwide: a peer is not confined to one namespace
		wantVerdict(t, idx, web, devD, tcp(80), Allowed)
		wantVerdict(t, idx, bad, db, tcp(80), Denied)
		wantVerdict(t, idx, bad, devD, tcp(80), Denied)
	})
	t.Run("namespace selected by name", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, ccnp("prod-only", m{
			"endpointSelector": matchLabels("app", "db", "k8s:io.kubernetes.pod.namespace", "prod"),
			"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "web", "k8s:io.kubernetes.pod.namespace", "dev")}}},
		}))
		wantVerdict(t, idx, dev, db, tcp(80), Allowed) // the dev web pod
		wantVerdict(t, idx, web, db, tcp(80), Denied)  // the prod web pod is not in dev
		wantVerdict(t, idx, web, devD, tcp(80), Allowed)
	})
	t.Run("peers selected by namespace labels need those labels", func(t *testing.T) {
		spec := m{
			"endpointSelector": matchLabels("app", "db"),
			"ingress": l{m{"fromEndpoints": l{matchLabels(
				"app", "web", "k8s:io.cilium.k8s.namespace.labels.team", "blue")}}},
		}
		known := buildCilium(t, nil, []NamespaceInfo{{Name: "dev", Labels: map[string]string{"team": "blue"}}, {Name: "prod", Labels: map[string]string{"team": "red"}}}, ccnp("by-label", spec))
		wantVerdict(t, known, dev, db, tcp(80), Allowed)
		wantVerdict(t, known, web, db, tcp(80), Denied)

		unknown := buildCilium(t, nil, nil, ccnp("by-label", spec))
		wantVerdict(t, unknown, dev, db, tcp(80), Unknown) // namespace labels were never collected
	})
	t.Run("an empty selector selects every pod", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, ccnp("default-deny", m{
			"endpointSelector": m{},
			"ingress":          l{m{"fromEndpoints": l{m{}}, "toPorts": ports("TCP", "443")}},
		}))
		wantVerdict(t, idx, web, db, tcp(443), Allowed)
		wantVerdict(t, idx, dev, db, tcp(443), Allowed)
		wantVerdict(t, idx, web, devD, tcp(80), Denied)
	})
}

// ---- 6: multiple policies ----

func TestCilium_MultiplePoliciesAreCombined(t *testing.T) {
	idx := buildCilium(t, nil, nil,
		cnp("prod", "from-web", ingressFromWeb80),
		cnp("prod", "from-mon", m{
			"endpointSelector": matchLabels("app", "db"),
			"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "mon")}, "toPorts": ports("TCP", "9090")}},
		}),
	)
	_, ing := wantVerdict(t, idx, web, db, tcp(80), Allowed)
	if !strings.HasSuffix(ing.MatchedPolicy, "prod/from-web") {
		t.Errorf("MatchedPolicy = %q", ing.MatchedPolicy)
	}
	_, ing = wantVerdict(t, idx, mon, db, tcp(9090), Allowed)
	if !strings.HasSuffix(ing.MatchedPolicy, "prod/from-mon") {
		t.Errorf("MatchedPolicy = %q", ing.MatchedPolicy)
	}
	wantVerdict(t, idx, web, db, tcp(9090), Denied) // policies are not mixed rule by rule
	wantVerdict(t, idx, mon, db, tcp(80), Denied)
	wantVerdict(t, idx, bad, db, tcp(80), Denied)
}

func TestCilium_AnyPortQueryUsesTheRulePortBoundaries(t *testing.T) {
	idx := buildCilium(t, nil, nil, cnp("prod", "range", m{
		"endpointSelector": matchLabels("app", "db"),
		"ingress": l{m{"fromEndpoints": l{matchLabels("app", "web")}, "toPorts": l{m{"ports": l{
			m{"port": "8080", "endPort": 8090, "protocol": "TCP"}}}}}},
	}))
	wantVerdict(t, idx, web, db, nil, Allowed)
	wantVerdict(t, idx, bad, db, nil, Denied)

	// A deny of that same range leaves nothing to allow.
	idx = buildCilium(t, nil, nil, cnp("prod", "range", m{
		"endpointSelector": matchLabels("app", "db"),
		"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "web")}, "toPorts": ports("TCP", "8085")}},
		"ingressDeny":      l{m{"toPorts": ports("TCP", "8085")}},
	}))
	wantVerdict(t, idx, web, db, nil, Denied)
}

// ---- 7: deny behaviour and precedence ----

func TestCilium_Deny(t *testing.T) {
	// An entry with no peers and no ports grants nothing in Cilium, so allow
	// everything in the namespace with an explicit empty peer selector.
	allowAll := m{"endpointSelector": matchLabels("app", "db"), "ingress": l{m{"fromEndpoints": l{m{}}}}}
	t.Run("deny overrides an allow in another Cilium policy", func(t *testing.T) {
		idx := buildCilium(t, nil, nil,
			cnp("prod", "allow-all", allowAll),
			cnp("prod", "deny-bad", m{
				"endpointSelector": matchLabels("app", "db"),
				"ingressDeny":      l{m{"fromEndpoints": l{matchLabels("app", "bad")}}},
			}),
		)
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		_, ing := wantVerdict(t, idx, bad, db, tcp(80), Denied)
		if !strings.Contains(ing.Reason, "deny rule of cilium.io/CiliumNetworkPolicy prod/deny-bad") {
			t.Errorf("reason = %q", ing.Reason)
		}
	})
	t.Run("deny overrides a Kubernetes NetworkPolicy allow", func(t *testing.T) {
		k8s := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-web", Namespace: "prod"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}}},
			},
		}
		idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil, cnp("prod", "deny-bad", m{
			"endpointSelector": matchLabels("app", "db"),
			"ingressDeny":      l{m{"fromEndpoints": l{matchLabels("app", "bad")}, "toPorts": ports("TCP", "80")}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, bad, db, tcp(80), Denied)  // the K8s policy would allow it
		wantVerdict(t, idx, bad, db, tcp(81), Allowed) // the deny is for port 80 only
	})
	t.Run("a deny-only policy puts the endpoint in default deny", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "deny-bad", m{
			"endpointSelector": matchLabels("app", "db"),
			"ingressDeny":      l{m{"fromEndpoints": l{matchLabels("app", "bad")}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Denied) // not allowed by anything
		wantVerdict(t, idx, bad, db, tcp(80), Denied)
	})
	t.Run("enableDefaultDeny false keeps everything else allowed", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "deny-bad", m{
			"endpointSelector":  matchLabels("app", "db"),
			"enableDefaultDeny": m{"ingress": false},
			"ingressDeny":       l{m{"fromEndpoints": l{matchLabels("app", "bad")}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, bad, db, tcp(80), Denied)
	})
	t.Run("egress deny", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "no-db", m{
			"endpointSelector":  matchLabels("app", "web"),
			"enableDefaultDeny": m{"egress": false},
			"egressDeny":        l{m{"toEndpoints": l{matchLabels("app", "db")}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Denied)
		wantVerdict(t, idx, web, mon, tcp(80), Allowed)
	})
	t.Run("a deny that cannot be resolved blocks an allow", func(t *testing.T) {
		idx := buildCilium(t, nil, nil,
			cnp("prod", "allow-all", allowAll),
			cnp("prod", "deny-named", m{
				"endpointSelector":  matchLabels("app", "db"),
				"enableDefaultDeny": m{"ingress": false},
				"ingressDeny":       l{m{"toPorts": ports("TCP", "metrics")}},
			}),
		)
		_, ing := wantVerdict(t, idx, web, db, tcp(80), Unknown)
		if !strings.Contains(ing.Reason, "deny rule could not be fully resolved") {
			t.Errorf("reason = %q", ing.Reason)
		}
	})
}

// ---- 8, 9: constructs that are not modelled ----

func TestCilium_UnmodelledConstructsAreUnknownWhenTheyMayApply(t *testing.T) {
	selectsDB := matchLabels("app", "db")
	tests := []struct {
		name string
		spec m
	}{
		{"fromEntities", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEntities": l{"world"}}}}},
		{"fromCIDR", m{"endpointSelector": selectsDB, "ingress": l{m{"fromCIDR": l{"10.0.0.0/8"}}}}},
		{"L7 rules", m{"endpointSelector": selectsDB, "ingress": l{m{"toPorts": l{m{
			"ports": l{m{"port": "80", "protocol": "TCP"}},
			"rules": m{"http": l{m{"method": "GET"}}}}}}}}},
		{"icmps", m{"endpointSelector": selectsDB, "ingress": l{m{"icmps": l{m{"fields": l{m{"type": 8}}}}}}}},
		{"authentication", m{"endpointSelector": selectsDB, "ingress": l{m{"authentication": m{"mode": "required"}}}}},
		{"fromRequires", m{"endpointSelector": selectsDB, "ingress": l{m{"fromRequires": l{matchLabels("a", "b")}}}}},
		{"explicitly empty fromEndpoints", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEndpoints": l{}}}}},
		{"unknown rule field", m{"endpointSelector": selectsDB, "ingress": l{m{"fromSomethingNew": l{"x"}}}}},
		{"unknown spec field", m{"endpointSelector": selectsDB, "ingress": l{m{}}, "somethingNew": true}},
		{"log", m{"endpointSelector": selectsDB, "ingress": l{m{}}, "log": m{"value": "x"}}},
		{"unsupported protocol", m{"endpointSelector": selectsDB, "ingress": l{m{"toPorts": ports("VRRP", "80")}}}},
		{"a toPorts entry with no ports", m{"endpointSelector": selectsDB, "ingress": l{m{"toPorts": l{m{}}}}}},
		{"serviceaccount selector", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEndpoints": l{matchLabels("io.cilium.k8s.policy.serviceaccount", "x")}}}}},
		{"reserved selector", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEndpoints": l{matchLabels("reserved:host", "")}}}}},
		{"label dropped by the default Cilium label filter", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEndpoints": l{matchLabels("pod-template-hash", "abc")}}}}},
		{"unsupported label source", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEndpoints": l{matchLabels("cilium:app", "x")}}}}},
		{"unsupported selector operator", m{"endpointSelector": selectsDB, "ingress": l{m{"fromEndpoints": l{m{"matchExpressions": l{m{"key": "app", "operator": "Gt", "values": l{"1"}}}}}}}}},
		{"enableDefaultDeny without rules", m{"endpointSelector": selectsDB, "enableDefaultDeny": m{"egress": true}, "ingress": l{m{}}}},
		{"endpointSelector of a namespaced policy names a namespace", m{"endpointSelector": matchLabels("app", "db", "k8s:io.kubernetes.pod.namespace", "prod"), "ingress": l{m{}}}},
		{"nodeSelector policy", m{"nodeSelector": selectsDB, "ingress": l{m{}}}},
		{"no endpointSelector", m{"ingress": l{m{}}}},
		{"unparseable endpointSelector", m{"endpointSelector": "app=db", "ingress": l{m{}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj := cnp("prod", "p", tt.spec)
			c, errs := CiliumPoliciesFromResources(resourceMap(obj))
			if len(errs) != 0 || c.Len() != 1 {
				t.Fatalf("got %d policies, errs %v", c.Len(), errs)
			}
			if c.policies[0].modelled {
				t.Fatalf("policy was modelled, it must not be")
			}
			idx := buildCilium(t, nil, nil, obj)
			for _, p := range []*PortSpec{tcp(80), nil} {
				_, ing := wantVerdict(t, idx, web, db, p, Unknown)
				if ing.Uncertainty.Code != UncertaintyUnsupportedPolicy || ing.Uncertainty.Providers != "cilium" {
					t.Errorf("uncertainty = %+v", ing.Uncertainty)
				}
				if !strings.Contains(ing.Reason, "cilium.io/CiliumNetworkPolicy prod/p") {
					t.Errorf("the policy is not named in %q", ing.Reason)
				}
			}
		})
	}
}

func TestCilium_UnmodelledPolicyKeepsTheNetworkPolicyOutcomeInTheReason(t *testing.T) {
	k8s := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-web", Namespace: "prod"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}}},
		},
	}
	idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil,
		cnp("prod", "p", m{"endpointSelector": matchLabels("app", "db"), "ingress": l{m{"fromEntities": l{"world"}}}}))
	_, ing := wantVerdict(t, idx, web, db, tcp(80), Unknown)
	if !strings.Contains(ing.Reason, "NetworkPolicy evaluation alone gave allowed") {
		t.Errorf("reason = %q", ing.Reason)
	}
	_, ing = wantVerdict(t, idx, bad, db, tcp(80), Unknown)
	if !strings.Contains(ing.Reason, "NetworkPolicy evaluation alone gave denied") {
		t.Errorf("reason = %q", ing.Reason)
	}
}

func TestCilium_IrrelevantUnmodelledPolicyAddsNoUncertainty(t *testing.T) {
	unmodelledIngress := func(ns string, selector m) workloadinterface.IMetadata {
		return cnp(ns, "p", m{"endpointSelector": selector, "ingress": l{m{"fromEntities": l{"world"}}}})
	}
	tests := []struct {
		name string
		obj  workloadinterface.IMetadata
		dst  Endpoint
		src  Endpoint
	}{
		{"endpointSelector does not select the endpoint", unmodelledIngress("prod", matchLabels("app", "cache")), db, web},
		{"policy is in another namespace", unmodelledIngress("dev", matchLabels("app", "db")), db, web},
		{"selector requires a label the pod does not have", unmodelledIngress("prod", m{"matchExpressions": l{m{"key": "app", "operator": "In", "values": l{"x", "y"}}}}), db, web},
		{"clusterwide selector names another namespace", ccnp("p", m{"endpointSelector": matchLabels("k8s:io.kubernetes.pod.namespace", "dev"), "ingress": l{m{"fromEntities": l{"world"}}}}), db, web},
		{"policy has only egress rules and ingress is asked", cnp("prod", "p", m{"endpointSelector": matchLabels("app", "db"), "egress": l{m{"toEntities": l{"world"}}}}), db, web},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := buildCilium(t, nil, nil)
			idx := buildCilium(t, nil, nil, tt.obj)
			// Ingress to dst: nothing but the unmodelled policy could change it.
			want, wantE, wantI := base.Reaches(tt.src, tt.dst, tcp(80))
			got, gotE, gotI := idx.Reaches(tt.src, tt.dst, tcp(80))
			if got != want || gotE != wantE || gotI != wantI {
				t.Fatalf("got %v %+v %+v, want %v %+v %+v", got, gotE, gotI, want, wantE, wantI)
			}
			if gotI.Uncertainty != (Uncertainty{}) || gotE.Uncertainty != (Uncertainty{}) {
				t.Errorf("unexpected uncertainty: %+v %+v", gotE.Uncertainty, gotI.Uncertainty)
			}
		})
	}
}

func TestCilium_UnmodelledDirectionIsScopedPerDirection(t *testing.T) {
	// Only an ingress section the policy cannot be modelled for: egress from
	// the same pod is untouched, ingress to it is not.
	idx := buildCilium(t, nil, nil, cnp("prod", "p", m{
		"endpointSelector": matchLabels("app", "db"),
		"ingress":          l{m{"fromEntities": l{"world"}}},
	}))
	if d := idx.AllowsEgress(db, web, tcp(80)); d.Verdict != Allowed || d.Uncertainty != (Uncertainty{}) {
		t.Errorf("egress = %+v", d)
	}
	if d := idx.AllowsIngress(web, db, tcp(80)); d.Verdict != Unknown {
		t.Errorf("ingress = %+v", d)
	}
}

// ---- 10: missing information is not a non-match ----

func TestCilium_MissingInformationIsUnknownNotNoMatch(t *testing.T) {
	t.Run("endpoint with no namespace", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", ingressFromWeb80))
		_, ing := wantVerdict(t, idx, web, Endpoint{Name: "db", Labels: map[string]string{"app": "db"}}, tcp(443), Unknown)
		if ing.Uncertainty.Code != UncertaintyUnsupportedPolicy {
			t.Errorf("uncertainty = %+v", ing.Uncertainty)
		}
	})
	t.Run("endpoint selected by namespace labels that were not collected", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, ccnp("p", m{
			"endpointSelector": matchLabels("app", "db", "k8s:io.cilium.k8s.namespace.labels.team", "red"),
			"ingress":          l{m{}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Unknown)
		// A pod label that already rules the policy out needs no namespace labels.
		wantVerdict(t, idx, web, web, tcp(80), Allowed)
		wantVerdict(t, idx, web, mon, tcp(80), Allowed)
	})
	t.Run("hostNetwork endpoint", func(t *testing.T) {
		hostDB := db
		hostDB.HostNetwork = true
		idx := buildCilium(t, nil, nil, cnp("prod", "p", ingressFromWeb80))
		wantVerdict(t, idx, bad, hostDB, tcp(80), Unknown)
	})
	t.Run("named port", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{
			"endpointSelector": matchLabels("app", "db"),
			"ingress":          l{m{"toPorts": ports("TCP", "metrics")}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Unknown)
	})
	t.Run("namespaced policy without a namespace", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("", "p", ingressFromWeb80))
		wantVerdict(t, idx, web, db, tcp(80), Unknown)
		wantVerdict(t, idx, web, devD, tcp(80), Unknown) // any namespace is possible
	})
}

func TestCilium_ConflictingDuplicateIsNotModelled(t *testing.T) {
	a := cnp("prod", "p", ingressFromWeb80)
	other := ingressFromWeb80
	b := workloadinterface.NewWorkloadObj(m{"apiVersion": "cilium.io/v2alpha1", "kind": "CiliumNetworkPolicy",
		"metadata": m{"name": "p", "namespace": "prod"}, "spec": other})
	c, errs := CiliumPoliciesFromResources(resourceMap(a, b))
	if len(errs) != 0 || c.Len() != 2 {
		t.Fatalf("got %d, %v", c.Len(), errs)
	}
	for _, cp := range c.policies {
		if cp.modelled {
			t.Fatal("a duplicated identity must not be modelled")
		}
	}
}

// ---- 11, 12: compatibility ----

func TestCilium_NoCiliumPoliciesLeavesBehaviourUnchanged(t *testing.T) {
	k8s := []*networkingv1.NetworkPolicy{{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-web", Namespace: "prod"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}}},
		},
	}}
	plain, errs := NewIndex(k8s, nil)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	with := plain.WithCiliumPolicies(CiliumPolicies{})
	for _, src := range []Endpoint{web, bad, dev} {
		for _, dst := range []Endpoint{db, devD} {
			for _, p := range []*PortSpec{tcp(80), nil} {
				v1, e1, i1 := plain.Reaches(src, dst, p)
				v2, e2, i2 := with.Reaches(src, dst, p)
				if v1 != v2 || e1 != e2 || i1 != i2 {
					t.Fatalf("%s->%s changed", src.Name, dst.Name)
				}
			}
		}
	}
	if with.IngressExposure(db) != plain.IngressExposure(db) {
		t.Error("exposure changed")
	}
	var nilIdx *Index
	if v, _, _ := nilIdx.WithCiliumPolicies(CiliumPolicies{}).Reaches(web, db, tcp(80)); v != Allowed {
		t.Error("nil index must stay default-allow")
	}
}

func TestCilium_WithUnsupportedPolicies(t *testing.T) {
	cilium := cnp("prod", "p", ingressFromWeb80)
	c, _ := CiliumPoliciesFromResources(resourceMap(cilium))
	u, _ := UnsupportedPoliciesFromResources(resourceMap(cilium, rawResource("projectcalico.org/v3", "NetworkPolicy", "prod", "calico")))
	if len(u.Policies) != 2 {
		t.Fatalf("setup: %+v", u.Policies)
	}
	idx, _ := NewIndex(nil, nil)

	for name, build := range map[string]func() *Index{
		"unsupported first": func() *Index { return idx.WithUnsupportedPolicies(u).WithCiliumPolicies(c) },
		"cilium first":      func() *Index { return idx.WithCiliumPolicies(c).WithUnsupportedPolicies(u) },
	} {
		t.Run(name, func(t *testing.T) {
			got := build()
			// The Cilium policy is evaluated, not widened to Unknown ...
			_, ing := wantVerdict(t, got, web, db, tcp(80), Unknown)
			// ... but the Calico policy in the same namespace still widens, and only it is named.
			if ing.Uncertainty != (Uncertainty{Code: UncertaintyUnsupportedPolicy, Providers: "calico"}) {
				t.Errorf("uncertainty = %+v", ing.Uncertainty)
			}
			if strings.Contains(ing.Reason, "CiliumNetworkPolicy") || !strings.Contains(ing.Reason, "projectcalico.org/NetworkPolicy prod/calico") {
				t.Errorf("reason = %q", ing.Reason)
			}
			if !strings.Contains(ing.Reason, "NetworkPolicy and Cilium policy evaluation alone gave allowed") {
				t.Errorf("the Cilium outcome was lost: %q", ing.Reason)
			}
		})
	}

	t.Run("a Cilium policy the evaluator was not given stays unsupported", func(t *testing.T) {
		got := idx.WithUnsupportedPolicies(UnsupportedPolicies{Policies: []UnsupportedPolicy{{ciliumNP, "prod", "unknown-to-evaluator"}}}).WithCiliumPolicies(c)
		_, ing := wantVerdict(t, got, web, db, tcp(80), Unknown)
		if !strings.Contains(ing.Reason, "prod/unknown-to-evaluator") {
			t.Errorf("reason = %q", ing.Reason)
		}
	})
	t.Run("an unverified source still widens everything", func(t *testing.T) {
		got := idx.WithCiliumPolicies(c).WithUnsupportedPolicies(UnsupportedPolicies{Sources: []SourceStatus{{ciliumNP, SourceForbidden}}})
		_, ing := wantVerdict(t, got, web, db, tcp(80), Unknown)
		if ing.Uncertainty.Code != UncertaintySourceNotVerified {
			t.Errorf("uncertainty = %+v", ing.Uncertainty)
		}
	})
	t.Run("the receiver is not modified", func(t *testing.T) {
		base := idx.WithUnsupportedPolicies(u)
		_ = base.WithCiliumPolicies(c)
		if base.cilium != nil {
			t.Fatal("receiver was modified")
		}
	})
}

func TestCilium_DetectionIgnoresOtherKinds(t *testing.T) {
	c, errs := CiliumPoliciesFromResources(resourceMap(
		rawResource("projectcalico.org/v3", "NetworkPolicy", "prod", "calico"),
		rawResource("networking.k8s.io/v1", "NetworkPolicy", "prod", "k8s"),
		rawResource("example.com/v1", "CiliumNetworkPolicy", "prod", "foreign"),
		rawResource("", "CiliumNetworkPolicy", "prod", "no-group"),
	))
	if c.Len() != 0 {
		t.Errorf("recognised %d", c.Len())
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "no usable apiVersion") {
		t.Errorf("errs = %v", errs)
	}
}

// ---- 13: mixed Kubernetes and Cilium policies ----

func TestCilium_MixedWithKubernetesNetworkPolicy(t *testing.T) {
	k8s := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-web", Namespace: "prod"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}},
			}},
		},
	}
	t.Run("allows are the union of both kinds", func(t *testing.T) {
		idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil, cnp("prod", "from-mon", m{
			"endpointSelector": matchLabels("app", "db"),
			"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "mon")}}},
		}))
		_, ing := wantVerdict(t, idx, web, db, tcp(80), Allowed)
		if ing.MatchedPolicy != "prod/allow-web" {
			t.Errorf("MatchedPolicy = %q", ing.MatchedPolicy)
		}
		_, ing = wantVerdict(t, idx, mon, db, tcp(80), Allowed)
		if !strings.HasSuffix(ing.MatchedPolicy, "prod/from-mon") {
			t.Errorf("MatchedPolicy = %q", ing.MatchedPolicy)
		}
		wantVerdict(t, idx, bad, db, tcp(80), Denied)
	})
	t.Run("a Cilium policy isolates a pod the Kubernetes policy does not select", func(t *testing.T) {
		idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil, cnp("prod", "iso-mon", m{
			"endpointSelector": matchLabels("app", "mon"),
			"ingress":          l{m{"fromEndpoints": l{matchLabels("app", "web")}}},
		}))
		wantVerdict(t, idx, web, mon, tcp(80), Allowed)
		wantVerdict(t, idx, bad, mon, tcp(80), Denied)
	})
	t.Run("a Cilium policy with no isolation leaves the Kubernetes policy in charge", func(t *testing.T) {
		idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil, cnp("prod", "extra", m{
			"endpointSelector":  matchLabels("app", "db"),
			"enableDefaultDeny": m{"ingress": false},
			"ingress":           l{m{"fromEndpoints": l{matchLabels("app", "mon")}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, mon, db, tcp(80), Allowed)
		wantVerdict(t, idx, bad, db, tcp(80), Denied) // K8s policy still isolates
	})
	t.Run("egress needs both sides", func(t *testing.T) {
		idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil, cnp("prod", "web-egress", m{
			"endpointSelector": matchLabels("app", "web"),
			"egress":           l{m{"toEndpoints": l{matchLabels("app", "db")}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, web, mon, tcp(80), Denied)
	})
}

// ---- exposure ----

func TestCilium_ExposureReportsUncertaintyWhenACiliumPolicyMaySelect(t *testing.T) {
	idx := buildCilium(t, nil, nil, cnp("prod", "p", ingressFromWeb80))
	x := idx.IngressExposure(db)
	if x.Level != ExposureOpen || x.Uncertainty.Code != UncertaintyUnsupportedPolicy || x.Uncertainty.Providers != "cilium" {
		t.Errorf("exposure = %+v", x)
	}
	if x := idx.IngressExposure(mon); x.Uncertainty != (Uncertainty{}) {
		t.Errorf("a pod no policy selects must not be uncertain: %+v", x)
	}
	if x := idx.EgressExposure(db); x.Uncertainty != (Uncertainty{}) {
		t.Errorf("the policy has no egress rules: %+v", x)
	}
}

// ---- parsing ----

func TestCilium_PortTranslation(t *testing.T) {
	cp := compileCilium(UnsupportedPolicy{Source: ciliumNP, Namespace: "prod", Name: "p"}, m{"spec": m{
		"endpointSelector": m{},
		"ingress": l{
			m{"toPorts": ports("", "0")},
			m{"toPorts": ports("UDP", "53")},
			m{"toPorts": l{m{"ports": l{m{"port": "80", "endPort": float64(90), "protocol": "TCP"}}}}},
		},
	}})
	if !cp.modelled {
		t.Fatal(cp.reason)
	}
	r := cp.rules[Ingress].allow
	if len(r) != 3 || len(r[0].ports) != 3 || r[0].ports[0].Port != nil {
		t.Fatalf("port 0 / ANY must be every port of TCP, UDP and SCTP: %+v", r[0].ports)
	}
	if len(r[1].ports) != 1 || *r[1].ports[0].Protocol != "UDP" || r[1].ports[0].Port.IntValue() != 53 {
		t.Errorf("%+v", r[1].ports)
	}
	if *r[2].ports[0].EndPort != 90 {
		t.Errorf("%+v", r[2].ports)
	}

	for _, bad := range []l{
		{m{"ports": l{m{"port": "90", "endPort": float64(80)}}}},
		{m{"ports": l{m{"port": "70000"}}}},
		{m{"ports": l{m{"port": "http", "endPort": float64(80)}}}},
		{m{"ports": l{m{"port": "0", "endPort": float64(80)}}}},
		{m{"ports": l{m{"endPort": float64(80)}}}},
		{m{"ports": l{m{"port": 80}}}},
	} {
		if _, err := parseCiliumPorts(bad); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
}

func TestCilium_SelectorTranslation(t *testing.T) {
	sel, err := parseCiliumSelector(m{
		"matchLabels": m{"app": "x", "k8s:io.kubernetes.pod.namespace": "prod", "any:io.cilium.k8s.namespace.labels.team": "blue"},
		"matchExpressions": l{
			m{"key": "k8s:tier", "operator": "NotIn", "values": l{"a"}},
			m{"key": "io.kubernetes.pod.namespace", "operator": "In", "values": l{"prod", "dev"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sel.pod.MatchLabels["app"] != "x" || sel.pod.MatchExpressions[0].Key != "tier" {
		t.Errorf("pod selector = %+v", sel.pod)
	}
	if sel.ns.MatchLabels[namespaceNameLabel] != "prod" || sel.ns.MatchLabels["team"] != "blue" || sel.ns.MatchExpressions[0].Key != namespaceNameLabel {
		t.Errorf("namespace selector = %+v", sel.ns)
	}
	// app.kubernetes.io labels are kept by Cilium's default filter; other
	// kubernetes.io labels are not.
	if !ciliumPodLabelUsable("app.kubernetes.io/name") || ciliumPodLabelUsable("kubernetes.io/hostname") || ciliumPodLabelUsable("pod-template-hash") {
		t.Error("label filter mirror is wrong")
	}
}

func TestCilium_IsSafeForConcurrentUse(t *testing.T) {
	idx := buildCilium(t, nil, nil, cnp("prod", "p", ingressFromWeb80))
	done := make(chan struct{})
	for range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 50 {
				idx.Reaches(web, db, nil)
			}
		}()
	}
	for range 8 {
		<-done
	}
}

// ---- specs and other parts of the object that are not modelled ----

func ciliumRaw(ns, name string, top m) workloadinterface.IMetadata {
	obj := m{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": m{"name": name, "namespace": ns}}
	for k, v := range top {
		obj[k] = v
	}
	return workloadinterface.NewWorkloadObj(obj)
}

func ingressEntry(app string, rule m) m {
	return m{"endpointSelector": matchLabels("app", app), "ingress": l{rule}}
}

func egressEntry(app string, rule m) m {
	return m{"endpointSelector": matchLabels("app", app), "egress": l{rule}}
}

func TestCilium_SpecsCannotHideAnApplicablePolicy(t *testing.T) {
	world := m{"fromEntities": l{"world"}}
	fromWeb := m{"fromEndpoints": l{matchLabels("app", "web")}}
	cache := Endpoint{Namespace: "prod", Name: "cache", Labels: map[string]string{"app": "cache"}}

	tests := []struct {
		name string
		top  m
		// the queries: direction, endpoint the policy would select, and the result.
		ingressTo  Endpoint
		wantIngres Verdict
		egressFrom Endpoint
		wantEgress Verdict
	}{
		{
			name: "spec selects cache for egress; specs holds an ingress rule for db",
			top: m{
				"spec":  m{"endpointSelector": matchLabels("app", "cache"), "egress": l{m{}}},
				"specs": l{ingressEntry("db", world)},
			},
			ingressTo: db, wantIngres: Unknown,
			egressFrom: db, wantEgress: Allowed, // the db entry has no egress rule
		},
		{
			name: "several specs entries with different selectors and directions",
			top: m{
				"specs": l{ingressEntry("db", world), egressEntry("mon", m{"toEntities": l{"world"}})},
			},
			ingressTo: db, wantIngres: Unknown,
			egressFrom: mon, wantEgress: Unknown,
		},
		{
			name: "an entry that would be modelled on its own is still not evaluated",
			top: m{
				"spec":  m{"endpointSelector": matchLabels("app", "cache"), "ingress": l{m{}}},
				"specs": l{ingressEntry("db", fromWeb)},
			},
			ingressTo: db, wantIngres: Unknown,
			egressFrom: web, wantEgress: Allowed,
		},
		{
			name: "specs that select nothing relevant leave the answer precise",
			top: m{
				"spec":  m{"endpointSelector": matchLabels("app", "cache"), "ingress": l{m{}}},
				"specs": l{ingressEntry("cache", world), egressEntry("cache", m{"toEntities": l{"world"}})},
			},
			ingressTo: db, wantIngres: Allowed,
			egressFrom: web, wantEgress: Allowed,
		},
		{
			name: "specs that is not a list could be anything",
			top: m{
				"spec":  m{"endpointSelector": matchLabels("app", "cache"), "ingress": l{m{}}},
				"specs": "oops",
			},
			ingressTo: db, wantIngres: Unknown,
			egressFrom: web, wantEgress: Unknown,
		},
		{
			name: "a specs entry that is not an object could be anything",
			top: m{
				"spec":  m{"endpointSelector": matchLabels("app", "cache"), "ingress": l{m{}}},
				"specs": l{"oops"},
			},
			ingressTo: db, wantIngres: Unknown,
			egressFrom: web, wantEgress: Unknown,
		},
		{
			name: "an unknown top-level field could be anything",
			top: m{
				"spec":         m{"endpointSelector": matchLabels("app", "cache"), "ingress": l{m{}}},
				"somethingNew": m{"ingress": l{m{}}},
			},
			ingressTo: db, wantIngres: Unknown,
			egressFrom: web, wantEgress: Unknown,
		},
		{
			name: "an unmodelled spec is scoped by spec as before",
			top: m{
				"spec": m{"endpointSelector": matchLabels("app", "cache"), "ingress": l{world}},
			},
			ingressTo: db, wantIngres: Allowed,
			egressFrom: cache, wantEgress: Allowed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx := buildCilium(t, nil, nil, ciliumRaw("prod", "p", tt.top))
			ing := idx.AllowsIngress(web, tt.ingressTo, tcp(80))
			eg := idx.AllowsEgress(tt.egressFrom, mon, tcp(80))
			for _, c := range []struct {
				dir  string
				got  Decision
				want Verdict
			}{{"ingress", ing, tt.wantIngres}, {"egress", eg, tt.wantEgress}} {
				if c.got.Verdict != c.want {
					t.Fatalf("%s = %s, want %s: %+v", c.dir, c.got.Verdict, c.want, c.got)
				}
				if c.want == Unknown {
					if c.got.Uncertainty != (Uncertainty{Code: UncertaintyUnsupportedPolicy, Providers: "cilium"}) {
						t.Errorf("%s uncertainty = %+v", c.dir, c.got.Uncertainty)
					}
					if !strings.Contains(c.got.Reason, "cilium.io/CiliumNetworkPolicy prod/p") {
						t.Errorf("%s reason does not name the policy: %q", c.dir, c.got.Reason)
					}
				} else if c.got.Uncertainty != (Uncertainty{}) {
					t.Errorf("%s: unexpected uncertainty %+v", c.dir, c.got.Uncertainty)
				}
			}
		})
	}
}

func TestCilium_SpecsPolicyAlongsideASupportedOne(t *testing.T) {
	idx := buildCilium(t, nil, nil,
		cnp("prod", "supported", ingressFromWeb80),
		ciliumRaw("prod", "mixed", m{"specs": l{ingressEntry("db", m{"fromEntities": l{"world"}})}}),
	)
	// The supported policy would allow this, but the other one may deny it.
	for _, p := range []*PortSpec{tcp(80), nil} {
		_, ing := wantVerdict(t, idx, web, db, p, Unknown)
		if !strings.Contains(ing.Reason, "prod/mixed") || strings.Contains(ing.Reason, "prod/supported") {
			t.Errorf("reason = %q", ing.Reason)
		}
	}
}

// ---- hostNetwork ----

func TestCilium_DenyWithHostNetworkIsUnknown(t *testing.T) {
	policy := cnp("prod", "deny80", m{
		"endpointSelector":  matchLabels("app", "db"),
		"enableDefaultDeny": m{"ingress": false, "egress": false},
		"ingressDeny":       l{m{"toPorts": ports("TCP", "80")}},
	})
	egressPolicy := cnp("prod", "deny-egress", m{
		"endpointSelector":  matchLabels("app", "web"),
		"enableDefaultDeny": m{"egress": false},
		"egressDeny":        l{m{"toPorts": ports("TCP", "80")}},
	})
	host := func(e Endpoint) Endpoint { e.HostNetwork = true; return e }
	idx := buildCilium(t, nil, nil, policy, egressPolicy)

	t.Run("control: ordinary pods are denied", func(t *testing.T) {
		wantVerdict(t, idx, bad, db, tcp(80), Denied)
	})
	t.Run("hostNetwork source", func(t *testing.T) {
		_, ing := wantVerdict(t, idx, host(bad), db, tcp(80), Unknown)
		if !strings.Contains(ing.Reason, "allow-localhost") {
			t.Errorf("reason = %q", ing.Reason)
		}
	})
	t.Run("hostNetwork destination of an ingress deny", func(t *testing.T) {
		// The policy selects the pod, which Cilium does not treat as an endpoint.
		_, ing := wantVerdict(t, idx, bad, host(db), tcp(80), Unknown)
		if ing.Uncertainty.Code != UncertaintyUnsupportedPolicy {
			t.Errorf("uncertainty = %+v", ing.Uncertainty)
		}
	})
	t.Run("both hostNetwork", func(t *testing.T) {
		wantVerdict(t, idx, host(bad), host(db), tcp(80), Unknown)
	})
	t.Run("egress deny towards a hostNetwork destination", func(t *testing.T) {
		wantVerdict(t, idx, web, db, tcp(80), Denied)
		wantVerdict(t, idx, web, host(db), tcp(80), Unknown)
	})
	t.Run("egress deny from a hostNetwork source", func(t *testing.T) {
		wantVerdict(t, idx, host(web), db, tcp(80), Unknown)
	})
	t.Run("a deny that does not match stays precise for a hostNetwork source", func(t *testing.T) {
		// Only the ingress policy: no Cilium policy has egress rules to apply to
		// the hostNetwork source, and the deny is for another port.
		ingressOnly := buildCilium(t, nil, nil, policy)
		wantVerdict(t, ingressOnly, host(bad), db, tcp(81), Allowed)
	})
}

// ---- CodeRabbit findings ----

func TestCilium_EmptyRuleEntriesGrantNothing(t *testing.T) {
	selDB := matchLabels("app", "db")
	selWeb := matchLabels("app", "web")
	t.Run("empty ingress allow entry isolates and allows nothing", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{"endpointSelector": selDB, "ingress": l{m{}}}))
		wantVerdict(t, idx, web, db, tcp(80), Denied)
		wantVerdict(t, idx, web, mon, tcp(80), Allowed) // not selected
	})
	t.Run("empty egress allow entry isolates and allows nothing", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{"endpointSelector": selWeb, "egress": l{m{}}}))
		wantVerdict(t, idx, web, db, tcp(80), Denied)
		wantVerdict(t, idx, db, web, tcp(80), Allowed)
	})
	t.Run("empty deny entries deny nothing", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{
			"endpointSelector":  selDB,
			"enableDefaultDeny": m{"ingress": false, "egress": false},
			"ingressDeny":       l{m{}},
			"egressDeny":        l{m{}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, db, web, tcp(80), Allowed)
	})
	t.Run("empty deny entry still isolates by default", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{"endpointSelector": selDB, "ingressDeny": l{m{}}}))
		wantVerdict(t, idx, web, db, tcp(80), Denied)
	})
	t.Run("an empty entry next to a real one changes nothing", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{
			"endpointSelector": selDB,
			"ingress":          l{m{}, m{"fromEndpoints": l{selWeb}}},
		}))
		wantVerdict(t, idx, web, db, tcp(80), Allowed)
		wantVerdict(t, idx, bad, db, tcp(80), Denied)
	})
	t.Run("an explicit empty peer selector still means every pod in the namespace", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{"endpointSelector": selDB, "ingress": l{m{"fromEndpoints": l{m{}}}}}))
		wantVerdict(t, idx, bad, db, tcp(80), Allowed)
		wantVerdict(t, idx, dev, db, tcp(80), Denied)
	})
	t.Run("ports alone still allow every peer", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", m{"endpointSelector": selDB, "ingress": l{m{"toPorts": ports("TCP", "80")}}}))
		wantVerdict(t, idx, dev, db, tcp(80), Allowed)
		wantVerdict(t, idx, dev, db, tcp(81), Denied)
	})
}

func TestPeerMatching_UnknownCandidateNamespaceIsIndeterminate(t *testing.T) {
	noNS := Endpoint{Name: "web", Labels: map[string]string{"app": "web"}}
	k8s := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-web", Namespace: "prod"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}}},
		},
	}
	t.Run("kubernetes pod-only peer", func(t *testing.T) {
		idx := buildCilium(t, []*networkingv1.NetworkPolicy{k8s}, nil)
		if d := idx.AllowsIngress(web, db, tcp(80)); d.Verdict != Allowed {
			t.Errorf("known matching namespace: %+v", d)
		}
		if d := idx.AllowsIngress(dev, db, tcp(80)); d.Verdict != Denied {
			t.Errorf("known other namespace: %+v", d)
		}
		if d := idx.AllowsIngress(noNS, db, tcp(80)); d.Verdict != Unknown {
			t.Errorf("unknown namespace must not be a definite mismatch: %+v", d)
		}
	})
	t.Run("cilium fromEndpoints allow", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "p", ingressFromWeb80))
		if d := idx.AllowsIngress(noNS, db, tcp(80)); d.Verdict != Unknown {
			t.Errorf("not a false Denied: %+v", d)
		}
	})
	t.Run("cilium fromEndpoints deny", func(t *testing.T) {
		idx := buildCilium(t, nil, nil, cnp("prod", "deny-web", m{
			"endpointSelector":  matchLabels("app", "db"),
			"enableDefaultDeny": m{"ingress": false},
			"ingressDeny":       l{m{"fromEndpoints": l{matchLabels("app", "web")}}},
		}))
		if d := idx.AllowsIngress(web, db, tcp(80)); d.Verdict != Denied {
			t.Errorf("known matching namespace: %+v", d)
		}
		if d := idx.AllowsIngress(dev, db, tcp(80)); d.Verdict != Allowed {
			t.Errorf("known other namespace: %+v", d)
		}
		if d := idx.AllowsIngress(noNS, db, tcp(80)); d.Verdict != Unknown {
			t.Errorf("the deny may apply, so not a false Allowed: %+v", d)
		}
	})
}

func TestCilium_ConflictingSourceSelectors(t *testing.T) {
	cache := Endpoint{Namespace: "prod", Name: "cache", Labels: map[string]string{"app": "cache"}}
	spec := func(ml m) m {
		return m{"endpointSelector": m{"matchLabels": ml}, "ingress": l{m{"fromEndpoints": l{m{}}}}}
	}
	for _, tt := range []struct {
		name      string
		labels    m
		modelled  bool
		wantForDB Verdict
	}{
		{"any: alone", m{"any:app": "db"}, true, Allowed},
		{"k8s: alone", m{"k8s:app": "db"}, true, Allowed},
		{"both with the same value", m{"any:app": "db", "k8s:app": "db"}, true, Allowed},
		{"both with conflicting values", m{"any:app": "db", "k8s:app": "cache"}, false, Unknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			obj := cnp("prod", "p", spec(tt.labels))
			c, _ := CiliumPoliciesFromResources(resourceMap(obj))
			if c.policies[0].modelled != tt.modelled {
				t.Fatalf("modelled = %v (%s)", c.policies[0].modelled, c.policies[0].reason)
			}
			idx := buildCilium(t, nil, nil, obj)
			// A pod matching only one of the conflicting values, and one matching neither.
			for _, dst := range []Endpoint{db, cache} {
				want := tt.wantForDB
				if tt.modelled && dst.Name != "db" {
					want = Allowed // not selected: default allow
				}
				wantVerdict(t, idx, web, dst, tcp(80), want)
			}
			wantVerdict(t, idx, web, Endpoint{Namespace: "prod", Name: "x", Labels: map[string]string{"app": "other"}}, tcp(80), map[bool]Verdict{true: Allowed, false: Unknown}[tt.modelled])
		})
	}
}

func TestCilium_EndPortZeroIsASinglePort(t *testing.T) {
	policy := func(port m) workloadinterface.IMetadata {
		return cnp("prod", "p", m{"endpointSelector": matchLabels("app", "db"),
			"ingress": l{m{"toPorts": l{m{"ports": l{port}}}}}})
	}
	omitted := buildCilium(t, nil, nil, policy(m{"port": "80", "protocol": "TCP"}))
	zero := buildCilium(t, nil, nil, policy(m{"port": "80", "endPort": float64(0), "protocol": "TCP"}))
	for _, p := range []int32{79, 80, 81} {
		a, _, _ := omitted.Reaches(web, db, tcp(p))
		b, _, _ := zero.Reaches(web, db, tcp(p))
		want := Denied
		if p == 80 {
			want = Allowed
		}
		if a != want || b != want {
			t.Errorf("port %d: omitted=%s endPort0=%s, want %s", p, a, b, want)
		}
	}
	for _, in := range []m{
		{"port": "80", "endPort": float64(90), "protocol": "TCP"}, // valid range
	} {
		if _, err := parseCiliumPort(in); err != nil {
			t.Errorf("%v: %v", in, err)
		}
	}
	for _, in := range []m{
		{"port": "90", "endPort": float64(80)}, // reversed
		{"port": "80", "endPort": float64(-1)},
		{"port": "70000", "endPort": float64(0)},
		{"port": "http", "endPort": float64(80)},
	} {
		if _, err := parseCiliumPort(in); err == nil {
			t.Errorf("%v must be rejected", in)
		}
	}
	if got, err := parseCiliumPort(m{"port": "http", "endPort": float64(0)}); err != nil || got[0].Port.StrVal != "http" {
		t.Errorf("named port with endPort 0: %v %v", got, err)
	}
}

func TestWithUnsupportedPolicies_AttachmentIsASnapshot(t *testing.T) {
	cilium := cnp("prod", "p", ingressFromWeb80)
	c, _ := CiliumPoliciesFromResources(resourceMap(cilium))
	build := func(after func(*UnsupportedPolicies)) (*Index, *Index) {
		u := UnsupportedPolicies{
			Policies: []UnsupportedPolicy{{calicoNP, "prod", "calico"}},
			Sources:  []SourceStatus{{ciliumNP, SourceForbidden}},
		}
		base, _ := NewIndex(nil, nil)
		attached := base.WithUnsupportedPolicies(u)
		after(&u)
		return attached, attached.WithCiliumPolicies(c)
	}
	mutate := func(u *UnsupportedPolicies) {
		u.Sources[0].State = SourceChecked
		u.Policies[0].Name = "other"
		u.Policies = append(u.Policies[:0], UnsupportedPolicy{calicoNP, "prod", "added"})
	}
	pristine, pristineThenCilium := build(func(*UnsupportedPolicies) {})
	mutated, mutatedThenCilium := build(mutate)
	for _, pair := range [][2]*Index{{pristine, mutated}, {pristineThenCilium, mutatedThenCilium}} {
		for _, p := range []*PortSpec{tcp(80), nil} {
			v1, e1, i1 := pair[0].Reaches(web, db, p)
			v2, e2, i2 := pair[1].Reaches(web, db, p)
			if v1 != v2 || e1 != e2 || i1 != i2 {
				t.Fatalf("mutating the caller's input changed the attached index:\n%+v\n%+v", i1, i2)
			}
		}
	}
	// The attachment-time state is what is kept: the forbidden source still widens.
	if d := mutatedThenCilium.AllowsIngress(web, db, tcp(80)); d.Uncertainty.Code != UncertaintyUnsupportedPolicy || !strings.Contains(d.Reason, "prod/calico") {
		t.Errorf("snapshot lost: %+v", d)
	}
	// Order of the two calls does not matter.
	u := UnsupportedPolicies{Sources: []SourceStatus{{ciliumNP, SourceForbidden}}}
	base, _ := NewIndex(nil, nil)
	a := base.WithUnsupportedPolicies(u).WithCiliumPolicies(c)
	b := base.WithCiliumPolicies(c).WithUnsupportedPolicies(u)
	u.Sources[0].State = SourceChecked
	_, _, ia := a.Reaches(web, db, tcp(80))
	_, _, ib := b.Reaches(web, db, tcp(80))
	if ia != ib || ia.Uncertainty.Code != UncertaintySourceNotVerified {
		t.Errorf("order dependent or mutated: %+v vs %+v", ia, ib)
	}
}

func TestCilium_VerdictAttribution(t *testing.T) {
	calico := UnsupportedPolicies{Policies: []UnsupportedPolicy{{calicoNP, "prod", "calico"}}}
	base := func(t *testing.T, k8s []*networkingv1.NetworkPolicy, objs ...workloadinterface.IMetadata) *Index {
		return buildCilium(t, k8s, nil, objs...).WithUnsupportedPolicies(calico)
	}
	denyAllK8s := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny", Namespace: "prod"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}
	ciliumDeny := cnp("prod", "deny-web", m{
		"endpointSelector":  matchLabels("app", "db"),
		"enableDefaultDeny": m{"ingress": false},
		"ingressDeny":       l{m{"fromEndpoints": l{matchLabels("app", "web")}}},
	})
	t.Run("kubernetes denial without Cilium", func(t *testing.T) {
		if d := buildCilium(t, []*networkingv1.NetworkPolicy{denyAllK8s}, nil).AllowsIngress(web, db, tcp(80)); d.Verdict != Denied {
			t.Fatalf("%+v", d)
		}
		d := base(t, []*networkingv1.NetworkPolicy{denyAllK8s}).AllowsIngress(web, db, tcp(80))
		if d.Verdict != Unknown || !strings.Contains(d.Reason, "NetworkPolicy evaluation alone gave denied") || strings.Contains(d.Reason, "Cilium policy evaluation") {
			t.Errorf("%q", d.Reason)
		}
	})
	t.Run("cilium denial without Kubernetes policy, with Calico", func(t *testing.T) {
		if d := buildCilium(t, nil, nil, ciliumDeny).AllowsIngress(web, db, tcp(80)); d.Verdict != Denied {
			t.Fatalf("%+v", d)
		}
		d := base(t, nil, ciliumDeny).AllowsIngress(web, db, tcp(80))
		if d.Verdict != Unknown || d.Uncertainty.Providers != "calico" {
			t.Fatalf("%+v", d)
		}
		if !strings.Contains(d.Reason, "NetworkPolicy and Cilium policy evaluation alone gave denied") || strings.Contains(d.Reason, "; NetworkPolicy evaluation alone") {
			t.Errorf("a Cilium result must not be attributed to NetworkPolicy alone: %q", d.Reason)
		}
	})
	t.Run("a Cilium policy that does not select the endpoint is not credited", func(t *testing.T) {
		d := base(t, []*networkingv1.NetworkPolicy{denyAllK8s}, cnp("prod", "other", m{
			"endpointSelector": matchLabels("app", "cache"), "ingress": l{m{"fromEndpoints": l{m{}}}},
		})).AllowsIngress(web, db, tcp(80))
		if !strings.Contains(d.Reason, "NetworkPolicy evaluation alone gave denied") || strings.Contains(d.Reason, "Cilium policy evaluation") {
			t.Errorf("%q", d.Reason)
		}
	})
}
