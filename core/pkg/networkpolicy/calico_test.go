package networkpolicy

import (
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// These tests state what Calico does (Project Calico documentation and
// projectcalico/api v3.30.0, see calico.go), not what this code happens to do.

// ---- helpers ----

func calicoObj(group, kind, ns, name string, spec m) workloadinterface.IMetadata {
	return calicoObjVersion(group+"/v3", kind, ns, name, spec)
}

// calicoObjVersion builds a Calico object with an explicit apiVersion, for the
// backing CRDs (crd.projectcalico.org/v1), whose names carry the tier prefix.
func calicoObjVersion(apiVersion, kind, ns, name string, spec m) workloadinterface.IMetadata {
	// The backing CRDs have no default for spec.types, so a fixture that does not
	// care about it names Ingress. Tests of the empty case build the object directly.
	if strings.HasPrefix(apiVersion, "crd.projectcalico.org/") && spec != nil {
		if _, ok := spec["types"]; !ok {
			named := m{"types": l{"Ingress"}}
			for k, v := range spec {
				named[k] = v
			}
			spec = named
		}
	}
	meta := m{"name": name}
	if ns != "" {
		meta["namespace"] = ns
	}
	return workloadinterface.NewWorkloadObj(m{"apiVersion": apiVersion, "kind": kind, "metadata": meta, "spec": spec})
}

func calicoNetPol(ns, name string, spec m) workloadinterface.IMetadata {
	return calicoObj("projectcalico.org", "NetworkPolicy", ns, name, spec)
}

func calicoGlobalPol(name string, spec m) workloadinterface.IMetadata {
	return calicoObj("projectcalico.org", "GlobalNetworkPolicy", "", name, spec)
}

func buildCalico(t *testing.T, k8s []*networkingv1.NetworkPolicy, namespaces []NamespaceInfo, objs ...workloadinterface.IMetadata) *Index {
	t.Helper()
	idx, errs := NewIndex(k8s, namespaces)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	return idx.WithCalicoPolicies(CalicoPoliciesFromResources(resourceMap(objs...)))
}

func rule(action string, kv ...any) m {
	r := m{"action": action}
	for i := 0; i+1 < len(kv); i += 2 {
		r[kv[i].(string)] = kv[i+1]
	}
	return r
}

func from(selector string) m { return m{"selector": selector} }

var dbIngress = func(rules ...m) m {
	rs := l{}
	for _, r := range rules {
		rs = append(rs, r)
	}
	return m{"selector": "app == 'db'", "ingress": rs}
}

func ingressOf(t *testing.T, idx *Index, src, dst Endpoint, port *PortSpec) Decision {
	t.Helper()
	return idx.AllowsIngress(src, dst, port)
}

func wantDecision(t *testing.T, got Decision, want Verdict, reasonHas string) {
	t.Helper()
	if got.Verdict != want {
		t.Fatalf("verdict = %s, want %s: %+v", got.Verdict, want, got)
	}
	if !strings.Contains(got.Reason, reasonHas) {
		t.Fatalf("reason %q does not contain %q", got.Reason, reasonHas)
	}
}

// ---- resource scope ----

func TestCalico_NamespacedIngressAllowAndImplicitDeny(t *testing.T) {
	idx := buildCalico(t, nil, nil, calicoNetPol("prod", "p", dbIngress(
		rule("Allow", "protocol", "TCP", "source", from("app == 'web'"), "destination", m{"ports": l{80}}),
	)))
	d := ingressOf(t, idx, web, db, tcp(80))
	wantDecision(t, d, Allowed, "ingress rule 0 (Allow)")
	if d.MatchedPolicy != "projectcalico.org/NetworkPolicy prod/p" {
		t.Fatalf("MatchedPolicy = %q", d.MatchedPolicy)
	}
	// Selected, nothing matches: the implicit deny at the end of the tier.
	wantDecision(t, ingressOf(t, idx, web, db, tcp(81)), Denied, "end of the tier")
	wantDecision(t, ingressOf(t, idx, bad, db, tcp(80)), Denied, "end of the tier")
	// Not selected by the policy: nothing changes for the endpoint.
	wantDecision(t, ingressOf(t, idx, web, web, tcp(80)), Allowed, "default allow")
}

func TestCalico_PolicyScope(t *testing.T) {
	allowAll := dbIngress(rule("Allow"))
	for _, tc := range []struct {
		name string
		obj  workloadinterface.IMetadata
		dst  Endpoint
		want Verdict
	}{
		{"namespaced policy selects its own namespace", calicoNetPol("prod", "p", dbIngress()), db, Denied},
		{"namespaced policy does not reach another namespace", calicoNetPol("prod", "p", dbIngress()), devD, Allowed},
		{"global policy selects every namespace (prod)", calicoGlobalPol("g", dbIngress()), db, Denied},
		{"global policy selects every namespace (dev)", calicoGlobalPol("g", dbIngress()), devD, Denied},
		{"policy that does not select the endpoint", calicoNetPol("prod", "p", m{"selector": "app == 'other'", "ingress": l{}}), db, Allowed},
		{"allow-all global policy", calicoGlobalPol("g", allowAll), devD, Allowed},
		{"backing CRD (crd.projectcalico.org/v1) is read the same", calicoObjVersion("crd.projectcalico.org/v1", "NetworkPolicy", "prod", "default.p", dbIngress()), db, Denied},
		{"backing CRD global policy", calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "default.g", dbIngress()), devD, Denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.obj)
			if got := ingressOf(t, idx, web, tc.dst, tcp(80)).Verdict; got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCalico_UnknownEndpointInformationIsNotANonMatch(t *testing.T) {
	np := calicoNetPol("prod", "p", dbIngress(rule("Allow", "source", from("app == 'web'"))))
	idx := buildCalico(t, nil, nil, np)

	t.Run("candidate namespace unknown", func(t *testing.T) {
		dst := Endpoint{Name: "db", Labels: db.Labels}
		wantDecision(t, ingressOf(t, idx, web, dst, tcp(80)), Unknown, "unsupported policy")
	})
	t.Run("peer namespace unknown for a same-namespace selector", func(t *testing.T) {
		src := Endpoint{Name: "web", Labels: web.Labels}
		wantDecision(t, ingressOf(t, idx, src, db, tcp(80)), Unknown, "could not be resolved")
	})
	t.Run("peer namespace unknown is irrelevant once the labels already differ", func(t *testing.T) {
		src := Endpoint{Name: "x", Labels: map[string]string{"app": "bad"}}
		wantDecision(t, ingressOf(t, idx, src, db, tcp(80)), Denied, "end of the tier")
	})
	t.Run("a global policy needs no namespace", func(t *testing.T) {
		g := buildCalico(t, nil, nil, calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'")))))
		dst := Endpoint{Name: "db", Labels: db.Labels}
		src := Endpoint{Name: "web", Labels: web.Labels}
		wantDecision(t, ingressOf(t, g, src, dst, tcp(80)), Allowed, "Allow")
	})
	t.Run("missing labels are an empty label set", func(t *testing.T) {
		g := buildCalico(t, nil, nil, calicoGlobalPol("g", m{"selector": "!has(app)", "ingress": l{}}))
		wantDecision(t, ingressOf(t, g, web, Endpoint{Namespace: "prod", Name: "bare"}, tcp(80)), Denied, "end of the tier")
	})
	t.Run("global policy selecting on the namespace label with an unknown namespace", func(t *testing.T) {
		g := buildCalico(t, nil, nil, calicoGlobalPol("g", m{"selector": "projectcalico.org/namespace == 'prod'", "ingress": l{}}))
		wantDecision(t, ingressOf(t, g, web, Endpoint{Name: "db"}, tcp(80)), Unknown, "unsupported policy")
		wantDecision(t, ingressOf(t, g, web, db, tcp(80)), Denied, "end of the tier")
		wantDecision(t, ingressOf(t, g, web, devD, tcp(80)), Allowed, "default allow")
	})
}

// ---- direction and rules ----

func TestCalico_EgressRules(t *testing.T) {
	policy := func(rules ...m) workloadinterface.IMetadata {
		rs := l{}
		for _, r := range rules {
			rs = append(rs, r)
		}
		return calicoNetPol("prod", "p", m{"selector": "app == 'web'", "egress": rs})
	}
	allowDB80 := rule("Allow", "protocol", "TCP", "destination", m{"selector": "app == 'db'", "ports": l{80}})
	for _, tc := range []struct {
		name string
		obj  workloadinterface.IMetadata
		dst  Endpoint
		port int32
		want Verdict
	}{
		{"allow", policy(allowDB80), db, 80, Allowed},
		{"other port", policy(allowDB80), db, 81, Denied},
		{"other peer", policy(allowDB80), mon, 80, Denied},
		{"deny before allow", policy(rule("Deny", "destination", from("app == 'db'")), allowDB80), db, 80, Denied},
		{"deny of another peer does not block", policy(rule("Deny", "destination", from("app == 'mon'")), allowDB80), db, 80, Allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.obj)
			if got := idx.AllowsEgress(web, tc.dst, tcp(tc.port)).Verdict; got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
	t.Run("types decide the direction", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, policy(allowDB80))
		// Only egress rules, so only egress is selected: ingress is untouched.
		wantDecision(t, ingressOf(t, idx, db, web, tcp(80)), Allowed, "default allow")
	})
}

func TestCalico_RuleOrderWithinAPolicy(t *testing.T) {
	deny := rule("Deny", "source", from("app == 'web'"))
	allow := rule("Allow", "source", from("app == 'web'"))
	logWeb := rule("Log", "source", from("app == 'web'"))
	for _, tc := range []struct {
		name  string
		rules []m
		want  Verdict
	}{
		{"deny then allow: first match wins", []m{deny, allow}, Denied},
		{"allow then deny: first match wins", []m{allow, deny}, Allowed},
		{"log continues to the next rule", []m{logWeb, allow}, Allowed},
		{"log continues to a deny", []m{logWeb, deny}, Denied},
		{"log alone allows nothing", []m{logWeb}, Denied},
		{"no rules at all is a default deny", nil, Denied},
		{"a rule for someone else does not stop evaluation", []m{rule("Deny", "source", from("app == 'mon'")), allow}, Allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, calicoNetPol("prod", "p", dbIngress(tc.rules...)))
			if got := ingressOf(t, idx, web, db, tcp(80)).Verdict; got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCalico_TypesAndDefaultDeny(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    m
		ingress Verdict
		egress  Verdict
	}{
		{"no rules, no types: ingress only", m{"selector": "app == 'db'"}, Denied, Allowed},
		{"egress rules only: egress only", m{"selector": "app == 'db'", "egress": l{rule("Allow")}}, Allowed, Allowed},
		{"explicit types both, no rules", m{"selector": "app == 'db'", "types": l{"Ingress", "Egress"}}, Denied, Denied},
		{"explicit egress type, no rules", m{"selector": "app == 'db'", "types": l{"Egress"}}, Allowed, Denied},
		{"rules in a direction missing from types are not modelled", m{"selector": "app == 'db'", "types": l{"Egress"}, "ingress": l{rule("Allow")}}, Unknown, Unknown},
		{"unknown type is not modelled", m{"selector": "app == 'db'", "types": l{"Both"}}, Unknown, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, calicoNetPol("prod", "p", tc.spec))
			if got := idx.AllowsIngress(web, db, tcp(80)).Verdict; got != tc.ingress {
				t.Errorf("ingress = %s, want %s", got, tc.ingress)
			}
			if got := idx.AllowsEgress(db, web, tcp(80)).Verdict; got != tc.egress {
				t.Errorf("egress = %s, want %s", got, tc.egress)
			}
		})
	}
}

// ---- actions, tiers and policy ordering ----

func TestCalico_PolicyOrdering(t *testing.T) {
	order := func(o any, action string) m {
		s := dbIngress(rule(action, "source", from("app == 'web'")))
		if o != nil {
			s["order"] = o
		}
		return s
	}
	for _, tc := range []struct {
		name string
		objs []workloadinterface.IMetadata
		want Verdict
	}{
		{"lower order first: deny", []workloadinterface.IMetadata{calicoGlobalPol("a", order(10, "Deny")), calicoGlobalPol("b", order(20, "Allow"))}, Denied},
		// The names are in the opposite order to the orders, so name does not decide.
		{"lower order first: allow", []workloadinterface.IMetadata{calicoGlobalPol("a", order(20, "Deny")), calicoGlobalPol("b", order(10, "Allow"))}, Allowed},
		{"fractional order", []workloadinterface.IMetadata{calicoGlobalPol("a", order(1.5, "Deny")), calicoGlobalPol("b", order(1.25, "Allow"))}, Allowed},
		{"no order is last", []workloadinterface.IMetadata{calicoGlobalPol("a", order(nil, "Allow")), calicoGlobalPol("b", order(100000, "Deny"))}, Denied},
		{"equal order: name decides (deny first)", []workloadinterface.IMetadata{calicoGlobalPol("a", order(5, "Deny")), calicoGlobalPol("b", order(5, "Allow"))}, Denied},
		{"equal order: name decides (allow first)", []workloadinterface.IMetadata{calicoGlobalPol("a", order(5, "Allow")), calicoGlobalPol("b", order(5, "Deny"))}, Allowed},
		{"both without order: name decides", []workloadinterface.IMetadata{calicoGlobalPol("b", order(nil, "Allow")), calicoGlobalPol("a", order(nil, "Deny"))}, Denied},
		{"global and namespaced ordered together", []workloadinterface.IMetadata{calicoGlobalPol("z", order(1, "Deny")), calicoNetPol("prod", "a", order(2, "Allow"))}, Denied},
		{"a policy that matches nothing hands over to the next", []workloadinterface.IMetadata{
			calicoGlobalPol("a", m{"selector": "app == 'db'", "order": 1, "ingress": l{rule("Allow", "source", from("app == 'mon'"))}}),
			calicoGlobalPol("b", order(2, "Allow")),
		}, Allowed},
		{"a policy that does not select the endpoint takes no part", []workloadinterface.IMetadata{
			calicoGlobalPol("a", m{"selector": "app == 'other'", "order": 1, "ingress": l{rule("Deny")}}),
			calicoGlobalPol("b", order(2, "Allow")),
		}, Allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.objs...)
			if got := ingressOf(t, idx, web, db, tcp(80)).Verdict; got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
	t.Run("order of the input does not matter", func(t *testing.T) {
		a, b := calicoGlobalPol("a", order(20, "Deny")), calicoGlobalPol("b", order(10, "Allow"))
		for _, objs := range [][]workloadinterface.IMetadata{{a, b}, {b, a}} {
			if got := ingressOf(t, buildCalico(t, nil, nil, objs...), web, db, tcp(80)); got.Verdict != Allowed || got.MatchedPolicy != "projectcalico.org/GlobalNetworkPolicy b" {
				t.Fatalf("got %+v", got)
			}
		}
	})
	t.Run("a tie between a NetworkPolicy and a GlobalNetworkPolicy is broken by the backend name", func(t *testing.T) {
		// "default.a" sorts before "prod/default.b" (see TestCalico_EqualOrderUsesBackendPolicyNames).
		idx := buildCalico(t, nil, nil, calicoGlobalPol("a", order(5, "Deny")), calicoNetPol("prod", "b", order(5, "Allow")))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Denied, "GlobalNetworkPolicy a")
	})
	t.Run("no tie problem when the orders differ", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, calicoGlobalPol("a", order(4, "Deny")), calicoNetPol("prod", "b", order(5, "Allow")))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Denied, "Deny")
	})
}

func TestCalico_TiersAndPass(t *testing.T) {
	base := func(extra m) m {
		s := dbIngress(rule("Allow", "source", from("app == 'web'")))
		for k, v := range extra {
			s[k] = v
		}
		return s
	}
	t.Run("explicit default tier is the default tier", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, calicoGlobalPol("g", base(m{"tier": "default"})))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Allowed, "Allow")
	})
	t.Run("another tier is not modelled, wherever it would be ordered", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, calicoGlobalPol("g", base(m{"tier": "security", "order": 1})))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Unknown, "unsupported policy")
		// Even a tier policy that does not select db cannot be ruled out per
		// namespace: it is unmodelled, so it applies wherever it might.
		wantDecision(t, ingressOf(t, idx, web, devD, tcp(80)), Unknown, "unsupported policy")
	})
	t.Run("a modelled policy beside an unmodelled tier policy stays Unknown", func(t *testing.T) {
		idx := buildCalico(t, nil, nil,
			calicoGlobalPol("g", base(nil)),
			calicoGlobalPol("sec", base(m{"tier": "security", "order": 1})))
		d := ingressOf(t, idx, web, db, tcp(80))
		wantDecision(t, d, Unknown, "evaluation alone gave allowed")
		if d.MatchedPolicy != "" || d.Uncertainty.Code != UncertaintyUnsupportedPolicy || d.Uncertainty.Providers != "calico" {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("Pass is not modelled", func(t *testing.T) {
		pass := dbIngress(rule("Pass"))
		idx := buildCalico(t, nil, nil, calicoGlobalPol("g", pass))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Unknown, "unsupported policy")
	})
	t.Run("a Pass rule after an Allow still makes the policy unmodelled", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'")), rule("Pass"))))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Unknown, "unsupported policy")
	})
	t.Run("a default tier whose default action is not Deny is not modelled", func(t *testing.T) {
		for _, action := range []any{"Pass", 7} {
			tier := workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "Tier", "metadata": m{"name": "default"}, "spec": m{"defaultAction": action}})
			idx := buildCalico(t, nil, nil, tier, calicoGlobalPol("g", base(nil)))
			wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Unknown, "unsupported policy")
		}
	})
	t.Run("a default tier with defaultAction Deny is the assumed default", func(t *testing.T) {
		tier := workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "Tier", "metadata": m{"name": "default"}, "spec": m{"defaultAction": "Deny"}})
		idx := buildCalico(t, nil, nil, tier, calicoGlobalPol("g", base(nil)))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Allowed, "Allow")
	})
	t.Run("a default tier that omits spec or defaultAction takes the default Deny", func(t *testing.T) {
		for name, tierObj := range map[string]m{
			"no spec":                {"apiVersion": "projectcalico.org/v3", "kind": "Tier", "metadata": m{"name": "default"}},
			"spec without an action": {"apiVersion": "projectcalico.org/v3", "kind": "Tier", "metadata": m{"name": "default"}, "spec": m{"order": 1}},
		} {
			idx := buildCalico(t, nil, nil, workloadinterface.NewWorkloadObj(tierObj), calicoGlobalPol("g", base(nil)))
			wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Allowed, "Allow")
			if d := ingressOf(t, idx, bad, db, tcp(80)); d.Verdict != Denied {
				t.Fatalf("%s: verdict = %s, want Denied: %+v", name, d.Verdict, d)
			}
		}
	})
	t.Run("a default tier whose spec is present but not an object is not modelled", func(t *testing.T) {
		for name, spec := range map[string]any{"null": nil, "string": "unreadable", "list": l{"unreadable"}, "number": 7, "bool": true} {
			tier := workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "Tier", "metadata": m{"name": "default"}, "spec": spec})
			idx := buildCalico(t, nil, nil, tier, calicoGlobalPol("g", base(nil)))
			for _, src := range []Endpoint{web, bad} {
				if d := ingressOf(t, idx, src, db, tcp(80)); d.Verdict != Unknown || !strings.Contains(d.Reason, "unsupported policy") {
					t.Fatalf("%s spec, source %s: got %+v, want Unknown (unsupported policy)", name, src.Name, d)
				}
			}
		}
	})
	t.Run("another tier's default action is irrelevant to the default tier", func(t *testing.T) {
		tier := workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "Tier", "metadata": m{"name": "security"}, "spec": m{"defaultAction": "Pass"}})
		idx := buildCalico(t, nil, nil, tier, calicoGlobalPol("g", base(nil)))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Allowed, "Allow")
	})
}

// ---- selectors and peers ----

func TestCalico_SelectorSemantics(t *testing.T) {
	labels := func(kv ...string) Endpoint {
		e := Endpoint{Namespace: "prod", Name: "x", Labels: map[string]string{}}
		for i := 0; i+1 < len(kv); i += 2 {
			e.Labels[kv[i]] = kv[i+1]
		}
		return e
	}
	for _, tc := range []struct {
		selector string
		ep       Endpoint
		match    bool
	}{
		{"", labels(), true},
		{"all()", labels(), true},
		{"app == 'web'", labels("app", "web"), true},
		{`app == "web"`, labels("app", "web"), true},
		{"app == 'web'", labels("app", "db"), false},
		{"app == 'web'", labels(), false},
		{"app != 'web'", labels("app", "db"), true},
		{"app != 'web'", labels(), true}, // != also matches a missing label
		{"app != 'web'", labels("app", "web"), false},
		{"app in {'web', 'db'}", labels("app", "db"), true},
		{"app in {'web', 'db'}", labels("app", "mon"), false},
		{"app in {'web'}", labels(), false},
		{"app not in {'web'}", labels("app", "db"), true},
		{"app not in {'web'}", labels(), true}, // also matches a missing label
		{"app not in {'web'}", labels("app", "web"), false},
		{"has(app)", labels("app", "x"), true},
		{"has(app)", labels(), false},
		{"!has(app)", labels(), true},
		{"!has(app)", labels("app", "x"), false},
		{"app == 'web' && tier == 'fe'", labels("app", "web", "tier", "fe"), true},
		{"app == 'web' && tier == 'fe'", labels("app", "web"), false},
		{"example.com/team == 'a'", labels("example.com/team", "a"), true},
		{"projectcalico.org/namespace == 'prod'", labels(), true},
		{"projectcalico.org/namespace == 'dev'", labels(), false},
	} {
		t.Run(tc.selector, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, calicoGlobalPol("g", m{"selector": tc.selector, "ingress": l{}}))
			want := Allowed
			if tc.match {
				want = Denied // selected, no rule: implicit deny
			}
			if got := ingressOf(t, idx, web, tc.ep, tcp(80)).Verdict; got != want {
				t.Fatalf("selector %q on %v: %s, want %s", tc.selector, tc.ep.Labels, got, want)
			}
		})
	}
}

func TestCalico_UnsupportedSelectorsAreNotGuessed(t *testing.T) {
	for _, selector := range []string{
		"app == 'web' || app == 'db'",
		"(app == 'web')",
		"!(app == 'web')",
		"app == 'web' &&",
		"app ==",
		"app == 'unterminated",
		"app in 'web'",
		"app in {",
		"app contains 'w'",
		"app starts with 'w'",
		"global()",
		"projectcalico.org/serviceaccount == 'sa'",
		"has(pcns.team)",
		"= 'x'",
		"app = 'web'",
	} {
		t.Run(selector, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, calicoNetPol("prod", "p", m{"selector": selector, "ingress": l{}}))
			wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Unknown, "unsupported policy")
			// An unmodelled policy in another namespace is still ruled out.
			wantDecision(t, ingressOf(t, idx, web, devD, tcp(80)), Allowed, "default allow")
			inRule := buildCalico(t, nil, nil, calicoNetPol("prod", "p", dbIngress(rule("Allow", "source", from(selector)))))
			wantDecision(t, ingressOf(t, inRule, web, db, tcp(80)), Unknown, "unsupported policy")
		})
	}
}

func TestCalico_NamespaceSelectors(t *testing.T) {
	namespaces := []NamespaceInfo{
		{Name: "prod", Labels: map[string]string{"env": "prod"}},
		{Name: "dev", Labels: map[string]string{"env": "dev"}},
	}
	np := func(rules ...m) workloadinterface.IMetadata {
		return calicoNetPol("prod", "p", dbIngress(rules...))
	}
	for _, tc := range []struct {
		name       string
		obj        workloadinterface.IMetadata
		src        Endpoint
		namespaces []NamespaceInfo
		want       Verdict
	}{
		{"NetworkPolicy selector without namespaceSelector stays in its namespace", np(rule("Allow", "source", from("app == 'web'"))), dev, namespaces, Denied},
		{"NetworkPolicy selector in its own namespace", np(rule("Allow", "source", from("app == 'web'"))), web, namespaces, Allowed},
		{"NetworkPolicy all() selector is still its own namespace", np(rule("Allow", "source", from("all()"))), dev, namespaces, Denied},
		{"explicit all() namespaceSelector is every namespace", np(rule("Allow", "source", m{"selector": "app == 'web'", "namespaceSelector": "all()"})), dev, namespaces, Allowed},
		{"namespaceSelector by label", np(rule("Allow", "source", m{"namespaceSelector": "env == 'dev'"})), dev, namespaces, Allowed},
		{"namespaceSelector by label, other namespace", np(rule("Allow", "source", m{"namespaceSelector": "env == 'dev'"})), web, namespaces, Denied},
		{"selector and namespaceSelector are ANDed (both)", np(rule("Allow", "source", m{"selector": "app == 'web'", "namespaceSelector": "env == 'dev'"})), dev, namespaces, Allowed},
		{"selector and namespaceSelector are ANDed (pod fails)", np(rule("Allow", "source", m{"selector": "app == 'db'", "namespaceSelector": "env == 'dev'"})), dev, namespaces, Denied},
		{"selector and namespaceSelector are ANDed (namespace fails)", np(rule("Allow", "source", m{"selector": "app == 'web'", "namespaceSelector": "env == 'dev'"})), web, namespaces, Denied},
		{"namespace name label needs no collected namespace", np(rule("Allow", "source", m{"namespaceSelector": "kubernetes.io/metadata.name == 'dev'"})), dev, nil, Allowed},
		{"custom namespace label without collected namespaces is unknown", np(rule("Allow", "source", m{"namespaceSelector": "env == 'dev'"})), dev, nil, Unknown},
		{"negative namespace selector without collected namespaces is unknown", np(rule("Allow", "source", m{"namespaceSelector": "!has(env)"})), dev, nil, Unknown},
		{"known mismatch beats unknown label", np(rule("Allow", "source", m{"namespaceSelector": "env == 'dev' && kubernetes.io/metadata.name == 'other'"})), dev, nil, Denied},
		{"global policy: selector without namespaceSelector spans namespaces", calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'")))), dev, namespaces, Allowed},
		{"global policy: namespaceSelector narrows", calicoGlobalPol("g", dbIngress(rule("Allow", "source", m{"namespaceSelector": "env == 'prod'"}))), dev, namespaces, Denied},
		{"namespaceSelector for a namespace missing from the collected set", np(rule("Allow", "source", m{"namespaceSelector": "env == 'dev'"})), Endpoint{Namespace: "new", Name: "w", Labels: web.Labels}, namespaces, Unknown},
		{"peer with unknown namespace and a namespaceSelector", np(rule("Allow", "source", m{"namespaceSelector": "env == 'dev'"})), Endpoint{Name: "w"}, namespaces, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, tc.namespaces, tc.obj)
			if got := ingressOf(t, idx, tc.src, db, tcp(80)); got.Verdict != tc.want {
				t.Fatalf("got %+v, want %s", got, tc.want)
			}
		})
	}
}

// ---- ports and protocols ----

func TestCalico_PortsAndProtocols(t *testing.T) {
	allow := func(proto any, ports ...any) workloadinterface.IMetadata {
		r := rule("Allow", "source", from("app == 'web'"))
		if proto != nil {
			r["protocol"] = proto
		}
		if ports != nil {
			r["destination"] = m{"ports": l(ports)}
		}
		return calicoNetPol("prod", "p", dbIngress(r))
	}
	type q struct {
		proto string
		port  int32
		want  Verdict
	}
	for _, tc := range []struct {
		name    string
		obj     workloadinterface.IMetadata
		queries []q
	}{
		{"TCP single port", allow("TCP", 80), []q{{"TCP", 80, Allowed}, {"TCP", 81, Denied}, {"UDP", 80, Denied}, {"SCTP", 80, Denied}}},
		{"UDP", allow("UDP", 53), []q{{"UDP", 53, Allowed}, {"TCP", 53, Denied}}},
		{"SCTP", allow("SCTP", 7000), []q{{"SCTP", 7000, Allowed}, {"TCP", 7000, Denied}}},
		{"range", allow("TCP", "8000:8100"), []q{{"TCP", 7999, Denied}, {"TCP", 8000, Allowed}, {"TCP", 8050, Allowed}, {"TCP", 8100, Allowed}, {"TCP", 8101, Denied}}},
		{"range from 1", allow("TCP", "1:80"), []q{{"TCP", 1, Allowed}, {"TCP", 80, Allowed}, {"TCP", 81, Denied}}},
		{"port 1", allow("TCP", "1"), []q{{"TCP", 1, Allowed}, {"TCP", 2, Denied}}},
		{"port 65535", allow("TCP", "65535"), []q{{"TCP", 65535, Allowed}, {"TCP", 65534, Denied}}},
		{"numeric string", allow("TCP", "80"), []q{{"TCP", 80, Allowed}, {"TCP", 81, Denied}}},
		{"several entries", allow("TCP", 80, "443", "9000:9001"), []q{{"TCP", 80, Allowed}, {"TCP", 443, Allowed}, {"TCP", 9001, Allowed}, {"TCP", 442, Denied}}},
		{"lower case protocol", allow("tcp", 80), []q{{"TCP", 80, Allowed}, {"UDP", 80, Denied}}},
		{"protocol number", allow(6, 80), []q{{"TCP", 80, Allowed}, {"UDP", 80, Denied}}},
		{"protocol without ports", allow("UDP"), []q{{"UDP", 1, Allowed}, {"UDP", 65535, Allowed}, {"TCP", 80, Denied}}},
		{"no protocol, no ports", allow(nil), []q{{"TCP", 80, Allowed}, {"UDP", 1, Allowed}, {"SCTP", 9, Allowed}}},
		{"empty protocol on the query is TCP", allow("TCP", 80), []q{{"", 80, Allowed}}},
		// Not modelled: each leaves the policy Unknown, never a definitive answer.
		{"inverted range", allow("TCP", "90:80"), []q{{"TCP", 85, Unknown}}},
		{"out of range port", allow("TCP", 70000), []q{{"TCP", 80, Unknown}}},
		{"half open range", allow("TCP", "80:"), []q{{"TCP", 80, Unknown}}},
		{"range with a space after the colon", allow("TCP", "80: 90"), []q{{"TCP", 85, Unknown}}},
		{"range with a space before the colon", allow("TCP", "80 :90"), []q{{"TCP", 85, Unknown}}},
		{"range with spaces around the colon", allow("TCP", "80 : 90"), []q{{"TCP", 85, Unknown}}},
		{"leading space", allow("TCP", " 80"), []q{{"TCP", 80, Unknown}}},
		{"trailing space", allow("TCP", "80 "), []q{{"TCP", 80, Unknown}}},
		{"signed port", allow("TCP", "+80"), []q{{"TCP", 80, Unknown}}},
		{"range with a third part", allow("TCP", "80:85:90"), []q{{"TCP", 80, Unknown}}},
		{"range with another separator", allow("TCP", "80-90"), []q{{"TCP", 85, Unknown}}},
		{"range starting at zero", allow("TCP", "0:80"), []q{{"TCP", 80, Unknown}}},
		{"port zero", allow("TCP", 0), []q{{"TCP", 80, Unknown}}},
		{"port zero as a string", allow("TCP", "0"), []q{{"TCP", 80, Unknown}}},
		{"port 65536", allow("TCP", "65536"), []q{{"TCP", 80, Unknown}}},
		{"range ending at 65536", allow("TCP", "80:65536"), []q{{"TCP", 80, Unknown}}},
		{"named port", allow("TCP", "http"), []q{{"TCP", 80, Unknown}}},
		{"ports without a protocol", allow(nil, 80), []q{{"TCP", 80, Unknown}}},
		{"ICMP", allow("ICMP"), []q{{"TCP", 80, Unknown}}},
		{"ICMPv6", allow("ICMPv6"), []q{{"TCP", 80, Unknown}}},
		{"UDPLite", allow("UDPLite", 53), []q{{"TCP", 80, Unknown}}},
		{"other protocol number", allow(50), []q{{"TCP", 80, Unknown}}},
		{"protocol of the wrong type", allow(true), []q{{"TCP", 80, Unknown}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.obj)
			for _, c := range tc.queries {
				d := ingressOf(t, idx, web, db, &PortSpec{Protocol: protocolOf(c.proto), Port: c.port})
				if d.Verdict != c.want {
					t.Errorf("%s/%d: got %+v, want %s", c.proto, c.port, d, c.want)
				}
			}
		})
	}
	t.Run("a port-restricted rule cannot answer a query without a port", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, allow("TCP", 80))
		wantDecision(t, ingressOf(t, idx, web, db, nil), Unknown, "no specific port")
	})
	t.Run("a rule without any restriction answers it", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, allow(nil))
		wantDecision(t, ingressOf(t, idx, web, db, nil), Allowed, "Allow")
	})
	t.Run("a Log rule that cannot be decided does not stop evaluation", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, calicoNetPol("prod", "p", dbIngress(
			rule("Log", "protocol", "TCP", "destination", m{"ports": l{80}}),
			rule("Allow", "source", from("app == 'web'")))))
		wantDecision(t, ingressOf(t, idx, web, db, nil), Allowed, "Allow")
	})
}

func protocolOf(s string) corev1.Protocol { return corev1.Protocol(s) }

// ---- reachability across both directions ----

func TestCalico_ReachesAndAnyPort(t *testing.T) {
	idx := buildCalico(t, nil, nil,
		calicoGlobalPol("web-egress", m{"selector": "app == 'web'", "types": l{"Egress"}, "egress": l{
			rule("Allow", "protocol", "TCP", "destination", m{"selector": "app == 'db'", "ports": l{"5000:5010"}}),
		}}),
		calicoGlobalPol("db-ingress", m{"selector": "app == 'db'", "ingress": l{
			rule("Allow", "protocol", "TCP", "source", from("app == 'web'"), "destination", m{"ports": l{5005, 6000}}),
		}}))
	wantVerdict(t, idx, web, db, tcp(5005), Allowed)
	wantVerdict(t, idx, web, db, tcp(6000), Denied) // egress allows 5000-5010 only
	wantVerdict(t, idx, web, db, tcp(5001), Denied) // ingress allows 5005, 6000 only
	wantVerdict(t, idx, web, db, &PortSpec{Protocol: "UDP", Port: 5005}, Denied)
	wantVerdict(t, idx, mon, db, tcp(5005), Denied)
	// With no port, the rule boundaries are probed: 5005 is the common port.
	wantVerdict(t, idx, web, db, nil, Allowed)
	wantVerdict(t, idx, mon, db, nil, Denied)
	wantVerdict(t, idx, web, mon, nil, Denied)  // web may only reach db
	wantVerdict(t, idx, mon, web, nil, Allowed) // neither mon's egress nor web's ingress is selected
}

func TestCalico_AnyPortWithNoCommonPort(t *testing.T) {
	idx := buildCalico(t, nil, nil,
		calicoGlobalPol("web-egress", m{"selector": "app == 'web'", "types": l{"Egress"}, "egress": l{
			rule("Allow", "protocol", "TCP", "destination", m{"ports": l{80}}),
		}}),
		calicoGlobalPol("db-ingress", m{"selector": "app == 'db'", "ingress": l{
			rule("Allow", "protocol", "TCP", "destination", m{"ports": l{443}}),
		}}))
	wantVerdict(t, idx, web, db, nil, Denied)
}

// ---- unsupported constructs stay Unknown ----

func TestCalico_UnsupportedConstructsNeverGiveADefinitiveAnswer(t *testing.T) {
	allowWeb := func() m { return rule("Allow", "source", from("app == 'web'")) }
	withRule := func(extra ...any) m {
		r := allowWeb()
		for i := 0; i+1 < len(extra); i += 2 {
			r[extra[i].(string)] = extra[i+1]
		}
		return dbIngress(r)
	}
	withSpec := func(k string, v any) m {
		s := dbIngress(allowWeb())
		s[k] = v
		return s
	}
	for _, tc := range []struct {
		name string
		spec m
	}{
		{"L7 http rule", withRule("protocol", "TCP", "http", m{"methods": l{"GET"}})},
		{"icmp fields", withRule("protocol", "ICMP", "icmp", m{"type": 8})},
		{"notICMP", withRule("notICMP", m{"type": 8})},
		{"notProtocol", withRule("notProtocol", "UDP")},
		{"ipVersion", withRule("ipVersion", 4)},
		{"nets", withRule("source", m{"nets": l{"10.0.0.0/8"}})},
		{"notNets", withRule("source", m{"notNets": l{"10.0.0.0/8"}})},
		{"notSelector", withRule("source", m{"selector": "app == 'web'", "notSelector": "app == 'bad'"})},
		{"notPorts", withRule("protocol", "TCP", "destination", m{"notPorts": l{22}})},
		{"source ports", withRule("protocol", "TCP", "source", m{"selector": "app == 'web'", "ports": l{1024}})},
		{"services", withRule("source", m{"services": m{"name": "s"}})},
		{"serviceAccounts", withRule("source", m{"serviceAccounts": m{"names": l{"sa"}}})},
		{"selector on the selected endpoint itself", withRule("destination", m{"selector": "app == 'db'"})},
		{"unknown rule field", withRule("future", true)},
		{"unknown action", dbIngress(rule("Reject"))},
		{"rule without an action", dbIngress(m{"source": from("app == 'web'")})},
		{"empty rule entry", m{"selector": "app == 'db'", "ingress": l{m{}}}},
		{"rule that is not an object", m{"selector": "app == 'db'", "ingress": l{"Allow"}}},
		{"ingress that is not a list", m{"selector": "app == 'db'", "ingress": "Allow"}},
		{"preDNAT", withSpec("preDNAT", true)},
		{"applyOnForward", withSpec("applyOnForward", true)},
		{"doNotTrack", withSpec("doNotTrack", true)},
		{"preDNAT of the wrong type", withSpec("preDNAT", "yes")},
		{"serviceAccountSelector", withSpec("serviceAccountSelector", "projectcalico.org/name == 'sa'")},
		{"policy-level namespaceSelector", withSpec("namespaceSelector", "env == 'prod'")},
		{"unknown spec field", withSpec("futureField", 1)},
		{"order that is not a number", withSpec("order", "first")},
		{"tier that is not a string", withSpec("tier", 3)},
		{"selector that is not a string", withSpec("selector", 3)},
		{"types that is not a list", withSpec("types", "Ingress")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, obj := range map[string]workloadinterface.IMetadata{
				"namespaced": calicoNetPol("prod", "p", tc.spec),
				"global":     calicoGlobalPol("g", tc.spec),
			} {
				idx := buildCalico(t, nil, nil, obj)
				d := ingressOf(t, idx, web, db, tcp(80))
				if d.Verdict != Unknown || d.Uncertainty.Code != UncertaintyUnsupportedPolicy || d.Uncertainty.Providers != "calico" {
					t.Errorf("%s: got %+v, want Unknown with unsupported-policy uncertainty", name, d)
				}
				// The other direction is not spared: the policy is unmodelled.
				if d := idx.AllowsEgress(db, web, tcp(80)); d.Verdict != Unknown {
					t.Errorf("%s egress: got %+v, want Unknown", name, d)
				}
			}
			// A namespaced unmodelled policy does not reach other namespaces.
			idx := buildCalico(t, nil, nil, calicoNetPol("prod", "p", tc.spec))
			if d := ingressOf(t, idx, web, devD, tcp(80)); d.Verdict != Allowed {
				t.Errorf("unmodelled policy in prod affected dev: %+v", d)
			}
		})
	}
}

func TestCalico_MalformedObjects(t *testing.T) {
	for name, obj := range map[string]workloadinterface.IMetadata{
		"no spec":           workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "NetworkPolicy", "metadata": m{"name": "p", "namespace": "prod"}}),
		"spec is a list":    workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "NetworkPolicy", "metadata": m{"name": "p", "namespace": "prod"}, "spec": l{}}),
		"unknown top level": workloadinterface.NewWorkloadObj(m{"apiVersion": "projectcalico.org/v3", "kind": "NetworkPolicy", "metadata": m{"name": "p", "namespace": "prod"}, "spec": m{"selector": "app == 'db'"}, "extra": 1}),
		"namespace missing": calicoNetPol("", "p", dbIngress(rule("Allow"))),
	} {
		t.Run(name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, obj)
			if d := ingressOf(t, idx, web, db, tcp(80)); d.Verdict != Unknown {
				t.Fatalf("got %+v, want Unknown", d)
			}
		})
	}
	t.Run("two objects with one identity", func(t *testing.T) {
		a := calicoNetPol("prod", "p", dbIngress(rule("Allow")))
		b := calicoNetPol("prod", "p", dbIngress(rule("Deny")))
		c := CalicoPoliciesFromResources(map[string]workloadinterface.IMetadata{"a": a, "b": b})
		idx, _ := NewIndex(nil, nil)
		wantDecision(t, ingressOf(t, idx.WithCalicoPolicies(c), web, db, tcp(80)), Unknown, "unsupported policy")
	})
}

// ---- source status and the unsupported-policy contract ----

func TestCalico_SourceStatusStaysSeparateFromEvaluation(t *testing.T) {
	obj := calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'"))))
	gnp := PolicySource{Provider: ProviderCalico, Group: "projectcalico.org", Kind: "GlobalNetworkPolicy", ClusterScoped: true}
	np := PolicySource{Provider: ProviderCalico, Group: "projectcalico.org", Kind: "NetworkPolicy"}
	for _, tc := range []struct {
		name       string
		state      SourceState
		want       Verdict
		code       UncertaintyCode
		deniedWant Verdict
	}{
		{"checked", SourceChecked, Allowed, "", Denied},
		{"absent", SourceAbsent, Allowed, "", Denied},
		{"forbidden", SourceForbidden, Unknown, UncertaintySourceNotVerified, Unknown},
		{"failed", SourceFailed, Unknown, UncertaintySourceNotVerified, Unknown},
		{"incomplete", SourceIncomplete, Unknown, UncertaintySourceNotVerified, Unknown},
		{"not verified", SourceNotVerified, Unknown, UncertaintySourceNotVerified, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := buildCalico(t, nil, nil, obj)
			idx := base.WithUnsupportedPolicies(UnsupportedPolicies{Sources: []SourceStatus{{Source: np, State: tc.state}, {Source: gnp, State: tc.state}}})
			d := ingressOf(t, idx, web, db, tcp(80))
			if d.Verdict != tc.want || d.Uncertainty.Code != tc.code {
				t.Fatalf("got %+v", d)
			}
			// Even a Denied evaluation is not kept when the source is unverified.
			deniedBase := buildCalico(t, nil, nil, calicoGlobalPol("g", dbIngress()))
			dIdx := deniedBase.WithUnsupportedPolicies(UnsupportedPolicies{Sources: []SourceStatus{{Source: gnp, State: tc.state}}})
			dd := ingressOf(t, dIdx, web, db, tcp(80))
			if dd.Verdict != tc.deniedWant || dd.Uncertainty.Code != tc.code {
				t.Fatalf("denied evaluation: got %+v, want %s with code %q", dd, tc.deniedWant, tc.code)
			}
		})
	}
	t.Run("an unverified source widens the reason without hiding the evaluation", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, obj).WithUnsupportedPolicies(UnsupportedPolicies{Sources: []SourceStatus{{Source: gnp, State: SourceForbidden}}})
		d := ingressOf(t, idx, web, db, tcp(80))
		if !strings.Contains(d.Reason, "evaluation alone gave allowed") || !strings.Contains(d.Reason, "NetworkPolicy and Calico policy") {
			t.Fatalf("reason does not name what was evaluated: %q", d.Reason)
		}
	})
}

func TestCalico_WithUnsupportedPoliciesTakesOverModelledPolicies(t *testing.T) {
	objs := []workloadinterface.IMetadata{
		calicoGlobalPol("modelled", dbIngress(rule("Allow", "source", from("app == 'web'")))),
		calicoNetPol("prod", "pass", m{"selector": "app == 'other'", "ingress": l{rule("Pass")}}),
	}
	u, errs := UnsupportedPoliciesFromResources(resourceMap(objs...))
	if len(errs) != 0 || len(u.Policies) != 2 {
		t.Fatalf("detection: %v %+v", errs, u)
	}
	c := CalicoPoliciesFromResources(resourceMap(objs...))
	idx, _ := NewIndex(nil, nil)
	for name, build := range map[string]func() *Index{
		"unsupported first": func() *Index { return idx.WithUnsupportedPolicies(u).WithCalicoPolicies(c) },
		"calico first":      func() *Index { return idx.WithCalicoPolicies(c).WithUnsupportedPolicies(u) },
	} {
		t.Run(name, func(t *testing.T) {
			got := build()
			// The unmodelled Pass policy is in prod, so prod stays Unknown...
			wantDecision(t, ingressOf(t, got, web, db, tcp(80)), Unknown, "prod/pass")
			// ...while the modelled global policy alone, in dev, is evaluated.
			wantDecision(t, ingressOf(t, got, web, devD, tcp(80)), Allowed, "Allow")
		})
	}
}

func TestCalico_PassPolicyIsNamedInTheUncertainty(t *testing.T) {
	idx := buildCalico(t, nil, nil, calicoNetPol("prod", "pass", m{"selector": "app == 'x'", "ingress": l{rule("Pass")}}))
	d := ingressOf(t, idx, web, db, tcp(80))
	wantDecision(t, d, Unknown, "projectcalico.org/NetworkPolicy prod/pass")
}

func TestCalico_NoCalicoPoliciesLeavesBehaviourUnchanged(t *testing.T) {
	k8s := []*networkingv1.NetworkPolicy{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "k"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}}},
		},
	}}
	plain, _ := NewIndex(k8s, nil)
	with := plain.WithCalicoPolicies(CalicoPolicies{})
	for _, src := range []Endpoint{web, bad, mon} {
		a, b := plain.AllowsIngress(src, db, tcp(80)), with.AllowsIngress(src, db, tcp(80))
		if a != b {
			t.Fatalf("%s: %+v != %+v", src.Name, a, b)
		}
	}
	var nilIdx *Index
	if d := nilIdx.WithCalicoPolicies(CalicoPolicies{}).AllowsIngress(web, db, tcp(80)); d.Verdict != Allowed {
		t.Fatalf("nil receiver: %+v", d)
	}
}

func TestCalico_MixedWithKubernetesNetworkPolicy(t *testing.T) {
	k8s := []*networkingv1.NetworkPolicy{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "k"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
		},
	}}
	t.Run("both select the endpoint: ordering is not modelled", func(t *testing.T) {
		idx := buildCalico(t, k8s, nil, calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'")))))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Unknown, "share the default tier")
	})
	t.Run("they select different endpoints: each applies alone", func(t *testing.T) {
		idx := buildCalico(t, k8s, nil, calicoGlobalPol("g", m{"selector": "app == 'mon'", "ingress": l{rule("Allow", "source", from("app == 'web'"))}}))
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Denied, "no matching policy rule")
		wantDecision(t, ingressOf(t, idx, web, mon, tcp(80)), Allowed, "Allow")
	})
	t.Run("the other direction is not mixed", func(t *testing.T) {
		idx := buildCalico(t, k8s, nil, calicoGlobalPol("g", m{"selector": "app == 'db'", "egress": l{rule("Allow")}}))
		wantDecision(t, idx.AllowsEgress(db, web, tcp(80)), Allowed, "Allow")
		wantDecision(t, ingressOf(t, idx, web, db, tcp(80)), Denied, "no matching policy rule")
	})
}

func TestCalico_MixedWithCilium(t *testing.T) {
	idx, _ := NewIndex(nil, nil)
	cil, errs := CiliumPoliciesFromResources(resourceMap(cnp("prod", "c", ingressFromWeb80)))
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	cal := CalicoPoliciesFromResources(resourceMap(calicoGlobalPol("g", dbIngress(rule("Allow")))))
	got := idx.WithCiliumPolicies(cil).WithCalicoPolicies(cal)
	wantDecision(t, ingressOf(t, got, web, db, tcp(80)), Unknown, "Cilium policy and a Calico policy")
	// Each alone is still evaluated.
	wantDecision(t, ingressOf(t, idx.WithCiliumPolicies(cil), web, db, tcp(80)), Allowed, "")
	wantDecision(t, ingressOf(t, idx.WithCalicoPolicies(cal), web, db, tcp(80)), Allowed, "Allow")
}

func TestCalico_HostNetworkIsNotDecided(t *testing.T) {
	idx := buildCalico(t, nil, nil, calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'")))))
	host := web
	host.HostNetwork = true
	wantDecision(t, ingressOf(t, idx, host, db, tcp(80)), Unknown, "host network")
	hostDB := db
	hostDB.HostNetwork = true
	wantDecision(t, ingressOf(t, idx, web, hostDB, tcp(80)), Unknown, "unsupported policy")
}

func TestCalico_ExposureReportsUncertainty(t *testing.T) {
	idx := buildCalico(t, nil, nil, calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app == 'web'")))))
	x := idx.IngressExposure(db)
	if x.Uncertainty.Code != UncertaintyUnsupportedPolicy || x.Uncertainty.Providers != "calico" {
		t.Fatalf("selected endpoint: %+v", x)
	}
	if x := idx.IngressExposure(mon); x.Uncertainty.Code != "" {
		t.Fatalf("a Calico policy that does not select the endpoint added uncertainty: %+v", x)
	}
	if x := idx.EgressExposure(db); x.Uncertainty.Code != "" {
		t.Fatalf("an ingress-only policy added egress uncertainty: %+v", x)
	}
}

// ---- hygiene ----

func TestCalico_DoesNotMutateInputs(t *testing.T) {
	obj := calicoGlobalPol("g", m{"selector": "app == 'db'", "order": 3, "ingress": l{
		rule("Log"), rule("Allow", "protocol", "TCP", "source", from("app == 'web'"), "destination", m{"ports": l{80, "100:200"}}),
	}})
	before := workloadinterface.NewWorkloadObj(deepCopy(obj.GetObject()))
	idx := buildCalico(t, nil, nil, obj, calicoGlobalPol("h", dbIngress(rule("Deny"))))
	for range 3 {
		ingressOf(t, idx, web, db, tcp(80))
		idx.Reaches(web, db, nil)
	}
	if !reflect.DeepEqual(before.GetObject(), obj.GetObject()) {
		t.Fatal("the source object was modified")
	}
}

func TestCalico_ResultsAreDeterministicAndIndexIsImmutable(t *testing.T) {
	objs := []workloadinterface.IMetadata{
		calicoGlobalPol("c", m{"selector": "app == 'db'", "order": 2, "ingress": l{rule("Allow")}}),
		calicoGlobalPol("a", m{"selector": "app == 'db'", "order": 2, "ingress": l{rule("Deny")}}),
		calicoGlobalPol("b", m{"selector": "app == 'db'", "order": 1, "ingress": l{rule("Log")}}),
	}
	idx := buildCalico(t, nil, nil, objs...)
	first := ingressOf(t, idx, web, db, tcp(80))
	for range 20 {
		if got := ingressOf(t, idx, web, db, tcp(80)); got != first {
			t.Fatalf("%+v != %+v", got, first)
		}
	}
	if first.Verdict != Denied || !strings.Contains(first.Reason, "GlobalNetworkPolicy a ") {
		t.Fatalf("got %+v", first)
	}
	// Building twice from the same compiled set shares nothing mutable.
	c := CalicoPoliciesFromResources(resourceMap(objs...))
	i1, _ := NewIndex(nil, nil)
	a, b := i1.WithCalicoPolicies(c), i1.WithCalicoPolicies(c)
	_ = ingressOf(t, a, web, db, tcp(80))
	if got := ingressOf(t, b, web, db, tcp(80)); got != first {
		t.Fatalf("%+v != %+v", got, first)
	}
}

func TestCalico_IsSafeForConcurrentUse(t *testing.T) {
	idx := buildCalico(t, nil, nil,
		calicoGlobalPol("a", dbIngress(rule("Allow", "protocol", "TCP", "source", from("app == 'web'"), "destination", m{"ports": l{80}}))),
		calicoNetPol("prod", "b", m{"selector": "app == 'web'", "types": l{"Egress"}, "egress": l{rule("Allow")}}))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if v, _, _ := idx.Reaches(web, db, nil); v != Allowed {
					t.Errorf("got %s", v)
				}
				idx.IngressExposure(db)
			}
		}()
	}
	wg.Wait()
}

// ---- selector parser ----

func TestCalicoSelectorParser(t *testing.T) {
	for _, tc := range []struct {
		in    string
		terms int
		ok    bool
	}{
		{"", 0, true},
		{"  ", 0, true},
		{"all()", 0, true},
		{"has(a)", 1, true},
		{"a == 'b' && has(c) && d not in {'e','f'}", 3, true},
		{"a=='b'", 1, true},
		{"a in {'b'}", 1, true},
		{"a not  in {'b'}", 1, true},
		{"a == 'b' || c == 'd'", 0, false},
		{"all() && a == 'b'", 0, false},
		{"!all()", 0, false},
		{"has()", 0, false},
		{"has(a", 0, false},
		{"a == b", 0, false},
	} {
		sel, err := parseCalicoSelector(tc.in, true)
		if (err == nil) != tc.ok {
			t.Errorf("%q: err = %v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && len(sel.terms) != tc.terms {
			t.Errorf("%q: %d terms, want %d", tc.in, len(sel.terms), tc.terms)
		}
	}
}

func deepCopy(v map[string]any) map[string]any {
	out := make(map[string]any, len(v))
	for k, x := range v {
		out[k] = deepCopyValue(x)
	}
	return out
}

func deepCopyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCopy(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = deepCopyValue(e)
		}
		return out
	}
	return v
}

// ---- spec.types by API group ----

func TestCalico_EmptyTypesFollowTheAPIGroup(t *testing.T) {
	rules := func(ingress, egress bool) m {
		s := m{"selector": "app == 'db'"}
		if ingress {
			s["ingress"] = l{rule("Allow", "source", from("app == 'web'"))}
		}
		if egress {
			s["egress"] = l{rule("Allow", "destination", from("app == 'web'"))}
		}
		return s
	}
	with := func(s m, k string, v any) m {
		c := m{}
		for a, b := range s {
			c[a] = b
		}
		c[k] = v
		return c
	}
	// Objects are built directly: calicoObjVersion names Ingress for a backing CRD.
	crd := func(kind, ns, name string, spec m) workloadinterface.IMetadata {
		meta := m{"name": name}
		if ns != "" {
			meta["namespace"] = ns
		}
		return workloadinterface.NewWorkloadObj(m{"apiVersion": "crd.projectcalico.org/v1", "kind": kind, "metadata": meta, "spec": spec})
	}
	for _, tc := range []struct {
		name        string
		obj         workloadinterface.IMetadata
		ingress, eg Verdict
	}{
		// The v3 API fills spec.types in from the rules before writing.
		{"v3 NetworkPolicy, types omitted, ingress rules", calicoNetPol("prod", "p", rules(true, false)), Allowed, Allowed},
		{"v3 NetworkPolicy, types empty, ingress rules", calicoNetPol("prod", "p", with(rules(true, false), "types", l{})), Allowed, Allowed},
		{"v3 NetworkPolicy, types omitted, egress rules", calicoNetPol("prod", "p", rules(false, true)), Allowed, Denied},
		{"v3 NetworkPolicy, types empty, no rules", calicoNetPol("prod", "p", rules(false, false)), Denied, Allowed},
		// The backing CRD has no default: nothing is concluded for either direction.
		{"CRD NetworkPolicy, types omitted", crd("NetworkPolicy", "prod", "default.p", rules(true, true)), Unknown, Unknown},
		{"CRD NetworkPolicy, types empty", crd("NetworkPolicy", "prod", "default.p", with(rules(true, true), "types", l{})), Unknown, Unknown},
		{"CRD NetworkPolicy, types empty, ingress rules only", crd("NetworkPolicy", "prod", "default.p", with(rules(true, false), "types", l{})), Unknown, Unknown},
		{"CRD GlobalNetworkPolicy, types omitted", crd("GlobalNetworkPolicy", "", "default.g", rules(true, false)), Unknown, Unknown},
		{"CRD GlobalNetworkPolicy, types empty", crd("GlobalNetworkPolicy", "", "default.g", with(rules(true, false), "types", l{})), Unknown, Unknown},
		// Explicit types mean the same in both groups.
		{"v3 explicit Ingress", calicoNetPol("prod", "p", with(rules(true, false), "types", l{"Ingress"})), Allowed, Allowed},
		{"CRD explicit Ingress", crd("NetworkPolicy", "prod", "default.p", with(rules(true, false), "types", l{"Ingress"})), Allowed, Allowed},
		{"v3 explicit Egress", calicoNetPol("prod", "p", with(rules(false, true), "types", l{"Egress"})), Allowed, Denied},
		{"CRD explicit Egress", crd("NetworkPolicy", "prod", "default.p", with(rules(false, true), "types", l{"Egress"})), Allowed, Denied},
		{"v3 explicit Ingress and Egress", calicoNetPol("prod", "p", with(rules(true, true), "types", l{"Ingress", "Egress"})), Allowed, Denied},
		{"CRD explicit Ingress and Egress", crd("NetworkPolicy", "prod", "default.p", with(rules(true, true), "types", l{"Ingress", "Egress"})), Allowed, Denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.obj)
			if got := ingressOf(t, idx, web, db, tcp(80)); got.Verdict != tc.ingress {
				t.Fatalf("ingress web->db: got %+v, want %s", got, tc.ingress)
			}
			// Egress from db to bad, which no rule above allows: Denied only when
			// the policy applies to egress.
			if got := idx.AllowsEgress(db, bad, tcp(80)); got.Verdict != tc.eg {
				t.Fatalf("egress db->bad: got %+v, want %s", got, tc.eg)
			}
		})
	}
}
