package networkpolicy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

// Regression tests for the review of the Calico evaluator. The expected values
// follow Project Calico v3.30.0 (felix/calc/policy_sorter.go, libcalico-go
// lib/names, lib/backend/k8s/conversion, lib/selector/tokenizer, lib/clientv3).

type objs = []workloadinterface.IMetadata

func calicoCRD(kind, ns, name string, spec m) workloadinterface.IMetadata {
	return calicoObjVersion("crd.projectcalico.org/v1", kind, ns, name, spec)
}

// ---- direction is checked before uncertainty is added ----

func TestCalico_APolicyWithoutTheDirectionAddsNoUncertainty(t *testing.T) {
	hostDB := Endpoint{Namespace: "prod", Name: "db", Labels: db.Labels, HostNetwork: true}
	noNS := Endpoint{Name: "db", Labels: db.Labels}
	ingressOnly := calicoNetPol("prod", "in", m{"selector": "app == 'db'", "types": l{"Ingress"}, "ingress": l{rule("Allow")}})
	egressOnly := calicoNetPol("prod", "out", m{"selector": "app == 'db'", "types": l{"Egress"}, "egress": l{rule("Allow")}})
	// Not modelled (Pass): its compiled directions may be incomplete, so it
	// stays possibly applicable to both.
	unmodelledIngress := calicoNetPol("prod", "pass", m{"selector": "app == 'db'", "types": l{"Ingress"}, "ingress": l{rule("Pass")}})

	for _, tc := range []struct {
		name            string
		obj             workloadinterface.IMetadata
		ep              Endpoint
		ingress, egress Verdict
	}{
		{"ingress-only policy, unknown namespace", ingressOnly, noNS, Unknown, Allowed},
		{"ingress-only policy, hostNetwork endpoint", ingressOnly, hostDB, Unknown, Allowed},
		{"egress-only policy, unknown namespace", egressOnly, noNS, Allowed, Unknown},
		{"egress-only policy, hostNetwork endpoint", egressOnly, hostDB, Allowed, Unknown},
		{"unmodelled ingress policy, unknown namespace", unmodelledIngress, noNS, Unknown, Unknown},
		{"unmodelled ingress policy, hostNetwork endpoint", unmodelledIngress, hostDB, Unknown, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.obj)
			in := idx.AllowsIngress(web, tc.ep, tcp(80))
			eg := idx.AllowsEgress(tc.ep, web, tcp(80))
			if in.Verdict != tc.ingress {
				t.Errorf("ingress = %s, want %s: %+v", in.Verdict, tc.ingress, in)
			}
			if eg.Verdict != tc.egress {
				t.Errorf("egress = %s, want %s: %+v", eg.Verdict, tc.egress, eg)
			}
			for dir, d := range map[string]Decision{"ingress": in, "egress": eg} {
				if d.Verdict != Unknown && d.Uncertainty != (Uncertainty{}) {
					t.Errorf("%s: a definitive verdict carries uncertainty %+v", dir, d.Uncertainty)
				}
			}
		})
	}
}

// ---- equal orders are broken by the backend policy name ----

func TestCalico_EqualOrderUsesBackendPolicyNames(t *testing.T) {
	dst := func(ns string) Endpoint { return Endpoint{Namespace: ns, Name: "db", Labels: db.Labels} }
	pol := func(order any, action string) m {
		s := m{"selector": "app == 'db'", "ingress": l{rule(action)}}
		if order != nil {
			s["order"] = order
		}
		return s
	}
	for _, tc := range []struct {
		name  string
		dst   Endpoint
		objs  objs
		want  Verdict
		match string // MatchedPolicy for an allow, or text of the denying policy
	}{
		// "default.a" < "prod/default.b".
		{"global first, deny first", dst("prod"), objs{calicoGlobalPol("a", pol(5, "Deny")), calicoNetPol("prod", "b", pol(5, "Allow"))}, Denied, "GlobalNetworkPolicy a"},
		{"global first, allow first", dst("prod"), objs{calicoGlobalPol("a", pol(5, "Allow")), calicoNetPol("prod", "b", pol(5, "Deny"))}, Allowed, "projectcalico.org/GlobalNetworkPolicy a"},
		// The namespace is part of the key, so the global name does not matter:
		// "default.z" < "prod/default.a".
		{"global first although its name sorts last", dst("prod"), objs{calicoGlobalPol("z", pol(5, "Allow")), calicoNetPol("prod", "a", pol(5, "Deny"))}, Allowed, "projectcalico.org/GlobalNetworkPolicy z"},
		// "alpha/default.p" < "default.a".
		{"namespaced first, deny first", dst("alpha"), objs{calicoGlobalPol("a", pol(5, "Allow")), calicoNetPol("alpha", "p", pol(5, "Deny"))}, Denied, "NetworkPolicy alpha/p"},
		{"namespaced first, allow first", dst("alpha"), objs{calicoGlobalPol("a", pol(5, "Deny")), calicoNetPol("alpha", "p", pol(5, "Allow"))}, Allowed, "projectcalico.org/NetworkPolicy alpha/p"},
		{"both without an order", dst("prod"), objs{calicoGlobalPol("a", pol(nil, "Deny")), calicoNetPol("prod", "b", pol(nil, "Allow"))}, Denied, "GlobalNetworkPolicy a"},
		{"a different order wins over the key (namespaced lower)", dst("prod"), objs{calicoGlobalPol("a", pol(6, "Deny")), calicoNetPol("prod", "b", pol(5, "Allow"))}, Allowed, "projectcalico.org/NetworkPolicy prod/b"},
		{"a different order wins over the key (global lower)", dst("prod"), objs{calicoGlobalPol("z", pol(4, "Deny")), calicoNetPol("prod", "a", pol(5, "Allow"))}, Denied, "GlobalNetworkPolicy z"},
		// Backend names carry the tier prefix: v3 "b" is "default.b", so the CRD
		// object "default.a" sorts before it.
		{"v3 and CRD policies are ordered by backend name", dst("prod"), objs{calicoGlobalPol("b", pol(5, "Allow")), calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "default.a", pol(5, "Deny"))}, Denied, "GlobalNetworkPolicy default.a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, in := range []objs{tc.objs, {tc.objs[1], tc.objs[0]}} {
				idx := buildCalico(t, nil, nil, in...)
				got := idx.AllowsIngress(web, tc.dst, tcp(80))
				if got.Verdict != tc.want {
					t.Fatalf("input order %d: verdict = %s, want %s: %+v", i, got.Verdict, tc.want, got)
				}
				if tc.want == Allowed && got.MatchedPolicy != tc.match {
					t.Fatalf("input order %d: MatchedPolicy = %q, want %q", i, got.MatchedPolicy, tc.match)
				}
				if tc.want == Denied && !strings.Contains(got.Reason, tc.match) {
					t.Fatalf("input order %d: reason %q does not name %q", i, got.Reason, tc.match)
				}
			}
		})
	}
}

// The order is the same however the policies arrive, for every permutation.
func TestCalico_OrderingIsIndependentOfInputOrder(t *testing.T) {
	pol := func(order any, action string) m {
		s := m{"selector": "app == 'db'", "ingress": l{rule(action)}}
		if order != nil {
			s["order"] = order
		}
		return s
	}
	all := objs{
		calicoGlobalPol("c", pol(nil, "Allow")),
		calicoGlobalPol("b", pol(7, "Deny")),
		calicoNetPol("prod", "a", pol(7, "Allow")),
	}
	var perms func(objs) []objs
	perms = func(in objs) []objs {
		if len(in) <= 1 {
			return []objs{in}
		}
		var out []objs
		for i := range in {
			rest := append(append(objs{}, in[:i]...), in[i+1:]...)
			for _, p := range perms(rest) {
				out = append(out, append(objs{in[i]}, p...))
			}
		}
		return out
	}
	for i, p := range perms(all) {
		got := buildCalico(t, nil, nil, p...).AllowsIngress(web, db, tcp(80))
		// default.b < prod/default.a at order 7, and both before the policy with no order.
		if got.Verdict != Denied || !strings.Contains(got.Reason, "GlobalNetworkPolicy b") {
			t.Fatalf("permutation %d: %+v", i, got)
		}
	}
}

// ---- the namespace name label Calico adds ----

func TestCalico_SyntheticNamespaceNameLabel(t *testing.T) {
	qaWeb := Endpoint{Namespace: "qa", Name: "web", Labels: web.Labels}
	src := func(sel string) m { return m{"namespaceSelector": sel} }
	allowDev := calicoGlobalPol("g", dbIngress(rule("Allow", "source", src("projectcalico.org/name == 'dev'"))))
	for _, tc := range []struct {
		name       string
		obj        workloadinterface.IMetadata
		src        Endpoint
		namespaces []NamespaceInfo
		want       Verdict
	}{
		{"matching namespace, no collected labels", allowDev, dev, []NamespaceInfo{{Name: "dev"}}, Allowed},
		{"matching namespace, namespace not collected at all", allowDev, dev, nil, Allowed},
		{"non-matching namespace", allowDev, qaWeb, []NamespaceInfo{{Name: "dev"}, {Name: "qa"}}, Denied},
		{"non-matching namespace, none collected", allowDev, qaWeb, nil, Denied},
		{"the synthetic value replaces a collected label", allowDev, dev, []NamespaceInfo{{Name: "dev", Labels: map[string]string{"projectcalico.org/name": "qa"}}}, Allowed},
		{"the synthetic value replaces a collected label (other way)", allowDev, qaWeb, []NamespaceInfo{{Name: "qa", Labels: map[string]string{"projectcalico.org/name": "dev"}}}, Denied},
		{"unknown namespace stays unknown", allowDev, Endpoint{Name: "web", Labels: web.Labels}, []NamespaceInfo{{Name: "dev"}}, Unknown},
		{"set membership", calicoGlobalPol("g", dbIngress(rule("Allow", "source", src("projectcalico.org/name in {'dev', 'ops'}")))), dev, nil, Allowed},
		{"has()", calicoGlobalPol("g", dbIngress(rule("Allow", "source", src("has(projectcalico.org/name)")))), dev, nil, Allowed},
		{"ordinary labels are unchanged", calicoGlobalPol("g", dbIngress(rule("Allow", "source", src("env == 'dev'")))), dev, []NamespaceInfo{{Name: "dev", Labels: map[string]string{"env": "dev"}}}, Allowed},
		{"ordinary labels are still unknown when not collected", calicoGlobalPol("g", dbIngress(rule("Allow", "source", src("env == 'dev'")))), dev, nil, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, tc.namespaces, tc.obj)
			if got := ingressOf(t, idx, tc.src, db, tcp(80)); got.Verdict != tc.want {
				t.Fatalf("got %+v, want %s", got, tc.want)
			}
		})
	}
}

// ---- service account labels ----

func TestCalico_ServiceAccountLabelsAreNotPodLabels(t *testing.T) {
	// The pods below do not carry team as a pod label; Calico would take it from
	// the service account, which a scan of the pod cannot show.
	withTeam := Endpoint{Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web", "pcsa.team": "x"}}
	for _, sel := range []string{
		"has(pcsa.team)", "!has(pcsa.team)", "pcsa.team == 'x'", "pcsa.team != 'x'",
		"pcsa.team in {'x'}", "pcsa.team not in {'x'}", "app == 'web' && pcsa.team == 'x'",
		"pcsa.projectcalico.org/name == 'default'",
	} {
		for _, tc := range []struct {
			name string
			obj  workloadinterface.IMetadata
		}{
			{"policy selector", calicoGlobalPol("g", m{"selector": "app == 'db' && " + sel, "ingress": l{rule("Allow")}})},
			{"rule selector", calicoGlobalPol("g", dbIngress(rule("Allow", "source", from(sel))))},
		} {
			t.Run(tc.name+" "+sel, func(t *testing.T) {
				idx := buildCalico(t, nil, nil, tc.obj)
				for _, ep := range []Endpoint{web, withTeam} {
					d := ingressOf(t, idx, ep, db, tcp(80))
					if d.Verdict != Unknown {
						t.Fatalf("%v: got %s, want Unknown: %+v", ep.Labels, d.Verdict, d)
					}
					if d.Uncertainty.Code == "" {
						t.Fatalf("no uncertainty on %+v", d)
					}
				}
			})
		}
	}
	t.Run("neighbouring keys are still modelled", func(t *testing.T) {
		for _, sel := range []string{"pcsa == 'x'", "mypcsa.team == 'x'", "team == 'x'", "projectcalico.org/namespace == 'prod'"} {
			if _, err := parseCalicoSelector(sel, true); err != nil {
				t.Errorf("%q: %v", sel, err)
			}
		}
	})
	t.Run("an unrelated policy keeps its verdict", func(t *testing.T) {
		unsup := calicoGlobalPol("sa", m{"selector": "app == 'other' && has(pcsa.team)", "ingress": l{rule("Allow")}})
		idx := buildCalico(t, nil, nil, unsup)
		// app != other, but the selector is not evaluated, so db may be selected.
		if d := ingressOf(t, idx, web, db, tcp(80)); d.Verdict != Unknown {
			t.Fatalf("got %+v", d)
		}
	})
}

// ---- "not in" whitespace ----

func TestCalicoSelectorParser_NotInWhitespace(t *testing.T) {
	for _, tc := range []struct {
		in     string
		ok     bool
		values []string
	}{
		{"app not in {'web'}", true, []string{"web"}},
		{"app not  in {'web'}", true, []string{"web"}},
		{"app not     in {'web'}", true, []string{"web"}},
		{"app not\tin {'web'}", true, []string{"web"}},
		{"app not \t in\t{'web'}", true, []string{"web"}},
		{"  app not  in {'web'}  ", true, []string{"web"}},
		{"app not in{'web'}", true, []string{"web"}},
		{"app in{'web'}", true, []string{"web"}},
		{"app  in  {'web'}", true, []string{"web"}},
		{"app not in {'a  b', 'c\td'}", true, []string{"a  b", "c\td"}},
		{"app not  in {'web'} && tier == 'x'", true, []string{"web"}},
		// Not valid token sequences.
		{"app notin {'web'}", false, nil}, // Calico takes it; not modelled here
		{"app not inx {'web'}", false, nil},
		{"app not{'web'}", false, nil},
		{"app not {'web'}", false, nil},
		{"app nott in {'web'}", false, nil},
		{"app not in", false, nil},
		{"app not in 'web'", false, nil},
		{"app inx {'web'}", false, nil},
		{"app not\nin {'web'}", false, nil},
	} {
		sel, err := parseCalicoSelector(tc.in, true)
		if (err == nil) != tc.ok {
			t.Errorf("%q: err = %v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if !tc.ok {
			continue
		}
		term := sel.terms[0]
		if term.key != "app" || fmt.Sprint(term.values) != fmt.Sprint(tc.values) {
			t.Errorf("%q: parsed %+v", tc.in, term)
		}
		if tc.in != "app in{'web'}" && tc.in != "app  in  {'web'}" && term.op != opNotIn {
			t.Errorf("%q: op = %v, want not in", tc.in, term.op)
		}
	}
	t.Run("a policy using the wide form is decided, not Unknown", func(t *testing.T) {
		idx := buildCalico(t, nil, nil, calicoGlobalPol("g", dbIngress(rule("Allow", "source", from("app not  in {'web'}")))))
		// web is in the excluded set, so no rule matches and the tier denies.
		if d := ingressOf(t, idx, web, db, tcp(80)); d.Verdict != Denied {
			t.Fatalf("web: %+v", d)
		}
		if d := ingressOf(t, idx, bad, db, tcp(80)); d.Verdict != Allowed {
			t.Fatalf("bad: %+v", d)
		}
	})
}

// ---- backing CRD identity, conflicts and tiers ----

func TestCalico_TheSamePolicyInBothAPIGroups(t *testing.T) {
	deny := dbIngress(rule("Deny"))
	allow := dbIngress(rule("Allow"))
	ordered := func(o int, s m) m {
		s = deepCopy(s)
		s["order"] = o
		return s
	}
	sec := func(s m) m { s = deepCopy(s); s["tier"] = "security"; return s }
	for _, tc := range []struct {
		name string
		objs objs
		want Verdict
	}{
		{"only the v3 copy", objs{calicoNetPol("prod", "p", deny)}, Denied},
		{"only the CRD copy", objs{calicoCRD("NetworkPolicy", "prod", "default.p", deny)}, Denied},
		{"identical copies are one policy", objs{calicoNetPol("prod", "p", deny), calicoCRD("NetworkPolicy", "prod", "default.p", deny)}, Denied},
		{"identical allow copies", objs{calicoNetPol("prod", "p", allow), calicoCRD("NetworkPolicy", "prod", "default.p", allow)}, Allowed},
		{"identical copies, v3 name already tier-prefixed", objs{calicoNetPol("prod", "default.p", allow), calicoCRD("NetworkPolicy", "prod", "default.p", allow)}, Allowed},
		{"Allow against Deny", objs{calicoNetPol("prod", "p", deny), calicoCRD("NetworkPolicy", "prod", "default.p", allow)}, Unknown},
		{"Deny against Allow", objs{calicoNetPol("prod", "p", allow), calicoCRD("NetworkPolicy", "prod", "default.p", deny)}, Unknown},
		{"different rules", objs{calicoNetPol("prod", "p", dbIngress(rule("Allow", "source", from("app == 'web'")))), calicoCRD("NetworkPolicy", "prod", "default.p", dbIngress(rule("Allow", "source", from("app == 'bad'"))))}, Unknown},
		{"different order", objs{calicoNetPol("prod", "p", ordered(1, deny)), calicoCRD("NetworkPolicy", "prod", "default.p", ordered(2, deny))}, Unknown},
		{"order only on one copy", objs{calicoNetPol("prod", "p", ordered(1, deny)), calicoCRD("NetworkPolicy", "prod", "default.p", deny)}, Unknown},
		{"different effective tier", objs{calicoNetPol("prod", "p", deny), calicoCRD("NetworkPolicy", "prod", "default.p", sec(deny))}, Unknown},
		{"one copy not modelled", objs{calicoNetPol("prod", "p", deny), calicoCRD("NetworkPolicy", "prod", "default.p", dbIngress(rule("Pass")))}, Unknown},
		{"global copies", objs{calicoGlobalPol("g", deny), calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "default.g", allow)}, Unknown},
		{"identical global copies", objs{calicoGlobalPol("g", deny), calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "default.g", deny)}, Denied},
		// A different namespace is a different policy, not a copy.
		{"same name in another namespace is another policy", objs{calicoNetPol("prod", "p", deny), calicoCRD("NetworkPolicy", "dev", "default.p", allow)}, Denied},
		// A namespaced and a global policy never share a key, so these are two
		// policies and not conflicting copies: "default.p" sorts before "prod/default.p".
		{"a namespaced and a global policy are different policies", objs{calicoNetPol("prod", "p", deny), calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "default.p", allow)}, Allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, in := range []objs{tc.objs, reversed(tc.objs)} {
				idx := buildCalico(t, nil, nil, in...)
				d := ingressOf(t, idx, web, db, tcp(80))
				if d.Verdict != tc.want {
					t.Fatalf("input order %d: got %s, want %s: %+v", i, d.Verdict, tc.want, d)
				}
				if tc.want == Unknown && d.Uncertainty.Code == "" {
					t.Fatalf("input order %d: Unknown without uncertainty: %+v", i, d)
				}
			}
		})
	}
	t.Run("both source identities are kept and named", func(t *testing.T) {
		in := objs{calicoNetPol("prod", "p", deny), calicoCRD("NetworkPolicy", "prod", "default.p", allow)}
		c := CalicoPoliciesFromResources(resourceMap(in...))
		if c.Len() != 2 {
			t.Fatalf("Len = %d, want both copies kept", c.Len())
		}
		groups := map[string]bool{}
		for _, cp := range c.policies {
			groups[cp.id.Source.Group] = true
			if cp.modelled {
				t.Errorf("%s is still modelled", cp.id)
			}
		}
		if !groups["projectcalico.org"] || !groups["crd.projectcalico.org"] {
			t.Fatalf("identities: %v", groups)
		}
		d := ingressOf(t, buildCalico(t, nil, nil, in...), web, db, tcp(80))
		for _, want := range []string{"projectcalico.org/NetworkPolicy prod/p", "crd.projectcalico.org/NetworkPolicy prod/default.p"} {
			if !strings.Contains(d.Reason, want) {
				t.Errorf("reason does not name %q: %s", want, d.Reason)
			}
		}
	})
}

func reversed(in objs) objs {
	out := make(objs, len(in))
	for i, o := range in {
		out[len(in)-1-i] = o
	}
	return out
}

func TestCalico_EffectiveTierOfBackingPolicies(t *testing.T) {
	deny := dbIngress(rule("Deny"))
	withTier := func(tier string) m { s := deepCopy(deny); s["tier"] = tier; return s }
	for _, tc := range []struct {
		name string
		obj  workloadinterface.IMetadata
		want Verdict
	}{
		{"v3 default tier, no prefix", calicoNetPol("prod", "p", deny), Denied},
		{"v3 default tier, prefixed", calicoNetPol("prod", "default.p", deny), Denied},
		{"v3 explicit default tier", calicoNetPol("prod", "p", withTier("default")), Denied},
		{"v3 other tier", calicoNetPol("prod", "security.p", withTier("security")), Unknown},
		{"v3 other tier, name without the prefix", calicoNetPol("prod", "p", withTier("security")), Unknown},
		{"v3 other tier named only by the name", calicoNetPol("prod", "security.p", deny), Unknown},
		{"CRD default.p", calicoCRD("NetworkPolicy", "prod", "default.p", deny), Denied},
		{"CRD default.p, explicit default tier", calicoCRD("NetworkPolicy", "prod", "default.p", withTier("default")), Denied},
		{"CRD security.db-policy without spec.tier", calicoCRD("NetworkPolicy", "prod", "security.db-policy", deny), Unknown},
		{"CRD security.db-policy with the tier", calicoCRD("NetworkPolicy", "prod", "security.db-policy", withTier("security")), Unknown},
		{"CRD default.p claiming another tier", calicoCRD("NetworkPolicy", "prod", "default.p", withTier("security")), Unknown},
		{"CRD security.p claiming the default tier", calicoCRD("NetworkPolicy", "prod", "security.p", withTier("default")), Unknown},
		{"CRD global security.p", calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "security.p", deny), Unknown},
		{"CRD global default.p", calicoObjVersion("crd.projectcalico.org/v1", "GlobalNetworkPolicy", "", "default.p", deny), Denied},
		{"name with an empty tier prefix", calicoCRD("NetworkPolicy", "prod", ".p", deny), Unknown},
		{"name with an empty policy part", calicoCRD("NetworkPolicy", "prod", "security.", deny), Unknown},
		{"Kubernetes admin policy tier", calicoCRD("GlobalNetworkPolicy", "", "kanp.adminnetworkpolicy.x", deny), Unknown},
		{"Kubernetes baseline admin policy tier", calicoCRD("GlobalNetworkPolicy", "", "kbanp.baselineadminnetworkpolicy.x", deny), Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := buildCalico(t, nil, nil, tc.obj)
			if d := ingressOf(t, idx, web, db, tcp(80)); d.Verdict != tc.want {
				t.Fatalf("got %+v, want %s", d, tc.want)
			}
		})
	}
	t.Run("the effective tier also governs ordering and uncertainty", func(t *testing.T) {
		// security.p is unmodelled, so it makes the verdict Unknown even though a
		// modelled default-tier policy would otherwise Allow.
		idx := buildCalico(t, nil, nil,
			calicoGlobalPol("ok", m{"selector": "app == 'db'", "order": 1, "ingress": l{rule("Allow")}}),
			calicoCRD("NetworkPolicy", "prod", "security.p", m{"selector": "app == 'db'", "order": 0, "ingress": l{rule("Deny")}}))
		d := ingressOf(t, idx, web, db, tcp(80))
		if d.Verdict != Unknown || !strings.Contains(d.Reason, "crd.projectcalico.org/NetworkPolicy prod/security.p") {
			t.Fatalf("got %+v", d)
		}
	})
}

// ---- spec.types ----

func TestCalico_EmptyTypesGetTheDefaultDirections(t *testing.T) {
	sel := "app == 'db'"
	for _, tc := range []struct {
		name            string
		spec            m
		ingress, egress Verdict
	}{
		{"types omitted, no rules", m{"selector": sel}, Denied, Allowed},
		{"types empty, no rules", m{"selector": sel, "types": l{}}, Denied, Allowed},
		{"types omitted, ingress rules", m{"selector": sel, "ingress": l{rule("Allow", "source", from("app == 'web'"))}}, Allowed, Allowed},
		{"types empty, ingress rules", m{"selector": sel, "types": l{}, "ingress": l{rule("Allow", "source", from("app == 'web'"))}}, Allowed, Allowed},
		{"types omitted, egress rules", m{"selector": sel, "egress": l{rule("Deny")}}, Allowed, Denied},
		{"types empty, egress rules", m{"selector": sel, "types": l{}, "egress": l{rule("Deny")}}, Allowed, Denied},
		{"types omitted, both rules", m{"selector": sel, "ingress": l{rule("Deny")}, "egress": l{rule("Deny")}}, Denied, Denied},
		{"types empty, both rules", m{"selector": sel, "types": l{}, "ingress": l{rule("Deny")}, "egress": l{rule("Deny")}}, Denied, Denied},
		{"explicit Ingress overrides", m{"selector": sel, "types": l{"Ingress"}, "egress": l{rule("Deny")}}, Unknown, Unknown},
		{"explicit Ingress", m{"selector": sel, "types": l{"Ingress"}}, Denied, Allowed},
		{"explicit Egress", m{"selector": sel, "types": l{"Egress"}}, Allowed, Denied},
		{"explicit both", m{"selector": sel, "types": l{"Ingress", "Egress"}}, Denied, Denied},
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
