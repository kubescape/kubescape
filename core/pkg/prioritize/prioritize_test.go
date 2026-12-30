package prioritize

import (
	"slices"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/attackpath"
	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
)

func wl(ns, name string) vulnexposure.Workload {
	return vulnexposure.Workload{Namespace: ns, Kind: "Deployment", Name: name}
}

// TestWorkedExampleFromTheProposal reproduces section 7.3 of the Fix What
// Matters proposal: two Critical, fixable CVEs on internet-facing workloads
// score 130 and 75 because one is loaded on a cluster-admin workload and the
// other is never loaded on a workload with no permissions.
func TestWorkedExampleFromTheProposal(t *testing.T) {
	w := DefaultWeights()
	grafana := Finding{ID: "CVE-2024-45337", Package: "golang.org/x/crypto", Severity: "Critical", Fixable: true, Loaded: LoadedYes}
	httpd := Finding{ID: "CVE-2026-111497", Package: "libbrotli1", Severity: "Critical", Fixable: true, Loaded: LoadedNo}

	assert.Equal(t, 130, ScoreFinding(grafana, ExposureExternal, BlastCluster, w))
	assert.Equal(t, 75, ScoreFinding(httpd, ExposureExternal, BlastNone, w))

	ranked := Rank([]WorkloadInput{
		{Workload: wl("bench", "httpd"), Findings: []Finding{httpd}, Exposure: ExposureExternal, Blast: BlastNone},
		{Workload: wl("bench", "grafana"), Findings: []Finding{grafana}, Exposure: ExposureExternal, Blast: BlastCluster},
	}, w, 5)
	require.Len(t, ranked, 2)
	assert.Equal(t, "grafana", ranked[0].Workload.Name)
	assert.Equal(t, 1, ranked[0].Rank)
	assert.Equal(t, 130, ranked[0].Score)
	assert.Equal(t, "httpd", ranked[1].Workload.Name)
	assert.Equal(t, 2, ranked[1].Rank)
}

// TestScorePointsBreakDownTheScore: the points per signal add up to the
// score, for the proposal's worked example and for unknown signals.
func TestScorePointsBreakDownTheScore(t *testing.T) {
	w := DefaultWeights()
	grafana := Finding{ID: "CVE-2024-45337", Severity: "Critical", Fixable: true, Loaded: LoadedYes}
	assert.Equal(t, Points{Severity: 40, Loaded: 30, Exposure: 25, BlastRadius: 25, Fixable: 10, Total: 130},
		ScorePoints(grafana, ExposureExternal, BlastCluster, w))

	unknown := ScorePoints(Finding{Severity: "High"}, "", "", w)
	assert.Equal(t, Points{Severity: 30, Loaded: 15, Exposure: 10, BlastRadius: 8, Total: 63}, unknown)
	assert.Equal(t, ScoreFinding(Finding{Severity: "High"}, "", "", w), unknown.Total)
}

// TestUnknownGetsMiddlePoints: missing data neither hides a finding nor
// pushes it up, and an empty or unexpected value counts as unknown.
func TestUnknownGetsMiddlePoints(t *testing.T) {
	w := DefaultWeights()
	f := Finding{Severity: "High"}
	known := ScoreFinding(Finding{Severity: "High", Loaded: LoadedNo}, ExposureIsolated, BlastNone, w)
	unknown := ScoreFinding(f, "", "", w)
	assert.Equal(t, 30, known)
	assert.Equal(t, 30+15+10+8, unknown)
	assert.Equal(t, unknown, ScoreFinding(Finding{Severity: "High", Loaded: "maybe"}, "somewhere", "lots", w))
	assert.Less(t, unknown, ScoreFinding(Finding{Severity: "High", Loaded: LoadedYes}, ExposureExternal, BlastCluster, w))
	// Case does not matter for loaded or severity.
	assert.Equal(t, ScoreFinding(Finding{Severity: "critical", Loaded: "YES"}, ExposureOpen, BlastNone, w),
		ScoreFinding(Finding{Severity: "Critical", Loaded: LoadedYes}, ExposureOpen, BlastNone, w))
	// Negligible and unknown severities add nothing.
	assert.Equal(t, 0, ScoreFinding(Finding{Severity: "Negligible", Loaded: LoadedNo}, ExposureIsolated, BlastNone, w))
	assert.Equal(t, 0, ScoreFinding(Finding{Severity: "", Loaded: LoadedNo}, ExposureIsolated, BlastNone, w))
}

// TestWorkloadsAreRankedByTheirBestFinding: a workload's score is its best
// finding's; counts cover all findings, top_findings only the first N.
func TestWorkloadsAreRankedByTheirBestFinding(t *testing.T) {
	w := DefaultWeights()
	many := []Finding{
		{ID: "CVE-3", Package: "c", Severity: "Medium", Loaded: LoadedNo},
		{ID: "CVE-1", Package: "a", Severity: "Critical", Fixable: true, Loaded: LoadedYes},
		{ID: "CVE-2", Package: "b", Severity: "High", Loaded: LoadedYes},
		{ID: "CVE-4", Package: "d", Severity: "Low", Fixable: true, Loaded: LoadedYes},
	}
	ranked := Rank([]WorkloadInput{
		{Workload: wl("shop", "api"), Findings: many, Exposure: ExposureOpen, Blast: BlastNamespace},
		{Workload: wl("shop", "empty")},
	}, w, 2)
	require.Len(t, ranked, 1, "a workload with no findings is not ranked")
	r := ranked[0]
	assert.Equal(t, 40+30+15+15+10, r.Score)
	assert.Equal(t, Counts{Total: 4, CriticalHigh: 2, Loaded: 3, LoadedFixable: 2}, r.Counts)
	require.Len(t, r.TopFindings, 2)
	assert.Equal(t, "CVE-1", r.TopFindings[0].ID)
	assert.Equal(t, "CVE-2", r.TopFindings[1].ID)

	none := Rank([]WorkloadInput{{Workload: wl("shop", "api"), Findings: many}}, w, 0)
	assert.Empty(t, none[0].TopFindings)
	assert.Equal(t, 4, none[0].Counts.Total)
	negative := Rank([]WorkloadInput{{Workload: wl("shop", "api"), Findings: many}}, w, -1)
	assert.Empty(t, negative[0].TopFindings)
	all := Rank([]WorkloadInput{{Workload: wl("shop", "api"), Findings: many}}, w, 100)
	assert.Len(t, all[0].TopFindings, 4)
}

// TestTiesAreStable: equal scores are ordered by the best finding's
// severity, then by namespace, kind and name, whatever the input order.
func TestTiesAreStable(t *testing.T) {
	w := DefaultWeights()
	// 30 (High) + 30 (loaded) = 60 and 40 (Critical) + 0 + 10 (fixable) + 10 (unknown exposure) = 60.
	high := Finding{ID: "CVE-H", Package: "p", Severity: "High", Loaded: LoadedYes}
	crit := Finding{ID: "CVE-C", Package: "p", Severity: "Critical", Fixable: true, Loaded: LoadedNo}
	inputs := []WorkloadInput{
		{Workload: wl("b", "z"), Findings: []Finding{high}, Exposure: ExposureIsolated, Blast: BlastNone},
		{Workload: wl("a", "y"), Findings: []Finding{high}, Exposure: ExposureIsolated, Blast: BlastNone},
		{Workload: wl("c", "x"), Findings: []Finding{crit}, Exposure: ExposureUnknown, Blast: BlastNone},
	}
	for range 3 {
		ranked := Rank(inputs, w, 1)
		require.Len(t, ranked, 3)
		for _, r := range ranked {
			require.Equal(t, 60, r.Score)
		}
		assert.Equal(t, []string{"x", "y", "z"}, []string{ranked[0].Workload.Name, ranked[1].Workload.Name, ranked[2].Workload.Name})
		inputs[0], inputs[2] = inputs[2], inputs[0]
	}
}

func TestRankBreaksFindingTiesByVersion(t *testing.T) {
	finding := func(container, version string) Finding {
		return Finding{ID: "CVE-1", Package: "parser", Severity: "High", Loaded: LoadedYes, Container: container, Version: version}
	}
	input := WorkloadInput{Workload: wl("ns", "app"), Findings: []Finding{
		finding("app", "3.0"), finding("app", "1.0"), finding("sidecar", "0.5"), finding("app", "2.0"),
	}}
	want := []string{"app:1.0", "app:2.0", "app:3.0", "sidecar:0.5"}
	for _, order := range []string{"original", "reversed"} {
		t.Run(order, func(t *testing.T) {
			for _, limit := range []int{len(want), 1} {
				ranked := Rank([]WorkloadInput{input}, DefaultWeights(), limit)
				require.Len(t, ranked, 1)
				got := make([]string, 0, len(ranked[0].TopFindings))
				for _, f := range ranked[0].TopFindings {
					got = append(got, f.Container+":"+f.Version)
				}
				t.Logf("top_findings=%d: %v", limit, got)
				assert.Equal(t, want[:limit], got)
			}
		})
		slices.Reverse(input.Findings)
	}
}

// TestDuplicateFindingsKeepTheStrongestEvidence: grype can report one
// package through several matchers; the ranking counts it once.
func TestDuplicateFindingsKeepTheStrongestEvidence(t *testing.T) {
	w := DefaultWeights()
	dup := []Finding{
		{ID: "CVE-1", Package: "openssl", Version: "3.0.1", Severity: "High", Loaded: LoadedUnknown},
		{ID: "CVE-1", Package: "openssl", Version: "3.0.1", Severity: "High", Loaded: LoadedYes, Fixable: true, FixedIn: "3.0.2"},
		{ID: "CVE-1", Package: "openssl", Version: "3.0.1", Severity: "High", Loaded: LoadedNo},
		{ID: "CVE-1", Package: "openssl", Version: "3.0.1", Severity: "High", Loaded: LoadedYes, Container: "sidecar"},
	}
	r := Rank([]WorkloadInput{{Workload: wl("ns", "app"), Findings: dup}}, w, 10)[0]
	assert.Equal(t, 2, r.Counts.Total, "one per container")
	assert.Equal(t, LoadedYes, r.TopFindings[0].Loaded)
	assert.True(t, r.TopFindings[0].Fixable)
	assert.Equal(t, "3.0.2", r.TopFindings[0].FixedIn)
}

// Packages that share a name and version but not their type or PURL (two
// Maven artifacts in different groups) are different findings.
func TestFindingsWithDifferentPURLsAreKeptApart(t *testing.T) {
	w := DefaultWeights()
	in := []Finding{
		{ID: "CVE-1", Package: "parser", Version: "1.0", Type: "java-archive", PURL: "pkg:maven/org.first/parser@1.0", Severity: "High", Loaded: LoadedYes},
		{ID: "CVE-1", Package: "parser", Version: "1.0", Type: "java-archive", PURL: "pkg:maven/org.second/parser@1.0", Severity: "High", Loaded: LoadedNo},
		{ID: "CVE-1", Package: "parser", Version: "1.0", Type: "npm", PURL: "pkg:npm/parser@1.0", Severity: "High", Loaded: LoadedNo},
	}
	r := Rank([]WorkloadInput{{Workload: wl("ns", "app"), Findings: in}}, w, 10)[0]
	assert.Equal(t, 3, r.Counts.Total)
	assert.Equal(t, 1, r.Counts.Loaded)
}

func TestCustomWeights(t *testing.T) {
	w := DefaultWeights()
	w.Exposure[ExposureExternal] = 100
	assert.Equal(t, 5+0+100+0, ScoreFinding(Finding{Severity: "Low", Loaded: LoadedNo}, ExposureExternal, BlastNone, w))
	var zero Weights
	assert.Equal(t, 0, ScoreFinding(Finding{Severity: "Critical", Loaded: LoadedYes, Fixable: true}, ExposureExternal, BlastCluster, zero))
}

func TestExposureSignal(t *testing.T) {
	open := networkpolicy.Exposure{Level: networkpolicy.ExposureOpen, Reason: "no NetworkPolicy selects this pod"}
	restricted := networkpolicy.Exposure{Level: networkpolicy.ExposureRestricted, Reason: "podSelector only", MatchedPolicy: "shop/deny"}
	paths := []exposure.ExposurePath{
		{Kind: exposure.ExposureNodePort, Source: "shop/web"},
		{Kind: exposure.ExposureIngress, Source: "shop/web-ing"},
		{Kind: exposure.ExposureNodePort, Source: "shop/web"},
	}

	v, via, _ := ExposureSignal(restricted, paths, "a route could not be checked")
	assert.Equal(t, ExposureExternal, v, "a confirmed external path wins over any NetworkPolicy and over an unconfirmed one")
	assert.Equal(t, []string{"Ingress shop/web-ing", "NodePort shop/web"}, via)

	v, _, why := ExposureSignal(restricted, nil, "Services could not be listed")
	assert.Equal(t, ExposureUnknown, v, "no external path seen, but one may exist unseen: never isolated")
	assert.Equal(t, "Services could not be listed", why)

	v, _, why = ExposureSignal(open, nil, "")
	assert.Equal(t, ExposureOpen, v)
	assert.Equal(t, open.Reason, why)

	for _, level := range []networkpolicy.ExposureLevel{networkpolicy.ExposureAnyNamespace, networkpolicy.ExposureExternalCIDR} {
		v, _, _ = ExposureSignal(networkpolicy.Exposure{Level: level}, nil, "")
		assert.Equal(t, ExposureOpen, v, level.String())
	}

	v, via, _ = ExposureSignal(restricted, nil, "")
	assert.Equal(t, ExposureIsolated, v)
	assert.Equal(t, []string{"NetworkPolicy shop/deny"}, via)

	uncertain := restricted
	uncertain.Uncertainty = networkpolicy.Uncertainty{Code: networkpolicy.UncertaintyUnsupportedPolicy, Providers: "cilium"}
	v, _, _ = ExposureSignal(uncertain, nil, "")
	assert.Equal(t, ExposureUnknown, v, "an unsupported policy may change the answer")
}

func rule(ns string, groups, resources, verbs []string, names ...string) rbacgraph.ScopedRule {
	return rbacgraph.ScopedRule{Namespace: ns, Rule: rbacv1.PolicyRule{APIGroups: groups, Resources: resources, Verbs: verbs, ResourceNames: names}}
}

func TestBlastRadiusSignal(t *testing.T) {
	sa := &rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "shop", Name: "web"}
	analyzed := func(p *attackpath.PermissionSummary) attackpath.IdentityContext {
		return attackpath.IdentityContext{Status: attackpath.IdentityAnalyzed, ServiceAccount: sa, Permissions: p}
	}
	cases := []struct {
		name string
		ctx  attackpath.IdentityContext
		want BlastRadius
		via  string
	}{
		{"cluster-admin", analyzed(&attackpath.PermissionSummary{ClusterAdmin: true}), BlastCluster, "ServiceAccount shop/web"},
		{"unbounded", analyzed(&attackpath.PermissionSummary{Unbounded: true}), BlastCluster, ""},
		{"unbounded only by a missing target is not cluster", analyzed(&attackpath.PermissionSummary{Unbounded: true, ScopeUnknown: true}), BlastUnknown, ""},
		{"secrets everywhere", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("", []string{""}, []string{"secrets"}, []string{"list"})}}), BlastCluster, "can list secrets in every namespace"},
		{"secrets in one namespace", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"})}}), BlastNamespace, "can get secrets in namespace shop"},
		{"one named secret still counts", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "db-password")}}), BlastNamespace, ""},
		{"wildcards", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"*"}, []string{"*"}, []string{"*"})}}), BlastNamespace, ""},
		{"exec on every resource", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("", []string{""}, []string{"*/exec"}, []string{"create"})}}), BlastCluster, "can create pods/exec in every namespace"},
		{"token on every resource", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"*/token"}, []string{"create"})}}), BlastNamespace, "can create serviceaccounts/token in namespace shop"},
		{"proxy on every resource", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("", []string{""}, []string{"*/proxy"}, []string{"get"})}}), BlastCluster, "can get nodes/proxy in every namespace"},
		{"a RoleBinding cannot grant node proxy through a wildcard", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"*/proxy"}, []string{"get"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant node proxy by name", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"nodes/proxy"}, []string{"get"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant user impersonation", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"users", "groups"}, []string{"impersonate"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant clusterrolebindings", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"create"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant clusterroles create", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"create"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant clusterroles update", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"update"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant clusterroles patch", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"patch"})}}), BlastNone, ""},
		{"a RoleBinding cannot grant clusterroles escalate", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"escalate"})}}), BlastNone, ""},
		{"a RoleBinding with wildcard verbs on clusterroles reports bind", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"*"})}}), BlastNamespace, "can bind clusterroles in namespace shop"},
		{"a RoleBinding can still let its subject bind a ClusterRole", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"})}}), BlastNamespace, "can bind clusterroles in namespace shop"},
		{"a ClusterRoleBinding can still grant clusterroles create", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"create"})}}), BlastCluster, "can create clusterroles in every namespace"},
		{"a namespaced wildcard still counts for namespaced resources", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"*/exec"}, []string{"create"})}}), BlastNamespace, "can create pods/exec in namespace shop"},
		{"a subresource wildcard does not grant the resource itself", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"*/status"}, []string{"*"})}}), BlastNone, ""},
		{"another subresource is not exec", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"*/log"}, []string{"get", "create"})}}), BlastNone, ""},
		{"a gained rule counts", analyzed(&attackpath.PermissionSummary{GainedRules: []rbacgraph.ScopedRule{rule("", []string{"apps"}, []string{"deployments"}, []string{"patch"})}}), BlastCluster, ""},
		{"one named deployment is not a namespace-wide grant", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"apps"}, []string{"deployments"}, []string{"patch"}, "web")}}), BlastNone, ""},
		{"read-only configmaps", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"configmaps"}, []string{"get", "list"})}}), BlastNone, ""},
		{"wrong group", analyzed(&attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{"example.com"}, []string{"secrets"}, []string{"get"})}}), BlastNone, ""},
		{"nothing sensitive but truncated", analyzed(&attackpath.PermissionSummary{Truncated: true}), BlastUnknown, ""},
		{"nothing sensitive but RBAC incomplete", attackpath.IdentityContext{Status: attackpath.IdentityRBACIncomplete, ServiceAccount: sa, Permissions: &attackpath.PermissionSummary{}}, BlastUnknown, ""},
		{"sensitive and RBAC incomplete is still a lower bound", attackpath.IdentityContext{Status: attackpath.IdentityRBACIncomplete, ServiceAccount: sa, Permissions: &attackpath.PermissionSummary{DirectRules: []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"pods"}, []string{"create"})}}}, BlastNamespace, ""},
		{"token not mounted", attackpath.IdentityContext{Status: attackpath.IdentityTokenNotMounted, ServiceAccount: sa, Permissions: &attackpath.PermissionSummary{ClusterAdmin: true}}, BlastNone, ""},
		{"RBAC unavailable", attackpath.IdentityContext{Status: attackpath.IdentityRBACUnavailable, Reason: "forbidden"}, BlastUnknown, ""},
		{"workload unresolved", attackpath.IdentityContext{Status: attackpath.IdentityWorkloadUnresolved}, BlastUnknown, ""},
		{"analysis missing", attackpath.IdentityContext{Status: attackpath.IdentityAnalyzed, ServiceAccount: sa}, BlastUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, via, why := BlastRadiusSignal(c.ctx)
			assert.Equal(t, c.want, got)
			if c.via != "" {
				assert.Contains(t, via, c.via)
			}
			if got == BlastUnknown {
				assert.NotEmpty(t, why, "an unknown value always says why")
			}
		})
	}
}

func TestBlastRadiusEvidenceStaysShort(t *testing.T) {
	var rules []rbacgraph.ScopedRule
	for _, ns := range []string{"a", "b", "c", "d", "e"} {
		rules = append(rules, rule(ns, []string{""}, []string{"secrets"}, []string{"get"}))
	}
	_, via, _ := BlastRadiusSignal(attackpath.IdentityContext{
		Status:         attackpath.IdentityAnalyzed,
		ServiceAccount: &rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "a", Name: "sa"},
		Permissions:    &attackpath.PermissionSummary{DirectRules: rules},
	})
	assert.Equal(t, []string{"ServiceAccount a/sa", "can get secrets in namespace a", "can get secrets in namespace b", "can get secrets in namespace c", "and 2 more"}, via)
}
