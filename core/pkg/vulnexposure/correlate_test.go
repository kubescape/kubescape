package vulnexposure

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func vuln(id, severity string, fixed bool) storagev1beta1.Vulnerability {
	v := storagev1beta1.Vulnerability{
		VulnerabilityMetadata: storagev1beta1.VulnerabilityMetadata{ID: id, Severity: severity},
	}
	if fixed {
		v.Fix = storagev1beta1.Fix{Versions: []string{"1.2.4"}, State: "fixed"}
	}
	return v
}

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{
		"Critical":   SeverityCritical,
		"CRITICAL":   SeverityCritical,
		"high":       SeverityHigh,
		"Medium":     SeverityMedium,
		"low":        SeverityLow,
		"Negligible": SeverityNegligible,
		"":           SeverityUnknown,
		"garbage":    SeverityUnknown,
	}
	for input, want := range cases {
		if got := ParseSeverity(input); got != want {
			t.Errorf("ParseSeverity(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestSeverityOrdering(t *testing.T) {
	ordered := []Severity{SeverityUnknown, SeverityNegligible, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i := 1; i < len(ordered); i++ {
		if ordered[i] <= ordered[i-1] {
			t.Fatalf("severity levels must strictly increase: %v is not greater than %v", ordered[i], ordered[i-1])
		}
	}
}

func openIndex(t *testing.T) *networkpolicy.Index {
	t.Helper()
	idx, errs := networkpolicy.NewIndex(nil, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	return idx
}

func TestCorrelate_SkipsWorkloadWithoutResolvedEndpoint(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}

	findings, skipped := Correlate(idx, nil, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-1", "Critical", true)},
	}, SeverityLow, nil)

	if len(findings) != 0 {
		t.Errorf("expected no findings for an unresolved workload, got %d", len(findings))
	}
	if len(skipped) != 1 || skipped[0] != w {
		t.Errorf("expected %v in skipped, got %v", w, skipped)
	}
}

func TestCorrelate_SortsSkippedWorkloadsByNamespaceKindAndName(t *testing.T) {
	idx := openIndex(t)
	workloads := []Workload{
		{Namespace: "prod", Kind: "StatefulSet", Name: "web"},
		{Namespace: "dev", Kind: "Deployment", Name: "zeta"},
		{Namespace: "dev", Kind: "StatefulSet", Name: "api"},
		{Namespace: "dev", Kind: "Deployment", Name: "alpha"},
	}
	vulnerabilities := make(map[Workload][]storagev1beta1.Vulnerability, len(workloads))
	for _, workload := range workloads {
		vulnerabilities[workload] = []storagev1beta1.Vulnerability{vuln("CVE-1", "Critical", false)}
	}

	findings, skipped := Correlate(idx, nil, vulnerabilities, SeverityLow, nil)

	if len(findings) != 0 {
		t.Errorf("expected no findings without resolved endpoints, got %+v", findings)
	}
	if len(skipped) != len(workloads) {
		t.Fatalf("expected %d skipped workloads, got %d", len(workloads), len(skipped))
	}
	want := []Workload{
		{Namespace: "dev", Kind: "Deployment", Name: "alpha"},
		{Namespace: "dev", Kind: "Deployment", Name: "zeta"},
		{Namespace: "dev", Kind: "StatefulSet", Name: "api"},
		{Namespace: "prod", Kind: "StatefulSet", Name: "web"},
	}
	for i := range want {
		if skipped[i] != want[i] {
			t.Errorf("skipped[%d]: expected %+v, got %+v", i, want[i], skipped[i])
		}
	}
}

func TestCorrelate_FiltersBelowMinSeverity(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-LOW", "Low", false), vuln("CVE-CRIT", "Critical", true)},
	}, SeverityHigh, nil)

	if len(findings) != 1 || findings[0].Vulnerability.ID != "CVE-CRIT" {
		t.Errorf("expected only CVE-CRIT to survive the High threshold, got %+v", findings)
	}
}

func TestCorrelate_DeduplicatesIdenticalWorkloadFindings(t *testing.T) {
	web := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	api := Workload{Namespace: "prod", Kind: "Deployment", Name: "api"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		web: {Namespace: web.Namespace, Name: web.Name},
		api: {Namespace: api.Namespace, Name: api.Name},
	}
	critical := vuln("CVE-1", "Critical", true)
	otherDescription := critical
	otherDescription.Description = "A different description"
	findings, _ := Correlate(openIndex(t), endpoints, map[Workload][]storagev1beta1.Vulnerability{
		web: {critical, critical, otherDescription, vuln("CVE-1", "High", true), vuln("CVE-1", "Critical", false)},
		api: {critical},
	}, SeverityLow, nil)

	type summary struct {
		workload    Workload
		severity    string
		description string
		fixable     bool
	}
	counts := map[summary]int{}
	for _, finding := range findings {
		counts[summary{finding.Workload, finding.Vulnerability.Severity, finding.Vulnerability.Description, finding.FixAvailable}]++
	}
	want := []summary{
		{web, "Critical", "", true},
		{web, "Critical", otherDescription.Description, true},
		{web, "High", "", true},
		{web, "Critical", "", false},
		{api, "Critical", "", true},
	}
	if len(findings) != len(want) {
		t.Errorf("got %d findings, want %d", len(findings), len(want))
	}
	for _, key := range want {
		if n := counts[key]; n != 1 {
			t.Errorf("got %d findings for %+v, want 1", n, key)
		}
	}
}

func TestCorrelate_NegligibleThresholdExcludesUnknownSeverity(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {
			vuln("CVE-UNKNOWN", "", false),
			vuln("CVE-NEGLIGIBLE", "Negligible", false),
			vuln("CVE-LOW", "Low", false),
		},
	}, SeverityNegligible, nil)

	ids := make(map[string]bool, len(findings))
	for _, finding := range findings {
		ids[finding.Vulnerability.ID] = true
	}
	if len(ids) != 2 || !ids["CVE-NEGLIGIBLE"] || !ids["CVE-LOW"] {
		t.Errorf("expected Negligible and Low findings but not Unknown, got %+v", findings)
	}
}

func TestCorrelate_CarriesFixAvailable(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	tests := []struct {
		id        string
		fix       storagev1beta1.Fix
		available bool
	}{
		{
			id:        "CVE-FIXED",
			fix:       storagev1beta1.Fix{State: "fixed", Versions: []string{"1.2.4"}},
			available: true,
		},
		{
			id:  "CVE-FIXED-NO-VERSIONS",
			fix: storagev1beta1.Fix{State: "fixed"},
		},
		{
			id:  "CVE-VERSIONS-NOT-FIXED",
			fix: storagev1beta1.Fix{State: "not-fixed", Versions: []string{"1.2.4"}},
		},
		{
			id: "CVE-UNFIXED",
		},
	}
	vulnerabilities := make([]storagev1beta1.Vulnerability, 0, len(tests))
	want := make(map[string]bool, len(tests))
	for _, tt := range tests {
		v := vuln(tt.id, "Critical", false)
		v.Fix = tt.fix
		vulnerabilities = append(vulnerabilities, v)
		want[tt.id] = tt.available
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: vulnerabilities,
	}, SeverityLow, nil)

	if len(findings) != len(want) {
		t.Fatalf("expected %d findings, got %d", len(want), len(findings))
	}
	seen := make(map[string]int, len(want))
	for _, finding := range findings {
		expected, ok := want[finding.Vulnerability.ID]
		if !ok {
			t.Errorf("unexpected finding %s", finding.Vulnerability.ID)
			continue
		}
		seen[finding.Vulnerability.ID]++
		if finding.FixAvailable != expected {
			t.Errorf("%s: expected FixAvailable=%t, got %t", finding.Vulnerability.ID, expected, finding.FixAvailable)
		}
	}
	for id := range want {
		if seen[id] != 1 {
			t.Errorf("%s: expected exactly one finding, got %d", id, seen[id])
		}
	}
}

func TestCorrelate_ExposureIsAttachedFromTheIndex(t *testing.T) {
	// No NetworkPolicy at all selects this workload, so it must come back
	// ExposureOpen -- proves Correlate actually calls into the real
	// reachability model rather than a stub.
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-1", "Critical", true)},
	}, SeverityLow, nil)

	if len(findings) != 1 || findings[0].Exposure.Level != networkpolicy.ExposureOpen {
		t.Errorf("expected ExposureOpen (no policy selects this workload), got %+v", findings)
	}
}

func TestCorrelate_EgressExposureIsAttachedFromTheIndex(t *testing.T) {
	// A NetworkPolicy isolates egress on this workload with an IPBlock rule.
	// Correlate must evaluate EgressExposure and attach it to the Finding.
	egressPolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "egress-cidr"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					IPBlock: &networkingv1.IPBlock{CIDR: "198.51.100.0/24"},
				}},
			}},
		},
	}
	idx, errs := networkpolicy.NewIndex([]*networkingv1.NetworkPolicy{egressPolicy}, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}

	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-1", "Critical", true)},
	}, SeverityLow, nil)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.EgressExposure.Level != networkpolicy.ExposureExternalCIDR {
		t.Errorf("expected EgressExposure level ExposureExternalCIDR, got %v", f.EgressExposure.Level)
	}
	if f.EgressExposure.MatchedPolicy != "prod/egress-cidr" {
		t.Errorf("expected MatchedPolicy prod/egress-cidr, got %q", f.EgressExposure.MatchedPolicy)
	}
}

func TestCorrelate_SortsBroaderEgressExposureFirstWhenIngressAndSeverityAreEqual(t *testing.T) {
	// Two workloads with identical ingress exposure (default allow / open) and
	// identical CVE severity (Critical).
	// One workload has egress restricted by policy, while the other is open.
	// The open egress workload must be prioritized first because unrestricted
	// outbound access enables C2 callbacks and data exfiltration.
	isolatedPolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "isolate-egress"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "isolated"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      []networkingv1.NetworkPolicyEgressRule{}, // Deny all egress
		},
	}
	idx, errs := networkpolicy.NewIndex([]*networkingv1.NetworkPolicy{isolatedPolicy}, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}

	openEgressWorkload := Workload{Namespace: "prod", Kind: "Deployment", Name: "open-egress"}
	isolatedEgressWorkload := Workload{Namespace: "prod", Kind: "Deployment", Name: "isolated-egress"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		openEgressWorkload:     {Namespace: "prod", Name: "open-egress", Labels: map[string]string{"app": "open"}},
		isolatedEgressWorkload: {Namespace: "prod", Name: "isolated-egress", Labels: map[string]string{"app": "isolated"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		openEgressWorkload:     {vuln("CVE-1", "Critical", false)},
		isolatedEgressWorkload: {vuln("CVE-1", "Critical", false)},
	}, SeverityLow, nil)

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Workload.Name != "open-egress" {
		t.Errorf("expected open-egress workload to rank first, got %s", findings[0].Workload.Name)
	}
	if findings[0].EgressExposure.Level != networkpolicy.ExposureOpen {
		t.Errorf("expected first finding EgressExposure to be ExposureOpen, got %v", findings[0].EgressExposure.Level)
	}
	if findings[1].EgressExposure.Level != networkpolicy.ExposureRestricted {
		t.Errorf("expected second finding EgressExposure to be ExposureRestricted, got %v", findings[1].EgressExposure.Level)
	}
}

func TestCorrelate_SortsWidestExposureAndHighestSeverityFirst(t *testing.T) {
	restrictiveSel := metav1.LabelSelector{MatchLabels: map[string]string{"app": "restricted"}}
	restrictivePolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "restrict"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: restrictiveSel,
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "client"}}}},
			}},
		},
	}
	idx, errs := networkpolicy.NewIndex([]*networkingv1.NetworkPolicy{restrictivePolicy}, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}

	openWorkload := Workload{Namespace: "prod", Kind: "Deployment", Name: "open-app"}
	restrictedWorkload := Workload{Namespace: "prod", Kind: "Deployment", Name: "restricted-app"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		openWorkload:       {Namespace: "prod", Name: "open-app", Labels: map[string]string{"app": "open"}},
		restrictedWorkload: {Namespace: "prod", Name: "restricted-app", Labels: map[string]string{"app": "restricted"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		openWorkload:       {vuln("CVE-OPEN", "Critical", true)},
		restrictedWorkload: {vuln("CVE-RESTRICTED", "Critical", true)},
	}, SeverityLow, nil)

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Vulnerability.ID != "CVE-OPEN" {
		t.Errorf("expected the ExposureOpen workload's finding first, got %+v", findings[0])
	}
}

func TestCorrelate_SortsHigherSeverityFirstWhenExposureIsEqual(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("AAA-LOW", "Low", false), vuln("ZZZ-CRITICAL", "Critical", false)},
	}, SeverityLow, nil)

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Vulnerability.ID != "ZZZ-CRITICAL" {
		t.Errorf("expected the Critical finding first when exposure is equal, got %+v", findings)
	}
}

func TestCorrelate_DeterministicallyOrdersEqualPriorityFindings(t *testing.T) {
	idx := openIndex(t)
	workloadA := Workload{Namespace: "prod", Kind: "Deployment", Name: "a"}
	workloadB := Workload{Namespace: "prod", Kind: "Deployment", Name: "b"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		workloadA: {Namespace: "prod", Name: "a", Labels: map[string]string{"app": "a"}},
		workloadB: {Namespace: "prod", Name: "b", Labels: map[string]string{"app": "b"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		workloadB: {vuln("CVE-1", "Critical", false)},
		workloadA: {
			vuln("CVE-2", "Critical", false),
			vuln("CVE-1", "Critical", false),
		},
	}, SeverityCritical, nil)

	want := []string{"a/CVE-1", "a/CVE-2", "b/CVE-1"}
	if len(findings) != len(want) {
		t.Fatalf("expected %d findings, got %d", len(want), len(findings))
	}
	for i, finding := range findings {
		got := finding.Workload.Name + "/" + finding.Vulnerability.ID
		if got != want[i] {
			t.Errorf("finding %d: expected %q, got %q", i, want[i], got)
		}
	}
}

func TestCorrelate_ExternalExposureIsAttachedFromTheMap(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}
	paths := []exposure.ExposurePath{
		{Kind: exposure.ExposureLoadBalancer, Source: "prod/web"},
		{Kind: exposure.ExposureIngress, Source: "prod/web-ingress", Host: "web.example.com"},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-1", "Critical", true)},
	}, SeverityLow, map[Workload][]exposure.ExposurePath{w: paths})

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if len(findings[0].ExternalExposure) != 2 {
		t.Errorf("expected both external exposure paths to be carried onto the finding, got %+v", findings[0].ExternalExposure)
	}
}

func TestCorrelate_NilExternalExposureMapIsBackwardCompatible(t *testing.T) {
	idx := openIndex(t)
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web", Labels: map[string]string{"app": "web"}},
	}

	findings, skipped := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-1", "Critical", true)},
	}, SeverityLow, nil)

	if len(findings) != 1 || len(skipped) != 0 {
		t.Fatalf("expected 1 finding and 0 skipped, got findings=%+v skipped=%+v", findings, skipped)
	}
	if len(findings[0].ExternalExposure) != 0 {
		t.Errorf("expected no external exposure with a nil map, got %+v", findings[0].ExternalExposure)
	}
	if findings[0].Exposure.Level != networkpolicy.ExposureOpen {
		t.Errorf("NetworkPolicy exposure must be computed exactly as before a nil externalExposure map, got %+v", findings[0].Exposure)
	}
}

func TestCorrelate_ExternalExposureOutranksNetworkPolicyExposureAlone(t *testing.T) {
	// restrictedButExternal is locked down by NetworkPolicy (so its own
	// in-cluster exposure is the least-exposed level) but is reachable from
	// outside the cluster via a Service -- that must still outrank a
	// workload that is wide open inside the cluster but has no external
	// exposure path at all, since reachability from outside the cluster
	// does not require any NetworkPolicy rule to exist.
	restrictiveSel := metav1.LabelSelector{MatchLabels: map[string]string{"app": "restricted"}}
	restrictivePolicy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "restrict"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: restrictiveSel,
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "client"}}}},
			}},
		},
	}
	idx, errs := networkpolicy.NewIndex([]*networkingv1.NetworkPolicy{restrictivePolicy}, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}

	restrictedButExternal := Workload{Namespace: "prod", Kind: "Deployment", Name: "restricted-but-external"}
	openInClusterOnly := Workload{Namespace: "prod", Kind: "Deployment", Name: "open-in-cluster-only"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		restrictedButExternal: {Namespace: "prod", Name: "restricted-but-external", Labels: map[string]string{"app": "restricted"}},
		openInClusterOnly:     {Namespace: "prod", Name: "open-in-cluster-only", Labels: map[string]string{"app": "open"}},
	}
	externalExposure := map[Workload][]exposure.ExposurePath{
		restrictedButExternal: {{Kind: exposure.ExposureLoadBalancer, Source: "prod/restricted-but-external"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		restrictedButExternal: {vuln("CVE-EXTERNAL", "Critical", true)},
		openInClusterOnly:     {vuln("CVE-INTERNAL", "Critical", true)},
	}, SeverityLow, externalExposure)

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Vulnerability.ID != "CVE-EXTERNAL" {
		t.Errorf("expected the externally exposed workload's finding first despite its restrictive NetworkPolicy, got %+v", findings[0])
	}
}

func TestCorrelate_MultipleExternalExposureSourcesDoNotOverwriteEachOther(t *testing.T) {
	idx := openIndex(t)
	a := Workload{Namespace: "prod", Kind: "Deployment", Name: "a"}
	b := Workload{Namespace: "prod", Kind: "Deployment", Name: "b"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		a: {Namespace: "prod", Name: "a", Labels: map[string]string{"app": "a"}},
		b: {Namespace: "prod", Name: "b", Labels: map[string]string{"app": "b"}},
	}
	externalExposure := map[Workload][]exposure.ExposurePath{
		a: {{Kind: exposure.ExposureLoadBalancer, Source: "prod/a"}},
		b: {{Kind: exposure.ExposureIngress, Source: "prod/b-ingress", Host: "b.example.com"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		a: {vuln("CVE-A", "Critical", true)},
		b: {vuln("CVE-B", "Critical", true)},
	}, SeverityLow, externalExposure)

	byWorkload := map[string][]exposure.ExposurePath{}
	for _, f := range findings {
		byWorkload[f.Workload.Name] = f.ExternalExposure
	}
	if len(byWorkload["a"]) != 1 || byWorkload["a"][0].Kind != exposure.ExposureLoadBalancer {
		t.Errorf("expected workload a to keep its own LoadBalancer exposure, got %+v", byWorkload["a"])
	}
	if len(byWorkload["b"]) != 1 || byWorkload["b"][0].Kind != exposure.ExposureIngress {
		t.Errorf("expected workload b to keep its own Ingress exposure, got %+v", byWorkload["b"])
	}
}

func TestCorrelate_NilIndexIsDefaultAllow(t *testing.T) {
	w := Workload{Namespace: "prod", Kind: "Deployment", Name: "web"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		w: {Namespace: "prod", Name: "web-pod", Labels: map[string]string{"app": "web"}},
	}
	vulns := map[Workload][]storagev1beta1.Vulnerability{
		w: {vuln("CVE-2023-1234", "High", true)},
	}

	findings, skipped := Correlate(nil, endpoints, vulns, SeverityLow, nil)
	if len(skipped) != 0 {
		t.Fatalf("expected 0 skipped workloads, got %d", len(skipped))
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Exposure.Level != networkpolicy.ExposureOpen {
		t.Errorf("expected ExposureOpen for nil index, got %v", f.Exposure.Level)
	}
	if f.Exposure.Reason != "no NetworkPolicy selects this endpoint for ingress; default allow" {
		t.Errorf("unexpected exposure reason: %q", f.Exposure.Reason)
	}
	if f.EgressExposure.Level != networkpolicy.ExposureOpen {
		t.Errorf("expected EgressExposure ExposureOpen for nil index, got %v", f.EgressExposure.Level)
	}
	if f.EgressExposure.Reason != "no NetworkPolicy selects this endpoint for egress; default allow" {
		t.Errorf("unexpected egress exposure reason: %q", f.EgressExposure.Reason)
	}
}

func TestCorrelate_RanksANamespaceSelectorThatAdmitsNewNamespacesAboveALabeledOne(t *testing.T) {
	// Both policies use a namespaceSelector, but only the second one needs a
	// label an administrator added: "team NotIn (untrusted)" also matches any
	// namespace created without a team label, so its workload is reachable
	// from far more of the cluster and its finding has to come first.
	ingressFrom := func(name string, appLabel string, nsSel metav1.LabelSelector) *networkingv1.NetworkPolicy {
		return &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: name},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": appLabel}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{{
					From: []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &nsSel}},
				}},
			},
		}
	}
	openEnded := ingressFrom("allow-not-untrusted", "billing", metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "team", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"untrusted"}}},
	})
	labeled := ingressFrom("allow-payments", "ledger", metav1.LabelSelector{
		MatchLabels: map[string]string{"team": "payments"},
	})
	idx, errs := networkpolicy.NewIndex([]*networkingv1.NetworkPolicy{labeled, openEnded}, nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}

	billing := Workload{Namespace: "prod", Kind: "Deployment", Name: "billing"}
	ledger := Workload{Namespace: "prod", Kind: "Deployment", Name: "ledger"}
	endpoints := map[Workload]networkpolicy.Endpoint{
		billing: {Namespace: "prod", Name: "billing", Labels: map[string]string{"app": "billing"}},
		ledger:  {Namespace: "prod", Name: "ledger", Labels: map[string]string{"app": "ledger"}},
	}

	findings, _ := Correlate(idx, endpoints, map[Workload][]storagev1beta1.Vulnerability{
		billing: {vuln("CVE-BILLING", "High", true)},
		ledger:  {vuln("CVE-LEDGER", "Critical", true)},
	}, SeverityLow, nil)

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Vulnerability.ID != "CVE-BILLING" || findings[0].Exposure.Level != networkpolicy.ExposureAnyNamespace {
		t.Errorf("first finding = %s at %v, want CVE-BILLING at any-namespace", findings[0].Vulnerability.ID, findings[0].Exposure.Level)
	}
	if findings[1].Exposure.Level != networkpolicy.ExposureRestricted {
		t.Errorf("second finding exposure = %v, want restricted", findings[1].Exposure.Level)
	}
}
