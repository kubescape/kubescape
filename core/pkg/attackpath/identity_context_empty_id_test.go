package attackpath

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	corev1 "k8s.io/api/core/v1"
)

// Findings with no ID cannot be matched to another copy (see
// collectVulnerabilities): merging them would let the fix of one finding mask
// the missing fix of another.
func TestMergeVulnerabilities_EmptyIDFindingsStaySeparate(t *testing.T) {
	in := []VulnerabilityRef{
		{ID: "", Severity: "High", FixAvailable: false},
		{ID: "", Severity: "Low", FixAvailable: true},
		{ID: "CVE-1", Severity: "Critical"},
	}
	want := []VulnerabilityRef{
		{ID: "", Severity: "High", FixAvailable: false},
		{ID: "", Severity: "Low", FixAvailable: true},
		{ID: "CVE-1", Severity: "Critical"},
	}
	got := mergeVulnerabilities(in)
	if len(got) != len(want) {
		t.Fatalf("mergeVulnerabilities() = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mergeVulnerabilities()[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestMergeVulnerabilities_EmptyIDOrderIsDeterministic(t *testing.T) {
	in := []VulnerabilityRef{
		{ID: "", Severity: "Low", FixAvailable: true},
		{ID: "", Severity: "High", FixAvailable: false},
		{ID: "", Severity: "High", FixAvailable: true},
	}
	want := []VulnerabilityRef{
		{ID: "", Severity: "High", FixAvailable: true},
		{ID: "", Severity: "High", FixAvailable: false},
		{ID: "", Severity: "Low", FixAvailable: true},
	}
	got := mergeVulnerabilities(in)
	if len(got) != len(want) {
		t.Fatalf("mergeVulnerabilities() = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mergeVulnerabilities()[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	rev := make([]VulnerabilityRef, len(in))
	for i, v := range in {
		rev[len(in)-1-i] = v
	}
	gotRev := mergeVulnerabilities(rev)
	for i := range want {
		if gotRev[i] != want[i] {
			t.Errorf("reversed mergeVulnerabilities()[%d] = %+v, want %+v", i, gotRev[i], want[i])
		}
	}
}

func TestCorrelateIdentity_EmptyIDFindingsStaySeparate(t *testing.T) {
	idx := rbacgraph.NewIndex(nil, nil, nil, nil, []corev1.ServiceAccount{saObj("shop", "sa")})
	w := wl("shop", "Deployment", "api")
	in := []VulnerabilityRef{
		{ID: "", Severity: "High", FixAvailable: false},
		{ID: "", Severity: "Low", FixAvailable: true},
	}
	got := correlateOne(t, IdentityInput{
		Workloads:  []WorkloadVulns{{Workload: w, Vulnerabilities: in}},
		Identities: map[vulnexposure.Workload]WorkloadIdentity{w: explicit("shop", "sa")},
		RBAC:       completeRBAC(idx),
	})
	if len(got.Vulnerabilities) != 2 || got.Vulnerabilities[0] != in[0] || got.Vulnerabilities[1] != in[1] {
		t.Fatalf("Vulnerabilities = %+v, want both empty-ID findings kept", got.Vulnerabilities)
	}
}
