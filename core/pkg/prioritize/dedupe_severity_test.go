package prioritize

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The same CVE can be read from a full report and a filtered report with
// different severities. Dedupe must keep the highest severity regardless of
// which report was loaded first.
func TestDedupeKeepsHighestSeverityRegardlessOfOrder(t *testing.T) {
	low := Finding{ID: "CVE-1", Package: "openssl", Version: "3.0.1", Severity: "Low"}
	critical := Finding{ID: "CVE-1", Package: "openssl", Version: "3.0.1", Severity: "Critical"}

	for _, tc := range []struct {
		name     string
		findings []Finding
	}{
		{"low first", []Finding{low, critical}},
		{"critical first", []Finding{critical, low}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deduped := dedupe(tc.findings)
			require.Len(t, deduped, 1)
			assert.Equal(t, vulnexposure.SeverityCritical, vulnexposure.ParseSeverity(deduped[0].Severity))

			ranked := Rank([]WorkloadInput{{Workload: wl("ns", "app"), Findings: tc.findings}}, DefaultWeights(), 5)
			require.Len(t, ranked, 1)
			assert.Equal(t, 73, ranked[0].Score)
			assert.Equal(t, "Critical", ranked[0].TopFindings[0].Severity)
			assert.Equal(t, 1, ranked[0].Counts.Total)
		})
	}
}
