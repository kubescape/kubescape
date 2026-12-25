package mcpserver

import (
	"encoding/json"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The response-wide warning says that some namespace-less findings were left
// out of the counts. Each row that may be missing such a finding says so
// itself, whatever the excluded finding's loaded state, so a caller can tell
// which counts to read with care. The flag does not change the row's loaded
// state: confirmed evidence stays "yes".
func TestFindWorkloadsByPackageMarksRowsWithAmbiguousExcludedFindings(t *testing.T) {
	selected := wtffMatch("CVE-a", "High", "common", "")
	selected.Artifact.Version = "1"
	selected.Artifact.Type = "maven"
	selected.Artifact.PURL = "pkg:maven/group-a/common@1"
	selected.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-a"}}

	foreign := wtffMatch("CVE-b", "High", "common", "")
	foreign.Artifact.Version = "1"
	foreign.Artifact.Type = "maven"
	foreign.Artifact.PURL = "pkg:maven/group-b/common@1"
	foreign.Artifact.Upstreams = []storagev1.UpstreamPackage{{Name: "source-b"}}

	ambiguous := wtffMatch("CVE-b", "High", "common", "")
	ambiguous.Artifact.Version = "1"
	ambiguous.Artifact.Type = "maven"
	ambiguous.Artifact.PURL = "pkg:maven/common@1"

	reports := []*storagev1.VulnerabilityManifest{
		// The excluded finding is in the filtered report (loaded), and so is
		// the selected package's own finding.
		workloadReport("prod", "loaded-excluded", "sha-a", true, "complete", ambiguous, selected),
		imageReport("sha-a", selected, foreign),
		// The excluded finding is only in the image's report of a completed
		// profile (not loaded).
		workloadReport("prod", "unloaded-excluded", "sha-b", true, "complete", selected),
		imageReport("sha-b", selected, foreign, ambiguous),
		// Nothing is ambiguous: one package copy, one namespace.
		workloadReport("prod", "clean", "sha-c", true, "complete", selected),
		imageReport("sha-c", selected),
	}

	result := callFindWorkloadsRaw(t, reports, map[string]any{"package": "source-a"})
	require.False(t, result.IsError, toolResultText(t, result))
	// Printed with -v, so the same command shows the response on any branch.
	t.Logf("response: %s", toolResultText(t, result))
	var out struct {
		Note     string           `json:"note"`
		Warnings []string         `json:"warnings"`
		Items    []map[string]any `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	assert.Equal(t, findWorkloadsByPackageNote, out.Note)
	assert.Contains(t, out.Note, "warnings")
	assert.Contains(t, out.Note, "ambiguous_findings_excluded")
	assert.Contains(t, out.Note, "might belong")
	assert.NotEmpty(t, out.Warnings)
	rows := map[string]map[string]any{}
	for _, item := range out.Items {
		rows[item["name"].(string)] = item
	}
	require.Len(t, rows, 3)

	for _, name := range []string{"loaded-excluded", "unloaded-excluded"} {
		assert.Equal(t, true, rows[name]["ambiguous_findings_excluded"], "%s: the row says a finding may be missing from its count", name)
		assert.EqualValues(t, 1, rows[name]["vulnerabilities"], "%s: the excluded finding is not counted", name)
	}
	assert.Equal(t, "yes", rows["loaded-excluded"]["loaded"], "confirmed loaded evidence is kept")
	assert.NotContains(t, rows["clean"], "ambiguous_findings_excluded", "a row with nothing excluded carries no flag")
}
