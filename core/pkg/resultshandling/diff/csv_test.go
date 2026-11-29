package diff

import (
	"bytes"
	"encoding/csv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrintCSV_Posture(t *testing.T) {
	cs := &ChangeSet{
		New: []ControlChange{
			{
				ResourceID:  "apps/v1/default/Deployment/web",
				ControlID:   "C-0017",
				ControlName: "Immutable container filesystem",
				Severity:    "High",
				BaseStatus:  "passed",
				HeadStatus:  "failed",
				Path:        "spec.containers[0]",
				SourcePath:  "deploy/web.yaml",
			},
			{
				ResourceID: "v1/default/Pod/low",
				ControlID:  "C-LOW",
				Severity:   "Low",
				BaseStatus: "passed",
				HeadStatus: "failed",
			},
		},
		Incomparable: []ControlChange{
			{
				ResourceID: "apps/v1/default/Deployment/api",
				ControlID:  "C-CRIT",
				Severity:   "Critical",
				HeadStatus: "failed",
				Reason:     "baseline truncated",
			},
		},
		Resolved: []ControlChange{
			{
				ResourceID: "v1/default/Pod/fixed",
				ControlID:  "C-0012",
				Severity:   "High",
				BaseStatus: "failed",
				HeadStatus: "passed",
			},
		},
	}

	var out bytes.Buffer
	require.NoError(t, PrintCSV(&out, cs, "High"))

	rows, err := csv.NewReader(&out).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 4, "header + 3 High+ rows (Low filtered out)")
	assert.Equal(t, []string{"status", "severity", "controlID", "controlName", "resourceID", "sourcePath", "ruleName", "evidenceType", "path", "baseStatus", "headStatus", "reason"}, rows[0])
	assert.Equal(t, "new", rows[1][0])
	assert.Equal(t, "C-0017", rows[1][2])
	assert.Equal(t, "deploy/web.yaml", rows[1][5])
	assert.Equal(t, "incomparable", rows[2][0])
	assert.Equal(t, "C-CRIT", rows[2][2])
	assert.Equal(t, "resolved", rows[3][0])
	assert.Equal(t, "C-0012", rows[3][2])
}

func TestPrintCSV_NeutralizesFormulaInjection(t *testing.T) {
	cs := &ChangeSet{
		New: []ControlChange{
			{
				ResourceID:  "=cmd|' /C calc'!A0",
				ControlID:   "C-0017",
				ControlName: "+danger",
				Severity:    "High",
				Path:        "@SUM(1+1)",
			},
		},
	}

	var out bytes.Buffer
	require.NoError(t, PrintCSV(&out, cs, ""))

	rows, err := csv.NewReader(&out).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.Equal(t, "text: =cmd|' /C calc'!A0", rows[1][4])
	assert.Equal(t, "text: +danger", rows[1][3])
	assert.Equal(t, "text: @SUM(1+1)", rows[1][8])
}

func TestPrintVulnerabilityCSV(t *testing.T) {
	cs := &VulnerabilityChangeSet{
		New: []VulnerabilityChange{
			{ID: "CVE-LOW", Severity: "Low", Package: "zlib", Version: "1.0"},
			{ID: "CVE-CRIT", Severity: "Critical", Package: "openssl", Version: "3.0.1", Type: "deb", PURL: "pkg:deb/debian/openssl@3.0.1", FixedIn: []string{"3.0.2", "3.0.3"}},
		},
		Resolved: []VulnerabilityChange{
			{ID: "CVE-RES", Severity: "High", Package: "=curl", Version: "8.0.0", Type: "apk"},
		},
	}

	var out bytes.Buffer
	require.NoError(t, PrintVulnerabilityCSV(&out, cs, "High"))

	rows, err := csv.NewReader(&out).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	assert.Equal(t, []string{"status", "severity", "cveID", "package", "version", "type", "purl", "fixedIn"}, rows[0])
	assert.Equal(t, []string{"new", "Critical", "CVE-CRIT", "openssl", "3.0.1", "deb", "pkg:deb/debian/openssl@3.0.1", "3.0.2; 3.0.3"}, rows[1])
	assert.Equal(t, []string{"resolved", "High", "CVE-RES", "text: =curl", "8.0.0", "apk", "", ""}, rows[2])
}
