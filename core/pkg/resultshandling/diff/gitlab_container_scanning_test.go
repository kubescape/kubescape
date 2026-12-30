package diff

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrintVulnerabilityGitLabContainerScanning(t *testing.T) {
	cs := &VulnerabilityChangeSet{
		BaseImages: []string{"nginx:1.26"},
		HeadImages: []string{"nginx:1.27"},
		New: []VulnerabilityChange{
			{ID: "CVE-LOW", Severity: "Low", Package: "zlib", Version: "1.0"},
			{ID: "CVE-CRIT", Severity: "Critical", Package: "openssl", Version: "3.0.1", Type: "deb", FixedIn: []string{"3.0.2"}},
		},
		Resolved: []VulnerabilityChange{
			{ID: "CVE-RES", Severity: "Critical", Package: "curl", Version: "8.0.0"},
		},
	}

	var out bytes.Buffer
	require.NoError(t, PrintVulnerabilityGitLabContainerScanning(&out, cs, "High"))

	var report diffGitLabContainerScanningReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))

	assert.Equal(t, diffGitLabVer, report.Version)
	assert.Equal(t, "container_scanning", report.Scan.Type)
	assert.Equal(t, "success", report.Scan.Status)
	require.Len(t, report.Vulnerabilities, 1, "only High+ new vulnerabilities must be emitted")

	v := report.Vulnerabilities[0]
	assert.Equal(t, "CVE-CRIT in openssl", v.Name)
	assert.Equal(t, "Critical", v.Severity)
	assert.Equal(t, "Upgrade openssl to 3.0.2", v.Solution)
	assert.Equal(t, "nginx:1.27", v.Location.Image)
	assert.Equal(t, "openssl", v.Location.Dependency.Package.Name)
	assert.Equal(t, "3.0.1", v.Location.Dependency.Version)
	require.Len(t, v.Identifiers, 1)
	assert.Equal(t, "CVE-CRIT", v.Identifiers[0].Value)
	assert.NotEmpty(t, v.ID)
}

func TestPrintVulnerabilityGitLabContainerScanning_Empty(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, PrintVulnerabilityGitLabContainerScanning(&out, &VulnerabilityChangeSet{}, ""))

	var report diffGitLabContainerScanningReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	assert.NotNil(t, report.Vulnerabilities)
	assert.Empty(t, report.Vulnerabilities)
}

func TestPrintVulnerabilityGitLabContainerScanning_MultiImageProvenanceAndGHSA(t *testing.T) {
	baseJSON := []byte(`{"matches":[],"source":{"type":"image","target":"nginx:1.26"}}`)
	headJSON := []byte(`[
		{"matches":[],"source":{"type":"image","target":"nginx:1.27"}},
		{"matches":[{"vulnerability":{"id":"GHSA-1234-5678-90ab","severity":"High"},"artifact":{"name":"stdlib","version":"1.22.0","type":"go-module","purl":"pkg:golang/stdlib@1.22.0"}}],"source":{"type":"image","target":"redis:7.2"}}
	]`)

	_, _, cs, err := CompareReportsFromJSON(baseJSON, headJSON, Options{})
	require.NoError(t, err)
	require.NotNil(t, cs)

	var out bytes.Buffer
	require.NoError(t, PrintVulnerabilityGitLabContainerScanning(&out, cs, "High"))

	var report diffGitLabContainerScanningReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	require.Len(t, report.Vulnerabilities, 1)

	v := report.Vulnerabilities[0]
	assert.Equal(t, "redis:7.2", v.Location.Image)
	require.Len(t, v.Identifiers, 1)
	assert.Equal(t, "ghsa", v.Identifiers[0].Type)
}

func TestPrintVulnerabilityGitLabContainerScanning_KeepsHighestSeverityFindingTogether(t *testing.T) {
	base := writeJSONReport(t, imageDocument("base:1"))
	low := json.RawMessage(`{"source":{"target":"example/worker:a"},"matches":[{"artifact":{"name":"sample","version":"1","type":"deb","purl":"pkg:deb/sample@1"},"vulnerability":{"id":"DEMO-1","severity":"Low","fix":{"versions":["1.1"]}}}]}`)
	critical := json.RawMessage(`{"source":{"target":"example/api:b"},"matches":[{"artifact":{"name":"sample","version":"2","type":"deb","purl":"pkg:deb/sample@2"},"vulnerability":{"id":"DEMO-1","severity":"Critical","fix":{"versions":["2.1"]}}}]}`)

	for _, tt := range []struct {
		name string
		head []json.RawMessage
	}{
		{"low first", []json.RawMessage{low, critical}},
		{"critical first", []json.RawMessage{critical, low}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cs, err := ComputeVulnerabilities(base, writeJSONReport(t, tt.head))
			require.NoError(t, err)

			var out bytes.Buffer
			require.NoError(t, PrintVulnerabilityGitLabContainerScanning(&out, cs, "critical"))
			var report diffGitLabContainerScanningReport
			require.NoError(t, json.Unmarshal(out.Bytes(), &report))
			require.Len(t, report.Vulnerabilities, 1)

			finding := report.Vulnerabilities[0]
			assert.Equal(t, "Critical", finding.Severity)
			assert.Equal(t, "example/api:b", finding.Location.Image)
			assert.Equal(t, "2", finding.Location.Dependency.Version)
			assert.Equal(t, "Upgrade sample to 2.1", finding.Solution)
		})
	}
}

func TestPrintVulnerabilityGitLabContainerScanning_BackfillsDuplicateImage(t *testing.T) {
	base := writeJSONReport(t, imageDocument("nginx:1.26"))
	finding := testMatch{"CVE-TEST", "High", "curl", "1.0", "apk", nil}
	head := writeJSONReport(t, []any{
		imageDocument("nginx:1.27"),
		imageDocument("", finding),
		imageDocument("redis:7.2", finding),
		imageDocument("redis:7.4", finding),
	})
	cs, err := ComputeVulnerabilities(base, head)
	require.NoError(t, err)

	var out bytes.Buffer
	require.NoError(t, PrintVulnerabilityGitLabContainerScanning(&out, cs, ""))
	var report diffGitLabContainerScanningReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &report))
	require.Len(t, report.Vulnerabilities, 1)
	assert.Equal(t, "redis:7.2", report.Vulnerabilities[0].Location.Image)
}

func TestPrintVulnerabilityGitLabContainerScanning_UnknownImageInMixedScan(t *testing.T) {
	base := writeJSONReport(t, imageDocument("clean:1"))
	unnamed := imageDocument("", testMatch{"CVE-TEST", "High", "busybox", "1.0", "apk", nil})
	render := func(documents any) diffGitLabContainerVuln {
		t.Helper()
		cs, err := ComputeVulnerabilities(base, writeJSONReport(t, documents))
		require.NoError(t, err)
		var out bytes.Buffer
		require.NoError(t, PrintVulnerabilityGitLabContainerScanning(&out, cs, ""))
		var report diffGitLabContainerScanningReport
		require.NoError(t, json.Unmarshal(out.Bytes(), &report))
		require.Len(t, report.Vulnerabilities, 1)
		return report.Vulnerabilities[0]
	}

	alone := render(unnamed)
	require.Equal(t, "unknown:latest", alone.Location.Image)
	mixed := render([]any{imageDocument("clean:1"), unnamed})
	assert.Equal(t, alone.Location.Image, mixed.Location.Image)
	assert.Equal(t, alone.ID, mixed.ID)
}
