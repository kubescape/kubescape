package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baselineImageMatch(id, severity, name, version string) match.Match {
	return match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: id, Namespace: "debian:distro:debian:12"},
			Metadata:  &vulnerability.Metadata{ID: id, Severity: severity},
		},
		Package: pkg.Package{
			ID:      pkg.ID(name + version + id),
			Name:    name,
			Version: version,
			Type:    "deb",
			PURL:    "pkg:deb/debian/" + name + "@" + version + "?distro=debian-12",
		},
	}
}

func imageScanResults(image string, matches ...match.Match) *resultshandling.ResultsHandler {
	results := resultshandling.NewResultsHandler(nil, nil, nil)
	packages := make([]pkg.Package, 0, len(matches))
	for _, m := range matches {
		packages = append(packages, m.Package)
	}
	results.ImageScanData = []cautils.ImageScanData{{Image: image, Matches: match.NewMatches(matches...), Packages: packages}}
	return results
}

func writeImageBaseline(t *testing.T, results *resultshandling.ResultsHandler) string {
	t.Helper()
	var report bytes.Buffer
	require.NoError(t, printerv2.WriteImageScanJSON(&report, results.ImageScanData))
	path := filepath.Join(t.TempDir(), "baseline.json")
	require.NoError(t, os.WriteFile(path, report.Bytes(), 0600))
	return path
}

func TestEnforceImageBaseline(t *testing.T) {
	carried := baselineImageMatch("CVE-2024-0001", "High", "openssl", "3.0.11")
	upgraded := baselineImageMatch("CVE-2024-0001", "High", "openssl", "3.0.13")
	fixed := baselineImageMatch("CVE-2024-0002", "Critical", "zlib", "1.2.13")
	introducedCritical := baselineImageMatch("CVE-2024-0003", "Critical", "curl", "7.88.1")
	introducedMedium := baselineImageMatch("CVE-2024-0004", "Medium", "tar", "1.34")

	baseline := writeImageBaseline(t, imageScanResults("app:1.0", carried, fixed))
	head := imageScanResults("app:1.1", upgraded, introducedCritical, introducedMedium)

	tests := []struct {
		name      string
		failOnNew bool
		threshold string
		wantErr   string
	}{
		{name: "reports drift without failing", failOnNew: false},
		{name: "fails on any new vulnerability", failOnNew: true, wantErr: `baseline drift: found 2 new vulnerability(ies) at or above baseline severity threshold "all"`},
		{name: "counts only new vulnerabilities at the threshold", failOnNew: true, threshold: "high", wantErr: `baseline drift: found 1 new vulnerability(ies) at or above baseline severity threshold "high"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			scanInfo := &cautils.ScanInfo{Baseline: baseline, BaselineFailOnNew: tt.failOnNew, BaselineSeverityThreshold: tt.threshold}

			err := enforceImageBaseline(head, scanInfo, true, &out)

			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.wantErr)
			}
			assert.Contains(t, out.String(), "Baseline vulnerability drift:")
			assert.Contains(t, out.String(), "CVE-2024-0003")
			assert.Contains(t, out.String(), "CVE-2024-0002")
			assert.Contains(t, out.String(), "2 new, 1 resolved, 1 unchanged")
		})
	}
}

func TestEnforceImageBaseline_PassesWhenNothingIsNew(t *testing.T) {
	carried := baselineImageMatch("CVE-2024-0001", "Critical", "openssl", "3.0.11")
	baseline := writeImageBaseline(t, imageScanResults("app:1.0", carried))

	var out bytes.Buffer
	scanInfo := &cautils.ScanInfo{Baseline: baseline, BaselineFailOnNew: true}
	require.NoError(t, enforceImageBaseline(imageScanResults("app:1.1", carried), scanInfo, true, &out))
	assert.Contains(t, out.String(), "0 new, 0 resolved, 1 unchanged")
}

func TestEnforceImageBaseline_WithoutBaselineIsNoop(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, enforceImageBaseline(imageScanResults("app:1.0"), &cautils.ScanInfo{BaselineFailOnNew: true}, true, &out))
	assert.Empty(t, out.String())
}

func TestEnforceImageBaseline_SkipsPartialScans(t *testing.T) {
	carried := baselineImageMatch("CVE-2024-0001", "Critical", "openssl", "3.0.11")
	baseline := writeImageBaseline(t, imageScanResults("app:1.0", carried))

	var out bytes.Buffer
	err := enforceImageBaseline(imageScanResults("app:1.1"), &cautils.ScanInfo{Baseline: baseline}, false, &out)
	require.ErrorContains(t, err, "baseline comparison skipped: not every image was scanned")
	assert.Empty(t, out.String())
}

func TestEnforceImageBaseline_RejectsPostureBaseline(t *testing.T) {
	baseline := filepath.Join(t.TempDir(), "posture.json")
	require.NoError(t, os.WriteFile(baseline, []byte(`{"summaryDetails":{},"results":[]}`), 0600))

	var out bytes.Buffer
	err := enforceImageBaseline(imageScanResults("app:1.0"), &cautils.ScanInfo{Baseline: baseline, BaselineFailOnNew: true}, true, &out)
	require.ErrorContains(t, err, "is not an image vulnerability report")
	assert.Empty(t, out.String())
}

func TestValidateOutputPrinters_ImageScanMustNotOverwriteBaseline(t *testing.T) {
	baseline := filepath.Join(t.TempDir(), "app-main.json")
	require.NoError(t, os.WriteFile(baseline, []byte(`{"matches":[]}`), 0600))

	err := ValidateOutputPrinters(&cautils.ScanInfo{ScanType: cautils.ScanTypeImage, Format: "json", Output: baseline, Baseline: baseline})
	require.ErrorContains(t, err, "would overwrite baseline report")
}
