package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeArtifactsDirectory writes an artifacts directory that has everything but
// a framework, plus the given files.
func writeArtifactsDirectory(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, contents string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600))
	}
	write(cautils.LocalControlInputsFilename, `{"probe":["value"]}`)
	write(cautils.LocalExceptionsFilename, `[]`)
	write(cautils.LocalAttackTracksFilename, `[]`)
	for name, contents := range files {
		write(name, contents)
	}
	return dir
}

// scanWithArtifacts scans a Pod for the NSA framework. It keeps the scan out of
// the real local store, where a downloaded framework is cached and the saved
// account is read from.
func scanWithArtifacts(t *testing.T, configure func(*cautils.ScanInfo)) (*resultshandling.ResultsHandler, error) {
	t.Helper()
	originalStore, originalCloudAPI := getter.DefaultLocalStore, getter.GetKSCloudAPIConnector()
	getter.DefaultLocalStore = t.TempDir()
	getter.SetKSCloudAPIConnector(nil)
	t.Cleanup(func() {
		getter.DefaultLocalStore = originalStore
		getter.SetKSCloudAPIConnector(originalCloudAPI)
	})
	scanInfo := &cautils.ScanInfo{
		InputPatterns: []string{writePodManifest(t)},
		Local:         true,
		FrameworkScan: true,
	}
	scanInfo.SetScanType(cautils.ScanTypeFramework)
	scanInfo.Submit.SetBool(false)
	configure(scanInfo)
	return NewKubescape(context.Background()).Scan(scanInfo, cautils.BuildPolicyIdentifiers([]string{"nsa"}, apisv1.KindFramework))
}

// --use-artifacts-from is for offline use, so a directory it cannot take a
// framework from fails the scan. It must not run with a downloaded one instead.
func TestScanDoesNotDownloadPoliciesWhenTheArtifactsDirectoryHasNoFramework(t *testing.T) {
	const maxFileSize = 4096
	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{name: "no framework file"},
		{name: "framework file is not valid JSON", files: map[string]string{"nsa.json": `{"name":"NSA",`}},
		{name: "framework without a name", files: map[string]string{"nsa.json": `{"controls":[]}`}},
		{name: "framework file over the size limit", files: map[string]string{"nsa.json": `{"name":"NSA","controls":[]}` + strings.Repeat(" ", maxFileSize)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepScansOffTheCluster(t)
			releases := newRegolibraryReleases(t)
			t.Setenv(cautils.MaxFileSizeEnvVar, "4096")
			dir := writeArtifactsDirectory(t, tc.files)

			_, err := scanWithArtifacts(t, func(scanInfo *cautils.ScanInfo) { scanInfo.UseArtifactsFrom = dir })

			assert.ErrorContains(t, err, "no usable framework")
			assert.Zero(t, releases.totalRequests(), "the scan asked the release for its policies")
		})
	}
}

// A directory with another framework is not a reason to download the one asked for.
func TestScanDoesNotDownloadAFrameworkTheArtifactsDirectoryLacks(t *testing.T) {
	keepScansOffTheCluster(t)
	releases := newRegolibraryReleases(t)
	dir := writeArtifactsDirectory(t, map[string]string{"mitre.json": `{"name":"MITRE","controls":[]}`})

	_, err := scanWithArtifacts(t, func(scanInfo *cautils.ScanInfo) { scanInfo.UseArtifactsFrom = dir })

	assert.Error(t, err)
	assert.Zero(t, releases.totalRequests())
}

// The HTTP handler points UseArtifactsFrom at its own cache, which starts empty.
func TestScanDownloadsPoliciesWhenTheArtifactsCacheHasNoFramework(t *testing.T) {
	keepScansOffTheCluster(t)
	releases := newRegolibraryReleases(t)
	dir := writeArtifactsDirectory(t, nil)

	results, err := scanWithArtifacts(t, func(scanInfo *cautils.ScanInfo) {
		scanInfo.UseArtifactsFrom = dir
		scanInfo.ArtifactsFromCache = true
	})

	require.NoError(t, err)
	assert.NotEmpty(t, results.GetData().Report.SummaryDetails.Controls)
	assert.Equal(t, 1, releases.downloads("v2"))
}

// The other artifacts can still come from a directory without a framework when
// --use-from names one.
func TestScanTakesTheFrameworkFromUseFromWhenTheArtifactsDirectoryHasNone(t *testing.T) {
	keepScansOffTheCluster(t)
	releases := newRegolibraryReleases(t)
	dir := writeArtifactsDirectory(t, nil)

	results, err := scanWithArtifacts(t, func(scanInfo *cautils.ScanInfo) {
		scanInfo.UseArtifactsFrom = dir
		scanInfo.UseFrom = []string{filepath.Join("..", "cautils", "getter", "testdata", "NSA.json")}
	})

	require.NoError(t, err)
	assert.NotEmpty(t, results.GetData().Report.SummaryDetails.Controls)
	assert.Zero(t, releases.totalRequests())
}

func TestScanWithPartialArtifactCache(t *testing.T) {
	for _, tc := range []struct {
		name, first, next string
		kind              apisv1.NotificationPolicyKind
	}{
		{"controls", "C-0012", "C-0016", apisv1.KindControl},
		{"frameworks", "nsa", "mitre", apisv1.KindFramework},
		{"metrics", "nsa", "", apisv1.KindFramework},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepScansOffTheCluster(t)
			releases := newRegolibraryReleases(t, "MITRE")
			previous := getter.DefaultLocalStore
			getter.DefaultLocalStore = writeArtifactsDirectory(t, nil)
			t.Cleanup(func() { getter.DefaultLocalStore = previous })
			pod := writePodManifest(t)
			scan := func(name string) *resultshandling.ResultsHandler {
				t.Helper()
				info := &cautils.ScanInfo{
					InputPatterns: []string{pod}, Local: true,
					UseArtifactsFrom: getter.DefaultLocalStore, ArtifactsFromCache: true,
					FrameworkScan: tc.kind == apisv1.KindFramework,
					ScanAll:       name == "", // /v1/metrics without a frameworks parameter
				}
				if info.FrameworkScan {
					info.SetScanType(cautils.ScanTypeFramework)
				} else {
					info.SetScanType(cautils.ScanTypeControl)
				}
				info.Submit.SetBool(false)
				results, err := NewKubescape(context.Background()).Scan(info, cautils.BuildPolicyIdentifiers([]string{name}, tc.kind))
				require.NoError(t, err)
				return results
			}
			scan(tc.first)
			scan(tc.first)
			require.Equal(t, 1, releases.downloads("v2"), "reuse the cached policy")
			summary := scan(tc.next).GetData().Report.SummaryDetails
			if tc.kind == apisv1.KindControl {
				assert.Contains(t, summary.Controls, tc.next)
			} else {
				var names []string
				for _, framework := range summary.Frameworks {
					names = append(names, strings.ToLower(framework.Name))
				}
				assert.Contains(t, names, "mitre")
				if tc.next == "" {
					assert.Contains(t, names, "nsa")
				}
			}
		})
	}
}
