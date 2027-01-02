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

// keepScansOffTheLocalStore keeps a scan out of the real local store, where a
// downloaded framework is cached and the saved account is read from.
func keepScansOffTheLocalStore(t *testing.T) {
	t.Helper()
	originalStore, originalCloudAPI := getter.DefaultLocalStore, getter.GetKSCloudAPIConnector()
	getter.DefaultLocalStore = t.TempDir()
	getter.SetKSCloudAPIConnector(nil)
	t.Cleanup(func() {
		getter.DefaultLocalStore = originalStore
		getter.SetKSCloudAPIConnector(originalCloudAPI)
	})
}

// scanWithArtifacts scans a Pod for the NSA framework.
func scanWithArtifacts(t *testing.T, configure func(*cautils.ScanInfo)) (*resultshandling.ResultsHandler, error) {
	t.Helper()
	keepScansOffTheLocalStore(t)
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
		{name: "only a control", files: map[string]string{"c-0057.json": `{"name":"Privileged container","controlID":"C-0057"}`}},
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

// A scan of all frameworks caches every control next to the frameworks. The next
// one must not take them for frameworks.
func TestScanOfAllFrameworksWorksAgainFromItsOwnCache(t *testing.T) {
	keepScansOffTheCluster(t)
	releases := newRegolibraryReleases(t)
	dir := writeArtifactsDirectory(t, nil)

	for range 2 {
		results, err := scanWithArtifacts(t, func(scanInfo *cautils.ScanInfo) {
			getter.DefaultLocalStore = dir // where the scan caches its policies
			scanInfo.UseArtifactsFrom = dir
			scanInfo.ArtifactsFromCache = true
			scanInfo.ScanAll = true
		})

		require.NoError(t, err)
		frameworks := results.GetData().Report.SummaryDetails.Frameworks
		require.Len(t, frameworks, 1)
		assert.Equal(t, "NSA", frameworks[0].Name)
		assert.FileExists(t, filepath.Join(dir, "nsa.json"))
		assert.FileExists(t, filepath.Join(dir, "c-0005.json"))
	}
	assert.Equal(t, 1, releases.downloads("v2"))
}

// A scan of a control leaves that control in the cache. The framework scans after
// it must work as they do without it.
func TestFrameworkScanIgnoresAControlInTheArtifactsCache(t *testing.T) {
	control, err := os.ReadFile(filepath.Join("..", "cautils", "getter", "testdata", "C-0001.json"))
	require.NoError(t, err)
	nsa, err := os.ReadFile(filepath.Join("..", "cautils", "getter", "testdata", "NSA.json"))
	require.NoError(t, err)

	for _, tc := range []struct {
		name          string
		files         map[string]string
		scanAll       bool
		wantDownloads int
	}{
		{name: "one framework, not cached", files: map[string]string{"c-0001.json": string(control)}, wantDownloads: 1},
		{name: "all frameworks, none cached", files: map[string]string{"c-0001.json": string(control)}, scanAll: true, wantDownloads: 1},
		{name: "all frameworks, one cached", files: map[string]string{"c-0001.json": string(control), "nsa.json": string(nsa)}, scanAll: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepScansOffTheCluster(t)
			releases := newRegolibraryReleases(t)
			dir := writeArtifactsDirectory(t, tc.files)

			results, err := scanWithArtifacts(t, func(scanInfo *cautils.ScanInfo) {
				scanInfo.UseArtifactsFrom = dir
				scanInfo.ArtifactsFromCache = true
				scanInfo.ScanAll = tc.scanAll
			})

			require.NoError(t, err)
			frameworks := results.GetData().Report.SummaryDetails.Frameworks
			require.Len(t, frameworks, 1)
			assert.Equal(t, "NSA", frameworks[0].Name)
			assert.Equal(t, tc.wantDownloads, releases.downloads("v2"))
		})
	}
}

// A control scan still takes the control from the artifacts directory.
func TestControlScanUsesAControlInTheArtifactsDirectory(t *testing.T) {
	control, err := os.ReadFile(filepath.Join("..", "cautils", "getter", "testdata", "C-0001.json"))
	require.NoError(t, err)
	keepScansOffTheCluster(t)
	keepScansOffTheLocalStore(t)
	releases := newRegolibraryReleases(t)
	scanInfo := &cautils.ScanInfo{
		InputPatterns:    []string{writePodManifest(t)},
		Local:            true,
		UseArtifactsFrom: writeArtifactsDirectory(t, map[string]string{"c-0001.json": string(control)}),
	}
	scanInfo.SetScanType(cautils.ScanTypeControl)
	scanInfo.Submit.SetBool(false)

	results, err := NewKubescape(context.Background()).Scan(scanInfo, cautils.BuildPolicyIdentifiers([]string{"C-0001"}, apisv1.KindControl))

	require.NoError(t, err)
	assert.Contains(t, results.GetData().Report.SummaryDetails.Controls, "C-0001")
	assert.Zero(t, releases.totalRequests())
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
