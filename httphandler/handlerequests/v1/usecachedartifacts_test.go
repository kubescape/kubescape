package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useCachedArtifacts in a scan request decides whether the scan loads the cached
// framework files, whatever KS_DOWNLOAD_ARTIFACTS says. An offline server has
// nothing to download from, so it keeps using the local files.
func TestScanRequestUseCachedArtifacts(t *testing.T) {
	const target = `"targetType":"framework","targetNames":["nsa"]`
	cases := []struct {
		name      string
		download  string
		offline   bool
		body      string
		wantCache bool
	}{
		{"not set uses the cache by default", "false", false, `{` + target + `}`, true},
		{"true uses the cache", "false", false, `{` + target + `,"useCachedArtifacts":true}`, true},
		{"false does not use the cache", "false", false, `{` + target + `,"useCachedArtifacts":false}`, false},
		{"not set follows KS_DOWNLOAD_ARTIFACTS", "true", false, `{` + target + `}`, false},
		{"true overrides KS_DOWNLOAD_ARTIFACTS", "true", false, `{` + target + `,"useCachedArtifacts":true}`, true},
		{"false on an offline server still uses the local files", "false", true, `{` + target + `,"useCachedArtifacts":false}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("KS_DOWNLOAD_ARTIFACTS", c.download)
			originalStore := getter.DefaultLocalStore
			getter.DefaultLocalStore = t.TempDir()
			t.Cleanup(func() { getter.DefaultLocalStore = originalStore })
			cached := filepath.Join(getter.DefaultLocalStore, "nsa.json")
			require.NoError(t, os.WriteFile(cached, []byte(`{"name":"NSA","controls":[]}`), 0o600))

			useFrom := frameworkFilesOfScan(t, c.offline, c.body)
			t.Logf("KS_DOWNLOAD_ARTIFACTS=%s offline=%v body=%s -> loads the cached framework: %v", c.download, c.offline, c.body, len(useFrom) > 0)
			if c.wantCache {
				assert.Equal(t, []string{cached}, useFrom)
			} else {
				assert.Empty(t, useFrom)
			}
		})
	}
}

// frameworkFilesOfScan posts body to /v1/scan and returns the local framework
// files the scan would load.
func frameworkFilesOfScan(t *testing.T, offline bool, body string) []string {
	t.Helper()
	withTempOutputDirs(t)
	originalScan := scanImpl
	t.Cleanup(func() { scanImpl = originalScan })
	var useFrom []string
	scanImpl = func(ctx context.Context, scanInfo *cautils.ScanInfo, ids []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		if err := scanInfo.Init(ctx, ids); err != nil {
			return nil, err
		}
		useFrom = scanInfo.UseFrom
		resolved, _ := printer.ResolveOutputFile(scanInfo.Format, scanInfo.Output, "")
		return nil, os.WriteFile(resolved, []byte("{}"), 0o600)
	}

	h := NewHTTPHandler(offline)
	w := httptest.NewRecorder()
	h.Scan(w, httptest.NewRequest(http.MethodPost, "/v1/scan?wait=true", strings.NewReader(body)))
	// Shutdown waits for the scan worker, so useFrom is safe to read after it.
	require.NoError(t, h.Shutdown(context.Background(), 5*time.Second))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return useFrom
}
