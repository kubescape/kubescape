//go:build linux

package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/require"
)

func TestCancelledReportHTTPAfterDirectoryCleanupError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory permissions do not restrict root")
	}
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	t.Cleanup(func() { _ = os.Chmod(OutputDir, 0o700) })
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte("{}"), 0o600))
		require.NoError(t, os.Chmod(OutputDir, 0o500))
		return nil, nil
	})
	setFinishHook(t, &testHookBeforeFinish, func(scanID string) { require.True(t, h.state.cancel(scanID)) })
	runWithCallback(t, h, id)
	require.FileExists(t, results, "cleanup must leave the report in the read-only directory")
	w := httptest.NewRecorder()
	h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id+"&keep=true", nil))
	t.Logf("GET /v1/results returned %d", w.Code)
	require.Equal(t, http.StatusNoContent, w.Code)
}
