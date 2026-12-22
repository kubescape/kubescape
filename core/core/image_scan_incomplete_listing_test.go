package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublishImageScanResults_IncompleteListing(t *testing.T) {
	incomplete := errors.New("GHCR image listing incomplete")

	for _, tc := range []struct {
		name    string
		listing error
	}{
		{"complete", nil},
		{"incomplete", incomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var notified atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { notified.Add(1) }))
			t.Cleanup(srv.Close)

			results := imageScanResults("nginx:1.27")
			report := filepath.Join(t.TempDir(), "report.json")
			scanInfo := &cautils.ScanInfo{
				Format:     printer.JsonFormat,
				Output:     report,
				NotifyURLs: []string{srv.URL},
				Baseline:   writeImageBaseline(t, results),
			}

			published, err := publishImageScanResults(context.Background(), results, scanInfo, true, tc.listing)

			require.True(t, published)
			assert.Equal(t, printer.JsonFormat, scanInfo.Format, "the caller's options are restored")
			assert.Equal(t, report, scanInfo.Output)
			if tc.listing == nil {
				require.NoError(t, err)
				assert.FileExists(t, report)
				assert.EqualValues(t, 1, notified.Load())
				return
			}
			assert.ErrorIs(t, err, incomplete)
			assert.ErrorContains(t, err, "baseline comparison skipped")
			_, statErr := os.Stat(report)
			assert.ErrorIs(t, statErr, os.ErrNotExist, "no report may be written")
			assert.Zero(t, notified.Load(), "no notification may be sent")
		})
	}
}
