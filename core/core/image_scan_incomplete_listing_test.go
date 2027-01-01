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

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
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

// An explicit discard sink suppresses both the report and the scan UI,
// regardless of listing completeness or logging level.
func TestPublishImageScanResults_DiscardedOutput(t *testing.T) {
	previousLevel := logger.L().GetLevel()
	t.Cleanup(func() {
		_ = logger.L().SetLevel(previousLevel)
	})

	incomplete := errors.New("GHCR image listing incomplete")

	for _, tc := range []struct {
		name    string
		listing error
		output  string
	}{
		{"complete", nil, os.DevNull},
		{"incomplete", incomplete, os.DevNull},
		{"complete_padded", nil, "  " + os.DevNull + "  "},
		{"incomplete_padded", incomplete, "  " + os.DevNull + "  "},
	} {
		for _, level := range []helpers.Level{
			helpers.InfoLevel,
			helpers.WarningLevel,
		} {
			t.Run(tc.name+"/"+level.String(), func(t *testing.T) {
				require.NoError(t, logger.L().SetLevel(level.String()))

				stdout, err := os.Create(
					filepath.Join(t.TempDir(), "stdout"),
				)
				require.NoError(t, err)
				t.Cleanup(func() { _ = stdout.Close() })

				previousStdout := os.Stdout
				os.Stdout = stdout
				t.Cleanup(func() {
					os.Stdout = previousStdout
				})

				scanInfo := &cautils.ScanInfo{
					Format: printer.JsonFormat,
					Output: tc.output,
				}

				published, err := publishImageScanResults(
					context.Background(),
					imageScanResults("nginx:1.27"),
					scanInfo,
					true,
					tc.listing,
				)

				os.Stdout = previousStdout

				require.True(t, published)
				require.ErrorIs(t, err, tc.listing)

				assert.Equal(t, printer.JsonFormat, scanInfo.Format)
				assert.Equal(t, tc.output, scanInfo.Output)

				out, err := os.ReadFile(stdout.Name())
				require.NoError(t, err)

				assert.Empty(t, string(out),
					"discard sink must not publish findings to stdout")
			})
		}
	}
}
