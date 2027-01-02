package imagescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A mirror that stops sending must not keep a canceled scan waiting.
func TestNewScanServiceWithContext_CancelStopsAStalledDownload(t *testing.T) {
	_, description := cachedVulnerabilityDB(t)
	for _, stalledPath := range []string{"/latest.json", "/db.tar.gz"} {
		t.Run(stalledPath, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != stalledPath {
					latest := distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.gz", Checksum: "sha256:" + strings.Repeat("0", 64)}}
					assert.NoError(t, latest.Write(w))
					return
				}
				w.Header().Set("Content-Length", "1000")
				w.WriteHeader(http.StatusOK)
				_ = http.NewResponseController(w).Flush()
				cancel()
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer mirror.Close()
			defer close(release)
			installCfg := installation.Config{DBRootDir: t.TempDir()}

			result := make(chan error, 1)
			go func() {
				_, err := NewScanServiceWithContext(ctx, distribution.Config{LatestURL: mirror.URL + "/latest.json"}, installCfg, true, nil, true)
				result <- err
			}()

			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(10 * time.Second):
				t.Fatal("still waiting for the mirror 10 seconds after the cancellation")
			}
			left, err := os.ReadDir(installCfg.DBRootDir)
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}
}
