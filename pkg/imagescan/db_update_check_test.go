package imagescan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const updateFailedWarning = "error updating vulnerability db"

// cachedVulnerabilityDB creates an empty but usable database, as a previous scan
// would have left it, with update checks limited to one an hour.
func cachedVulnerabilityDB(t *testing.T) (installation.Config, v6.Description) {
	t.Helper()
	cfg := installation.Config{DBRootDir: t.TempDir(), UpdateCheckMaxFrequency: time.Hour}
	require.NoError(t, os.MkdirAll(cfg.DBDirectoryPath(), 0o750))
	db, err := v6.NewWriter(v6.Config{DBDirPath: cfg.DBDirectoryPath()})
	require.NoError(t, err)
	require.NoError(t, db.SetDBMetadata())
	require.NoError(t, db.Close())
	description, err := v6.ReadDescription(cfg.DBFilePath())
	require.NoError(t, err)
	metadata, err := json.Marshal(v6.ImportMetadata{Digest: "xxh64:0", ClientVersion: description.SchemaVersion.String()})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.DBDirectoryPath(), v6.ImportMetadataFileName), metadata, 0o600))
	return cfg, *description
}

func checkRecorded(t *testing.T, cfg installation.Config) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(cfg.DBDirectoryPath(), "last_update_check"))
	if err != nil {
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	return err == nil
}

func TestNewVulnerabilityDBWithContext_FailedUpdateCheckWarnsAndUsesTheCache(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		handler http.HandlerFunc
		reason  string
	}{
		{"mirror is down", 0, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, "503"},
		{"mirror does not answer in time", 500 * time.Millisecond, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, "Client.Timeout"},
		{"listing is not valid", 0, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, "unable to parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				tt.handler(w, r)
			}))
			defer mirror.Close()
			installCfg, _ := cachedVulnerabilityDB(t)
			distCfg := distribution.Config{LatestURL: mirror.URL + "/latest.json", CheckTimeout: tt.timeout}
			logs := captureImagescanLogs(t)

			for range 2 {
				provider, status, err := NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, true)
				require.NoError(t, err, "a usable cache must still be used")
				require.NoError(t, provider.Close())
				assert.NoError(t, status.Error)
			}

			assert.Equal(t, 2, strings.Count(logs(), updateFailedWarning))
			assert.Contains(t, logs(), tt.reason)
			assert.False(t, checkRecorded(t, installCfg), "a failed check is not a successful one")
			assert.EqualValues(t, 2, requests.Load(), "the next scan has to check again")
		})
	}
}

func TestNewVulnerabilityDBWithContext_SuccessfulUpdateCheckIsRecorded(t *testing.T) {
	installCfg, description := cachedVulnerabilityDB(t)
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		latest := distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.zst", Checksum: "sha256:0"}}
		assert.NoError(t, latest.Write(w))
	}))
	defer mirror.Close()
	logs := captureImagescanLogs(t)

	provider, _, err := NewVulnerabilityDBWithContext(context.Background(), distribution.Config{LatestURL: mirror.URL + "/latest.json"}, installCfg, true)

	require.NoError(t, err)
	require.NoError(t, provider.Close())
	assert.NotContains(t, logs(), updateFailedWarning)
	assert.True(t, checkRecorded(t, installCfg))
}

func TestNewVulnerabilityDBWithContext_FailedUpdateCheckStopsTheLoad(t *testing.T) {
	t.Run("when the check is required", func(t *testing.T) {
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
		defer mirror.Close()
		installCfg, _ := cachedVulnerabilityDB(t)
		_, _, err := NewVulnerabilityDBWithContext(context.Background(), distribution.Config{LatestURL: mirror.URL + "/latest.json", RequireUpdateCheck: true}, installCfg, true)
		require.ErrorContains(t, err, "unable to update db")
		assert.False(t, checkRecorded(t, installCfg))
	})
	t.Run("when the scan is canceled during the check", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		mirror := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			cancel()
			<-r.Context().Done()
		}))
		defer mirror.Close()
		installCfg, _ := cachedVulnerabilityDB(t)
		_, _, err := NewVulnerabilityDBWithContext(ctx, distribution.Config{LatestURL: mirror.URL + "/latest.json"}, installCfg, true)
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, checkRecorded(t, installCfg))
	})
}

func TestNewVulnerabilityDBWithContext_FailedUpdateCheckDoesNotLogTheURL(t *testing.T) {
	// Nothing listens here once it is closed.
	mirror := httptest.NewServer(http.NotFoundHandler())
	host := strings.TrimPrefix(mirror.URL, "http://")
	mirror.Close()
	for name, listingURL := range map[string]string{
		"connection refused": "http://user-token:pass-token@" + host + "/latest.json?key=query-token",
		"URL does not parse": "http://user-token:pass-token@" + host + "/latest.json?key=query-token#%zz",
	} {
		t.Run(name, func(t *testing.T) {
			installCfg, _ := cachedVulnerabilityDB(t)
			logs := captureImagescanLogs(t)

			provider, _, err := NewVulnerabilityDBWithContext(context.Background(), distribution.Config{LatestURL: listingURL}, installCfg, true)

			require.NoError(t, err)
			require.NoError(t, provider.Close())
			assert.Contains(t, logs(), updateFailedWarning)
			assert.NotContains(t, logs(), "-token")
		})
	}
}

func TestNewVulnerabilityDBWithContext_FailedRedirectDoesNotShowItsTarget(t *testing.T) {
	const credentials = "user-token:pass-token@"
	tests := []struct {
		name       string
		location   string
		reason     string
		statusLine string
	}{
		{"path does not parse", "https://" + credentials + "example.test/%zz?token=query-token", "status 302", "HTTP/1.1 302 Found\r\n"},
		{"port does not parse", "https://" + credentials + "example.test:port-token/latest.json", "status 302", "HTTP/1.1 302 Found\r\n"},
		{"target is not http", "ftp://" + credentials + "example.test/latest.json?token=query-token", "unsupported protocol scheme", "HTTP/1.1 302 Found\r\n"},
		{"target does not answer", "http://" + credentials + "127.0.0.1:0/latest.json?token=query-token", "127.0.0.1:0", "HTTP/1.1 302 Found\r\n"},
		{"header is not valid", "https://" + credentials + "example.test/\x00?token=query-token", "malformed HTTP response", "HTTP/1.1 302 Found\r\n"},
		{"status line is missing", "https://" + credentials + "example.test/latest.json?token=query-token", "malformed HTTP response", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				// Written as it is, because the server would clean the header.
				conn, _, err := w.(http.Hijacker).Hijack()
				if !assert.NoError(t, err) {
					return
				}
				defer func() { _ = conn.Close() }()
				_, err = conn.Write([]byte(tt.statusLine + "Location: " + tt.location + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				assert.NoError(t, err)
			}))
			defer mirror.Close()
			installCfg, _ := cachedVulnerabilityDB(t)
			distCfg := distribution.Config{LatestURL: mirror.URL + "/latest.json"}
			logs := captureImagescanLogs(t)

			provider, _, err := NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, true)
			require.NoError(t, err, "an optional check only warns")
			require.NoError(t, provider.Close())
			assert.Contains(t, logs(), updateFailedWarning)
			assert.Contains(t, logs(), tt.reason)
			assert.NotContains(t, logs(), "-token")

			distCfg.RequireUpdateCheck = true
			_, _, err = NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, true)
			require.ErrorContains(t, err, "unable to update db")
			assert.ErrorContains(t, err, tt.reason)
			assert.NotContains(t, err.Error(), "-token")
			assert.False(t, checkRecorded(t, installCfg))
		})
	}
}
