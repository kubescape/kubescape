package imagescan

import (
	"context"
	"encoding/json"
	"errors"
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

func TestNewVulnerabilityDBWithContext_OversizedListingDoesNotRecordSuccessfulCheck(t *testing.T) {
	installCfg, description := cachedVulnerabilityDB(t)
	var calls atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		latest := distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.zst", Checksum: "sha256:0"}}
		assert.NoError(t, latest.Write(w))
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(strings.Repeat(" ", 4<<20)))
		}
	}))
	defer mirror.Close()

	distCfg := distribution.Config{LatestURL: mirror.URL + "/latest.json"}
	// The first response exceeds the limit only after the valid JSON.
	// A fresh load must check again even with the one-hour check interval.
	for _, wantRecorded := range []bool{false, true} {
		provider, status, err := NewVulnerabilityDBWithContext(t.Context(), distCfg, installCfg, true)
		require.NoError(t, err)
		require.NoError(t, provider.Close())
		assert.NoError(t, status.Error)
		assert.Equal(t, wantRecorded, checkRecorded(t, installCfg))
	}
	assert.EqualValues(t, 2, calls.Load())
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

// assertFailureHidesTokens loads the database with an optional and then a
// required update. Both have to say what failed without any of the tokens.
func assertFailureHidesTokens(t *testing.T, listingURL, reason string) {
	t.Helper()
	installCfg, _ := cachedVulnerabilityDB(t)
	distCfg := distribution.Config{LatestURL: listingURL}
	logs := captureImagescanLogs(t)

	provider, _, err := NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, true)
	require.NoError(t, err, "an optional update only warns")
	require.NoError(t, provider.Close())
	assert.Contains(t, logs(), updateFailedWarning)
	assert.Contains(t, logs(), reason)
	assert.NotContains(t, logs(), "-token")

	distCfg.RequireUpdateCheck = true
	_, _, err = NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, true)
	require.ErrorContains(t, err, "unable to update db")
	assert.ErrorContains(t, err, reason)
	assert.NotContains(t, err.Error(), "-token")
}

// writeRawResponse sends response as it is, because the server would fix it.
func writeRawResponse(t *testing.T, w http.ResponseWriter, response string) {
	t.Helper()
	conn, _, err := w.(http.Hijacker).Hijack()
	if !assert.NoError(t, err) {
		return
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte(response))
	assert.NoError(t, err)
}

func TestNewVulnerabilityDBWithContext_FailedDownloadDoesNotShowTheURL(t *testing.T) {
	tests := []struct {
		name        string
		archivePath string
		response    string
		reason      string
	}{
		{"connection is closed", "db.tar.zst", "", "unable to download db: EOF"},
		{"archive is missing", "db.tar.zst", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "bad response code: 404"},
		{"path is not an archive", "db", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "non-archive sources are not supported"},
		{"length is not valid", "db.tar.zst", "HTTP/1.1 200 OK\r\nContent-Length: length-token\r\n\r\n", "malformed HTTP response"},
		{"trailer is not valid", "db.tar.zst", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: trailer-token\x00\r\n\r\n", "malformed HTTP response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, description := cachedVulnerabilityDB(t)
			description.Built.Time = description.Built.Add(time.Hour)
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/latest.json" {
					writeRawResponse(t, w, tt.response)
					return
				}
				// Encoded here because Write wants a checksum.
				latest := distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: tt.archivePath}}
				assert.NoError(t, json.NewEncoder(w).Encode(latest))
			}))
			defer mirror.Close()
			host := strings.TrimPrefix(mirror.URL, "http://")

			assertFailureHidesTokens(t, "http://user-token:pass-token@"+host+"/latest.json?key=query-token&x=.json", tt.reason)
		})
	}
}

func TestNewVulnerabilityDBWithContext_MalformedListingResponseIsNotShown(t *testing.T) {
	for name, response := range map[string]string{
		"length":              "HTTP/1.1 302 Found\r\nContent-Length: query-token\r\n\r\n",
		"conflicting lengths": "HTTP/1.1 200 OK\r\nContent-Length: 1-token\r\nContent-Length: 2-token\r\n\r\n",
		"transfer encoding":   "HTTP/1.1 302 Found\r\nTransfer-Encoding: query-token\r\n\r\n",
		"trailer":             "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: query-token\x00\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeRawResponse(t, w, response)
			}))
			defer mirror.Close()

			assertFailureHidesTokens(t, mirror.URL+"/latest.json", "malformed HTTP response")
		})
	}
}

func TestNewVulnerabilityDBWithContext_ConnectionClosedInsideHeadersIsReported(t *testing.T) {
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeRawResponse(t, w, "HTTP/1.1 200 OK\r\n")
	}))
	defer mirror.Close()

	assertFailureHidesTokens(t, mirror.URL+"/latest.json", "unexpected EOF")
}

func TestNewVulnerabilityDBWithContext_EmptyChecksumFileDoesNotShowItsURL(t *testing.T) {
	for name, suffix := range map[string]string{
		"plain query":                  "/sums?key=query-token",
		"encoded space in query":       "/sums?key=prefix%20query-token",
		"plus space in query":          "/sums?key=prefix+query-token",
		"encoded colon space in query": "/sums?key=prefix%3A%20middle%20query-token",
		"encoded space in path":        "/sum%20file?key=query-token",
	} {
		t.Run(name, func(t *testing.T) {
			_, description := cachedVulnerabilityDB(t)
			description.Built.Time = description.Built.Add(time.Hour)
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest.json" {
					latest := distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.zst"}}
					assert.NoError(t, json.NewEncoder(w).Encode(latest))
					return
				}
				// An empty body has no checksum in it.
			}))
			defer mirror.Close()
			host := strings.TrimPrefix(mirror.URL, "http://")
			sums := "http://user-token:pass-token@" + host + suffix

			assertFailureHidesTokens(t, "http://"+host+"/latest.json?checksum=file:"+sums+"&x=.json", "no checksum found")
		})
	}
}

func TestRedactDBError_URLWithSpaces(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "checksum file with space",
			in:   "no checksum found in: http://host/sums?key=prefix query-token",
			want: "no checksum found in: <url>",
		},
		{
			name: "checksum file with colon and space",
			in:   "no checksum found in: http://host/sums?key=prefix: query-token",
			want: "no checksum found in: <url>",
		},
		{
			name: "invalid source string with space",
			in:   "invalid source string: http://host/sums?key=prefix query-token",
			want: "invalid source string: <url>",
		},
		{
			name: "quoted URL with space keeps reason",
			in:   "error downloading 'http://host/sums?key=prefix query-token': 403 Forbidden",
			want: "error downloading '<url>': 403 Forbidden",
		},
		{
			name: "unquoted URL with space keeps trailing reason",
			in:   "downloading http://host/db?key=prefix query-token: permission denied",
			want: "downloading <url>: permission denied",
		},
		{
			name: "error without URL is unchanged",
			in:   "plain error without url",
			want: "plain error without url",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := redactDBError(errors.New(tt.in))
			require.EqualError(t, err, tt.want)
			assert.NotContains(t, err.Error(), "-token")
		})
	}
}
