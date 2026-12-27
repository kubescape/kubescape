package imagescan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/anchore/clio"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An update with a custom CA does not use Grype's own client, so these tests
// check what Grype's client does with both loaders.

// dbMirror serves a listing and an archive, and records the requests.
type dbMirror struct {
	distCfg distribution.Config

	mu         sync.Mutex
	userAgents map[string][]string
}

func newDBMirror(t *testing.T, latest distribution.LatestDocument, archive []byte) *dbMirror {
	t.Helper()
	if latest.Checksum == "" {
		checksum := sha256.Sum256(archive)
		latest.Checksum = "sha256:" + hex.EncodeToString(checksum[:])
	}
	mirror := &dbMirror{userAgents: map[string][]string{}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirror.mu.Lock()
		mirror.userAgents[r.URL.Path] = append(mirror.userAgents[r.URL.Path], r.UserAgent())
		mirror.mu.Unlock()
		if r.URL.Path == "/latest.json" {
			assert.NoError(t, latest.Write(w))
			return
		}
		_, _ = w.Write(archive)
	}))
	t.Cleanup(server.Close)
	caCert := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	mirror.distCfg = distribution.Config{
		ID:                 clio.Identification{Name: "kubescape-test", Version: "1.2.3"},
		LatestURL:          server.URL + "/latest.json",
		CACert:             caCert,
		RequireUpdateCheck: true,
	}
	return mirror
}

func (m *dbMirror) requests(path string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.userAgents[path]
}

func TestLoadVulnerabilityDB_SendsTheUserAgentForListingAndArchive(t *testing.T) {
	for loaderName, load := range vulnerabilityDBLoaders {
		t.Run(loaderName, func(t *testing.T) {
			sourceCfg, description := cachedVulnerabilityDB(t)
			mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.gz"}}, vulnerabilityDBArchive(t, sourceCfg))

			provider, _, err := load(mirror.distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

			require.NoError(t, err)
			require.NoError(t, provider.Close())
			for _, path := range []string{"/latest.json", "/db.tar.gz"} {
				userAgents := mirror.requests(path)
				require.NotEmpty(t, userAgents, path)
				for _, userAgent := range userAgents {
					assert.Equal(t, "kubescape-test 1.2.3", userAgent, path)
				}
			}
		})
	}
}

type wrappedTransport struct{ http.RoundTripper }

// A Go caller can wrap http.DefaultTransport, for example to trace requests.
func TestNewVulnerabilityDB_CustomCAWithAWrappedDefaultTransport(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = wrappedTransport{original}
	sourceCfg, description := cachedVulnerabilityDB(t)
	mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.gz"}}, vulnerabilityDBArchive(t, sourceCfg))

	provider, status, err := NewVulnerabilityDB(mirror.distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

	require.NoError(t, err)
	require.NoError(t, provider.Close())
	assert.NoError(t, status.Error)
}

// Only the schema model decides whether this version can read a database.
func TestLoadVulnerabilityDB_NewerDatabaseIsOnlyUsedWithTheSameSchemaModel(t *testing.T) {
	tests := map[string]struct {
		change     func(*v6.Description)
		downloaded bool
	}{
		"same model":                {func(*v6.Description) {}, true},
		"same model, new revision":  {func(d *v6.Description) { d.SchemaVersion.Revision++ }, true},
		"newer model":               {func(d *v6.Description) { d.SchemaVersion.Model++ }, false},
		"older model":               {func(d *v6.Description) { d.SchemaVersion.Model-- }, false},
		"same model, but not newer": {func(d *v6.Description) { d.Built.Time = d.Built.Add(-2 * time.Hour) }, false},
	}
	for loaderName, load := range vulnerabilityDBLoaders {
		for name, tt := range tests {
			t.Run(loaderName+"/"+name, func(t *testing.T) {
				installCfg, description := cachedVulnerabilityDB(t)
				archive := vulnerabilityDBArchive(t, installCfg)
				description.Built.Time = description.Built.Add(time.Hour)
				tt.change(&description)
				mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.gz"}}, archive)

				provider, status, err := load(mirror.distCfg, installCfg, true)

				require.NoError(t, err)
				require.NoError(t, provider.Close())
				assert.NoError(t, status.Error)
				assert.NotEmpty(t, mirror.requests("/latest.json"))
				assert.Equal(t, tt.downloaded, len(mirror.requests("/db.tar.gz")) > 0)
				assert.True(t, checkRecorded(t, installCfg))
			})
		}
	}
}

func TestLoadVulnerabilityDB_RejectsAnArchiveOverTheUnpackedLimit(t *testing.T) {
	// The size in the header is enough: nothing of this size is sent or written.
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: v6.VulnerabilityDBFileName, Mode: 0o600, Size: 5<<30 + 1}))
	require.NoError(t, gz.Close())
	for loaderName, load := range vulnerabilityDBLoaders {
		t.Run(loaderName, func(t *testing.T) {
			_, description := cachedVulnerabilityDB(t)
			installCfg := installation.Config{DBRootDir: t.TempDir()}
			mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.gz"}}, archive.Bytes())

			_, _, err := load(mirror.distCfg, installCfg, true)

			require.ErrorContains(t, err, "tar archive larger than limit: 5368709120")
			left, err := os.ReadDir(installCfg.DBRootDir)
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}
	t.Run("format named by the archive parameter", func(t *testing.T) {
		_, description := cachedVulnerabilityDB(t)
		mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db"}}, archive.Bytes())
		mirror.distCfg.LatestURL += "?archive=tar.gz&x=.json"

		_, _, err := NewVulnerabilityDBWithContext(t.Context(), mirror.distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

		require.ErrorContains(t, err, "tar archive larger than limit: 5368709120")
	})
}

// go-getter would read such a file as a page that names another source.
func TestLoadVulnerabilityDB_RejectsADatabaseThatIsNotAnArchive(t *testing.T) {
	for loaderName, load := range vulnerabilityDBLoaders {
		t.Run(loaderName, func(t *testing.T) {
			_, description := cachedVulnerabilityDB(t)
			mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.html"}}, []byte("<html>"))

			_, _, err := load(mirror.distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

			require.ErrorContains(t, err, "non-archive sources are not supported")
			assert.Empty(t, mirror.requests("/db.html"))
		})
	}
}

// The query of the listing URL is kept for the archive, where go-getter reads the
// archive parameter. It decides over the extension.
func TestNewVulnerabilityDBWithContext_ArchiveParameterDecidesTheFormat(t *testing.T) {
	tests := map[string]struct {
		query, path string
		rejected    bool
	}{
		"format without an extension":      {"archive=tar.gz", "db", false},
		"format over another extension":    {"archive=tar.gz", "db.tar.zst", false},
		"empty, with an extension":         {"archive=", "db.tar.gz", false},
		"empty, without an extension":      {"archive=", "db", true},
		"turned off, with an extension":    {"archive=false", "db.tar.gz", true},
		"turned off as 0":                  {"archive=0", "db.tar.gz", true},
		"unknown format with an extension": {"archive=rar", "db.tar.gz", true},
		"true is not a format":             {"archive=true", "db.tar.gz", true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			sourceCfg, description := cachedVulnerabilityDB(t)
			mirror := newDBMirror(t, distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: tt.path}}, vulnerabilityDBArchive(t, sourceCfg))
			mirror.distCfg.LatestURL += "?" + tt.query + "&x=.json"

			provider, status, err := NewVulnerabilityDBWithContext(t.Context(), mirror.distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

			if tt.rejected {
				require.ErrorContains(t, err, "non-archive sources are not supported")
				assert.Empty(t, mirror.requests("/"+tt.path))
				return
			}
			require.NoError(t, err)
			require.NoError(t, provider.Close())
			assert.NoError(t, status.Error)
			assert.NotEmpty(t, mirror.requests("/"+tt.path))
		})
	}
}

func TestLoadVulnerabilityDB_WarnsWhenTheDatabaseIsNoLongerMaintained(t *testing.T) {
	tests := map[distribution.Status]string{
		distribution.StatusActive:     "",
		distribution.StatusDeprecated: "will soon stop receiving vulnerability database updates",
		distribution.StatusEndOfLife:  "is no longer receiving vulnerability database updates",
	}
	for loaderName, load := range vulnerabilityDBLoaders {
		for status, warning := range tests {
			t.Run(loaderName+"/"+string(status), func(t *testing.T) {
				installCfg, description := cachedVulnerabilityDB(t)
				mirror := newDBMirror(t, distribution.LatestDocument{Status: status, Archive: distribution.Archive{Description: description, Path: "db.tar.gz"}}, nil)
				logs := captureImagescanLogs(t)

				provider, _, err := load(mirror.distCfg, installCfg, true)

				require.NoError(t, err)
				require.NoError(t, provider.Close())
				if warning == "" {
					assert.NotContains(t, logs(), "receiving vulnerability database updates")
				} else {
					assert.Contains(t, logs(), warning)
				}
			})
		}
	}
}
