package imagescan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var vulnerabilityDBLoaders = map[string]func(distribution.Config, installation.Config, bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error){
	"NewVulnerabilityDB": NewVulnerabilityDB,
	"NewVulnerabilityDBWithContext": func(distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
		return NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, update)
	},
}

// A CA bundle is only needed to reach the network, so one that can't be used
// must not stop a scan that only reads the local database.
func TestLoadVulnerabilityDB_SkippedUpdateIgnoresTheCustomCA(t *testing.T) {
	oversized := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(oversized, []byte(strings.Repeat("A", 128)), 0o600))
	caCerts := map[string]string{
		"missing":   filepath.Join(t.TempDir(), "missing.pem"),
		"directory": t.TempDir(),
		"oversized": oversized,
	}
	for loaderName, load := range vulnerabilityDBLoaders {
		for caName, caCert := range caCerts {
			t.Run(loaderName+"/"+caName, func(t *testing.T) {
				t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "64")
				var requests atomic.Int32
				mirror := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
				defer mirror.Close()
				installCfg, _ := cachedVulnerabilityDB(t)
				distCfg := distribution.Config{LatestURL: mirror.URL + "/latest.json", CACert: caCert}

				provider, status, err := load(distCfg, installCfg, false)

				require.NoError(t, err)
				require.NoError(t, provider.Close())
				assert.NoError(t, status.Error)
				assert.Zero(t, requests.Load(), "a skipped update must not use the network")
			})
		}
	}
}

func TestLoadVulnerabilityDB_UpdateRejectsAnUnusableCustomCA(t *testing.T) {
	oversized := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(oversized, []byte(strings.Repeat("A", 128)), 0o600))
	caCerts := map[string]struct{ path, reason string }{
		"missing":   {filepath.Join(t.TempDir(), "missing.pem"), "missing.pem"},
		"directory": {t.TempDir(), "CA certificate path is not a regular file"},
		"oversized": {oversized, "CA certificate file exceeds maximum allowed size"},
	}
	for loaderName, load := range vulnerabilityDBLoaders {
		for caName, caCert := range caCerts {
			t.Run(loaderName+"/"+caName, func(t *testing.T) {
				t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "64")
				var requests atomic.Int32
				mirror := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
				defer mirror.Close()
				installCfg, _ := cachedVulnerabilityDB(t)

				_, _, err := load(distribution.Config{LatestURL: mirror.URL + "/latest.json", CACert: caCert.path}, installCfg, true)

				require.ErrorContains(t, err, "unable to create distribution client: unable to configure root CAs for curator: ")
				require.ErrorContains(t, err, caCert.reason)
				assert.Zero(t, requests.Load(), "the mirror must not be contacted without the custom CA")
			})
		}
	}
}

// The listing and the archive are fetched by separate clients, and the mirror's
// certificate is only trusted through the custom CA.
func TestLoadVulnerabilityDB_CustomCAIsUsedForListingAndArchive(t *testing.T) {
	sourceCfg, description := cachedVulnerabilityDB(t)
	archive := vulnerabilityDBArchive(t, sourceCfg)
	checksum := sha256.Sum256(archive)
	latest := distribution.LatestDocument{Archive: distribution.Archive{
		Description: description,
		Path:        "db.tar.gz",
		Checksum:    "sha256:" + hex.EncodeToString(checksum[:]),
	}}
	for loaderName, load := range vulnerabilityDBLoaders {
		t.Run(loaderName, func(t *testing.T) {
			var listings, archives atomic.Int32
			mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				isGet := r.Method == http.MethodGet
				switch r.URL.Path {
				case "/latest.json":
					if isGet {
						listings.Add(1)
					}
					assert.NoError(t, latest.Write(w))
				case "/db.tar.gz":
					if isGet {
						archives.Add(1)
					}
					_, _ = w.Write(archive)
				default:
					http.NotFound(w, r)
				}
			}))
			defer mirror.Close()
			caCert := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(caCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}), 0o600))
			distCfg := distribution.Config{LatestURL: mirror.URL + "/latest.json", RequireUpdateCheck: true}
			installCfg := installation.Config{DBRootDir: t.TempDir()}

			_, _, err := load(distCfg, installation.Config{DBRootDir: t.TempDir()}, true)
			require.ErrorContains(t, err, "certificate", "the mirror must not be trusted without the custom CA")
			require.Zero(t, listings.Load())

			distCfg.CACert = caCert
			provider, status, err := load(distCfg, installCfg, true)

			require.NoError(t, err)
			require.NoError(t, provider.Close())
			assert.NoError(t, status.Error)
			assert.EqualValues(t, 1, listings.Load())
			assert.EqualValues(t, 1, archives.Load())
		})
	}
}

// Whoever can write to the database or temporary directory could replace a copy
// of the bundle there, and with it the CA that the mirror is trusted through.
func TestNewVulnerabilityDB_CustomCAIsNotCopiedToDisk(t *testing.T) {
	installCfg, _ := cachedVulnerabilityDB(t)
	tempDir := t.TempDir()
	var bundle []byte
	var requested atomic.Bool
	mirror := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requested.Store(true)
		for _, dir := range []string{installCfg.DBRootDir, tempDir} {
			assert.NoError(t, fs.WalkDir(os.DirFS(dir), ".", func(path string, entry fs.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return err
				}
				data, err := fs.ReadFile(os.DirFS(dir), path)
				assert.False(t, bytes.Contains(data, bundle), "%s in %s has a copy of the custom CA", path, dir)
				return err
			}))
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	mirror.StartTLS()
	defer mirror.Close()
	bundle = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw})
	caCert := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caCert, bundle, 0o600))
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, tempDir)
	}

	provider, _, err := NewVulnerabilityDB(distribution.Config{LatestURL: mirror.URL + "/latest.json", CACert: caCert}, installCfg, true)

	require.NoError(t, err)
	require.NoError(t, provider.Close())
	assert.True(t, requested.Load(), "the mirror must be asked for an update")
}

// The listing needs the temporary directory, so the update fails without one,
// but a failed update must not stop the use of the cache.
func TestLoadVulnerabilityDB_CustomCAWithoutTemporaryDirectoryUsesTheCache(t *testing.T) {
	for loaderName, load := range vulnerabilityDBLoaders {
		t.Run(loaderName, func(t *testing.T) {
			distCfg := unavailableTLSMirror(t)
			installCfg, _ := cachedVulnerabilityDB(t)
			missing := filepath.Join(t.TempDir(), "missing")
			for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
				t.Setenv(name, missing)
			}

			provider, status, err := load(distCfg, installCfg, true)

			require.NoError(t, err)
			require.NoError(t, provider.Close())
			assert.NoError(t, status.Error)

			distCfg.RequireUpdateCheck = true
			_, _, err = load(distCfg, installCfg, true)
			require.ErrorContains(t, err, "unable to update db", "the update must have been tried")
		})
	}
}

// unavailableTLSMirror configures a mirror that is trusted through a custom CA
// but only answers with an error.
func unavailableTLSMirror(t *testing.T) distribution.Config {
	t.Helper()
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(mirror.Close)
	caCert := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}), 0o600))
	return distribution.Config{LatestURL: mirror.URL + "/latest.json", CACert: caCert}
}

// vulnerabilityDBArchive packs the database of cfg the way a mirror serves it.
func vulnerabilityDBArchive(t *testing.T, cfg installation.Config) []byte {
	t.Helper()
	data, err := os.ReadFile(cfg.DBFilePath())
	require.NoError(t, err)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: v6.VulnerabilityDBFileName, Mode: 0o600, Size: int64(len(data))}))
	_, err = tw.Write(data)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}
