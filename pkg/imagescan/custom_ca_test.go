package imagescan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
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

// A CA bundle is only needed to reach the network, so one that can't be used
// must not stop a scan that only reads the local database.
func TestLoadVulnerabilityDB_SkippedUpdateIgnoresTheCustomCA(t *testing.T) {
	loaders := map[string]func(distribution.Config, installation.Config, bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error){
		"NewVulnerabilityDB": NewVulnerabilityDB,
		"NewVulnerabilityDBWithContext": func(distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
			return NewVulnerabilityDBWithContext(context.Background(), distCfg, installCfg, update)
		},
	}
	oversized := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(oversized, []byte(strings.Repeat("A", 128)), 0o600))
	caCerts := map[string]string{
		"missing":   filepath.Join(t.TempDir(), "missing.pem"),
		"directory": t.TempDir(),
		"oversized": oversized,
	}
	for loaderName, load := range loaders {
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

func TestNewVulnerabilityDBWithContext_UpdateStillRejectsAnOversizedCustomCA(t *testing.T) {
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "64")
	oversized := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(oversized, []byte(strings.Repeat("A", 128)), 0o600))
	installCfg, _ := cachedVulnerabilityDB(t)

	_, _, err := NewVulnerabilityDBWithContext(context.Background(), distribution.Config{
		LatestURL: "https://example.invalid/latest.json",
		CACert:    oversized,
	}, installCfg, true)

	require.ErrorContains(t, err, "CA certificate file exceeds maximum allowed size")
}

// The listing and the archive are fetched by separate clients, and the mirror's
// certificate is only trusted through the custom CA.
func TestNewVulnerabilityDBWithContext_CustomCAIsUsedForListingAndArchive(t *testing.T) {
	sourceCfg, description := cachedVulnerabilityDB(t)
	archive := vulnerabilityDBArchive(t, sourceCfg)
	checksum := sha256.Sum256(archive)
	latest := distribution.LatestDocument{Archive: distribution.Archive{
		Description: description,
		Path:        "db.tar.gz",
		Checksum:    "sha256:" + hex.EncodeToString(checksum[:]),
	}}
	var listings, archives atomic.Int32
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			listings.Add(1)
			assert.NoError(t, latest.Write(w))
		case "/db.tar.gz":
			if r.Method == http.MethodGet {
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

	_, _, err := NewVulnerabilityDBWithContext(context.Background(), distCfg, installation.Config{DBRootDir: t.TempDir()}, true)
	require.ErrorContains(t, err, "certificate", "the mirror must not be trusted without the custom CA")
	require.Zero(t, listings.Load())

	distCfg.CACert = caCert
	provider, status, err := NewVulnerabilityDBWithContext(context.Background(), distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

	require.NoError(t, err)
	require.NoError(t, provider.Close())
	assert.NoError(t, status.Error)
	assert.EqualValues(t, 1, listings.Load())
	assert.EqualValues(t, 1, archives.Load())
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
