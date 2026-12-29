//go:build unix

package imagescan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCtxDistributionClient_RejectsFIFOCACert(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "ca.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	client, err := newCtxDistributionClient(context.Background(), distribution.Config{
		LatestURL: "https://example.invalid/latest.json",
		CACert:    fifo,
	})
	require.Error(t, err)
	assert.Nil(t, client)
	assert.Contains(t, err.Error(), "CA certificate path is not a regular file")
}

// Opening a FIFO that nobody writes to blocks, so the load must not try it.
func TestNewVulnerabilityDB_UpdateRejectsFIFOCustomCA(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "ca.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	installCfg, _ := cachedVulnerabilityDB(t)
	loaded := make(chan error, 1)
	go func() {
		_, _, err := NewVulnerabilityDB(distribution.Config{LatestURL: "http://127.0.0.1:9/latest.json", CACert: fifo}, installCfg, true)
		loaded <- err
	}()

	select {
	case err := <-loaded:
		require.ErrorContains(t, err, "CA certificate path is not a regular file")
	case <-time.After(10 * time.Second):
		t.Fatal("the load blocked on a FIFO")
	}
}

func TestNewVulnerabilityDB_CustomCAWithReadOnlyDatabaseDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}
	distCfg := unavailableTLSMirror(t)
	installCfg, _ := cachedVulnerabilityDB(t)
	require.NoError(t, os.Chmod(installCfg.DBRootDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(installCfg.DBRootDir, 0o700) })

	t.Run("uses the cache", func(t *testing.T) {
		provider, status, err := NewVulnerabilityDB(distCfg, installCfg, true)
		require.NoError(t, err)
		require.NoError(t, provider.Close())
		assert.NoError(t, status.Error)
	})
	t.Run("fails when the update check is required", func(t *testing.T) {
		distCfg := distCfg
		distCfg.RequireUpdateCheck = true
		_, _, err := NewVulnerabilityDB(distCfg, installCfg, true)
		require.ErrorContains(t, err, "unable to update db")
	})
}

// Only a download writes to the database directory, so a check that finds nothing
// newer has to work when it is read-only.
func TestNewVulnerabilityDB_CustomCAWithReadOnlyDatabaseDirectoryChecksForAnUpdate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}
	for name, required := range map[string]bool{"optional": false, "required": true} {
		t.Run(name, func(t *testing.T) {
			installCfg, description := cachedVulnerabilityDB(t)
			latest := distribution.LatestDocument{Archive: distribution.Archive{Description: description, Path: "db.tar.gz", Checksum: "sha256:0"}}
			var checked atomic.Bool
			mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				checked.Store(true)
				assert.NoError(t, latest.Write(w))
			}))
			defer mirror.Close()
			caCert := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(caCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}), 0o600))
			for _, dir := range []string{installCfg.DBDirectoryPath(), installCfg.DBRootDir} {
				require.NoError(t, os.Chmod(dir, 0o500))
				t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			}

			provider, status, err := NewVulnerabilityDB(distribution.Config{LatestURL: mirror.URL + "/latest.json", CACert: caCert, RequireUpdateCheck: required}, installCfg, true)

			require.NoError(t, err)
			require.NoError(t, provider.Close())
			assert.NoError(t, status.Error)
			assert.True(t, checked.Load(), "the mirror must be asked for an update")
		})
	}
}

// Grype also takes a listing from a file. The custom CA is not used for it, but
// has to be valid.
func TestNewVulnerabilityDB_CustomCAWithListingInAFile(t *testing.T) {
	sourceCfg, description := cachedVulnerabilityDB(t)
	archive := vulnerabilityDBArchive(t, sourceCfg)
	checksum := sha256.Sum256(archive)
	latest := distribution.LatestDocument{Archive: distribution.Archive{
		Description: description,
		Path:        "db.tar.gz",
		Checksum:    "sha256:" + hex.EncodeToString(checksum[:]),
	}}
	mirror := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mirror, "db.tar.gz"), archive, 0o600))
	listing, err := os.Create(filepath.Join(mirror, "latest.json"))
	require.NoError(t, err)
	require.NoError(t, latest.Write(listing))
	require.NoError(t, listing.Close())
	caCert := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caCert, generateSelfSignedTestCertPEM(t), 0o600))
	fifo := filepath.Join(t.TempDir(), "ca.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	for name, prefix := range map[string]string{"path": "", "file URL": "file://"} {
		t.Run(name, func(t *testing.T) {
			distCfg := distribution.Config{LatestURL: prefix + listing.Name(), CACert: caCert, RequireUpdateCheck: true}

			provider, status, err := NewVulnerabilityDB(distCfg, installation.Config{DBRootDir: t.TempDir()}, true)

			require.NoError(t, err)
			require.NoError(t, provider.Close())
			assert.NoError(t, status.Error)

			distCfg.CACert = fifo
			loaded := make(chan error, 1)
			go func() {
				_, _, err := NewVulnerabilityDB(distCfg, installation.Config{DBRootDir: t.TempDir()}, true)
				loaded <- err
			}()
			select {
			case err := <-loaded:
				require.ErrorContains(t, err, "CA certificate path is not a regular file")
			case <-time.After(10 * time.Second):
				t.Fatal("the load blocked on a FIFO")
			}
		})
	}
}

func TestBuildDBHTTPClient_PreservesKernelSymlinkDotDotResolution(t *testing.T) {
	base := t.TempDir()
	mountedChild := filepath.Join(base, "mounted", "child")
	require.NoError(t, os.MkdirAll(mountedChild, 0o755))

	certPEM := generateSelfSignedTestCertPEM(t)
	require.NoError(t, os.WriteFile(filepath.Join(base, "mounted", "ca.pem"), certPEM, 0o600))

	link := filepath.Join(base, "link")
	require.NoError(t, os.Symlink(mountedChild, link))

	rawPath := link + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "ca.pem"
	client, err := buildDBHTTPClient(rawPath, 0)
	require.NoError(t, err)
	require.NotNil(t, client)
}

// Only spaces is a valid file name on Unix.
func TestBuildDBHTTPClient_AcceptsCACertNamedWithOnlySpaces(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("  ", generateSelfSignedTestCertPEM(t), 0o600))

	client, err := buildDBHTTPClient("  ", 0)
	require.NoError(t, err)
	require.NotNil(t, client)
	checked, ok := client.Transport.(redirectCheckTransport)
	require.True(t, ok)
	transport, ok := checked.RoundTripper.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.TLSClientConfig, "the custom CA must be used")
	assert.NotNil(t, transport.TLSClientConfig.RootCAs)
}

func generateSelfSignedTestCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
