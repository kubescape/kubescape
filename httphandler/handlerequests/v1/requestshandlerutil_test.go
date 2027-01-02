package v1

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/httphandler/config"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unsetEnvForTest ensures name is absent from the process environment for the
// duration of the test, restoring whatever value (or absence) it had before.
// Needed because t.Setenv can only set a value, not guarantee absence, and
// defaultScanInfo's KS_SUBMIT handling is presence-sensitive.
func unsetEnvForTest(t *testing.T, name string) {
	t.Helper()
	orig, ok := os.LookupEnv(name)
	require.NoError(t, os.Unsetenv(name))
	t.Cleanup(func() {
		if ok {
			os.Setenv(name, orig)
		} else {
			os.Unsetenv(name)
		}
	})
}

func TestDefaultScanInfo(t *testing.T) {
	// KS_SUBMIT must not leak from the ambient environment (dev machine or CI
	// runner) into this default-value assertion.
	unsetEnvForTest(t, "KS_SUBMIT")

	s := defaultScanInfo()

	assert.Equal(t, "", s.AccountID)
	assert.Equal(t, "v2", s.FormatVersion)
	assert.Equal(t, "json", s.Format)
	assert.Equal(t, "", s.AccessKey)
	assert.False(t, s.HostSensorEnabled.GetBool())
	assert.False(t, s.Local)
	assert.False(t, s.Submit.GetBool())
	assert.Nil(t, s.Submit.Get(), "Submit must not be marked explicitly set by default")
}

// The handler's artifacts directory is a cache: when it has no framework yet, the
// scan has to be able to download one.
func TestScanInfoMarksArtifactsAsCached(t *testing.T) {
	t.Setenv("KS_DOWNLOAD_ARTIFACTS", "false")
	s := defaultScanInfo()
	assert.NotEmpty(t, s.UseArtifactsFrom)
	assert.True(t, s.ArtifactsFromCache)

	t.Setenv("KS_DOWNLOAD_ARTIFACTS", "true")
	s = defaultScanInfo()
	assert.Empty(t, s.UseArtifactsFrom)
	assert.False(t, s.ArtifactsFromCache)

	useCached := true
	s, _, err := ToScanInfo(&utilsmetav1.PostScanRequest{UseCachedArtifacts: &useCached})
	require.NoError(t, err)
	assert.NotEmpty(t, s.UseArtifactsFrom)
	assert.True(t, s.ArtifactsFromCache)
}

func TestDefaultScanInfo_SubmitExplicitlySetFromEnv(t *testing.T) {
	t.Setenv("KS_SUBMIT", "false")

	s := defaultScanInfo()

	assert.False(t, s.Submit.GetBool())
	require.NotNil(t, s.Submit.Get())
}

func TestDefaultScanInfo_KS_SUBMIT_UnparsableValueIgnored(t *testing.T) {
	// Regression test: KS_SUBMIT="" (a common Helm rendering for an unset
	// value) or any other unparsable value must NOT be treated as an
	// explicit opt-out - see https://github.com/kubescape/kubescape/issues/2555.
	for _, v := range []string{"", "yes", "enabled", "no"} {
		t.Run("value="+v, func(t *testing.T) {
			t.Setenv("KS_SUBMIT", v)
			s := defaultScanInfo()
			assert.Nil(t, s.Submit.Get(), "unparsable KS_SUBMIT=%q must not mark Submit as explicitly set", v)
		})
	}
}

func TestDefaultScanInfo_KS_SUBMIT_ParsedValues(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"true", true},
		{"1", true},
		{"TRUE ", true}, // tolerated: case and surrounding whitespace
		{"false", false},
		{"0", false},
		{" False", false},
	}
	for _, tt := range tests {
		t.Run("value="+tt.raw, func(t *testing.T) {
			t.Setenv("KS_SUBMIT", tt.raw)
			s := defaultScanInfo()
			require.NotNil(t, s.Submit.Get())
			assert.Equal(t, tt.want, s.Submit.GetBool())
		})
	}
}

func TestDefaultScanInfo_KS_ENABLE_HOST_SCANNER_UnsetLeavesAutoDetect(t *testing.T) {
	// An unset KS_ENABLE_HOST_SCANNER must leave HostSensorEnabled nil so that
	// getHostSensorHandler auto-detects node-agent CRDs.
	unsetEnvForTest(t, "KS_ENABLE_HOST_SCANNER")

	s := defaultScanInfo()

	assert.Nil(t, s.HostSensorEnabled.Get())
}

func TestDefaultScanInfo_KS_ENABLE_HOST_SCANNER_UnparsableValueIgnored(t *testing.T) {
	// Regression test: like KS_SUBMIT, KS_ENABLE_HOST_SCANNER is presence-checked,
	// so an unparsable value (including "", which Helm commonly renders for an
	// unset value) must not become an explicit false that silently disables
	// node-agent auto-detection - see https://github.com/kubescape/kubescape/issues/2555.
	for _, v := range []string{"", " ", "yes", "no", "on", "off", "enabled"} {
		t.Run("value="+v, func(t *testing.T) {
			t.Setenv("KS_ENABLE_HOST_SCANNER", v)
			s := defaultScanInfo()
			assert.Nil(t, s.HostSensorEnabled.Get(), "unparsable KS_ENABLE_HOST_SCANNER=%q must not mark HostSensorEnabled as explicitly set", v)
		})
	}
}

func TestDefaultScanInfo_KS_ENABLE_HOST_SCANNER_ParsedValues(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"true", true},
		{"1", true},
		{"TRUE", true},
		{"tRuE", true},  // StringToBool accepted any casing of true; keep accepting it
		{"TRUE ", true}, // tolerated: surrounding whitespace
		{"t", true},
		{"false", false},
		{"0", false},
		{"FALSE", false},
		{"fAlSe", false},
		{" False", false},
		{"f", false},
	}
	for _, tt := range tests {
		t.Run("value="+tt.raw, func(t *testing.T) {
			t.Setenv("KS_ENABLE_HOST_SCANNER", tt.raw)
			s := defaultScanInfo()
			require.NotNil(t, s.HostSensorEnabled.Get())
			assert.Equal(t, tt.want, s.HostSensorEnabled.GetBool())
		})
	}
}

func TestGetScanCommand(t *testing.T) {
	unsetEnvForTest(t, "KS_SUBMIT")

	req := utilsmetav1.PostScanRequest{
		TargetType: apisv1.KindFramework,
	}
	s, _, err := getScanCommand(&req, "abc")
	require.NoError(t, err)
	assert.Equal(t, "", s.AccountID)
	assert.Equal(t, "abc", s.ScanID)
	assert.Equal(t, "v2", s.FormatVersion)
	assert.Equal(t, "json", s.Format)
	assert.Equal(t, "", s.AccessKey)
	assert.False(t, s.HostSensorEnabled.GetBool())
	assert.False(t, s.Local)
	assert.False(t, s.Submit.GetBool())
}

func TestGetScanCommandWithAccessKey(t *testing.T) {
	unsetEnvForTest(t, "KS_SUBMIT")
	config.SetAccessKey("test-123")

	req := utilsmetav1.PostScanRequest{
		TargetType: apisv1.KindFramework,
	}
	s, _, err := getScanCommand(&req, "abc")
	require.NoError(t, err)
	assert.Equal(t, "", s.AccountID)
	assert.Equal(t, "abc", s.ScanID)
	assert.Equal(t, "v2", s.FormatVersion)
	assert.Equal(t, "json", s.Format)
	assert.Equal(t, "test-123", s.AccessKey)
	assert.False(t, s.HostSensorEnabled.GetBool())
	assert.False(t, s.Local)
	assert.False(t, s.Submit.GetBool())
}

func TestReadResultsFile(t *testing.T) {
	dir := t.TempDir()

	// Temporarily override OutputDir for tests
	oldOutputDir := OutputDir
	OutputDir = dir
	defer func() { OutputDir = oldOutputDir }()

	validUUID := "123e4567-e89b-12d3-a456-426614174000"
	targetFile := dir + "/" + validUUID + ".json"
	otherFile := dir + "/other-xyz.json"

	err := os.WriteFile(targetFile, []byte("{}"), 0600)
	assert.NoError(t, err)
	err = os.WriteFile(otherFile, []byte("{}"), 0600)
	assert.NoError(t, err)

	// readResultsFile should find the target via exact match
	_, err = readResultsFile(validUUID)
	assert.NoError(t, err)

	// readResultsFile should not find a non-existent UUID
	_, err = readResultsFile("111e4567-e89b-12d3-a456-426614174000")
	assert.ErrorContains(t, err, "file 111e4567-e89b-12d3-a456-426614174000 not found")

	// readResultsFile should reject invalid UUID formats
	_, err = readResultsFile("invalid-uuid")
	assert.ErrorContains(t, err, "invalid scan ID format")

	// readResultsFile should prevent path traversal
	_, err = readResultsFile("../target")
	assert.ErrorContains(t, err, "invalid scan ID format")
}

func TestRemoveResultsFile(t *testing.T) {
	dir := t.TempDir()

	// Temporarily override OutputDir for tests
	oldOutputDir := OutputDir
	OutputDir = dir
	defer func() { OutputDir = oldOutputDir }()

	validUUID := "123e4567-e89b-12d3-a456-426614174000"
	targetFile := dir + "/" + validUUID + ".json"

	err := os.WriteFile(targetFile, []byte("{}"), 0600)
	assert.NoError(t, err)

	// removeResultsFile should succeed
	err = removeResultsFile(validUUID)
	assert.NoError(t, err)
	_, statErr := os.Stat(targetFile)
	assert.True(t, os.IsNotExist(statErr))

	// removeResultsFile should ignore invalid UUID formats
	err = removeResultsFile("invalid-uuid")
	assert.NoError(t, err) // Logs warning, but no error returned

	// removeResultsFile should prevent path traversal
	err = removeResultsFile("../target")
	assert.NoError(t, err)
}

func TestWatchForScan_GracefulShutdown(t *testing.T) {
	h := NewHTTPHandler(false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	assert.NoError(t, h.Shutdown(ctx, 0))
	select {
	case <-h.workerDone:
	default:
		t.Fatal("Shutdown returned without joining the worker")
	}
}

func TestOpenBoundedResultFile(t *testing.T) {
	dir := t.TempDir()

	// Empty path
	_, err := openBoundedResultFile("", 1024)
	assert.ErrorIs(t, err, os.ErrNotExist)

	// Directory path
	_, err = openBoundedResultFile(dir, 1024)
	assert.ErrorContains(t, err, "is not a regular file")

	// Non-existent path
	_, err = openBoundedResultFile(filepath.Join(dir, "missing.json"), 1024)
	assert.Error(t, err)

	// Valid small file
	filePath := filepath.Join(dir, "valid.json")
	require.NoError(t, os.WriteFile(filePath, []byte(`{"status":"ok"}`), 0600))
	data, err := openBoundedResultFile(filePath, 1024)
	require.NoError(t, err)
	assert.Equal(t, `{"status":"ok"}`, string(data))

	// Oversized file
	oversizedPath := filepath.Join(dir, "oversized.json")
	require.NoError(t, os.WriteFile(oversizedPath, bytes.Repeat([]byte("a"), 2048), 0600))
	_, err = openBoundedResultFile(oversizedPath, 1024)
	assert.ErrorContains(t, err, "exceeds maximum allowed size")
}

func TestReadResultsFile_OversizedRejected(t *testing.T) {
	dir := t.TempDir()

	oldOutputDir := OutputDir
	OutputDir = dir
	defer func() { OutputDir = oldOutputDir }()

	validUUID := "123e4567-e89b-12d3-a456-426614174000"
	targetFile := filepath.Join(dir, validUUID+".json")

	// Write oversized content (> 32 MiB by temporarily testing via small limit or writing past limit)
	// Using openBoundedResultFile with custom limit is tested above; here test that readResultsFile fails if file exceeds limit
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "1024")
	require.NoError(t, os.WriteFile(targetFile, bytes.Repeat([]byte("x"), 2048), 0600))

	_, err := readResultsFile(validUUID)
	require.Error(t, err)
	assert.ErrorIs(t, err, errResultFileTooLarge)
}

func TestReadResultsFile_OversizedFailedArtifactPreservesPrecedence(t *testing.T) {
	outDir := t.TempDir()
	failedDir := t.TempDir()

	oldOutputDir, oldFailedDir := OutputDir, FailedOutputDir
	OutputDir, FailedOutputDir = outDir, failedDir
	defer func() {
		OutputDir, FailedOutputDir = oldOutputDir, oldFailedDir
	}()

	validUUID := "123e4567-e89b-12d3-a456-426614174001"
	failedFile := filepath.Join(failedDir, validUUID+".json")
	successFile := filepath.Join(outDir, validUUID+".json")

	// Create a stale success report in OutputDir
	require.NoError(t, os.WriteFile(successFile, []byte(`{"customerGUID":"stale"}`), 0600))

	// Create an oversized failure message in FailedOutputDir (> 1024 bytes)
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "1024")
	oversizedMsg := "fatal error: " + string(bytes.Repeat([]byte("e"), 2048))
	require.NoError(t, os.WriteFile(failedFile, []byte(oversizedMsg), 0600))

	_, err := readResultsFile(validUUID)
	require.Error(t, err)

	// Must return a *ScanFailedError, NOT stale success and NOT "file not found"
	scanFailed, isScanFailed := errors.AsType[*ScanFailedError](err)
	require.True(t, isScanFailed, "expected *ScanFailedError, got: %T (%v)", err, err)
	assert.Contains(t, scanFailed.Message, "fatal error:")
	assert.LessOrEqual(t, len(scanFailed.Message), 1024, "returned error message must be bounded to the limit")
}

func TestReadResultsFile_UnreadableFailedArtifactDoesNotFallThrough(t *testing.T) {
	outDir := t.TempDir()
	failedDir := t.TempDir()

	oldOutputDir, oldFailedDir := OutputDir, FailedOutputDir
	OutputDir, FailedOutputDir = outDir, failedDir
	defer func() {
		OutputDir, FailedOutputDir = oldOutputDir, oldFailedDir
	}()

	const validUUID = "123e4567-e89b-12d3-a456-426614174002"
	// Directory in FailedOutputDir triggers a non-os.ErrNotExist ("is not a regular file") error.
	require.NoError(t, os.Mkdir(filepath.Join(failedDir, validUUID+".json"), 0o750))
	// Stale success report in OutputDir must NOT be returned.
	require.NoError(t, os.WriteFile(filepath.Join(outDir, validUUID+".json"), []byte(`{"customerGUID":"stale"}`), 0o600))

	_, err := readResultsFile(validUUID)
	require.Error(t, err)
	assert.NotErrorIs(t, err, os.ErrNotExist)
	assert.ErrorContains(t, err, "is not a regular file")
}
