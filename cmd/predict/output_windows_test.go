//go:build windows

package predict

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func assertPredictSymlinkOpenRejected(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")
}

func TestWindowsPredictLongPath_ResolvesSymlinkedParentBeforeDotDot(t *testing.T) {
	baseDir := t.TempDir()
	sentinel := filepath.Join(baseDir, "report.json")
	require.NoError(t, os.WriteFile(sentinel, []byte("sentinel content"), 0o600))

	physicalDir := filepath.Join(baseDir, "physical", "child")
	require.NoError(t, os.MkdirAll(physicalDir, 0o750))

	linkPath := filepath.Join(baseDir, "link")
	if err := os.Symlink(physicalDir, linkPath); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}

	outputPath := linkPath + `\..\report.json`
	longPath, err := windowsPredictLongPath(outputPath)
	require.NoError(t, err)

	expectedTarget := filepath.Join(baseDir, "physical", "report.json")
	expectedAbs, err := filepath.Abs(expectedTarget)
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(expectedAbs), strings.ToLower(normalizePredictWinPathForVolume(longPath)))

	err = writeOutput(sampleResult(), "json", outputPath, false)
	require.NoError(t, err)

	sentinelData, err := os.ReadFile(sentinel)
	require.NoError(t, err)
	assert.Equal(t, "sentinel content", string(sentinelData))

	targetData, err := os.ReadFile(expectedTarget)
	require.NoError(t, err)
	assert.Contains(t, string(targetData), `"namespace": "test-ns"`)
}

func TestWindowsRejectNamedStreams(t *testing.T) {
	invalid := []string{
		"file.txt:stream",
		`.\file.txt:stream`,
		`dir\file.txt:stream`,
		`C:file.txt:stream`,
		`C:\dir\file.txt:stream`,
		`\\server\share\dir\file.txt:stream`,
		`\\?\C:\dir\file.txt:stream`,
		`\??\C:\dir\file.txt:stream`,
		`\\?\UNC\server\share\file.txt:stream`,
	}
	for _, p := range invalid {
		t.Run("reject/"+p, func(t *testing.T) {
			err := rejectWindowsNamedStream(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "named stream")

			_, err = windowsPredictLongPath(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "named stream")

			_, _, err = capturePredictOutputTarget(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "named stream")

			_, err = openNewPredictOutputFile(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "named stream")
		})
	}

	valid := []string{
		"report.json",
		`dir\report.json`,
		`C:\dir\report.json`,
		`C:report.json`,
		`\\server\share\dir\report.json`,
		`\\?\C:\dir\report.json`,
		`\??\C:\dir\report.json`,
		`\\?\UNC\server\share\dir\report.json`,
	}
	for _, p := range valid {
		t.Run("allow/"+p, func(t *testing.T) {
			require.NoError(t, rejectWindowsNamedStream(p))
		})
	}
}

func TestWindowsNewOutputFileSetsOwnerToCurrentUser(t *testing.T) {
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "owned.json")
	f, err := openNewPredictOutputFile(outPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })

	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)

	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	require.NoError(t, err)
	owner, _, err := sd.Owner()
	require.NoError(t, err)
	assert.True(t, owner.Equals(tokenUser.User.Sid), "new output file owner must match current user SID")
}
