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
	expectedParent, err := filepath.EvalSymlinks(filepath.Dir(expectedTarget))
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(filepath.Join(expectedParent, "report.json")), strings.ToLower(normalizePredictWinPathForVolume(longPath)))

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

func TestWindowsStagedPredictOutputCollision(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	require.NoError(t, root.WriteFile("staged", []byte("existing"), 0o600))

	f, err := openStagedPredictOutput(root, "staged")
	if f != nil {
		_ = f.Close()
	}
	require.ErrorIs(t, err, os.ErrExist)
	data, err := root.ReadFile("staged")
	require.NoError(t, err)
	require.Equal(t, "existing", string(data))
}

func TestWindowsRefreshExistingPSSReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	result := sampleResult()
	require.NoError(t, writeOutput(result, "json", path, false))

	result.Namespace = "updated"
	require.NoError(t, writeOutput(result, "json", path, false))
	require.Equal(t, result.Namespace, readJSONReport(t, path).Namespace)
}

func TestWindowsPredictLongPath_DanglingSymlinkParentDoesNotFallbackLexically(t *testing.T) {
	baseDir := t.TempDir()
	sentinel := filepath.Join(baseDir, "report.json")
	require.NoError(t, os.WriteFile(sentinel, []byte("sentinel content"), 0o600))

	missingTarget := filepath.Join(baseDir, "missing", "child")
	linkPath := filepath.Join(baseDir, "link")
	if err := os.Symlink(missingTarget, linkPath); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}

	outputPath := linkPath + `\..\report.json`
	_, err := windowsPredictLongPath(outputPath)
	require.Error(t, err)
	assert.True(t, os.IsNotExist(err), "dangling symlink parent must fail instead of falling back lexically, got: %v", err)

	_, err = openNewPredictOutputFile(outputPath)
	require.Error(t, err)

	err = writeOutput(sampleResult(), "json", outputPath, false)
	require.Error(t, err)

	sentinelData, err := os.ReadFile(sentinel)
	require.NoError(t, err)
	assert.Equal(t, "sentinel content", string(sentinelData))
}

func TestWindowsHandleVolumeCheck_FailsClosedAndDeletesEmptyFile(t *testing.T) {
	t.Run("new output file fails closed when handle volume query fails and removes empty file", func(t *testing.T) {
		tmpDir := t.TempDir()
		outPath := filepath.Join(tmpDir, "new-report.json")

		origQuery := queryPredictHandleVolumeFlags
		t.Cleanup(func() { queryPredictHandleVolumeFlags = origQuery })
		calls := 0
		queryPredictHandleVolumeFlags = func(h windows.Handle) (uint32, error) {
			calls++
			if calls == 1 {
				return windows.FILE_PERSISTENT_ACLS, nil
			}
			return 0, windows.ERROR_NOT_SUPPORTED
		}

		f, err := openNewPredictOutputFile(outPath)
		require.Error(t, err)
		require.Nil(t, f)
		assert.Contains(t, err.Error(), "inspect output volume capabilities")

		_, statErr := os.Lstat(outPath)
		assert.True(t, os.IsNotExist(statErr), "rejected new output file must be deleted")
	})

	t.Run("new output file fails closed when handle volume lacks FILE_PERSISTENT_ACLS and removes empty file", func(t *testing.T) {
		tmpDir := t.TempDir()
		outPath := filepath.Join(tmpDir, "fat-report.json")

		origQuery := queryPredictHandleVolumeFlags
		t.Cleanup(func() { queryPredictHandleVolumeFlags = origQuery })
		calls := 0
		queryPredictHandleVolumeFlags = func(h windows.Handle) (uint32, error) {
			calls++
			if calls == 1 {
				return windows.FILE_PERSISTENT_ACLS, nil
			}
			return 0, nil
		}

		f, err := openNewPredictOutputFile(outPath)
		require.Error(t, err)
		require.Nil(t, f)
		assert.Contains(t, err.Error(), "without persistent ACL support")

		_, statErr := os.Lstat(outPath)
		assert.True(t, os.IsNotExist(statErr), "rejected new output file must be deleted")
	})

	t.Run("existing output file fails closed when handle volume query fails", func(t *testing.T) {
		tmpDir := t.TempDir()
		existingPath := filepath.Join(tmpDir, "existing.json")
		require.NoError(t, os.WriteFile(existingPath, []byte("keep-content"), 0o600))

		origQuery := queryPredictHandleVolumeFlags
		t.Cleanup(func() { queryPredictHandleVolumeFlags = origQuery })
		calls := 0
		queryPredictHandleVolumeFlags = func(h windows.Handle) (uint32, error) {
			calls++
			if calls == 1 {
				return windows.FILE_PERSISTENT_ACLS, nil
			}
			return 0, windows.ERROR_NOT_SUPPORTED
		}

		err := writeOutput(sampleResult(), "json", existingPath, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inspect output volume capabilities")

		data, readErr := os.ReadFile(existingPath)
		require.NoError(t, readErr)
		assert.Equal(t, "keep-content", string(data))
	})
}
