//go:build windows

package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestWindowsVolumeRootCandidates(t *testing.T) {
	assert.Contains(t, windowsVolumeRootCandidates(`\\?\UNC\server\share\nested\dir`), `\\server\share\`)
	assert.Contains(t, windowsVolumeRootCandidates(`\\server\share\nested\dir`), `\\server\share\`)
	assert.Contains(t, windowsVolumeRootCandidates(`\\?\C:\nested\dir`), `C:\`)
	assert.Contains(t, windowsVolumeRootCandidates(`C:\nested\dir`), `C:\`)
}

func TestQueryWindowsVolumeFlags_PathFallbackAndACLCheck(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, ensureWindowsACLSupported(filepath.Join(dir, "out.tar")))

	p16, err := windows.UTF16PtrFromString(dir)
	require.NoError(t, err)
	h, err := windows.CreateFile(
		p16,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(h) }()

	flags, err := queryWindowsVolumeFlagsByPath(h, dir, windows.ERROR_NOT_SUPPORTED)
	require.NoError(t, err)
	assert.NotZero(t, flags&windows.FILE_PERSISTENT_ACLS)
}

func TestOpenOCIExportFile_ComparesFull128BitFileID(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.tar")
	require.NoError(t, os.WriteFile(outPath, []byte("old archive"), 0o600))
	otherPath := filepath.Join(dir, "other.txt")
	require.NoError(t, os.WriteFile(otherPath, []byte("another file"), 0o600))

	// Both files share the low 64 bits and differ only in the high 64 bits.
	swapped := false
	origQuery := queryOCIExportFileID
	t.Cleanup(func() { queryOCIExportFileID = origQuery })
	queryOCIExportFileID = func(h windows.Handle) (winOCIFileIDInfo, error) {
		info, err := origQuery(h)
		info.FileID = [16]byte{0: 1}
		if swapped {
			info.FileID[15] = 1
		}
		return info, err
	}

	origHook := beforeExistingOCIExportOpen
	t.Cleanup(func() { beforeExistingOCIExportOpen = origHook })
	beforeExistingOCIExportOpen = func(p string) {
		require.NoError(t, os.Rename(p, p+".moved"))
		require.NoError(t, os.Rename(otherPath, p))
		swapped = true
	}

	f, err := openOCIExportFile(outPath)
	if f != nil {
		_ = f.Close()
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "changed path")

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, "another file", string(data))
}

func TestOpenOCIExportFile_FailsClosedWhenFileIDQueryFails(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.tar")
	require.NoError(t, os.WriteFile(outPath, []byte("old archive"), 0o600))

	origQuery := queryOCIExportFileID
	t.Cleanup(func() { queryOCIExportFileID = origQuery })
	queryOCIExportFileID = func(windows.Handle) (winOCIFileIDInfo, error) {
		return winOCIFileIDInfo{}, windows.ERROR_NOT_SUPPORTED
	}

	f, err := openOCIExportFile(outPath)
	require.ErrorIs(t, err, windows.ERROR_NOT_SUPPORTED)
	require.Nil(t, f)

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, "old archive", string(data))
}
