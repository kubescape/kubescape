//go:build windows

package core

import (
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
