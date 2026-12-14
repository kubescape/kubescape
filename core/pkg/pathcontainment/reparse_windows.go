//go:build windows

package pathcontainment

import (
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// walkLinkTargets is true where filepath.EvalSymlinks cannot resolve every
// link on its own. Since Go 1.23 it follows neither a Windows directory
// junction nor a symlink whose destination passes through one, so the targets
// of both are read and walked by this package instead.
const walkLinkTargets = true

// reparseTag returns the reparse tag of the entry at path, without following
// it, or 0 when the entry is not a reparse point. It reads the tag the way
// os.Lstat does, without opening the entry's data, so a cloud file placeholder
// is not downloaded.
var reparseTag = func(path string) (uint32, error) {
	name, err := windows.UTF16PtrFromString(extendedLengthPath(path))
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(name, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)

	var info struct {
		FileAttributes uint32
		ReparseTag     uint32
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return 0, nil
	}
	return info.ReparseTag, nil
}

// extendedLengthPath returns the absolute path p with the \\?\ prefix when it
// is too long for the Windows API without one, as package os adds it on
// Windows versions where a process cannot opt in to long paths. Like os, it
// treats a path as long from 248 bytes, and leaves device paths (\\.\) and
// paths that already carry a prefix unchanged.
func extendedLengthPath(p string) string {
	if len(p) < 248 || !filepath.IsAbs(p) {
		return p
	}
	switch {
	case strings.HasPrefix(p, `\\?\`), strings.HasPrefix(p, `\??\`), strings.HasPrefix(p, `\\.\`):
		return p
	case strings.HasPrefix(p, `\\`):
		return `\\?\UNC\` + p[len(`\\`):]
	default:
		return `\\?\` + p
	}
}
