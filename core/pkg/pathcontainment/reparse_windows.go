//go:build windows

package pathcontainment

import (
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
	name, err := windows.UTF16PtrFromString(path)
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
