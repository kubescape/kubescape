//go:build windows

package core

import (
	"errors"
	"syscall"
)

// ERROR_CANT_RESOLVE_FILENAME (1921) is returned by Windows for symlink/reparse loops.
const errCantResolveFilename syscall.Errno = 1921

func isOSSymlinkLoop(err error) bool {
	return errors.Is(err, errCantResolveFilename)
}
