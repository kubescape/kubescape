//go:build linux

package cautils

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func commitNewFileInRoot(root *os.Root, tempName, targetName string) (published bool, err error) {
	dir, err := root.Open(".")
	if err == nil {
		defer func() {
			_ = dir.Close()
		}()
		renameErr := unix.Renameat2(int(dir.Fd()), tempName, int(dir.Fd()), targetName, unix.RENAME_NOREPLACE)
		if renameErr == nil {
			return true, nil
		}
		if !errors.Is(renameErr, unix.ENOSYS) && !errors.Is(renameErr, unix.EINVAL) && !errors.Is(renameErr, unix.ENOTSUP) {
			return false, renameErr
		}
	}

	return linkAndRemoveTempInRoot(root, tempName, targetName)
}
