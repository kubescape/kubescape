//go:build !windows

package core

import (
	"os"
	"syscall"
)

func openExistingOCIExportNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- path is the caller-supplied OCI export destination opened with O_NOFOLLOW
	return os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, ociExportFilePerm)
}
