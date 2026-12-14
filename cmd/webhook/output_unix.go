//go:build unix

package webhook

import (
	"os"
	"syscall"
)

func openExistingOutputNonBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, outputFilePerm)
}
