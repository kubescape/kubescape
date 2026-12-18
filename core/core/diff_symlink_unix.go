//go:build !windows

package core

import (
	"errors"
	"syscall"
)

func isOSSymlinkLoop(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
