//go:build !windows

package core

import (
	"os"
	"syscall"
)

const ociExistingOpenFlags = os.O_WRONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW
