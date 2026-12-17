//go:build unix

package cautils

import (
	"os"
	"syscall"
)

func openAnchoredReadOnlyNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func openAnchoredWriteOnlyNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_WRONLY|syscall.O_NONBLOCK, 0)
}
