//go:build !unix

package cautils

import "os"

func openAnchoredReadOnlyNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY, 0)
}

func openAnchoredWriteOnlyNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_WRONLY, 0)
}
