//go:build !linux

package cautils

import "os"

func commitNewFileInRoot(root *os.Root, tempName, targetName string) (published bool, err error) {
	return linkAndRemoveTempInRoot(root, tempName, targetName)
}
