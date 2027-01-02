//go:build !linux && !darwin

package predict

import "os"

func commitPSSRefresh(root *os.Root, staged, name string, prior, created os.FileInfo) error {
	return commitPSSRefreshWithLinks(root, staged, name, prior, created, root.Rename)
}
