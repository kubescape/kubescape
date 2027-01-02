//go:build !linux && !darwin

package predict

import "os"

func commitPSSRefresh(root *os.Root, staged, name string, prior, _ os.FileInfo) error {
	return commitPSSRefreshWithLinks(root, staged, name, prior)
}
