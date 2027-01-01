//go:build !linux && !darwin

package predict

import "os"

// Other platforms retain the final identity check followed by a same-directory
// rename. The two operations cannot conditionally replace a specific file ID.
func commitPSSRefresh(root *os.Root, staged, name string, _, _ os.FileInfo) error {
	return root.Rename(staged, name)
}
