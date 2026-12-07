package cautils

import "os"

// isOwnedByRoot reports false on Windows, where every symlink in the path is
// rejected.
func isOwnedByRoot(os.FileInfo) bool {
	return false
}
