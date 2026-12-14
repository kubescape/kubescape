//go:build !unix

package webhook

import "os"

func openExistingOutputNonBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY, outputFilePerm)
}
