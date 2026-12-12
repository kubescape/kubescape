//go:build !unix && !windows

package scan

import (
	"fmt"
	"os"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func tryWritePlatformNullDevice(string, []byte) (bool, error) {
	return false, nil
}

func isAnchoredNullDevice(os.FileInfo) bool {
	return false
}

func writeAnchoredNullDevice(anchored *cautils.AnchoredOutput, _ []byte) error {
	return fmt.Errorf("refusing to write validation output to non-regular file %q", anchored.Path())
}
