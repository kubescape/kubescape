package cautils

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestManifestReadersShareBoundedOpen checks that the readers in these files open
// their input through filesizelimit. Each of them used to have its own copy of the
// open and size checks, so a change to one had to be repeated in the others.
func TestManifestReadersShareBoundedOpen(t *testing.T) {
	for _, name := range []string{"helmchart.go", "kustomizedirectory.go", "pathfilter.go", "terraform.go"} {
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.Zero(t, strings.Count(string(src), "syscall.O_NONBLOCK"),
			"%s opens a file on its own, use filesizelimit.OpenBoundedFile or ReadBoundedFile", name)
	}
}
