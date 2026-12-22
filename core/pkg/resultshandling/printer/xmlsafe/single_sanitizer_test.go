package xmlsafe

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestXMLCharacterCheckHasOneCopy checks that only this package decides which
// characters are illegal in XML. The junit printers used to have a copy each.
func TestXMLCharacterCheckHasOneCopy(t *testing.T) {
	resultsHandling := os.DirFS("../..")
	var found []string
	err := fs.WalkDir(resultsHandling, ".", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := fs.ReadFile(resultsHandling, path)
		if strings.Contains(strings.ToLower(string(src)), "0xfffe") {
			found = append(found, path)
		}
		return err
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"printer/xmlsafe/xmlsafe.go"}, found, "use xmlsafe.Sanitize instead of another copy of it")
}
