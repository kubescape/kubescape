package xmlsafe

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Look for explicit U+FFFE literals like the ones in the former junit sanitizer copies.
func TestXMLCharacterCheckHasOneCopy(t *testing.T) {
	resultsHandling := os.DirFS("../..")
	var found []string
	err := fs.WalkDir(resultsHandling, ".", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := fs.ReadFile(resultsHandling, path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if hasFFFELiteral(file) {
			found = append(found, path)
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"printer/xmlsafe/xmlsafe.go"}, found, "use xmlsafe.Sanitize instead of another copy of it")
}

func hasFFFELiteral(file *ast.File) bool {
	for node := range ast.Preorder(file) {
		lit, ok := node.(*ast.BasicLit)
		if !ok || (lit.Kind != token.INT && lit.Kind != token.CHAR) {
			continue
		}
		value, exact := constant.Int64Val(constant.MakeFromLiteral(lit.Value, lit.Kind, 0))
		if exact && value == 0xfffe {
			return true
		}
	}
	return false
}

func TestHasFFFELiteral(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{`// 0xfffe`, false},
		{`const s = "0xfffe"`, false},
		{`const r = 0xffff`, false},
		{`const r = '\uFFFF'`, false},
		{`const r = 0xFF_FE`, true},
		{`const r = 65534`, true},
		{`const r = '\uFFFE'`, true},
		{`const r = '\U0000fffe'`, true},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", "package fixture\n"+tc.src, parser.SkipObjectResolution)
		require.NoError(t, err)
		assert.Equal(t, tc.want, hasFFFELiteral(file), tc.src)
	}
}
