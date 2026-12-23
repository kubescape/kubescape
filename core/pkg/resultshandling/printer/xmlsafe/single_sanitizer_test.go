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

const xmlNoncharacterUFFFE = 0xfffe

// containsXMLNoncharacterLiteral reports whether Go source src contains an
// integer or rune literal equal to U+FFFE (0xfffe), ignoring comments and
// string literals.
func containsXMLNoncharacterLiteral(src []byte) (bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, 0)
	if err != nil {
		return false, err
	}

	var matched bool
	ast.Inspect(file, func(n ast.Node) bool {
		if matched {
			return false
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || (lit.Kind != token.INT && lit.Kind != token.CHAR) {
			return true
		}
		val := constant.MakeFromLiteral(lit.Value, lit.Kind, 0)
		if val.Kind() != constant.Int {
			return true
		}
		if n, exact := constant.Int64Val(val); exact && n == xmlNoncharacterUFFFE {
			matched = true
			return false
		}
		return true
	})
	return matched, nil
}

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
		if err != nil {
			return err
		}
		hasLiteral, err := containsXMLNoncharacterLiteral(src)
		if err != nil {
			return err
		}
		if hasLiteral {
			found = append(found, path)
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"printer/xmlsafe/xmlsafe.go"}, found, "use xmlsafe.Sanitize instead of another copy of it")
}

func TestContainsXMLNoncharacterLiteral(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want bool
	}{
		{
			name: "hex integer literal",
			src:  "package p\nfunc f(r rune) bool { return r == 0xfffe }\n",
			want: true,
		},
		{
			name: "uppercase underscored hex literal",
			src:  "package p\nfunc f(r rune) bool { return r == 0XFF_FE }\n",
			want: true,
		},
		{
			name: "decimal integer literal",
			src:  "package p\nfunc f(r rune) bool { return r == 65534 }\n",
			want: true,
		},
		{
			name: "rune literal \\uFFFE",
			src:  "package p\nfunc f(r rune) bool { return r == '\\uFFFE' }\n",
			want: true,
		},
		{
			name: "rune literal \\U0000fffe",
			src:  "package p\nfunc f(r rune) bool { return r == '\\U0000fffe' }\n",
			want: true,
		},
		{
			name: "comment mentioning 0xfffe and \\uFFFE is ignored",
			src:  "package p\n// XML forbids 0xfffe and '\\uFFFE'\nfunc f(r rune) bool { return r == 0xffff }\n",
			want: false,
		},
		{
			name: "string literal containing 0xfffe is ignored",
			src:  "package p\nconst s = \"0xfffe\"\n",
			want: false,
		},
		{
			name: "unrelated rune literal",
			src:  "package p\nfunc f(r rune) bool { return r == '\\uFFFF' }\n",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := containsXMLNoncharacterLiteral([]byte(tc.src))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
