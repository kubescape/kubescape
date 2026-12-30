package cautils

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/stretchr/testify/require"
)

// Check the four wrappers themselves. Some files also open bounded files
// for validation, which would mask a missing call in the reader.
func TestManifestReadersShareBoundedOpen(t *testing.T) {
	for _, tc := range []struct{ file, reader string }{
		{"helmchart.go", "readHelmTemplateFile"},
		{"kustomizedirectory.go", "readKustomizationFile"},
		{"pathfilter.go", "readIgnoreFile"},
		{"terraform.go", "readTerraformFile"},
	} {
		t.Run(tc.reader, func(t *testing.T) {
			file, err := parser.ParseFile(token.NewFileSet(), tc.file, nil, parser.SkipObjectResolution)
			require.NoError(t, err)
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || fn.Name.Name != tc.reader {
					continue
				}
				require.True(t, callsBoundedReader(fn), "expected a call to filesizelimit.ReadBoundedFile")
				return
			}
			t.Fatalf("%s missing from %s", tc.reader, tc.file)
		})
	}
}

func callsBoundedReader(fn *ast.FuncDecl) bool {
	for node := range ast.Preorder(fn.Body) {
		call, ok := node.(*ast.CallExpr)
		if ok && types.ExprString(call.Fun) == "filesizelimit.ReadBoundedFile" {
			return true
		}
	}
	return false
}
