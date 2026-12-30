package filesizelimit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestGetMaxFileSizeIsTheOnlyEnvParser checks that GetMaxFileSize is the only
// production code that reads MaxFileSizeEnvVar from the environment. Every other
// component must call GetMaxFileSize instead of keeping its own copy of the
// parsing, so that a change to the parsing applies everywhere (see #6245).
func TestGetMaxFileSizeIsTheOnlyEnvParser(t *testing.T) {
	root := moduleRoot(t)
	allowed := filepath.Join(root, "core", "pkg", "filesizelimit", "filesizelimit.go")

	var offenders []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || path == allowed {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 || !isOSEnvRead(call.Fun) || !namesMaxFileSizeEnvVar(call.Args[0]) {
				return true
			}
			rel, _ := filepath.Rel(root, path)
			offenders = append(offenders, rel+":"+strconv.Itoa(fset.Position(call.Pos()).Line))
			return true
		})
		return nil
	})
	require.NoError(t, err)
	require.Empty(t, offenders, "%s is read outside filesizelimit.GetMaxFileSize; call GetMaxFileSize instead", MaxFileSizeEnvVar)
}

// isOSEnvRead reports whether fun is os.LookupEnv or os.Getenv.
func isOSEnvRead(fun ast.Expr) bool {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "os" && (sel.Sel.Name == "LookupEnv" || sel.Sel.Name == "Getenv")
}

// namesMaxFileSizeEnvVar reports whether arg is the env var name as a string
// literal, or an identifier or selector named like MaxFileSizeEnvVar (such as
// cautils.MaxFileSizeEnvVar or a package-local maxFileSizeEnvVar alias).
func namesMaxFileSizeEnvVar(arg ast.Expr) bool {
	switch a := arg.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(a.Value)
		return err == nil && s == MaxFileSizeEnvVar
	case *ast.Ident:
		return strings.EqualFold(a.Name, "MaxFileSizeEnvVar")
	case *ast.SelectorExpr:
		return strings.EqualFold(a.Sel.Name, "MaxFileSizeEnvVar")
	}
	return false
}

// moduleRoot returns the directory holding the go.mod above this package.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "go.mod not found above the test directory")
		dir = parent
	}
}
