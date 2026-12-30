package cautils

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestBuildCommitMapDoesNotAllocateAuthorDateIndex(t *testing.T) {
	// A separate per-file time.Time map duplicates the selected commit's
	// author date. Count the map types in this function independently of
	// allocation tuning, scheduler load, or the history fixture's size.
	file, err := parser.ParseFile(token.NewFileSet(), "git_native_disabled.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var build *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "buildCommitMap" {
			build = fn
			break
		}
	}
	if build == nil {
		t.Fatal("buildCommitMap not found")
	}
	dateMaps := 0
	ast.Inspect(build.Body, func(node ast.Node) bool {
		m, ok := node.(*ast.MapType)
		if !ok {
			return true
		}
		key, _ := m.Key.(*ast.Ident)
		value, _ := m.Value.(*ast.SelectorExpr)
		if key != nil && key.Name == "string" && value != nil && value.Sel.Name == "Time" {
			if pkg, ok := value.X.(*ast.Ident); ok && pkg.Name == "time" {
				dateMaps++
			}
		}
		return true
	})
	t.Logf("per-file author-date maps in buildCommitMap: %d", dateMaps)
	if dateMaps != 0 {
		t.Fatalf("buildCommitMap declares %d redundant author-date map(s); want 0", dateMaps)
	}
}
