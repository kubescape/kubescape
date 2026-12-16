package rbacgraph

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

func wideRewriteIndex(width int) *Index {
	start := clusterRole("start", rule([]string{""}, []string{"serviceaccounts"}, []string{"impersonate"}, nil))
	writer := clusterRole("writer", rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"escalate", "patch"}, []string{"editable"}))
	accounts := []corev1.ServiceAccount{saObj("dev", "a-writer")}
	for i := range width {
		accounts = append(accounts, saObj("dev", fmt.Sprintf("reader-%04d", i)))
	}
	return NewIndex(nil, []rbacv1.ClusterRole{start, writer, clusterRole("editable")}, nil,
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding("start", "start", saSubject("dev", "start")),
			clusterRoleBinding("writer", "writer", saSubject("dev", "a-writer")),
		}, accounts)
}

func TestAnalyzeEscalationWidePendingRewrite(t *testing.T) {
	const width = 128
	// The initial subject and every reachable account run once. Only the
	// initial subject needs a second visit after the rewrite is learned.
	originalBudget := maxEscalationHops
	t.Cleanup(func() { maxEscalationHops = originalBudget })
	index := wideRewriteIndex(width)
	start := sa("dev", "start")
	maxEscalationHops = width + 3
	result := index.AnalyzeEscalation(start)
	if result.ClusterAdmin || result.Truncated || len(result.Reached) != width+1 {
		t.Fatalf("admin=%t truncated=%t reached=%d, want false, false, %d", result.ClusterAdmin, result.Truncated, len(result.Reached), width+1)
	}
	for i, path := range result.Reached {
		want := sa("dev", fmt.Sprintf("reader-%04d", i-1))
		if i == 0 {
			want = sa("dev", "a-writer")
		}
		if len(path.Edges) != 1 || path.Edges[0].ToSubject == nil || *path.Edges[0].ToSubject != want {
			t.Fatalf("path %d = %+v, want direct path to %+v", i, path, want)
		}
	}

	maxEscalationHops--
	if !index.AnalyzeEscalation(start).Truncated {
		t.Fatal("expected truncation with one fewer hop than the exact budget")
	}
}

// A source-level guard catches reintroduction of the original linear scan
// independently of timing and of the observable traversal result.
func TestAnalyzeEscalationDoesNotScanPendingQueue(t *testing.T) {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "closure.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "AnalyzeEscalation" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			fn, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || fn.Sel.Name != "Contains" {
				return true
			}
			pkg, isPackage := fn.X.(*ast.Ident)
			queue, isQueue := call.Args[0].(*ast.Ident)
			if isPackage && pkg.Name == "slices" && isQueue && queue.Name == "worklist" {
				t.Errorf("%s: linear pending-queue membership check", files.Position(call.Pos()))
			}
			return true
		})
		return
	}
	t.Fatal("AnalyzeEscalation declaration not found")
}

func BenchmarkAnalyzeEscalationWidePendingRewrite(b *testing.B) {
	for _, width := range []int{128, 2048} {
		b.Run(fmt.Sprint(width), func(b *testing.B) {
			index := wideRewriteIndex(width)
			start := sa("dev", "start")
			b.ReportAllocs()
			for b.Loop() {
				result := index.AnalyzeEscalation(start)
				if result.Truncated || len(result.Reached) != width+1 {
					b.Fatalf("truncated=%t reached=%d", result.Truncated, len(result.Reached))
				}
			}
		})
	}
}
