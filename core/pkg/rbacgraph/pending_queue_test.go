package rbacgraph

import (
	"fmt"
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
	result := wideRewriteIndex(width).AnalyzeEscalation(sa("dev", "start"))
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
