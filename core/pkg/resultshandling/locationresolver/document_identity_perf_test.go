package locationresolver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindDocumentIndexConcurrentIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resources.yaml")
	content := "kind: Deployment\nmetadata: {name: demo, namespace: prod}\n---\n" +
		"kind: Deployment\nmetadata: {name: demo, namespace: dev}\n---\n" +
		"kind: Deployment\nmetadata: {name: unscoped}\n---\n" +
		"kind: Deployment\nmetadata: invalid\n---\n" +
		"kind: Deployment\nmetadata: {name: duplicate}\n---\n" +
		"kind: Deployment\nmetadata: {name: duplicate, namespace: prod}\n---\n" +
		"kind: Deployment\nmetadata: {name: broken, namespace: [prod]}\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	resolver, err := NewPathLocationResolver(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, namespace string
		index           int
		found           bool
	}{
		{"demo", "prod", 0, true},
		{"demo", "dev", 1, true},
		{"demo", "", 0, false},
		{"demo", "missing", 0, false},
		{"unscoped", "other", 2, true},
		{"duplicate", "prod", 0, false},
		{"duplicate", "dev", 4, true},
		{"broken", "", 0, false},
		{"broken", "prod", 0, false},
		{"missing", "", 0, false},
	} {
		t.Run(tc.name+"/"+tc.namespace, func(t *testing.T) {
			t.Parallel()
			for range 5 {
				if index, found := resolver.FindDocumentIndex("Deployment", tc.name, tc.namespace); index != tc.index || found != tc.found {
					t.Fatalf("got (%d, %t), want (%d, %t)", index, found, tc.index, tc.found)
				}
			}
		})
	}
}

func BenchmarkDocumentIdentityLookup(b *testing.B) {
	for _, count := range []int{10, 100, 1000} {
		var manifest strings.Builder
		names := make([]string, count)
		for i := range names {
			names[i] = fmt.Sprintf("workload-%04d", i)
			fmt.Fprintf(&manifest, "kind: Deployment\nmetadata: {name: %s, namespace: prod}\nspec: {replicas: 2}\n---\n", names[i])
		}
		path := filepath.Join(b.TempDir(), "resources.yaml")
		if err := os.WriteFile(path, []byte(manifest.String()), 0600); err != nil {
			b.Fatal(err)
		}
		parsed, err := NewPathLocationResolver(path)
		if err != nil {
			b.Fatal(err)
		}
		for _, queries := range []int{1, count} {
			b.Run(fmt.Sprintf("docs=%d/lookups=%d", count, queries), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					resolver := &PathLocationResolver{yamlNodes: parsed.yamlNodes}
					for i, name := range names[:queries] {
						if index, found := resolver.FindDocumentIndex("Deployment", name, "prod"); !found || index != i {
							b.Fatalf("unexpected identity result for %s: (%d, %t)", name, index, found)
						}
					}
				}
			})
		}
	}
}
