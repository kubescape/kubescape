package diff

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIncompatibleScopeReasons(t *testing.T) {
	u16 := func(v uint16) *uint16 { return &v }

	t.Run("matching scopes produce no reasons", func(t *testing.T) {
		base := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					TargetType:         "cluster",
					ScanningTarget:     u16(0),
					IncludeNamespaces:  []string{"default", "prod"},
					ExcludedNamespaces: []string{"kube-system"},
					TargetNames:        []string{"nsa", "mitre"},
				},
				TargetMetadata: contextMetadata{
					Cluster: &clusterContext{ContextName: "prod-eu"},
					Repo:    &repoContext{Provider: "github", Owner: "kubescape", Repo: "kubescape"},
				},
			},
		}
		head := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					TargetType:         "cluster",
					ScanningTarget:     u16(0),
					IncludeNamespaces:  []string{" prod ", "default"},
					ExcludedNamespaces: []string{"kube-system"},
					TargetNames:        []string{"mitre", "nsa"},
				},
				TargetMetadata: contextMetadata{
					Cluster: &clusterContext{ContextName: "prod-eu"},
					Repo:    &repoContext{Provider: "GitHub", Owner: "Kubescape", Repo: "Kubescape"},
				},
			},
		}

		assert.Empty(t, incompatibleScopeReasons(base, head))
	})

	t.Run("missing optional metadata on one side is tolerated", func(t *testing.T) {
		base := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					TargetType:     "cluster",
					ScanningTarget: u16(0),
				},
				TargetMetadata: contextMetadata{
					Cluster: &clusterContext{ContextName: "prod-eu"},
				},
			},
		}
		head := &scanReport{}

		assert.Empty(t, incompatibleScopeReasons(base, head))
	})

	newBaseScope := func() *scanReport {
		return &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					TargetType:         "cluster",
					ScanningTarget:     u16(0),
					IncludeNamespaces:  []string{"default"},
					ExcludedNamespaces: []string{"kube-system"},
					TargetNames:        []string{"nsa"},
				},
				TargetMetadata: contextMetadata{
					Cluster: &clusterContext{ContextName: "staging"},
					Repo:    &repoContext{Provider: "github", Owner: "kubescape", Repo: "kubescape"},
				},
			},
		}
	}

	singleFieldCases := []struct {
		name   string
		mutate func(*scanReport)
		want   string
	}{
		{
			name:   "single-field mismatch: scan target type",
			mutate: func(r *scanReport) { r.Metadata.ScanMetadata.TargetType = "repo" },
			want:   `scan target types differ: base="cluster" head="repo"`,
		},
		{
			name:   "single-field mismatch: scanning target",
			mutate: func(r *scanReport) { r.Metadata.ScanMetadata.ScanningTarget = u16(2) },
			want:   `scanning targets differ: base=0 head=2`,
		},
		{
			name:   "single-field mismatch: included namespaces",
			mutate: func(r *scanReport) { r.Metadata.ScanMetadata.IncludeNamespaces = []string{"prod"} },
			want:   `included namespaces differ: base=[default] head=[prod]`,
		},
		{
			name:   "single-field mismatch: excluded namespaces",
			mutate: func(r *scanReport) { r.Metadata.ScanMetadata.ExcludedNamespaces = []string{"kube-public"} },
			want:   `excluded namespaces differ: base=[kube-system] head=[kube-public]`,
		},
		{
			name:   "single-field mismatch: target names",
			mutate: func(r *scanReport) { r.Metadata.ScanMetadata.TargetNames = []string{"mitre"} },
			want:   `target names differ: base=[nsa] head=[mitre]`,
		},
		{
			name:   "single-field mismatch: cluster context",
			mutate: func(r *scanReport) { r.Metadata.TargetMetadata.Cluster.ContextName = "prod" },
			want:   `cluster contexts differ: base="staging" head="prod"`,
		},
		{
			name: "single-field mismatch: repository identity",
			mutate: func(r *scanReport) {
				r.Metadata.TargetMetadata.Repo = &repoContext{Provider: "github", Owner: "kubescape", Repo: "operator"}
			},
			want: `repository identities differ: base="github/kubescape/kubescape" head="github/kubescape/operator"`,
		},
	}

	for _, tc := range singleFieldCases {
		t.Run(tc.name, func(t *testing.T) {
			base := newBaseScope()
			head := newBaseScope()
			tc.mutate(head)

			assert.Equal(t, []string{tc.want}, incompatibleScopeReasons(base, head))
		})
	}

	t.Run("reports scan target type and scanning target mismatches", func(t *testing.T) {
		base := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					TargetType:     "cluster",
					ScanningTarget: u16(0),
				},
			},
		}
		head := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					TargetType:     "repo",
					ScanningTarget: u16(2),
				},
			},
		}

		assert.Equal(t, []string{
			`scan target types differ: base="cluster" head="repo"`,
			`scanning targets differ: base=0 head=2`,
		}, incompatibleScopeReasons(base, head))
	})

	t.Run("reports namespace and target name set mismatches", func(t *testing.T) {
		base := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					IncludeNamespaces:  []string{"default"},
					ExcludedNamespaces: []string{"kube-system"},
					TargetNames:        []string{"nsa"},
				},
			},
		}
		head := &scanReport{
			Metadata: reportMetadata{
				ScanMetadata: scanMetadata{
					IncludeNamespaces:  []string{"prod"},
					ExcludedNamespaces: []string{"kube-public"},
					TargetNames:        []string{"mitre"},
				},
			},
		}

		assert.Equal(t, []string{
			`included namespaces differ: base=[default] head=[prod]`,
			`excluded namespaces differ: base=[kube-system] head=[kube-public]`,
			`target names differ: base=[nsa] head=[mitre]`,
		}, incompatibleScopeReasons(base, head))
	})

	t.Run("reports cluster context and repository identity mismatches", func(t *testing.T) {
		base := &scanReport{
			Metadata: reportMetadata{
				TargetMetadata: contextMetadata{
					Cluster: &clusterContext{ContextName: "staging"},
					Repo:    &repoContext{RemoteURL: "https://github.com/org/repo-a.git"},
				},
			},
		}
		head := &scanReport{
			Metadata: reportMetadata{
				TargetMetadata: contextMetadata{
					Cluster: &clusterContext{ContextName: "prod"},
					Repo:    &repoContext{RemoteURL: "https://github.com/org/repo-b.git"},
				},
			},
		}

		assert.Equal(t, []string{
			`cluster contexts differ: base="staging" head="prod"`,
			`repository identities differ: base="https://github.com/org/repo-a" head="https://github.com/org/repo-b"`,
		}, incompatibleScopeReasons(base, head))
	})
}
