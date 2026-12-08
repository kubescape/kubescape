package diff

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func uint16Ptr(v uint16) *uint16 {
	return &v
}

func TestIncompatibleScopeReasons(t *testing.T) {
	tests := []struct {
		name        string
		base        *scanReport
		head        *scanReport
		wantReasons []string
	}{
		{
			name:        "empty reports are compatible",
			base:        &scanReport{},
			head:        &scanReport{},
			wantReasons: []string{},
		},
		{
			name: "identical scopes with reordered and whitespace-padded sets are compatible",
			base: &scanReport{
				Metadata: reportMetadata{
					ScanMetadata: scanMetadata{
						TargetType:         "cluster",
						ScanningTarget:     uint16Ptr(1),
						IncludeNamespaces:  []string{" prod ", "default", "prod"},
						ExcludedNamespaces: []string{"kube-system", "kube-public"},
						TargetNames:        []string{"NSA", "MITRE"},
					},
					TargetMetadata: contextMetadata{
						Cluster: &clusterContext{ContextName: "kind-dev"},
						Repo: &repoContext{
							Provider: "GitHub",
							Owner:    "Kubescape",
							Repo:     "kubescape",
						},
					},
				},
			},
			head: &scanReport{
				Metadata: reportMetadata{
					ScanMetadata: scanMetadata{
						TargetType:         " cluster ",
						ScanningTarget:     uint16Ptr(1),
						IncludeNamespaces:  []string{"default", "prod"},
						ExcludedNamespaces: []string{"kube-public", "kube-system"},
						TargetNames:        []string{"MITRE", "NSA"},
					},
					TargetMetadata: contextMetadata{
						Cluster: &clusterContext{ContextName: " kind-dev "},
						Repo: &repoContext{
							Provider: "github",
							Owner:    "kubescape",
							Repo:     "kubescape",
						},
					},
				},
			},
			wantReasons: []string{},
		},
		{
			name: "nil and empty optional fields are tolerated",
			base: &scanReport{
				Metadata: reportMetadata{
					ScanMetadata: scanMetadata{
						TargetType:         "cluster",
						ScanningTarget:     nil,
						IncludeNamespaces:  nil,
						ExcludedNamespaces: []string{"   "},
						TargetNames:        []string{},
					},
					TargetMetadata: contextMetadata{
						Cluster: nil,
						Repo:    &repoContext{RemoteURL: "https://github.com/kubescape/kubescape.git"},
					},
				},
			},
			head: &scanReport{
				Metadata: reportMetadata{
					ScanMetadata: scanMetadata{
						TargetType:         "",
						ScanningTarget:     uint16Ptr(2),
						IncludeNamespaces:  []string{},
						ExcludedNamespaces: nil,
						TargetNames:        nil,
					},
					TargetMetadata: contextMetadata{
						Cluster: &clusterContext{ContextName: "prod-cluster"},
						Repo:    &repoContext{RemoteURL: ""},
					},
				},
			},
			wantReasons: []string{},
		},
		{
			name: "remoteURL .git suffix and casing differences are compatible",
			base: &scanReport{
				Metadata: reportMetadata{
					TargetMetadata: contextMetadata{
						Repo: &repoContext{RemoteURL: "HTTPS://GITHUB.COM/kubescape/kubescape.git"},
					},
				},
			},
			head: &scanReport{
				Metadata: reportMetadata{
					TargetMetadata: contextMetadata{
						Repo: &repoContext{RemoteURL: "https://github.com/kubescape/kubescape"},
					},
				},
			},
			wantReasons: []string{},
		},
		{
			name: "target type mismatch",
			base: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{TargetType: "cluster"}}},
			head: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{TargetType: "repo"}}},
			wantReasons: []string{
				`scan target types differ: base="cluster" head="repo"`,
			},
		},
		{
			name: "scanning target mismatch",
			base: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{ScanningTarget: uint16Ptr(1)}}},
			head: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{ScanningTarget: uint16Ptr(2)}}},
			wantReasons: []string{
				"scanning targets differ: base=1 head=2",
			},
		},
		{
			name: "included namespaces mismatch",
			base: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{IncludeNamespaces: []string{"default"}}}},
			head: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{IncludeNamespaces: []string{"prod"}}}},
			wantReasons: []string{
				"included namespaces differ: base=[default] head=[prod]",
			},
		},
		{
			name: "excluded namespaces mismatch",
			base: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{ExcludedNamespaces: []string{"kube-system"}}}},
			head: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{}}},
			wantReasons: []string{
				"excluded namespaces differ: base=[kube-system] head=[]",
			},
		},
		{
			name: "target names mismatch",
			base: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{TargetNames: []string{"NSA"}}}},
			head: &scanReport{Metadata: reportMetadata{ScanMetadata: scanMetadata{TargetNames: []string{"MITRE", "NSA"}}}},
			wantReasons: []string{
				"target names differ: base=[NSA] head=[MITRE NSA]",
			},
		},
		{
			name: "cluster context mismatch",
			base: &scanReport{Metadata: reportMetadata{TargetMetadata: contextMetadata{Cluster: &clusterContext{ContextName: "staging"}}}},
			head: &scanReport{Metadata: reportMetadata{TargetMetadata: contextMetadata{Cluster: &clusterContext{ContextName: "production"}}}},
			wantReasons: []string{
				`cluster contexts differ: base="staging" head="production"`,
			},
		},
		{
			name: "repository identity mismatch",
			base: &scanReport{
				Metadata: reportMetadata{
					TargetMetadata: contextMetadata{
						Repo: &repoContext{Provider: "github", Owner: "org", Repo: "app-a"},
					},
				},
			},
			head: &scanReport{
				Metadata: reportMetadata{
					TargetMetadata: contextMetadata{
						Repo: &repoContext{Provider: "github", Owner: "org", Repo: "app-b"},
					},
				},
			},
			wantReasons: []string{
				`repository identities differ: base="github/org/app-a" head="github/org/app-b"`,
			},
		},
		{
			name: "multiple simultaneous mismatches",
			base: &scanReport{
				Metadata: reportMetadata{
					ScanMetadata: scanMetadata{
						TargetType:         "cluster",
						ScanningTarget:     uint16Ptr(0),
						IncludeNamespaces:  []string{"ns-a"},
						ExcludedNamespaces: []string{"kube-system"},
						TargetNames:        []string{"NSA"},
					},
					TargetMetadata: contextMetadata{
						Cluster: &clusterContext{ContextName: "dev"},
						Repo:    &repoContext{RemoteURL: "https://github.com/org/repo-a.git"},
					},
				},
			},
			head: &scanReport{
				Metadata: reportMetadata{
					ScanMetadata: scanMetadata{
						TargetType:         "file",
						ScanningTarget:     uint16Ptr(3),
						IncludeNamespaces:  []string{"ns-b"},
						ExcludedNamespaces: []string{"kube-public"},
						TargetNames:        []string{"CIS"},
					},
					TargetMetadata: contextMetadata{
						Cluster: &clusterContext{ContextName: "prod"},
						Repo:    &repoContext{RemoteURL: "https://github.com/org/repo-b.git"},
					},
				},
			},
			wantReasons: []string{
				`scan target types differ: base="cluster" head="file"`,
				"scanning targets differ: base=0 head=3",
				"included namespaces differ: base=[ns-a] head=[ns-b]",
				"excluded namespaces differ: base=[kube-system] head=[kube-public]",
				"target names differ: base=[NSA] head=[CIS]",
				`cluster contexts differ: base="dev" head="prod"`,
				`repository identities differ: base="https://github.com/org/repo-a" head="https://github.com/org/repo-b"`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := incompatibleScopeReasons(tt.base, tt.head)
			assert.Equal(t, tt.wantReasons, got)
		})
	}
}
