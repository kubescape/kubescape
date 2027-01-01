package diff

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// localPlaceholder is the repository metadata scaninfo.go records for a scan
// outside a Git repository.
func localPlaceholder(host, repo string) *repoContext {
	return &repoContext{Provider: "none", Owner: host, Repo: repo, Branch: "none"}
}

// localPlaceholderMoves lists the host and path changes that leave the scanned
// manifests the same.
var localPlaceholderMoves = []struct {
	name       string
	base, head *repoContext
}{
	{
		name: "directory scan on another host",
		base: localPlaceholder("runner-1", "path@/work/manifests"),
		head: localPlaceholder("runner-2", "path@/work/manifests"),
	},
	{
		name: "directory scan at another path",
		base: localPlaceholder("runner-1", "path@/work/manifests"),
		head: localPlaceholder("runner-1", "path@/builds/42/manifests"),
	},
	{
		name: "file scan on another host",
		base: localPlaceholder("runner-1", "file@/work/deployment.yaml"),
		head: localPlaceholder("runner-2", "file@/work/deployment.yaml"),
	},
	{
		name: "file scan at another path",
		base: localPlaceholder("runner-1", "file@/work/deployment.yaml"),
		head: localPlaceholder("runner-1", "file@/builds/42/deployment.yaml"),
	},
}

// gatedFailures returns what --baseline-fail-on-new and --fail-on-new count:
// new and incomparable failures.
func gatedFailures(changes *ChangeSet) []ControlChange {
	regressions := Regressions(changes, "")
	return append(regressions.New, regressions.Incomparable...)
}

func TestCompute_LocalPlaceholderMoveKeepsFindingsUnchanged(t *testing.T) {
	for _, test := range localPlaceholderMoves {
		t.Run(test.name, func(t *testing.T) {
			base, head := reportWithPath("$.spec.hostPID"), reportWithPath("$.spec.hostPID")
			base.Metadata.TargetMetadata.Repo = test.base
			head.Metadata.TargetMetadata.Repo = test.head

			changes := computeReports(t, base, head)

			assert.Len(t, changes.Unchanged, 1)
			assert.Empty(t, changes.New)
			assert.Empty(t, changes.Resolved)
			assert.Empty(t, changes.Incomparable)
			assert.Empty(t, changes.Warnings)
			assert.Empty(t, gatedFailures(changes), "the baseline gate must pass")
		})
	}
}

func TestCompute_LocalPlaceholderMoveStillReportsNewFailure(t *testing.T) {
	for _, test := range localPlaceholderMoves {
		t.Run(test.name, func(t *testing.T) {
			base, head := reportWithPath("$.spec.hostPID"), reportWithPath("$.spec.hostPID")
			base.Metadata.TargetMetadata.Repo = test.base
			head.Metadata.TargetMetadata.Repo = test.head
			rule := &head.Results[0].AssociatedControls[0].Rules[0]
			rule.Paths = append(rule.Paths, evidencePath{ResourceID: testResource, ReviewPath: "$.spec.hostIPC"})

			changes := computeReports(t, base, head)

			require.Len(t, changes.New, 1)
			assert.Equal(t, "spec.hostIPC", changes.New[0].Path)
			assert.Len(t, changes.Unchanged, 1)
			assert.Empty(t, changes.Incomparable)
			assert.Equal(t, changes.New, gatedFailures(changes), "the baseline gate must fail on the new failure")
		})
	}
}

func TestCompute_LocalPlaceholderMoveKeepsOtherScopeChecks(t *testing.T) {
	for _, test := range localPlaceholderMoves {
		t.Run(test.name, func(t *testing.T) {
			base, head := reportWithPath("$.spec.hostPID"), reportWithPath("$.spec.hostPID")
			base.Metadata.TargetMetadata.Repo = test.base
			head.Metadata.TargetMetadata.Repo = test.head
			base.Metadata.ScanMetadata.TargetNames = []string{"nsa"}
			head.Metadata.ScanMetadata.TargetNames = []string{"mitre"}

			changes := computeReports(t, base, head)

			assert.Equal(t, []string{"target names differ: base=[nsa] head=[mitre]"}, changes.Warnings)
			assert.Empty(t, changes.Unchanged)
			assert.NotEmpty(t, changes.Incomparable)
		})
	}
}

func TestCompute_MismatchedRepositoriesStayIncomparable(t *testing.T) {
	directory := localPlaceholder("runner-1", "path@/work/manifests")
	file := localPlaceholder("runner-1", "file@/work/manifests")
	git := &repoContext{Provider: "github", Owner: "kubescape", Repo: "kubescape"}

	tests := []struct {
		name       string
		base, head *repoContext
	}{
		{name: "directory and file placeholders", base: directory, head: file},
		{name: "directory placeholder and Git repository", base: directory, head: git},
		{name: "file placeholder and Git repository", base: file, head: git},
		{name: "different Git repositories", base: git, head: &repoContext{Provider: "github", Owner: "kubescape", Repo: "operator"}},
		{
			name: "Git repositories named like a placeholder",
			base: &repoContext{Provider: "github", Owner: "team-a", Repo: "path@service"},
			head: &repoContext{Provider: "github", Owner: "team-b", Repo: "path@service"},
		},
		{
			name: "provider none without a placeholder name",
			base: &repoContext{Provider: "none", Owner: "team-a", Repo: "service"},
			head: &repoContext{Provider: "none", Owner: "team-b", Repo: "service"},
		},
	}

	for _, test := range tests {
		for _, direction := range []struct {
			name       string
			base, head *repoContext
		}{
			{name: "forward", base: test.base, head: test.head},
			{name: "reverse", base: test.head, head: test.base},
		} {
			t.Run(test.name+"/"+direction.name, func(t *testing.T) {
				base, head := reportWithPath("$.spec.hostPID"), reportWithPath("$.spec.hostPID")
				base.Metadata.TargetMetadata.Repo = direction.base
				head.Metadata.TargetMetadata.Repo = direction.head

				changes := computeReports(t, base, head)

				require.Len(t, changes.Warnings, 1)
				assert.Contains(t, changes.Warnings[0], "repository identities differ")
				assert.Empty(t, changes.New)
				assert.Empty(t, changes.Unchanged)
				assert.NotEmpty(t, changes.Incomparable)
				assert.NotEmpty(t, gatedFailures(changes), "the baseline gate must fail")
			})
		}
	}
}
