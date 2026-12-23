package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/plumbing/transport/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
)

// serveRepository answers clones of https://github.com/kubescape/kubescape with
// a repository that has deploy/pod.yaml on its main branch, without network.
func serveRepository(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	repository, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	worktree, err := repository.Worktree()
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(dir, "deploy"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "pod.yaml"), []byte(singlePodManifest), 0o600))
	_, err = worktree.Add("deploy/pod.yaml")
	require.NoError(t, err)
	hash, err := worktree.Commit("add a pod", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(1, 0)}})
	require.NoError(t, err)
	require.NoError(t, repository.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), hash)))

	client.InstallProtocol("https", server.NewServer(server.MapLoader{"https://github.com/kubescape/kubescape.git": repository.Storer}))
	t.Cleanup(func() { client.InstallProtocol("https", githttp.DefaultClient) })
	// With a token, the clone doesn't ask GitHub first if the repository is public.
	t.Setenv("GITHUB_TOKEN", "test-token")
}

// logTo sends the log to a file for the rest of the test and returns a reader
// of what was written so far.
func logTo(t *testing.T) func() string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	previous := logger.L().GetWriter()
	logger.L().SetWriter(file)
	t.Cleanup(func() { logger.L().SetWriter(previous); _ = file.Close() })
	return func() string {
		content, err := os.ReadFile(file.Name())
		require.NoError(t, err)
		return string(content)
	}
}

// The link clones, but the path it names is not in the repository. Next to
// another input that is a warning, a skipped input in the report and, when no
// input is left, part of the error. None of them may have the credentials.
func TestMissingPathInRepositoryLinkIsReportedWithoutCredentials(t *testing.T) {
	const (
		link = "https://dummyuser:dummypassword@github.com/kubescape/kubescape/tree/main/missing?token=dummytoken" //nolint:gosec // G101: made-up credentials
		name = "https://github.com/kubescape/kubescape/tree/main/missing"
	)
	manifest := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(singlePodManifest), 0o600))

	for _, tt := range []struct {
		name        string
		other       string
		wantSkipped int
		wantErr     bool
	}{
		{name: "next to an input that loads", other: manifest, wantSkipped: 1},
		{name: "no input loads", other: link + "2", wantSkipped: 2, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			serveRepository(t)
			logs := logTo(t)
			framework := *mockFramework("test-framework", []reporthandling.Control{
				mockControl("test-control", []reporthandling.PolicyRule{
					mockRule("test-rule", []reporthandling.RuleMatchObjects{{
						APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
					}}, ""),
				}),
			})
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{link, tt.other}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)

			_, resources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, scanInfo)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), name)
				assert.NotContains(t, err.Error(), "dummy")
			} else {
				require.NoError(t, err)
				assert.Len(t, resources, 1, "the other input must still be scanned")
			}

			require.Len(t, session.SkippedManifests, tt.wantSkipped)
			for _, skipped := range session.SkippedManifests {
				assert.Equal(t, name, skipped.Path)
				assert.Contains(t, skipped.Reason, "is not in the repository https://github.com/kubescape/kubescape")
				assert.NotContains(t, skipped.Reason, "dummy")
			}
			assert.Contains(t, logs(), name)
			assert.NotContains(t, logs(), "dummy")
		})
	}
}
