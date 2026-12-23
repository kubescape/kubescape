package cautils

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// subPathOrigin creates a repository whose main branch has deploy/pod.yaml,
// deploy/inner/pod.yaml, other/pod.yaml and top.yaml, plus the symlinks given
// as name: target. It returns its directory and commit.
func subPathOrigin(t *testing.T, symlinks map[string]string) (string, plumbing.Hash) {
	t.Helper()
	dir := t.TempDir()
	origin, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	worktree, err := origin.Worktree()
	require.NoError(t, err)
	for _, name := range []string{"deploy/pod.yaml", "deploy/inner/pod.yaml", "other/pod.yaml", "top.yaml"} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte("kind: Pod\n"), 0o600))
		_, err := worktree.Add(name)
		require.NoError(t, err)
	}
	for name, target := range symlinks {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
		_, err := worktree.Add(name)
		require.NoError(t, err)
	}
	signature := &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(1, 0)}
	hash, err := worktree.Commit("add manifests", &git.CommitOptions{Author: signature, Committer: signature})
	require.NoError(t, err)
	require.NoError(t, origin.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), hash)))
	return dir, hash
}

func TestClonedInputPathFollowsTheURLPath(t *testing.T) {
	originDir, commit := subPathOrigin(t, nil)

	tests := []struct {
		name    string
		url     string
		want    string // path inside the clone, "" for the clone itself
		wantErr string
	}{
		{name: "GitHub folder", url: "https://github.com/kubescape/kubescape/tree/main/deploy", want: "deploy"},
		{name: "GitHub folder with a trailing slash", url: "https://github.com/kubescape/kubescape/tree/main/deploy/", want: "deploy"},
		{name: "GitHub file", url: "https://github.com/kubescape/kubescape/blob/main/deploy/pod.yaml", want: "deploy/pod.yaml"},
		{name: "GitHub branch", url: "https://github.com/kubescape/kubescape/tree/main"},
		{name: "GitHub repository", url: "https://github.com/kubescape/kubescape"},
		{name: "GitHub commit", url: "https://github.com/kubescape/kubescape/commit/" + commit.String()},
		{name: "GitLab folder", url: "https://gitlab.com/kubescape/kubescape/-/tree/main/deploy", want: "deploy"},
		{name: "Bitbucket folder", url: "https://bitbucket.org/kubescape/kubescape/src/main/deploy", want: "deploy"},
		{name: "Azure DevOps folder", url: "https://dev.azure.com/kubescape/kubescape/_git/kubescape?path=/deploy&version=GBmain", want: "deploy"},
		{name: "missing folder", url: "https://github.com/kubescape/kubescape/tree/main/missing", wantErr: "is not in the repository"},
		{name: "folder outside the clone", url: "https://github.com/kubescape/kubescape/tree/main/deploy/../../outside", wantErr: "escapes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetRepoWorkspaceState(t)
			useFakeClone(t, func(path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
				local := *options
				local.URL, local.Auth = originDir, nil
				return git.PlainClone(path, isBare, &local)
			})

			clonedDir, err := cloneRepo(context.Background(), authenticatedGitURL(t, tt.url), 1)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, ReleaseClonedRepo(tt.url, 1)) })

			got, err := ClonedInputPath(tt.url, 1)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.Equal(t, clonedDir, ignoreRoot(tt.url, 1), "the ignore root stays at the clone")
				return
			}
			require.NoError(t, err)
			want := filepath.Join(clonedDir, filepath.FromSlash(tt.want))
			assert.Equal(t, want, got)

			// The ignore file is read where the scan starts, as for a local input.
			wantRoot := want
			if filepath.Ext(want) == ".yaml" {
				wantRoot = filepath.Dir(want)
			}
			assert.Equal(t, wantRoot, ignoreRoot(tt.url, 1))
		})
	}

	t.Run("symlink out of the clone", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("creating symlinks needs extra rights on Windows")
		}
		// The parent of the clone exists, so only containment refuses it.
		linkOrigin, _ := subPathOrigin(t, map[string]string{"escape": ".."})
		resetRepoWorkspaceState(t)
		useFakeClone(t, func(path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
			local := *options
			local.URL, local.Auth = linkOrigin, nil
			return git.PlainClone(path, isBare, &local)
		})

		const url = "https://github.com/kubescape/kubescape/tree/main/escape"
		_, err := cloneRepo(context.Background(), authenticatedGitURL(t, url), 1)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, ReleaseClonedRepo(url, 1)) })

		_, err = ClonedInputPath(url, 1)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "escapes")
	})

	t.Run("symlink followed by .. out of the clone", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("creating symlinks needs extra rights on Windows")
		}
		// Through the symlink, link/../.. is the clone itself, but read as
		// written it is the clone's parent, where this folder exists.
		outside, err := os.MkdirTemp("", "kubescape-outside-*")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, os.RemoveAll(outside)) })
		linkOrigin, _ := subPathOrigin(t, map[string]string{"link": "deploy/inner"})
		resetRepoWorkspaceState(t)
		useFakeClone(t, func(path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
			local := *options
			local.URL, local.Auth = linkOrigin, nil
			return git.PlainClone(path, isBare, &local)
		})

		url := "https://github.com/kubescape/kubescape/tree/main/link/../../" + filepath.Base(outside)
		clonedDir, err := cloneRepo(context.Background(), authenticatedGitURL(t, url), 1)
		require.NoError(t, err)
		require.Equal(t, filepath.Dir(clonedDir), filepath.Dir(outside), "the clone and the folder must share a parent")
		t.Cleanup(func() { require.NoError(t, ReleaseClonedRepo(url, 1)) })

		got, err := ClonedInputPath(url, 1)
		require.Error(t, err, "returned %q", got)
		assert.Contains(t, err.Error(), "escapes")
	})

	t.Run("URL that was not cloned", func(t *testing.T) {
		resetRepoWorkspaceState(t)
		got, err := ClonedInputPath("https://github.com/kubescape/kubescape/tree/main/deploy", 1)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// A link can carry a token, as user info or in its query (GitHub adds one to
// the raw links of private repositories). No error may repeat it.
func TestClonedInputPathErrorsHaveNoCredentials(t *testing.T) {
	symlinks := map[string]string{"escape": ".."}
	if runtime.GOOS == "windows" {
		symlinks = nil // creating symlinks needs extra rights
	}
	originDir, _ := subPathOrigin(t, symlinks)

	for name, path := range map[string]string{
		"missing path":              "missing",
		"path below a file":         "top.yaml/pod.yaml",
		"path outside the clone":    "deploy/../../outside",
		"symlink out of the clone":  "escape",
		"path below such a symlink": "escape/pod.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			if symlinks == nil && strings.HasPrefix(path, "escape") {
				t.Skip("creating symlinks needs extra rights on Windows")
			}
			resetRepoWorkspaceState(t)
			useFakeClone(t, func(path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
				local := *options
				local.URL, local.Auth = originDir, nil
				return git.PlainClone(path, isBare, &local)
			})

			url := "https://dummyuser:dummypassword@github.com/kubescape/kubescape/tree/main/" + path + "?token=dummytoken"
			_, err := cloneRepo(context.Background(), authenticatedGitURL(t, url), 1)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, ReleaseClonedRepo(url, 1)) })

			_, err = ClonedInputPath(url, 1)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "dummy")
			assert.Contains(t, err.Error(), "https://github.com/kubescape/kubescape")
		})
	}
}

// The ignore file comes from the scanned repository. A symlink must not make
// the scan read a file outside the clone, whose lines the errors for invalid
// patterns would show.
func TestScanPathFilterKeepsTheIgnoreFileInTheClone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	outside, err := os.MkdirTemp("", "kubescape-outside-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(outside)) })
	require.NoError(t, os.WriteFile(filepath.Join(outside, "file"), []byte("private-line[\n"), 0o600))
	// The clone and the folder outside have the same parent.
	escape := filepath.Join("..", filepath.Base(outside), "file")

	tests := []struct {
		name         string
		link         string
		symlink      string
		target       string
		wantPatterns []string // nil when the ignore file must be refused
	}{
		{name: "in the selected folder", link: "tree/main/deploy", symlink: "deploy/.kubescapeignore", target: filepath.Join("..", escape)},
		{name: "next to the selected file", link: "blob/main/deploy/pod.yaml", symlink: "deploy/.kubescapeignore", target: filepath.Join("..", escape)},
		{name: "at the root", link: "tree/main", symlink: ".kubescapeignore", target: escape},
		{name: "to a file in the clone", link: "tree/main/deploy", symlink: "deploy/.kubescapeignore", target: "../top.yaml", wantPatterns: []string{"kind: Pod"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			originDir, _ := subPathOrigin(t, map[string]string{tt.symlink: tt.target})
			resetRepoWorkspaceState(t)
			useFakeClone(t, func(path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
				local := *options
				local.URL, local.Auth = originDir, nil
				return git.PlainClone(path, isBare, &local)
			})
			url := "https://github.com/kubescape/kubescape/" + tt.link
			clonedDir, err := cloneRepo(context.Background(), authenticatedGitURL(t, url), 1)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, ReleaseClonedRepo(url, 1)) })
			content, err := os.ReadFile(filepath.Join(clonedDir, tt.symlink))
			require.NoError(t, err, "the symlink must work without the check")

			filter, err := NewScanPathFilter(url, nil, true, 1)
			if tt.wantPatterns != nil {
				require.NoError(t, err)
				assert.Equal(t, tt.wantPatterns, filter.Patterns())
				return
			}
			require.Equal(t, "private-line[\n", string(content))
			var ignoreErr *IgnoreFileError
			require.ErrorAs(t, err, &ignoreErr)
			assert.Equal(t, filepath.Join(clonedDir, tt.symlink), ignoreErr.Path)
			assert.Contains(t, err.Error(), "escapes")
			assert.NotContains(t, err.Error(), "private-line")

			_, err = NewScanPathFilter(url, nil, false, 1)
			assert.NoError(t, err, "the file is not read when ignore files are off")
		})
	}
}
