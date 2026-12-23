package cautils

import (
	"context"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDisplayInput(t *testing.T) {
	for input, want := range map[string]string{
		// Paths and globs are printed as given.
		"":                              "",
		"-":                             "-",
		"deploy/web.yaml":               "deploy/web.yaml",
		"deploy/@scope/*.yaml?x#y":      "deploy/@scope/*.yaml?x#y",
		`C:\charts\web@1.2.3`:           `C:\charts\web@1.2.3`,
		"git@github.com:kubescape/repo": "git@github.com:kubescape/repo",

		// A repository URL without credentials doesn't change.
		"https://github.com/kubescape/repo":                                           "https://github.com/kubescape/repo",
		"https://github.com/kubescape/repo.git":                                       "https://github.com/kubescape/repo.git",
		"https://github.com/kubescape/repo/tree/main/packages/@scope/a":               "https://github.com/kubescape/repo/tree/main/packages/@scope/a",
		"https://dev.azure.com/org/project/_git/repo?path=/deploy%20a&version=GBmain": "https://dev.azure.com/org/project/_git/repo?path=/deploy%20a&version=GBmain",

		// Credentials are left out.
		"https://dummyuser:dummypassword@github.com/kubescape/repo/tree/main/@scope":  "https://github.com/kubescape/repo/tree/main/@scope",
		"HTTPS://dummytoken@github.com/kubescape/repo":                                "https://github.com/kubescape/repo",
		"https://dummyuser:%40dummy%2Fpassword@gitlab.com/kubescape/repo":             "https://gitlab.com/kubescape/repo",
		"https://raw.githubusercontent.com/kubescape/repo/main/web.yaml?token=dummy":  "https://raw.githubusercontent.com/kubescape/repo/main/web.yaml",
		"https://dev.azure.com/org/project/_git/repo?access_token=dummy&path=/deploy": "https://dev.azure.com/org/project/_git/repo?path=/deploy",
		"https://github.com/kubescape/repo#access_token=dummy":                        "https://github.com/kubescape/repo",
		"ssh://git:dummypassword@github.com/kubescape/repo":                           "ssh://git@github.com/kubescape/repo",

		// Also when the URL can't be scanned.
		"https://dummyuser:dummypassword@example.com/a/b?token=dummy":  "https://example.com/a/b",
		"https://example.com/a/b#access_token=dummy":                   "https://example.com/a/b",
		"https://dummyuser:dummy#password@github.com/kubescape/repo":   "https://github.com/kubescape/repo",
		"https://dummyuser:12/dummy@github.com/kubescape/repo":         "https://github.com/kubescape/repo",
		"https://dummyuser:12?dummy@github.com/kubescape/repo?t=dummy": "https://github.com/kubescape/repo",
	} {
		t.Run(input, func(t *testing.T) {
			assert.Equal(t, want, DisplayInput(input))
		})
	}
}

func TestMaterializeRemoteInputsErrorHasNoCredentials(t *testing.T) {
	resetRepoWorkspaceState(t)
	useFakeClone(t, func(string, bool, *git.CloneOptions) (*git.Repository, error) {
		return nil, assert.AnError
	})

	scanInfo := &ScanInfo{InputPatterns: []string{"https://dummyuser:dummypassword@github.com/kubescape/repo/tree/main?token=dummytoken"}}
	err := scanInfo.MaterializeRemoteInputs(context.Background())
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "dummy")
	assert.Contains(t, err.Error(), `"https://github.com/kubescape/repo/tree/main"`)
}

func TestCheckInputURL(t *testing.T) {
	for _, input := range []string{"", "deploy/web.yaml", "https:/web.yaml", "git@github.com:kubescape/repo", "https://github.com/kubescape/repo", "HTTPS://dummy@gitlab.com/kubescape/repo"} {
		assert.NoError(t, CheckInputURL(input), input)
	}
	for _, input := range []string{"https://dummyuser:dummypassword@example.com/a/b?token=dummy", "http://dummyuser:12/dummy@github.com/kubescape/repo", "HTTPS://dummytoken@github.com/kubescape"} {
		err := CheckInputURL(input)
		require.Error(t, err, input)
		assert.NotContains(t, err.Error(), "dummy")
	}
}
