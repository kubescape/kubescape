package cautils

import (
	"context"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
