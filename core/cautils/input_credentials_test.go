package cautils

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"testing"

	"github.com/go-git/go-git/v5"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMaterializeRemoteInputsErrorHasNoCredentials(t *testing.T) {
	for input, want := range map[string]string{ //nolint:gosec // G101: made-up credentials
		"https://dummyuser:dummypassword@github.com/kubescape/repo/tree/main?token=dummytoken": `"https://github.com/kubescape/repo/tree/main"`,
		"https://gitlab-ci-token:12/dummypassword@github.com/kubescape/repo":                   `"https://xxxxx@github.com/kubescape/repo"`,
		"https://dummy@gitlab.com/dummy/@github.com/a/b":                                       `"https://xxxxx@github.com/a/b"`,
	} {
		t.Run(want, func(t *testing.T) {
			resetRepoWorkspaceState(t)
			t.Setenv("GITHUB_TOKEN", "test-token")
			t.Setenv("GITLAB_TOKEN", "test-token")
			useFakeClone(t, func(_ string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
				return nil, &url.Error{Op: "Get", URL: options.URL + "/info/refs?service=git-upload-pack", Err: assert.AnError}
			})

			scanInfo := &ScanInfo{InputPatterns: []string{input}}
			err := scanInfo.MaterializeRemoteInputs(context.Background())
			require.ErrorIs(t, err, assert.AnError)
			assert.NotContains(t, err.Error(), "dummy")
			assert.Contains(t, err.Error(), want)
		})
	}
}

func TestDisplayCloneURL(t *testing.T) {
	for cloneURL, want := range map[string]string{ //nolint:gosec // G101: made-up credentials
		"https://github.com/kubescape/repo":                          "https://github.com/kubescape/repo",
		"https://gitlab.example.com:8443/group/subgroup/repo":        "https://gitlab.example.com:8443/group/subgroup/repo",
		"https://dev.azure.com/org/my%20project/_git/repo":           "https://dev.azure.com/org/my%20project/_git/repo",
		"https://gitlab.com/dummy/@github.com/a/b":                   "https://xxxxx@github.com/a/b",
		"https://gitlab.com/dummy/@scope/a/b":                        "https://xxxxx@scope/a/b",
		"https://gitlab-ci-token:12/dummy@github.com/kubescape/repo": "https://xxxxx@github.com/kubescape/repo",
	} {
		t.Run(cloneURL, func(t *testing.T) {
			assert.Equal(t, want, displayCloneURL(cloneURL))

			// The probe for a public repository and the clone return such errors.
			err := hideCredentialsInCloneError(&url.Error{Op: "Get", URL: cloneURL + "/info/refs?service=git-upload-pack", Err: context.DeadlineExceeded})
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, fmt.Sprintf("Get %q: context deadline exceeded", want+"/info/refs"), err.Error())
		})
	}
	assert.Equal(t, assert.AnError, hideCredentialsInCloneError(assert.AnError))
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

// The first input names what was scanned in the report, also when it can't be
// loaded and the report is about another input.
func TestContextMetadataHasNoCredentials(t *testing.T) {
	for _, input := range []string{
		"https://dummyuser:dummypassword@example.com/a/b?token=dummytoken",
		"HTTPS://dummyuser:12/dummy@example.com/a/b",
	} {
		for _, inRepository := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s in a repository: %t", DisplayInput(input), inRepository), func(t *testing.T) {
				// The link is taken for a path in the current directory, so the
				// report depends on whether that is in a Git repository.
				dir := t.TempDir()
				t.Chdir(dir)
				if inRepository {
					_, err := git.PlainInit(dir, false)
					require.NoError(t, err)
				}
				scanInfo := &ScanInfo{InputPatterns: []string{input, "deploy"}}
				var metadata reporthandlingv2.ContextMetadata
				scanInfo.setContextMetadata(context.Background(), &metadata)

				require.NotNil(t, metadata.RepoContextMetadata)
				report, err := json.Marshal(metadata)
				require.NoError(t, err)
				assert.NotContains(t, string(report), "dummy")
				if !inRepository {
					require.NotNil(t, metadata.DirectoryContextMetadata)
					assert.Contains(t, metadata.DirectoryContextMetadata.BasePath, "example.com")
				}
			})
		}
	}
}

func TestIsInputHidden(t *testing.T) {
	for input, want := range map[string]bool{
		"deploy/web.yaml": false,
		"xxxxx":           false,
		"https://dummyuser:dummypassword@github.com/kubescape/repo":           false,
		"https://github.com/kubescape/repo/tree/main/@scope":                  false,
		"https://dummyuser:12/dummy@github.com/kubescape/repo":                true,
		"https://gitlab.example.com:8443/kubescape/repo?user=a@b&token=dummy": true,
	} {
		t.Run(input, func(t *testing.T) {
			assert.Equal(t, want, IsInputHidden(DisplayInput(input)))
		})
	}
}
