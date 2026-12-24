package cautils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/http"
	giturl "github.com/kubescape/go-git-url"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMaterializeRemoteInputsErrorHasNoCredentials(t *testing.T) {
	// The errors of go-git for a request that fails and for an unexpected status.
	unexpectedStatus := func(address string) error {
		request, err := nethttp.NewRequestWithContext(context.Background(), nethttp.MethodPost, address, nil)
		require.NoError(t, err)
		return http.NewErr(&nethttp.Response{StatusCode: nethttp.StatusBadGateway, Request: request, Body: nethttp.NoBody})
	}
	cloneErrors := map[string]func(string) error{
		"discovery": func(address string) error { return &url.Error{Op: "Get", URL: address, Err: io.EOF} },
		"upload pack": func(address string) error {
			return plumbing.NewUnexpectedError(&url.Error{Op: "Post", URL: address, Err: io.EOF})
		},
		"permanent": func(address string) error {
			return plumbing.NewPermanentError(&url.Error{Op: "parse", URL: address, Err: io.EOF})
		},
		"unexpected status": unexpectedStatus,
		"no such ref":       func(string) error { return git.NoMatchingRefSpecError{} },
	}
	for input, want := range map[string]string{ //nolint:gosec // G101: made-up credentials
		"https://dummyuser:dummypassword@github.com/kubescape/repo/tree/main?token=dummytoken": `"https://github.com/kubescape/repo/tree/main"`,
		"https://gitlab-ci-token:12/dummypassword@github.com/kubescape/repo":                   `"https://xxxxx@github.com/kubescape/repo"`,
		"https://dummy@gitlab.com/dummy/@github.com/a/b":                                       `"https://xxxxx@github.com/a/b"`,
		// The start of the password is read as a port.
		"https://gitlab.user:12/dummy/@gitlab/a/b":     `"https://xxxxx@gitlab/a/b"`,
		"https://git.user:12/dummy1/dummy2@gitlab/a/b": `"https://xxxxx@gitlab/a/b"`,
		// The parameter can be in the password.
		"https://gitlab.user:12/dummy1/dummy2?dummy3@github.com/dummy4/b": `"https://xxxxx"`,
		"https://gitlab.user:12/dummy1/dummy2#dummy3@github.com/dummy4/b": `"https://xxxxx"`,
		// The password is read as the owner, the repository and the branch.
		"https://dummy@github.com/dummy1/dummy2@github.com/a/b":             `"https://xxxxx@github.com/a/b"`,
		"https://dummy@github.com/dummy1/dummy2/dummy3@github.com/a/c":      `"https://xxxxx@github.com/a/c"`,
		"https://dummy@github.com/dummy1/dummy2/tree/dummy3@github.com/a/d": `"https://xxxxx@github.com/a/d"`,
		"https://dummy@gitlab.com/dummy 1/dummy\"2@gitlab.com/a/b":          `"https://xxxxx@gitlab.com/a/b"`,
	} {
		for name, cloneError := range cloneErrors {
			t.Run(want+"/"+name, func(t *testing.T) {
				resetRepoWorkspaceState(t)
				t.Setenv("GITHUB_TOKEN", "test-token")
				t.Setenv("GITLAB_TOKEN", "test-token")
				logs := captureFilterWarnings(t)
				var returned error
				useFakeClone(t, func(_ string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
					returned = cloneError(options.URL + "/git-upload-pack")
					return nil, returned
				})

				scanInfo := &ScanInfo{InputPatterns: []string{input}}
				err := scanInfo.MaterializeRemoteInputs(context.Background())
				require.ErrorIs(t, err, returned)
				var raw *url.Error
				assert.NotErrorAs(t, err, &raw, "the original error must not be reachable")
				assert.Contains(t, err.Error(), want)
				assert.Contains(t, logs(), "failed to clone git repo")
				for _, printed := range []string{err.Error(), logs()} {
					assert.NotContains(t, printed, "dummy")
				}
			})
		}
	}
}

// go-git wraps the error of a request that fails after the refs were read in a
// type without Unwrap.
func TestFailedUploadPackHasNoCredentials(t *testing.T) {
	packet := func(line string) string { return fmt.Sprintf("%04x%s", len(line)+4, line) }
	refs := packet("# service=git-upload-pack\n") + "0000" +
		packet("95dcfa3633004da0049d3d0fa03f80589cbcaf31 refs/heads/main\x00\n") + "0000"
	server := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.Method == nethttp.MethodPost {
			panic(nethttp.ErrAbortHandler) // closes the connection
		}
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		_, _ = w.Write([]byte(refs))
	}))
	defer server.Close()
	resetRepoWorkspaceState(t)
	t.Setenv("GITLAB_TOKEN", "test-token")
	var returned error
	useFakeClone(t, func(path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
		local := *options
		local.URL = server.URL + strings.TrimPrefix(options.URL, "https://gitlab.com")
		repository, err := git.PlainClone(path, isBare, &local)
		returned = err
		return repository, err
	})

	for input, want := range map[string]string{
		"https://gitlab.com/kubescape/repo":             "/kubescape/repo.git/git-upload-pack",
		"https://user@gitlab.com/dummy/@github.com/a/b": "https://xxxxx@github.com/a/b",
	} {
		scanInfo := &ScanInfo{InputPatterns: []string{input}}
		err := scanInfo.MaterializeRemoteInputs(context.Background())
		require.Error(t, err)
		var unexpected *plumbing.UnexpectedError
		require.ErrorAs(t, returned, &unexpected)
		require.Contains(t, returned.Error(), "/git-upload-pack")
		assert.Contains(t, err.Error(), want)
		assert.NotContains(t, err.Error(), "dummy")
	}
}

// With credentials that can't be told from the address, the text of the error is
// left out. The reasons that help most have a fixed text and are kept.
func TestCloneErrorReasonOfHiddenLink(t *testing.T) {
	const link = "https://dummy@github.com/dummy1/dummy2@github.com/a/b"
	gitURL, err := giturl.NewGitAPI(link)
	require.NoError(t, err)
	for _, tt := range []struct {
		err  error
		want string
	}{
		{getProviderError(gitURL), "GITHUB_TOKEN is not present"},
		{fmt.Errorf("failed to clone dummy2: %w", context.DeadlineExceeded), "context deadline exceeded"},
		{fmt.Errorf("failed to clone dummy2: %w", transport.ErrRepositoryNotFound), "repository not found"},
		{fmt.Errorf("failed to clone dummy2: %w", transport.ErrAuthenticationRequired), "authentication required"},
		{errors.New("failed to clone dummy2"), "the reason is not shown, because it can contain a part of the password in the link"},
	} {
		got := hideCredentialsInCloneError(tt.err, link, gitURL)
		require.ErrorIs(t, got, tt.err)
		assert.Equal(t, tt.want, got.Error())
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
			const input = "https://github.com/kubescape/repo"
			err := hideCredentialsInCloneError(&url.Error{Op: "Get", URL: cloneURL + "/info/refs?service=git-upload-pack", Err: context.DeadlineExceeded}, input, nil)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, fmt.Sprintf("Get %q: context deadline exceeded", want+"/info/refs"), err.Error())

			err = hideCredentialsInCloneError(fmt.Errorf("redirect to %s: stopped", cloneURL), input, nil)
			assert.Equal(t, "redirect to "+want+": stopped", err.Error())
		})
	}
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
	for input, basePath := range map[string]string{ //nolint:gosec // G101: made-up credentials
		"https://dummyuser:dummypassword@example.com/a/b?token=dummytoken": "example.com",
		"HTTPS://dummyuser:12/dummy@example.com/a/b":                       "example.com",
		"https://example.com/a/b?token=dummy1@github.com/dummy2/dummy3":    "xxxxx",
		"https://example.com/a/b#token=dummy1@github.com/dummy2/dummy3":    "xxxxx",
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
					assert.Contains(t, metadata.DirectoryContextMetadata.BasePath, basePath)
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
