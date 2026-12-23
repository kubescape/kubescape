package cautils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDisplayInput(t *testing.T) {
	for input, want := range map[string]string{ //nolint:gosec // G101: made-up credentials
		// Paths and globs are printed as given.
		"":                              "",
		"-":                             "-",
		"deploy/web.yaml":               "deploy/web.yaml",
		"deploy/@scope/*.yaml?x#y":      "deploy/@scope/*.yaml?x#y",
		`C:\charts\web@1.2.3`:           `C:\charts\web@1.2.3`,
		"C://charts/web@1.2.3?":         "C://charts/web@1.2.3?",
		"git@github.com:kubescape/repo": "git@github.com:kubescape/repo",

		// A repository URL without credentials doesn't change.
		"https://github.com/kubescape/repo":                                           "https://github.com/kubescape/repo",
		"https://github.com/kubescape/repo.git":                                       "https://github.com/kubescape/repo.git",
		"https://github.com/kubescape/repo/tree/main/packages/@scope/a":               "https://github.com/kubescape/repo/tree/main/packages/@scope/a",
		"https://dev.azure.com/org/project/_git/repo?path=/deploy%20a&version=GBmain": "https://dev.azure.com/org/project/_git/repo?path=/deploy%20a&version=GBmain",
		"https://dev.azure.com/org/project/_git/repo?%70ath=/a&%76ersion=GBmain":      "https://dev.azure.com/org/project/_git/repo?%70ath=/a&%76ersion=GBmain",
		"https://gitlab.example.com:8443/kubescape/repo/-/tree/main/deploy":           "https://gitlab.example.com:8443/kubescape/repo/-/tree/main/deploy",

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
		"https://example.com/a/b?path=/dummy":                          "https://example.com/a/b",
		"https://dummyuser:dummy#password@github.com/kubescape/repo":   "https://xxxxx@github.com/kubescape/repo",
		"https://dummyuser:12/dummy@github.com/kubescape/repo":         "https://xxxxx@github.com/kubescape/repo",
		"https://dummyuser:12?dummy@github.com/kubescape/repo?t=dummy": "https://xxxxx@github.com/kubescape/repo",
		"https://example.com/a/b/@scope/c":                             "https://xxxxx@scope/c",

		// The user name "gitlab-ci-token" is taken for a GitLab host.
		"https://gitlab-ci-token:12/dummy@github.com/kubescape/repo":         "https://xxxxx@github.com/kubescape/repo",
		"https://gitlab-ci-token:/dummy@github.com/kubescape/repo":           "https://xxxxx@github.com/kubescape/repo",
		"https://gitlab-ci-token:12/dummy/a?dummy@github.com/kubescape/repo": "https://xxxxx@github.com/kubescape/repo",
		"https://gitlab-ci-token:12/dummy/a#dummy@github.com/kubescape/repo": "https://xxxxx@github.com/kubescape/repo",
	} {
		t.Run(input, func(t *testing.T) {
			assert.Equal(t, want, DisplayInput(input))
		})
	}
}
