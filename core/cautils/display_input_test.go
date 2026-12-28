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
		"https://github.com/kubescape/repo":                                            "https://github.com/kubescape/repo",
		"https://github.com/kubescape/repo.git":                                        "https://github.com/kubescape/repo.git",
		"https://github.com/kubescape/repo/tree/main/packages/@scope/a":                "https://github.com/kubescape/repo/tree/main/packages/@scope/a",
		"https://dev.azure.com/org/project/_git/repo?path=/deploy%20a&version=GBmain":  "https://dev.azure.com/org/project/_git/repo?path=/deploy%20a&version=GBmain",
		"https://dev.azure.com/org/project/_git/repo?%70ath=/a&%76ersion=GBmain":       "https://dev.azure.com/org/project/_git/repo?%70ath=/a&%76ersion=GBmain",
		"https://gitlab.example.com:8443/kubescape/repo/-/tree/main/deploy":            "https://gitlab.example.com:8443/kubescape/repo/-/tree/main/deploy",
		"https://gitlab.example.com:8443/kubescape/repo/-/tree/main/packages/@scope/a": "https://gitlab.example.com:8443/kubescape/repo/-/tree/main/packages/@scope/a",
		"https://gitlab.com/kubescape/repo/-/tree/main/packages/@gitlab/ui":            "https://gitlab.com/kubescape/repo/-/tree/main/packages/@gitlab/ui",
		"https://github.com/kubescape/repo/tree/@scope/web@1.2.3/charts":               "https://github.com/kubescape/repo/tree/@scope/web@1.2.3/charts",
		"https://github.com/kubescape/repo/tree/main/@github.com/a/b":                  "https://github.com/kubescape/repo/tree/main/@github.com/a/b",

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
		"https://dummyuser:dummy#password@github.com/kubescape/repo":   "https://xxxxx",
		"https://dummyuser:12/dummy@github.com/kubescape/repo":         "https://xxxxx@github.com/kubescape/repo",
		"https://dummyuser:12?dummy@github.com/kubescape/repo?t=dummy": "https://xxxxx",
		"https://example.com/a/b/@scope/c":                             "https://xxxxx@scope/c",

		// The user name "gitlab-ci-token" is taken for a GitLab host.
		"https://gitlab-ci-token:12/dummy@github.com/kubescape/repo":         "https://xxxxx@github.com/kubescape/repo",
		"https://gitlab-ci-token:/dummy@github.com/kubescape/repo":           "https://xxxxx@github.com/kubescape/repo",
		"https://gitlab-ci-token:12/dummy/a?dummy@github.com/kubescape/repo": "https://xxxxx",
		"https://gitlab-ci-token:12/dummy/a#dummy@github.com/kubescape/repo": "https://xxxxx",
		"https://gitlab-ci-token/dummy@github.com/kubescape/repo":            "https://xxxxx@github.com/kubescape/repo",
		"https://gitlab-ci-token/dum/my@gitlab.com/kubescape/repo":           "https://xxxxx@gitlab.com/kubescape/repo",
		"https://gitlab-ci-token/dummy@example.com/a/b":                      "https://xxxxx@example.com/a/b",
		"https://git.user/dummy@github.com/kubescape/repo":                   "https://xxxxx@github.com/kubescape/repo",
		"https://git.user:/dummy/@gitlab/a/b":                                "https://xxxxx@gitlab/a/b",

		// A user name with a dot is taken for a host, and the start of the
		// password for its port. Only a folder after a branch can start with an '@'.
		"https://gitlab.user:12/dummy/@gitlab/a/b":                                  "https://xxxxx@gitlab/a/b",
		"https://git.user:12/dummy/dummy/@gitlab/a/b":                               "https://xxxxx@gitlab/a/b",
		"https://git.user:12/tree/@gitlab/a/b":                                      "https://xxxxx@gitlab/a/b",
		"https://git.user/dummy/@github.com/a/b":                                    "https://xxxxx@github.com/a/b",
		"https://git.example.com:8443/kubescape/repo/-/blob/main/@scope/a/web.yaml": "https://git.example.com:8443/kubescape/repo/-/blob/main/@scope/a/web.yaml",
		"https://git.example.com:8443/kubescape/repo/-/raw/main/@scope/a/web.yaml":  "https://git.example.com:8443/kubescape/repo/-/raw/main/@scope/a/web.yaml",

		// So is the host of an email address.
		"https://dummy@gitlab.com:12/dummy@example.com/a/b":                     "https://xxxxx@example.com/a/b",
		"https://dummy@gitlab.com:12/dummy@gitlab/a/b":                          "https://xxxxx@gitlab/a/b",
		"https://dummy@gitlab.com:12/dummy/@example.com/a/b":                    "https://xxxxx@example.com/a/b",
		"https://dummy@gitlab.com:12/dummy@gitlab.com/a/b/-/tree/main/@scope/c": "https://xxxxx@scope/c",
		"https://dummy@gitlab.com:12/dummy/@gitlab/a/b":                         "https://xxxxx@gitlab/a/b",
		"https://dummy@gitlab.com/dummy/@github.com/a/b":                        "https://xxxxx@github.com/a/b",

		// An '@' in the query can also be in a password.
		"https://github.com/kubescape/repo?user=a@b&token=dummy":              "https://github.com/kubescape/repo",
		"https://gitlab.example.com:8443/kubescape/repo?user=a@b&token=dummy": "https://xxxxx",
		"https://gitlab.example.com:8443/kubescape/repo?token=dummy@dummy":    "https://xxxxx",
		"https://gitlab.example.com:8443/kubescape/repo#token=dummy@dummy":    "https://xxxxx",
		"https://example.com/a/b?user=a@b&token=dummy":                        "https://xxxxx",
		"https://example.com/a/b?user=a@github.com/a/b&token=dummy":           "https://xxxxx",
		"https://example.com/a/b?token=dummy@github.com/dummy/dummy":          "https://xxxxx",
		"https://example.com/a/b#token=dummy@github.com/dummy/dummy":          "https://xxxxx",
		"https://gitlab.example.com:8443/a/b?token=dummy@github.com/dummy/c":  "https://xxxxx",
		"https://gitlab.example.com:8443/a/b#token=dummy@github.com/dummy/c":  "https://xxxxx",
		"https://gitlab.example.com:8443/kubescape/repo?user=/@b&token=dummy": "https://xxxxx",
		"https://dummyuser:12?dummy@example.com/a/b":                          "https://xxxxx",

		// go-git-url panics on a GitLab link that ends in "/-".
		"https://gitlab.com/kubescape/repo/-":                            "https://gitlab.com/kubescape/repo/-",
		"https://github.com/kubescape/repo/tree/main/@gitlab.com/a/-":    "https://github.com/kubescape/repo/tree/main/@gitlab.com/a/-",
		"https://github.com/kubescape/repo/tree/main/web@gitlab.com/a/-": "https://xxxxx@gitlab.com/a/-",
		"https://example.com/a/b?user=a@gitlab.com/a/-":                  "https://xxxxx",
	} {
		t.Run(input, func(t *testing.T) {
			assert.Equal(t, want, DisplayInput(input))
		})
	}
}
