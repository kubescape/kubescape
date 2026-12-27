package ghworkflows

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const installScriptURL = "https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh"

var (
	// pipedInstallRe matches install.sh piped into a shell, in any spelling.
	pipedInstallRe = regexp.MustCompile(`install\.sh[^|]*\|\s*(sudo\s+)?(/\S*/)?(env\s+)?(ba|da|z|k)?sh\b`)
	// installCommandRe matches the documented command up to the end of the line,
	// or up to the quote that closes the hint in install.sh.
	installCommandRe = regexp.MustCompile(`curl [^"]*` + regexp.QuoteMeta(installScriptURL) + `[^"]*`)
	versionArgRe     = regexp.MustCompile(`-v \S+`)
)

// installCommand is one place that tells a user how to run install.sh.
type installCommand struct {
	file string // relative to the repository root, with forward slashes
	line int
	text string
	// followed is set when the example goes on after the command. A failed
	// installation must then stop the example: "a && b && c" alone does not,
	// not even under "set -e", which ignores a failure inside an && list.
	followed bool
}

// documentedInstallCommands reads the commands from every Markdown file of the
// repository and from the hint in install.sh. It reports each line that pipes
// install.sh into a shell.
func documentedInstallCommands(t *testing.T) []installCommand {
	t.Helper()

	root := repoRoot(t)
	var commands []installCommand
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		isDoc := strings.HasSuffix(rel, ".md")
		if !entry.Type().IsRegular() || (!isDoc && rel != "install.sh") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(content), "\n")
		for i, line := range lines {
			if pipedInstallRe.MatchString(line) {
				t.Errorf("%s:%d pipes install.sh into a shell, which exits 0 when the download is empty or fails", rel, i+1)
			}
			text := installCommandRe.FindString(line)
			if text == "" {
				continue
			}
			var next string
			if isDoc && i+1 < len(lines) {
				next = strings.TrimSpace(lines[i+1])
			}
			commands = append(commands, installCommand{
				file:     rel,
				line:     i + 1,
				text:     strings.ReplaceAll(strings.TrimSpace(text), "<version>", "v1.2.3"),
				followed: next != "" && !strings.HasPrefix(next, "```"),
			})
		}
		return nil
	})
	require.NoError(t, err)
	return commands
}

// TestDocumentedInstallCommand runs every documented install command against a
// local server. When the script does not arrive as a whole, the command must
// fail and run nothing, so that a CI job cannot go on without an installation or
// with an older binary.
func TestDocumentedInstallCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh requires bash")
	}
	for _, tool := range []string{"bash", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is required", tool)
		}
	}

	commands := documentedInstallCommands(t)
	found := map[string]bool{}
	for _, command := range commands {
		found[command.file] = true
	}
	for _, file := range []string{"README.md", "docs/installation.md", "install.sh"} {
		require.Truef(t, found[file], "found no install command in %s", file)
	}

	// Each stand-in for install.sh leaves a line in the calls file, so anything
	// that ran is seen, also when it came from an error page or half a script.
	script := `echo "script $*" >> "$INSTALL_TEST_CALLS"` + "\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/empty", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/error", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, script)
	})
	mux.HandleFunc("/cut", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(script)+100))
		fmt.Fprint(w, script)
	})
	mux.HandleFunc("/complete", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, script)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	closed := httptest.NewServer(mux)
	closed.Close()

	tests := []struct {
		name string
		url  string
		runs bool
	}{
		{"empty response", server.URL + "/empty", false},
		{"HTTP error", server.URL + "/error", false},
		{"cut body", server.URL + "/cut", false},
		{"no connection", closed.URL, false},
		{"complete script", server.URL + "/complete", true},
	}

	for _, command := range commands {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s:%d/%s", command.file, command.line, tt.name), func(t *testing.T) {
				text := strings.ReplaceAll(command.text, installScriptURL, tt.url)
				require.NotContains(t, text, "https://", "the test must not reach the network")
				if command.followed {
					text += "\n" + `echo "next line" >> "$INSTALL_TEST_CALLS"`
				}

				dir := t.TempDir()
				calls := filepath.Join(dir, "calls")
				// A script left by an earlier installation must not run in place
				// of the one that did not arrive.
				require.NoError(t, os.WriteFile(filepath.Join(dir, "kubescape-install.sh"),
					[]byte(`echo "old script" >> "$INSTALL_TEST_CALLS"`+"\n"), 0o600))

				//nolint:gosec // G204: the command comes from the documentation in this checkout.
				cmd := exec.CommandContext(t.Context(), "bash", "-c", text)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "HOME="+dir, "NO_PROXY=*", "no_proxy=*", "INSTALL_TEST_CALLS="+calls)
				output, runErr := cmd.CombinedOutput()

				called, err := os.ReadFile(calls)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				if !tt.runs {
					assert.Errorf(t, runErr, "exit status 0 without an installation: %s", command.text)
					assert.Emptyf(t, string(called), "something ran: %s", command.text)
					return
				}
				want := "script " + versionArgRe.FindString(command.text) + "\n"
				if command.followed {
					want += "next line\n"
				}
				assert.NoErrorf(t, runErr, "%s\n%s", command.text, output)
				assert.Equal(t, want, string(called), command.text)
			})
		}
	}
}

// TestRepoHygieneWatchesTheInstallCommands keeps the test above running on a PR
// that changes only one of these documents.
func TestRepoHygieneWatchesTheInstallCommands(t *testing.T) {
	var workflow hygieneWorkflow
	loadWorkflow(t, hygieneWorkflowName, &workflow)

	for _, command := range documentedInstallCommands(t) {
		covered := false
		for _, pattern := range workflow.On.PullRequest.Paths {
			covered = covered || pathCoveredBy(pattern, command.file)
		}
		assert.Truef(t, covered, "%s:%d shows the install command, but %s does not list the file in its pull_request paths",
			command.file, command.line, hygieneWorkflowName)
	}
}
