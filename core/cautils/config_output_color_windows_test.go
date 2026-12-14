//go:build windows

package cautils

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cleanSubprocessEnvWindows(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "FORCE_COLOR=") || strings.HasPrefix(upper, "NO_COLOR=") || strings.HasPrefix(upper, "TERM=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

func TestHelperProcess_ConfigOutputTextWindows(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_WIN") != "1" {
		return
	}
	out, err := FormatConfigOutput(&ConfigObj{AccountID: "acct-1"}, "text", true)
	if err != nil {
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(out)
	os.Exit(0)
}

func runConfigOutputRedirectedWindows(t *testing.T, env ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess_ConfigOutputTextWindows$", "--") //nolint:gosec // G204: test subprocess re-executes test binary
	cmd.Env = cleanSubprocessEnvWindows(append([]string{"GO_WANT_HELPER_PROCESS_WIN=1"}, env...)...)
	out, err := cmd.Output()
	require.NoError(t, err)
	return string(out)
}

func TestFormatConfigOutputText_WindowsRedirectedStdout_ForceColor200(t *testing.T) {
	out := runConfigOutputRedirectedWindows(t, "FORCE_COLOR=200")
	assert.Contains(t, out, "\x1b[", "FORCE_COLOR=200 must emit ANSI styling on redirected Windows stdout")
	assert.Contains(t, out, "acct-1")
}

func TestFormatConfigOutputText_WindowsRedirectedStdout_DefaultPlain(t *testing.T) {
	out := runConfigOutputRedirectedWindows(t)
	assert.NotContains(t, out, "\x1b[", "redirected Windows stdout without FORCE_COLOR must stay plain")
	assert.Contains(t, out, "accountID: acct-1")
}

func TestFormatConfigOutputText_WindowsRedirectedStdout_NoColorWins(t *testing.T) {
	out := runConfigOutputRedirectedWindows(t, "FORCE_COLOR=200", "NO_COLOR=1")
	assert.NotContains(t, out, "\x1b[", "NO_COLOR must override FORCE_COLOR=200 on redirected Windows stdout")
	assert.Contains(t, out, "accountID: acct-1")
}
