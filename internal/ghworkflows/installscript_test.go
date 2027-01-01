package ghworkflows

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/internal/testutils"
)

func TestInstallScriptReportsLatestVersionLookupFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh requires bash")
	}

	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}

	repoRoot := filepath.Clean(filepath.Join(testutils.CurrentDir(), "..", ".."))
	installScript := filepath.Join(repoRoot, "install.sh")

	tempDir := t.TempDir()
	homeDir := filepath.Join(tempDir, "home")

	if err := os.MkdirAll(homeDir, 0700); err != nil {
		t.Fatal(err)
	}

	// Simulate GitHub API rate limiting.
	bashEnv := filepath.Join(tempDir, "bash_env")
	bashEnvScript := `curl() {
    printf '%s\n' '{"message":"API rate limit exceeded"}'
}
`

	if err := os.WriteFile(bashEnv, []byte(bashEnvScript), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", installScript)

	cmd.Env = replaceEnvValueForInstallTest(
		os.Environ(),
		"BASH_ENV",
		bashEnv,
	)
	cmd.Env = replaceEnvValueForInstallTest(cmd.Env, "HOME", homeDir)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		t.Fatal("expected installer to fail when latest version lookup fails")
	}

	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Fatalf("expected exit code 1, got %v", err)
	}

	if !strings.Contains(stderr.String(), "Failed to fetch latest release version") {
		t.Errorf("expected error on stderr, got:\nstderr: %s\nstdout: %s",
			stderr.String(), stdout.String())
	}

	if !strings.Contains(stderr.String(), "specific version") {
		t.Errorf("expected a specific-version installation hint on stderr, got: %s",
			stderr.String())
	}

	if strings.Contains(stdout.String(), "Failed to fetch latest release version") {
		t.Errorf("error should not be printed to stdout: %s", stdout.String())
	}

	if _, err := os.Stat(filepath.Join(homeDir, ".kubescape")); !os.IsNotExist(err) {
		t.Errorf("expected no installation directory, stat error: %v", err)
	}
	// Verify that the installer resets terminal colors when it exits.
	if !strings.HasSuffix(stdout.String(), "\x1b[0m") {
		t.Errorf("expected installer output to end with terminal reset sequence, got: %q", stdout.String())
	}
	if strings.HasSuffix(stderr.String(), "\x1b[0m") {
		t.Errorf("unexpected terminal reset on redirected stderr: %q", stderr.String())
	}

	t.Run("stderr attached to terminal", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("uses the Linux util-linux script command")
		}
		if _, err := exec.LookPath("script"); err != nil {
			t.Skip("script is required to allocate a pseudo-terminal")
		}
		// Redirect stdout inside the pseudo-terminal so only stderr reaches it.
		terminal := exec.Command("script", "-qec", "exec bash ./install.sh >/dev/null", "/dev/null")
		terminal.Dir = repoRoot
		terminal.Env = cmd.Env
		output, err := terminal.CombinedOutput()
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			t.Fatalf("expected installer exit code 1, got %v: %q", err, output)
		}
		if !bytes.Contains(output, []byte("Failed to fetch latest release version")) || !bytes.HasSuffix(output, []byte("\x1b[0m")) {
			t.Errorf("expected the lookup error followed by a terminal reset, got %q", output)
		}
	})
}

func TestInstallScriptRejectsInvalidArgumentsBeforeDownloading(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh requires bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}

	installScript := filepath.Join(testutils.CurrentDir(), "..", "..", "install.sh")
	tempDir := t.TempDir()
	bashEnv := filepath.Join(tempDir, "bash_env")
	if err := os.WriteFile(bashEnv, []byte(`curl() {
    echo "unexpected curl call" >&2
    return 92
}
`), 0600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"unknown option", []string{"-x"}, "Unknown option: -x"},
		{"missing version", []string{"-v"}, "Option -v requires a version"},
		{"unflagged version", []string{"v3.0.47"}, "Unexpected argument: v3.0.47"},
		{"extra argument after version", []string{"-v", "v3.0.47", "extra"}, "Unexpected argument: extra"},
		{"extra argument after separator", []string{"--", "extra"}, "Unexpected argument: extra"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			homeDir := t.TempDir()
			//nolint:gosec // G204: the installer path comes from the checkout and arguments are fixed test fixtures.
			cmd := exec.CommandContext(t.Context(), "bash", append([]string{installScript}, tt.args...)...)
			cmd.Env = replaceEnvValueForInstallTest(os.Environ(), "BASH_ENV", bashEnv)
			cmd.Env = replaceEnvValueForInstallTest(cmd.Env, "HOME", homeDir)

			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 2 {
				t.Errorf("expected argument error exit code 2, got %v; stderr: %q", err, stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("expected %q on stderr, got %q", tt.want, stderr.String())
			}
			if strings.Contains(stderr.String(), "unexpected curl call") {
				t.Error("invalid arguments reached curl")
			}
			if _, err := os.Stat(filepath.Join(homeDir, ".kubescape")); !os.IsNotExist(err) {
				t.Errorf("expected no installation directory, stat error: %v", err)
			}
		})
	}
}

func replaceEnvValueForInstallTest(env []string, key, value string) []string {
	prefix := key + "="

	for i, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			env[i] = prefix + value
			return env
		}
	}

	return append(env, prefix+value)
}

const (
	// pathUpdateMaxSuiteBudget caps total runtime of TestInstallScriptWindowsPathUpdate
	// even when go test runs without a deadline (-timeout 0) or with a long timeout.
	pathUpdateMaxSuiteBudget = 4 * time.Minute
	// pathUpdateCleanupHeadroom reserves time before the go test package deadline
	// for cmd.WaitDelay, HKCU\Environment restoration, and WM_SETTINGCHANGE broadcast.
	pathUpdateCleanupHeadroom = 30 * time.Second
	// pathUpdateCmdWaitDelay bounds waiting on stdio pipes after killing a timed-out child.
	pathUpdateCmdWaitDelay = 5 * time.Second
)

// pathUpdateSuiteDeadline computes a deadline for the Windows PATH installer
// test suite that always stops early enough for HKCU\Environment cleanup to
// complete before go test terminates the package at testDeadline.
func pathUpdateSuiteDeadline(now, testDeadline time.Time, hasDeadline bool) (time.Time, error) {
	capped := now.Add(pathUpdateMaxSuiteBudget)
	if !hasDeadline {
		return capped, nil
	}
	safeDeadline := testDeadline.Add(-pathUpdateCleanupHeadroom)
	if !safeDeadline.After(now.Add(pathUpdateCmdWaitDelay)) {
		minBudget := pathUpdateCleanupHeadroom + pathUpdateCmdWaitDelay
		return time.Time{}, fmt.Errorf(
			"insufficient time before test deadline (%s remaining; need > %s so HKCU\\Environment can be safely restored before timeout)",
			testDeadline.Sub(now).Round(time.Second),
			minBudget,
		)
	}
	if safeDeadline.Before(capped) {
		return safeDeadline, nil
	}
	return capped, nil
}

func TestPathUpdateSuiteDeadline(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		hasDeadline  bool
		testDeadline time.Time
		want         time.Time
		wantErr      bool
	}{
		{
			name:        "no package deadline uses suite budget cap",
			hasDeadline: false,
			want:        now.Add(pathUpdateMaxSuiteBudget),
		},
		{
			name:         "5m package deadline caps at suite budget leaving 1m headroom",
			hasDeadline:  true,
			testDeadline: now.Add(5 * time.Minute),
			want:         now.Add(pathUpdateMaxSuiteBudget),
		},
		{
			name:         "10m package deadline caps at suite budget",
			hasDeadline:  true,
			testDeadline: now.Add(10 * time.Minute),
			want:         now.Add(pathUpdateMaxSuiteBudget),
		},
		{
			name:         "2m package deadline reserves cleanup headroom",
			hasDeadline:  true,
			testDeadline: now.Add(2 * time.Minute),
			want:         now.Add(2*time.Minute - pathUpdateCleanupHeadroom),
		},
		{
			name:         "barely above minimum budget reserves cleanup headroom",
			hasDeadline:  true,
			testDeadline: now.Add(pathUpdateCleanupHeadroom + pathUpdateCmdWaitDelay + time.Second),
			want:         now.Add(pathUpdateCmdWaitDelay + time.Second),
		},
		{
			name:         "deadline equal to headroom plus wait delay fails fast before touching registry",
			hasDeadline:  true,
			testDeadline: now.Add(pathUpdateCleanupHeadroom + pathUpdateCmdWaitDelay),
			wantErr:      true,
		},
		{
			name:         "tight 20s deadline fails fast before touching registry",
			hasDeadline:  true,
			testDeadline: now.Add(20 * time.Second),
			wantErr:      true,
		},
		{
			name:         "already expired deadline fails fast before touching registry",
			hasDeadline:  true,
			testDeadline: now.Add(-time.Second),
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pathUpdateSuiteDeadline(now, tt.testDeadline, tt.hasDeadline)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got deadline %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(tt.want) {
				t.Fatalf("pathUpdateSuiteDeadline() = %v, want %v", got, tt.want)
			}
			if tt.hasDeadline && !got.Add(pathUpdateCleanupHeadroom).Before(tt.testDeadline.Add(time.Nanosecond)) {
				t.Fatalf("deadline %v does not leave %s cleanup headroom before %v", got, pathUpdateCleanupHeadroom, tt.testDeadline)
			}
		})
	}
}

// TestInstallScriptRunsNothingWhenIncomplete hands install.sh to bash on
// standard input, as "curl ... | bash" does, cut after every line. A download
// that stops early gives bash exactly such a beginning of the script. Read line
// by line, bash runs what arrived and exits 0 with the installation unfinished,
// so the script is one group in braces: bash reads a group to its closing brace
// before it runs any of it, and a cut group is a syntax error.
func TestInstallScriptRunsNothingWhenIncomplete(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh requires bash")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}

	script, err := os.ReadFile(filepath.Join(testutils.CurrentDir(), "..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}

	tempDir := t.TempDir()
	bashEnv := filepath.Join(tempDir, "bash_env")
	calls := filepath.Join(tempDir, "calls")
	// A release that downloads and verifies without the network. Every stand-in
	// leaves a line in the calls file, so a command that ran is seen even when it
	// left nothing in the home directory.
	if err := os.WriteFile(bashEnv, []byte(`called() { echo "$1" >> "$INSTALL_TEST_CALLS"; }
uname() { called uname; case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac; }
id() { called id; echo 1000; }
kubectl() { called kubectl; return 1; }
curl() {
    called curl
    while [ "$#" -gt 0 ]; do
        if [ "$1" = -o ]; then
            printf 'binary' > "$2"
            return 0
        fi
        shift
    done
    printf '%s  kubescape_1.2.3_linux_amd64\n' "$(printf 'binary' | sha256_of /dev/stdin)"
}
`), 0600); err != nil {
		t.Fatal(err)
	}

	// run returns the home directory it used, the stand-ins that were called and
	// the error of bash.
	run := func(input []byte) (string, string, error) {
		home, err := os.MkdirTemp(tempDir, "home")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(calls); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-s", "--", "-v", "1.2.3")
		cmd.Stdin = bytes.NewReader(input)
		cmd.Env = replaceEnvValueForInstallTest(os.Environ(), "BASH_ENV", bashEnv)
		cmd.Env = replaceEnvValueForInstallTest(cmd.Env, "HOME", home)
		cmd.Env = replaceEnvValueForInstallTest(cmd.Env, "INSTALL_TEST_CALLS", calls)
		runErr := cmd.Run()
		called, err := os.ReadFile(calls)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return home, strings.Join(strings.Fields(string(called)), " "), runErr
	}

	// The whole script must install with these stand-ins. Otherwise the cuts
	// below would leave nothing behind for the wrong reason.
	home, called, err := run(script)
	if err != nil {
		t.Fatalf("the complete script failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".kubescape", "bin", "kubescape")); err != nil {
		t.Fatalf("the complete script installed nothing: %v", err)
	}
	if called == "" {
		t.Fatal("the complete script called none of the stand-ins")
	}

	open := bytes.Index(script, []byte("\n{\n"))
	if open < 0 {
		t.Fatal("install.sh no longer opens a brace group on a line of its own")
	}
	open += len("\n{\n")

	for i, b := range script[:len(script)-1] {
		if b != '\n' {
			continue
		}
		cut := i + 1
		home, called, err := run(script[:cut])
		// Nothing may be left in the home directory, not only no ~/.kubescape,
		// and no command may have run.
		left, readErr := os.ReadDir(home)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if len(left) > 0 {
			t.Errorf("cut after byte %d: the installer ran a part of itself and left %s", cut, left[0].Name())
		}
		if called != "" {
			t.Errorf("cut after byte %d: the installer ran a part of itself: %s", cut, called)
		}
		// Before the group opens there is nothing to run and nothing to report.
		if cut >= open && err == nil {
			t.Errorf("cut after byte %d: bash exited 0 on an incomplete script", cut)
		}
	}
}
