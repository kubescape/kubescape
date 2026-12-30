package ghworkflows

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/kubescape/kubescape/v4/internal/testutils"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestInstallScriptWindowsUpgradeSafety(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("Windows PowerShell is required")
	}

	repoRoot := filepath.Clean(filepath.Join(testutils.CurrentDir(), "..", ".."))
	source, err := os.ReadFile(filepath.Join(repoRoot, "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}

	// Stop after installation so the test does not execute the fake binary.
	marker := "# Update user PATH if needed"
	markerIndex := strings.Index(string(source), marker)
	if markerIndex < 0 {
		t.Fatal("could not find installation completion marker")
	}
	installerSource := string(source[:markerIndex])

	hash := sha256.Sum256([]byte("new-download"))
	validHash := hex.EncodeToString(hash[:])

	tests := []struct {
		name        string
		mode        string
		existing    bool
		wantExit    int
		wantExists  bool
		wantContent string
	}{
		{
			name:        "manifest download failure preserves existing executable",
			mode:        "manifest-failure",
			existing:    true,
			wantExit:    1,
			wantExists:  true,
			wantContent: "old-binary",
		},
		{
			name:        "checksum mismatch preserves existing executable",
			mode:        "checksum-mismatch",
			existing:    true,
			wantExit:    1,
			wantExists:  true,
			wantContent: "old-binary",
		},
		{
			name:        "missing checksum entry preserves existing executable",
			mode:        "missing-entry",
			existing:    true,
			wantExit:    1,
			wantExists:  true,
			wantContent: "old-binary",
		},
		{
			name:        "successful upgrade replaces existing executable",
			mode:        "success",
			existing:    true,
			wantExit:    0,
			wantExists:  true,
			wantContent: "new-download",
		},
		{
			name:        "replacement failure restores existing executable",
			mode:        "replace-failure",
			existing:    true,
			wantExit:    1,
			wantExists:  true,
			wantContent: "old-binary",
		},
		{
			name:        "first installation succeeds",
			mode:        "success",
			existing:    false,
			wantExit:    0,
			wantExists:  true,
			wantContent: "new-download",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tempDir := t.TempDir()
			homeDir := filepath.Join(tempDir, "home")
			installDir := filepath.Join(homeDir, ".kubescape")
			outputPath := filepath.Join(installDir, "kubescape.exe")

			if err := os.MkdirAll(homeDir, 0700); err != nil {
				t.Fatal(err)
			}

			if tt.existing {
				if err := os.MkdirAll(installDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(outputPath, []byte("old-binary"), 0600); err != nil {
					t.Fatal(err)
				}
			}

			var manifestBlock string

			switch tt.mode {
			case "manifest-failure":
				manifestBlock = `throw "Simulated checksum manifest failure"`

			case "checksum-mismatch":
				manifestBlock = fmt.Sprintf(
					`$content = "%s  " + $script:asset + [Environment]::NewLine
return [PSCustomObject]@{ Content = $content }`,
					strings.Repeat("0", 64),
				)

			case "missing-entry":
				manifestBlock = fmt.Sprintf(
					`$content = "%s  another-asset.exe" + [Environment]::NewLine
return [PSCustomObject]@{ Content = $content }`,
					validHash,
				)

			case "success", "replace-failure":
				manifestBlock = fmt.Sprintf(
					`$content = "%s  " + $script:asset + [Environment]::NewLine
return [PSCustomObject]@{ Content = $content }`,
					validHash,
				)
			}

			mockFunctions := fmt.Sprintf(`
function Start-BitsTransfer {
    param([string]$Source, [string]$Destination)
    [System.IO.File]::WriteAllText($Destination, "new-download")
}

function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)

    if ($Uri -like "*/checksums.sha256") {
        %s
    }

    if ($OutFile) {
        [System.IO.File]::WriteAllText($OutFile, "new-download")
        return
    }

    throw "Unexpected request: $Uri"
}
`, manifestBlock)

			testInstallerSource := installerSource

			if tt.mode == "replace-failure" {
				original := "[System.IO.File]::Replace($downloadPath, $outputPath, $backupPath)"

				simulatedFailure := `[System.IO.File]::Move($outputPath, $backupPath)
throw "Simulated replacement failure after moving existing executable"`

				if !strings.Contains(testInstallerSource, original) {
					t.Fatal("could not find executable replacement operation")
				}

				testInstallerSource = strings.Replace(
					testInstallerSource,
					original,
					simulatedFailure,
					1,
				)
			}

			testScript := filepath.Join(tempDir, "install-test.ps1")
			script := mockFunctions + "\n" + testInstallerSource + "\nexit 0\n"
			if err := os.WriteFile(testScript, []byte(script), 0600); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(
				context.Background(),
				2*time.Minute,
			)
			defer cancel()

			cmd := exec.CommandContext(
				ctx,
				powershell,
				"-NoProfile",
				"-NonInteractive",
				"-ExecutionPolicy", "Bypass",
				"-File", testScript,
				"-v", "v-test",
				"-n",
			)

			// Prevent CombinedOutput from waiting indefinitely
			// if a child process keeps the output pipes open.
			cmd.WaitDelay = 10 * time.Second

			cmd.Env = replaceEnvValueForInstallTest(
				os.Environ(),
				"USERPROFILE",
				homeDir,
			)

			output, runErr := cmd.CombinedOutput()

			if ctx.Err() != nil {
				t.Fatalf(
					"PowerShell execution timed out: %v\n%s",
					ctx.Err(),
					output,
				)
			}

			if tt.mode == "replace-failure" &&
				!strings.Contains(string(output), "Restored the previous kubescape executable.") {
				t.Errorf("expected previous executable to be restored, got:\n%s", output)
			}

			if tt.wantExit == 0 {
				if runErr != nil {
					t.Fatalf("installer failed: %v\n%s", runErr, output)
				}
			} else {
				exitErr, ok := runErr.(*exec.ExitError)
				if !ok || exitErr.ExitCode() != tt.wantExit {
					t.Fatalf("expected exit code %d, got %v\n%s",
						tt.wantExit, runErr, output)
				}
			}

			content, readErr := os.ReadFile(outputPath)

			if tt.wantExists {
				if readErr != nil {
					t.Fatalf("expected executable to exist: %v", readErr)
				}
				if string(content) != tt.wantContent {
					t.Errorf("expected content %q, got %q",
						tt.wantContent, string(content))
				}
			} else if !os.IsNotExist(readErr) {
				t.Errorf("expected executable not to exist, got %v", readErr)
			}

			tempFiles, err := filepath.Glob(
				filepath.Join(installDir, "kubescape.exe.*.tmp"),
			)
			if err != nil {
				t.Fatal(err)
			}
			if len(tempFiles) != 0 {
				t.Errorf("temporary download files were not cleaned up: %v", tempFiles)
			}
		})
	}
}

type regStringSnapshot struct {
	exists  bool
	value   string
	valType uint32
}

func snapshotUserEnvValue(t *testing.T, key registry.Key, name string) regStringSnapshot {
	t.Helper()
	val, valType, err := key.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return regStringSnapshot{}
	}
	if err != nil {
		t.Fatalf("failed to snapshot HKCU\\Environment\\%s: %v", name, err)
	}
	return regStringSnapshot{
		exists:  true,
		value:   val,
		valType: valType,
	}
}

func restoreUserEnvValue(t *testing.T, key registry.Key, name string, snap regStringSnapshot) {
	t.Helper()
	if !snap.exists {
		if err := key.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			t.Errorf("failed to delete HKCU\\Environment\\%s during cleanup: %v", name, err)
		}
		return
	}
	if err := setUserEnvValue(key, name, snap.value, snap.valType); err != nil {
		t.Errorf("failed to restore HKCU\\Environment\\%s during cleanup: %v", name, err)
	}
}

func setUserEnvValue(key registry.Key, name, value string, valType uint32) error {
	switch valType {
	case registry.EXPAND_SZ:
		return key.SetExpandStringValue(name, value)
	case registry.SZ:
		return key.SetStringValue(name, value)
	default:
		return fmt.Errorf("unsupported registry value kind %d for %s", valType, name)
	}
}

func readSortedUserEnvValueNames(t *testing.T, key registry.Key) []string {
	t.Helper()
	names, err := key.ReadValueNames(0)
	if err != nil {
		t.Fatalf("failed to read HKCU\\Environment value names: %v", err)
	}
	for i := range names {
		names[i] = strings.ToLower(names[i])
	}
	sort.Strings(names)
	return names
}

func regValueKindName(kind uint32) string {
	switch kind {
	case registry.SZ:
		return "REG_SZ"
	case registry.EXPAND_SZ:
		return "REG_EXPAND_SZ"
	default:
		return fmt.Sprintf("REG_KIND(%d)", kind)
	}
}

func setWindowsEnvValue(env []string, key, value string) []string {
	out := slices.Clone(env)
	for i, entry := range out {
		k, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(k, key) {
			out[i] = key + "=" + value
			return out
		}
	}
	return append(out, key+"="+value)
}

// pathUpdatePerRunTimeout bounds any single PowerShell invocation inside TestInstallScriptWindowsPathUpdate.
const pathUpdatePerRunTimeout = 45 * time.Second

func TestInstallScriptWindowsPathUpdate(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join(testutils.CurrentDir(), "..", ".."))
	source, err := os.ReadFile(filepath.Join(repoRoot, "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}

	// Execute through the full user PATH update section, stopping just before
	// invoking the fake installed binary.
	pathMarker := "# Update user PATH if needed"
	if !strings.Contains(string(source), pathMarker) {
		t.Fatalf("could not find PATH update marker %q in install.ps1", pathMarker)
	}
	versionMarker := "# Try to run version command"
	versionMarkerIndex := strings.Index(string(source), versionMarker)
	if versionMarkerIndex < 0 {
		t.Fatalf("could not find version invocation marker %q in install.ps1", versionMarker)
	}
	installerSource := string(source[:versionMarkerIndex])

	hash := sha256.Sum256([]byte("new-download"))
	validHash := hex.EncodeToString(hash[:])

	mockFunctions := fmt.Sprintf(`
function Start-BitsTransfer {
    param([string]$Source, [string]$Destination)
    [System.IO.File]::WriteAllText($Destination, "new-download")
}

function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)

    if ($Uri -like "*/checksums.sha256") {
        $content = "%s  " + $script:asset + [Environment]::NewLine
        return [PSCustomObject]@{ Content = $content }
    }

    if ($OutFile) {
        [System.IO.File]::WriteAllText($OutFile, "new-download")
        return
    }

    throw "Unexpected request: $Uri"
}
`, validHash)

	const (
		unrelatedSZKey     = "KUBESCAPE_INSTALL_TEST_UNRELATED_SZ"
		unrelatedExpandKey = "KUBESCAPE_INSTALL_TEST_UNRELATED_EXPAND"
		unrelatedSZVal     = "keep-unrelated-sz"
		unrelatedExpandVal = `%USERPROFILE%\keep-unrelated-expand`
		legacyRefreshKey   = "KUBESCAPE_INSTALL_PATH_REFRESH"
		legacyRefreshVal   = "keep-me"
		multiDirEnvVar     = "KS_TEST_MULTI"
	)

	// Compute a suite-wide deadline before opening or modifying HKCU\Environment
	// so stalled PowerShell runs are cancelled with enough headroom to restore the
	// user's original registry values and broadcast WM_SETTINGCHANGE before go test
	// terminates the package at its timeout.
	testDeadline, hasDeadline := t.Deadline()
	suiteDeadline, err := pathUpdateSuiteDeadline(time.Now(), testDeadline, hasDeadline)
	if err != nil {
		t.Fatalf("refusing to modify HKCU\\Environment: %v", err)
	}
	suiteCtx, suiteCancel := context.WithDeadline(context.Background(), suiteDeadline)
	defer suiteCancel()

	// Open HKCU\Environment and snapshot every value this test touches so the
	// user registry is always restored on exit, even on test failure.
	envKey, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		"Environment",
		registry.QUERY_VALUE|registry.SET_VALUE,
	)
	if err != nil {
		t.Fatalf("failed to open HKCU\\Environment: %v", err)
	}
	t.Cleanup(func() {
		_ = envKey.Close()
	})
	managedKeys := []string{"Path", unrelatedSZKey, unrelatedExpandKey, legacyRefreshKey}
	origSnapshots := make(map[string]regStringSnapshot, len(managedKeys))
	for _, name := range managedKeys {
		origSnapshots[name] = snapshotUserEnvValue(t, envKey, name)
	}
	restoreOriginalEnv := func(t *testing.T) {
		t.Helper()
		for _, name := range managedKeys {
			restoreUserEnvValue(t, envKey, name, origSnapshots[name])
		}
	}
	t.Cleanup(func() {
		restoreOriginalEnv(t)
		if err := broadcastUserEnvironmentChange(); err != nil {
			t.Logf("warning: failed to broadcast restored HKCU\\Environment change: %v", err)
		}
	})

	inCI := os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != ""
	shells := []struct {
		name string
		exe  string
	}{
		{name: "WindowsPowerShell-5.1", exe: "powershell.exe"},
		{name: "PowerShell-7", exe: "pwsh.exe"},
	}

	for _, shell := range shells {
		if err := suiteCtx.Err(); err != nil {
			t.Fatalf("aborting remaining shells before package deadline so HKCU\\Environment can be restored: %v", err)
		}
		shell := shell
		t.Run(shell.name, func(t *testing.T) {
			shellPath, lookErr := exec.LookPath(shell.exe)
			if lookErr != nil {
				if inCI {
					t.Fatalf("%s is required in CI: %v", shell.exe, lookErr)
				}
				t.Skipf("%s is not installed locally: %v", shell.exe, lookErr)
			}

			type pathCase struct {
				name          string
				homeLeaf      string
				startAbsent   bool
				startPath     string
				startKind     uint32
				presetRefresh bool
				extraEnv      func(tempDir, installDir string) map[string]string
				wantPath      func(installDir string) string
				wantKind      uint32
				runs          int
			}

			cases := []pathCase{
				{
					name:          "REG_EXPAND_SZ preserves percent entries, kind, and unrelated values",
					homeLeaf:      "home",
					startPath:     `%USERPROFILE%\ks-tools`,
					startKind:     registry.EXPAND_SZ,
					presetRefresh: true,
					wantPath: func(installDir string) string {
						return `%USERPROFILE%\ks-tools;` + installDir
					},
					wantKind: registry.EXPAND_SZ,
					runs:     2,
				},
				{
					name:        "missing Path created as REG_EXPAND_SZ without adding stray values",
					homeLeaf:    "home",
					startAbsent: true,
					wantPath: func(installDir string) string {
						return installDir
					},
					wantKind: registry.EXPAND_SZ,
					runs:     2,
				},
				{
					name:      "REG_SZ preserves kind and literal percent entries",
					homeLeaf:  "home",
					startPath: `%USERPROFILE%\literal-tools`,
					startKind: registry.SZ,
					wantPath: func(installDir string) string {
						return `%USERPROFILE%\literal-tools;` + installDir
					},
					wantKind: registry.SZ,
					runs:     2,
				},
				{
					name:      "REG_EXPAND_SZ already containing USERPROFILE kubescape adds no duplicate",
					homeLeaf:  "home",
					startPath: `%USERPROFILE%\.kubescape;%USERPROFILE%\other`,
					startKind: registry.EXPAND_SZ,
					wantPath: func(string) string {
						return `%USERPROFILE%\.kubescape;%USERPROFILE%\other`
					},
					wantKind: registry.EXPAND_SZ,
					runs:     2,
				},
				{
					name:      "REG_EXPAND_SZ multi-directory env var containing install dir adds no duplicate",
					homeLeaf:  "home",
					startPath: `%KS_TEST_MULTI%`,
					startKind: registry.EXPAND_SZ,
					extraEnv: func(tempDir, installDir string) map[string]string {
						return map[string]string{
							multiDirEnvVar: filepath.Join(tempDir, "other-tools") + ";" + installDir,
						}
					},
					wantPath: func(string) string {
						return `%KS_TEST_MULTI%`
					},
					wantKind: registry.EXPAND_SZ,
					runs:     2,
				},
				{
					name:      "profile path with literal percent characters stores USERPROFILE ref in REG_EXPAND_SZ",
					homeLeaf:  "Ada%OS%",
					startPath: `%USERPROFILE%\ks-tools`,
					startKind: registry.EXPAND_SZ,
					wantPath: func(string) string {
						return `%USERPROFILE%\ks-tools;%USERPROFILE%\.kubescape`
					},
					wantKind: registry.EXPAND_SZ,
					runs:     2,
				},
				{
					name:        "profile path with literal percent characters and missing Path stores USERPROFILE ref",
					homeLeaf:    "Ada%OS%",
					startAbsent: true,
					wantPath: func(string) string {
						return `%USERPROFILE%\.kubescape`
					},
					wantKind: registry.EXPAND_SZ,
					runs:     2,
				},
				{
					name:      "profile path with literal percent characters keeps literal path in REG_SZ",
					homeLeaf:  "Ada%OS%",
					startPath: `C:\existing-tools`,
					startKind: registry.SZ,
					wantPath: func(installDir string) string {
						return `C:\existing-tools;` + installDir
					},
					wantKind: registry.SZ,
					runs:     2,
				},
			}

			for _, tc := range cases {
				if err := suiteCtx.Err(); err != nil {
					t.Fatalf("aborting remaining PATH cases before package deadline so HKCU\\Environment can be restored: %v", err)
				}
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					if err := suiteCtx.Err(); err != nil {
						t.Fatalf("aborting before modifying HKCU\\Environment so package cleanup can run: %v", err)
					}

					tempDir := t.TempDir()
					homeDir := filepath.Join(tempDir, tc.homeLeaf)
					installDir := filepath.Join(homeDir, ".kubescape")
					outputPath := filepath.Join(installDir, "kubescape.exe")

					if err := os.MkdirAll(homeDir, 0700); err != nil {
						t.Fatal(err)
					}

					testScript := filepath.Join(tempDir, "install-path-test.ps1")
					script := mockFunctions + "\n" + installerSource + "\nexit 0\n"
					if err := os.WriteFile(testScript, []byte(script), 0600); err != nil {
						t.Fatal(err)
					}

					// Restore the user's original HKCU\Environment snapshot as soon as
					// this subtest finishes (including on failure or deadline abort) so
					// fixture values do not linger across cases.
					t.Cleanup(func() {
						restoreOriginalEnv(t)
					})

					// Isolate the user registry fixture for this subtest.
					if tc.startAbsent {
						if err := envKey.DeleteValue("Path"); err != nil && !errors.Is(err, registry.ErrNotExist) {
							t.Fatalf("failed to clear HKCU\\Environment\\Path: %v", err)
						}
					} else {
						if err := setUserEnvValue(envKey, "Path", tc.startPath, tc.startKind); err != nil {
							t.Fatalf("failed to seed HKCU\\Environment\\Path: %v", err)
						}
					}
					if err := setUserEnvValue(envKey, unrelatedSZKey, unrelatedSZVal, registry.SZ); err != nil {
						t.Fatalf("failed to seed %s: %v", unrelatedSZKey, err)
					}
					if err := setUserEnvValue(envKey, unrelatedExpandKey, unrelatedExpandVal, registry.EXPAND_SZ); err != nil {
						t.Fatalf("failed to seed %s: %v", unrelatedExpandKey, err)
					}
					if tc.presetRefresh {
						if err := setUserEnvValue(envKey, legacyRefreshKey, legacyRefreshVal, registry.SZ); err != nil {
							t.Fatalf("failed to seed %s: %v", legacyRefreshKey, err)
						}
					} else if err := envKey.DeleteValue(legacyRefreshKey); err != nil && !errors.Is(err, registry.ErrNotExist) {
						t.Fatalf("failed to clear %s: %v", legacyRefreshKey, err)
					}

					expectedNames := readSortedUserEnvValueNames(t, envKey)
					if tc.startAbsent {
						expectedNames = append(expectedNames, "path")
						sort.Strings(expectedNames)
					}

					wantPath := tc.wantPath(installDir)

					for run := 1; run <= tc.runs; run++ {
						if err := suiteCtx.Err(); err != nil {
							t.Fatalf("run %d aborted before package deadline so HKCU\\Environment can be restored: %v", run, err)
						}
						ctx, cancel := context.WithTimeout(suiteCtx, pathUpdatePerRunTimeout)
						cmd := exec.CommandContext(
							ctx,
							shellPath,
							"-NoProfile",
							"-NonInteractive",
							"-ExecutionPolicy", "Bypass",
							"-File", testScript,
							"-v", "v-test",
							"-y",
						)
						cmd.WaitDelay = pathUpdateCmdWaitDelay

						env := setWindowsEnvValue(os.Environ(), "USERPROFILE", homeDir)
						if tc.extraEnv != nil {
							for k, v := range tc.extraEnv(tempDir, installDir) {
								env = setWindowsEnvValue(env, k, v)
							}
						}
						cmd.Env = env

						output, runErr := cmd.CombinedOutput()
						ctxErr := ctx.Err()
						suiteErr := suiteCtx.Err()
						cancel()
						if suiteErr != nil {
							t.Fatalf("run %d aborted before package deadline so HKCU\\Environment can be restored: %v\n%s", run, suiteErr, output)
						}
						if errors.Is(ctxErr, context.DeadlineExceeded) {
							t.Fatalf("run %d timed out after %s: %v\n%s", run, pathUpdatePerRunTimeout, ctxErr, output)
						}
						if runErr != nil {
							t.Fatalf("run %d failed: %v\n%s", run, runErr, output)
						}

						content, readErr := os.ReadFile(outputPath)
						if readErr != nil {
							t.Fatalf("run %d: expected executable to exist: %v", run, readErr)
						}
						if string(content) != "new-download" {
							t.Fatalf("run %d: expected executable content %q, got %q", run, "new-download", string(content))
						}

						gotPath, gotKind, pathErr := envKey.GetStringValue("Path")
						if pathErr != nil {
							t.Fatalf("run %d: failed to read raw HKCU\\Environment\\Path: %v", run, pathErr)
						}
						if gotKind != tc.wantKind {
							t.Errorf("run %d: Path value kind = %s, want %s (raw Path = %q)",
								run, regValueKindName(gotKind), regValueKindName(tc.wantKind), gotPath)
						}
						if gotPath != wantPath {
							t.Errorf("run %d: raw Path = %q, want %q", run, gotPath, wantPath)
						}

						// Verify unrelated user environment values remain intact.
						gotUnrelatedSZ, gotUnrelatedSZKind, err := envKey.GetStringValue(unrelatedSZKey)
						if err != nil {
							t.Errorf("run %d: unrelated value %s missing or unreadable: %v", run, unrelatedSZKey, err)
						} else if gotUnrelatedSZ != unrelatedSZVal || gotUnrelatedSZKind != registry.SZ {
							t.Errorf("run %d: %s = (%q, %s), want (%q, REG_SZ)",
								run, unrelatedSZKey, gotUnrelatedSZ, regValueKindName(gotUnrelatedSZKind), unrelatedSZVal)
						}

						gotUnrelatedExp, gotUnrelatedExpKind, err := envKey.GetStringValue(unrelatedExpandKey)
						if err != nil {
							t.Errorf("run %d: unrelated value %s missing or unreadable: %v", run, unrelatedExpandKey, err)
						} else if gotUnrelatedExp != unrelatedExpandVal || gotUnrelatedExpKind != registry.EXPAND_SZ {
							t.Errorf("run %d: %s = (%q, %s), want (%q, REG_EXPAND_SZ)",
								run, unrelatedExpandKey, gotUnrelatedExp, regValueKindName(gotUnrelatedExpKind), unrelatedExpandVal)
						}

						if tc.presetRefresh {
							gotRefresh, gotRefreshKind, err := envKey.GetStringValue(legacyRefreshKey)
							if err != nil {
								t.Errorf("run %d: pre-existing %s was removed or unreadable: %v", run, legacyRefreshKey, err)
							} else if gotRefresh != legacyRefreshVal || gotRefreshKind != registry.SZ {
								t.Errorf("run %d: %s = (%q, %s), want (%q, REG_SZ)",
									run, legacyRefreshKey, gotRefresh, regValueKindName(gotRefreshKind), legacyRefreshVal)
							}
						} else {
							if val, _, err := envKey.GetStringValue(legacyRefreshKey); !errors.Is(err, registry.ErrNotExist) {
								t.Errorf("run %d: unexpected %s value present after install: val=%q err=%v", run, legacyRefreshKey, val, err)
							}
						}

						gotNames := readSortedUserEnvValueNames(t, envKey)
						if !reflect.DeepEqual(gotNames, expectedNames) {
							t.Errorf("run %d: HKCU\\Environment value names changed: got %v, want %v", run, gotNames, expectedNames)
						}
					}
				})
			}
		})
	}
}

// broadcastUserEnvironmentChange notifies top-level Windows shells (Explorer)
// that HKCU\Environment was restored so subsequently opened terminals do not
// inherit temporary fixture PATH entries left over from the installer run.
func broadcastUserEnvironmentChange() error {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
		timeoutMs       = 5000
	)
	envUTF16, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return err
	}
	user32 := windows.NewLazySystemDLL("user32.dll")
	sendMessageTimeout := user32.NewProc("SendMessageTimeoutW")
	var result uintptr
	ret, _, callErr := sendMessageTimeout.Call(
		uintptr(hwndBroadcast),
		uintptr(wmSettingChange),
		0,
		uintptr(unsafe.Pointer(envUTF16)),
		uintptr(smtoAbortIfHung),
		uintptr(timeoutMs),
		uintptr(unsafe.Pointer(&result)),
	)
	if ret == 0 {
		return callErr
	}
	return nil
}

func TestInstallScriptWindowsArgumentValidation(t *testing.T) {
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("Windows PowerShell is required")
	}

	repoRoot := filepath.Clean(filepath.Join(testutils.CurrentDir(), "..", ".."))
	source, err := os.ReadFile(filepath.Join(repoRoot, "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}

	marker := "# Get version (use provided or fetch latest)"
	markerIndex := strings.Index(string(source), marker)
	if markerIndex < 0 {
		t.Fatal("could not find version resolution marker")
	}

	script := string(source[:markerIndex]) + `
Write-Output "Argument parsing completed"
Write-Output "Version=$version"
Write-Output "AutoConfirmPath=$autoConfirmPath"
Write-Output "SkipPathPrompt=$skipPathPrompt"
exit 0
`

	tests := []struct {
		name     string
		args     []string
		wantExit int
		want     []string
	}{
		{
			name:     "unknown flag",
			args:     []string{"--unknown"},
			wantExit: 1,
			want:     []string{"Error: Unknown argument: --unknown"},
		},
		{
			name:     "misspelled version flag",
			args:     []string{"--versoin", "v3.0.47"},
			wantExit: 1,
			want:     []string{"Error: Unknown argument: --versoin"},
		},
		{
			name:     "unexpected positional argument",
			args:     []string{"unexpected"},
			wantExit: 1,
			want:     []string{"Error: Unknown argument: unexpected"},
		},
		{
			name:     "unknown flag after valid arguments",
			args:     []string{"--version", "v3.0.47", "--unknown"},
			wantExit: 1,
			want:     []string{"Error: Unknown argument: --unknown"},
		},
		{
			name:     "unknown flag before valid arguments",
			args:     []string{"--unknown", "--yes"},
			wantExit: 1,
			want:     []string{"Error: Unknown argument: --unknown"},
		},
		{
			name: "no arguments",
			want: []string{"Argument parsing completed", "Version=", "AutoConfirmPath=False", "SkipPathPrompt=False"},
		},
		{
			name: "short version flag",
			args: []string{"-v", "3.0.47"},
			want: []string{"Argument parsing completed", "Version=3.0.47"},
		},
		{
			name: "long version flag",
			args: []string{"--version", "v3.0.47"},
			want: []string{"Argument parsing completed", "Version=v3.0.47"},
		},
		{
			name:     "missing short version value",
			args:     []string{"-v"},
			wantExit: 1,
			want:     []string{"Error: -v requires a version argument"},
		},
		{
			name:     "missing long version value",
			args:     []string{"--version"},
			wantExit: 1,
			want:     []string{"Error: --version requires a version argument"},
		},
		{
			name:     "flag instead of version value",
			args:     []string{"--version", "--yes"},
			wantExit: 1,
			want:     []string{"Error: --version requires a version argument"},
		},
		{
			name:     "conflicting path flags",
			args:     []string{"--yes", "--no"},
			wantExit: 1,
			want:     []string{"Error: Conflicting options provided."},
		},
	}

	for _, flag := range []string{"-y", "-Yes", "--yes", "-NonInteractive", "--non-interactive"} {
		tests = append(tests, struct {
			name     string
			args     []string
			wantExit int
			want     []string
		}{
			name: "affirmative flag " + flag,
			args: []string{flag},
			want: []string{"Argument parsing completed", "AutoConfirmPath=True", "SkipPathPrompt=False"},
		})
	}

	for _, flag := range []string{"-n", "-No", "--no"} {
		tests = append(tests, struct {
			name     string
			args     []string
			wantExit int
			want     []string
		}{
			name: "negative flag " + flag,
			args: []string{flag},
			want: []string{"Argument parsing completed", "AutoConfirmPath=False", "SkipPathPrompt=True"},
		})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testScript := filepath.Join(t.TempDir(), "install-args-test.ps1")
			if err := os.WriteFile(testScript, []byte(script), 0600); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			args := append([]string{
				"-NoProfile",
				"-NonInteractive",
				"-ExecutionPolicy", "Bypass",
				"-File", testScript,
			}, tt.args...)

			cmd := exec.CommandContext(ctx, powershell, args...)
			cmd.WaitDelay = 10 * time.Second
			output, runErr := cmd.CombinedOutput()

			if ctx.Err() != nil {
				t.Fatalf("PowerShell execution timed out: %v\n%s", ctx.Err(), output)
			}

			exitCode := 0
			if runErr != nil {
				var exitErr *exec.ExitError
				if !errors.As(runErr, &exitErr) {
					t.Fatalf("could not execute installer: %v\n%s", runErr, output)
				}
				exitCode = exitErr.ExitCode()
			}

			if exitCode != tt.wantExit {
				t.Errorf("exit code = %d, want %d\n%s", exitCode, tt.wantExit, output)
			}

			for _, want := range tt.want {
				if !strings.Contains(string(output), want) {
					t.Errorf("expected output to contain %q, got:\n%s", want, output)
				}
			}

			if tt.wantExit != 0 && strings.Contains(string(output), "Argument parsing completed") {
				t.Errorf("argument parsing continued after invalid input:\n%s", output)
			}
		})
	}
}
