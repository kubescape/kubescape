package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Returns a list of all available download commands when 'DownloadSupportCommands' is called.
func TestDownloadSupportCommands_ReturnsListOfAllAvailableDownloadCommands(t *testing.T) {
	result := DownloadSupportCommands()

	assert.NotNil(t, result)
	assert.Equal(t, len(downloadFunc), len(result))
}

// Returns a non-empty list of download commands when 'DownloadSupportCommands' is called and 'downloadFunc' is not empty.
func TestDownloadSupportCommands_ReturnsNonEmptyListOfDownloadCommandsWhenDownloadFuncNotEmpty(t *testing.T) {
	// Arrange
	origDownloadFunc := downloadFunc
	t.Cleanup(func() { downloadFunc = origDownloadFunc })
	downloadFunc = map[string]func(context.Context, *metav1.DownloadInfo) ([]string, error){
		"controls-inputs": downloadConfigInputs,
		"exceptions":      downloadExceptions,
		"framework":       downloadFramework,
		"attack-tracks":   downloadAttackTracks,
	}

	// Act
	result := DownloadSupportCommands()

	// Assert
	assert.NotNil(t, result)
	assert.NotEmpty(t, result)
}

// Returns a list of strings when 'DownloadSupportCommands' is called.
func TestDownloadSupportCommands_ReturnsListOfStrings(t *testing.T) {
	result := DownloadSupportCommands()

	// Assert
	assert.NotNil(t, result)
	for _, command := range result {
		assert.IsType(t, "", command)
	}
}

// Returns an empty list when 'DownloadSupportCommands' is called and 'downloadFunc' is empty.
func TestDownloadSupportCommands_ReturnsEmptyListWhenDownloadFuncEmpty(t *testing.T) {
	// Arrange
	origDownloadFunc := downloadFunc
	t.Cleanup(func() { downloadFunc = origDownloadFunc })
	downloadFunc = map[string]func(context.Context, *metav1.DownloadInfo) ([]string, error){}

	// Act
	result := DownloadSupportCommands()

	// Assert
	assert.NotNil(t, result)
	assert.Empty(t, result)
}

// Returns an empty list when 'DownloadSupportCommands' is called and 'downloadFunc' is nil.
func TestDownloadSupportCommands_ReturnsEmptyListWhenDownloadFuncNil(t *testing.T) {
	// Arrange
	origDownloadFunc := downloadFunc
	t.Cleanup(func() { downloadFunc = origDownloadFunc })
	downloadFunc = nil

	// Act
	result := DownloadSupportCommands()

	// Assert
	assert.NotNil(t, result)
	assert.Empty(t, result)
}

func TestDownloadArtifact(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		downloadInfo         *metav1.DownloadInfo
		downloadArtifactFunc map[string]func(context.Context, *metav1.DownloadInfo) ([]string, error)
		files                []string
		err                  error
	}{
		{
			downloadInfo: &metav1.DownloadInfo{
				Target: "controls-inputs",
				Path:   filepath.Join("path", "to", "download"),
			},
			downloadArtifactFunc: map[string]func(context.Context, *metav1.DownloadInfo) ([]string, error){
				"controls-inputs": func(ctx context.Context, downloadInfo *metav1.DownloadInfo) ([]string, error) {
					return []string{filepath.Join(downloadInfo.Path, "controls-inputs.json")}, nil
				},
			},
			files: []string{filepath.Join("path", "to", "download", "controls-inputs.json")},
			err:   nil,
		},
		{
			downloadInfo: &metav1.DownloadInfo{
				Target: "unknown",
				Path:   filepath.Join("path", "to", "download"),
			},
			downloadArtifactFunc: map[string]func(context.Context, *metav1.DownloadInfo) ([]string, error){},
			files:                nil,
			err:                  fmt.Errorf("unknown command to download"),
		},
	}

	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			files, err := downloadArtifact(ctx, tt.downloadInfo, tt.downloadArtifactFunc)
			assert.Equal(t, tt.err, err)
			assert.Equal(t, tt.files, files)
		})
	}
}

func TestSetPathAndFilename(t *testing.T) {
	tests := []struct {
		downloadInfo     *metav1.DownloadInfo
		expectedPath     string
		expectedFilename string
	}{
		{
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("test-path", "to", "file.txt"),
			},
			expectedPath:     filepath.Join("test-path", "to", "file.txt"),
			expectedFilename: "",
		},
		{
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("path", "to", "path.json"),
			},
			expectedPath:     filepath.Join("path", "to"),
			expectedFilename: "path.json",
		},
		{
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("path", "to"),
			},
			expectedPath:     filepath.Join("path", "to"),
			expectedFilename: "",
		},
		{
			downloadInfo: &metav1.DownloadInfo{
				Path: "",
			},
			expectedPath:     getter.GetDefaultPath(""),
			expectedFilename: "",
		},
		{
			// Regression for --output <file>.json (the CLI pre-split shape):
			// Path="" + FileName="nsa.json" must resolve to the current
			// directory, not the default ~/.kubescape store.
			downloadInfo: &metav1.DownloadInfo{
				FileName: "nsa.json",
			},
			expectedPath:     ".",
			expectedFilename: "nsa.json",
		},
		{
			// Bare .json filename passed straight to the API must be a file
			// in the current directory, not a directory named "nsa.json/".
			downloadInfo: &metav1.DownloadInfo{
				Path: "nsa.json",
			},
			expectedPath:     ".",
			expectedFilename: "nsa.json",
		},
		{
			// Bare non-.json names stay directories (backward compatible;
			// download artifacts are always .json files).
			downloadInfo: &metav1.DownloadInfo{
				Path: "mydir.txt",
			},
			expectedPath:     "mydir.txt",
			expectedFilename: "",
		},
		{
			// Extension-less bare names stay directories (backward compatible).
			downloadInfo: &metav1.DownloadInfo{
				Path: "mydir",
			},
			expectedPath:     "mydir",
			expectedFilename: "",
		},
		{
			// CLI pre-split of --output sub/nsa.json keeps the directory part.
			downloadInfo: &metav1.DownloadInfo{
				Path:     filepath.Dir(filepath.Join("sub", "nsa.json")),
				FileName: "nsa.json",
			},
			expectedPath:     "sub",
			expectedFilename: "nsa.json",
		},
		{
			// Deep nested .json path pre-split
			downloadInfo: &metav1.DownloadInfo{
				Path:     filepath.Join("a", "b", "c"),
				FileName: "framework.json",
			},
			expectedPath:     filepath.Join("a", "b", "c"),
			expectedFilename: "framework.json",
		},
		{
			// Deep nested .json file in full path
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("custom", "output", "dir", "nsa.json"),
			},
			expectedPath:     filepath.Join("custom", "output", "dir"),
			expectedFilename: "nsa.json",
		},
		{
			// The .json extension is matched case-insensitively, so an
			// upper-case --output file is not created as a directory.
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("custom", "output", "NSA.JSON"),
			},
			expectedPath:     filepath.Join("custom", "output"),
			expectedFilename: "NSA.JSON",
		},
		{
			// Bare upper-case .json file name goes to the current directory.
			downloadInfo: &metav1.DownloadInfo{
				Path: "NSA.Json",
			},
			expectedPath:     ".",
			expectedFilename: "NSA.Json",
		},
		{
			// Only a real .json extension is matched case-insensitively:
			// an upper-case .JSON in the middle of the name stays a directory.
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("out", "report.JSON.bak"),
			},
			expectedPath:     filepath.Join("out", "report.JSON.bak"),
			expectedFilename: "",
		},
		{
			// An extension that only starts with .JSON stays a directory.
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("out", "report.JSONL"),
			},
			expectedPath:     filepath.Join("out", "report.JSONL"),
			expectedFilename: "",
		},
		{
			// Legacy lowercase .json substring classification is unchanged.
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("out", "report.json.bak"),
			},
			expectedPath:     "out",
			expectedFilename: "report.json.bak",
		},
		{
			// Deep nested directory with trailing directory format
			downloadInfo: &metav1.DownloadInfo{
				Path: filepath.Join("custom", "output", "nested_dir"),
			},
			expectedPath:     filepath.Join("custom", "output", "nested_dir"),
			expectedFilename: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.expectedFilename, func(t *testing.T) {
			setPathAndFilename(tt.downloadInfo)
			assert.Equal(t, tt.expectedPath, tt.downloadInfo.Path)
			assert.Equal(t, tt.expectedFilename, tt.downloadInfo.FileName)
		})
	}
}

// TestDownload_UnknownTargetReturnsError verifies Kubescape.Download surfaces unknown targets.
func TestDownload_UnknownTargetReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	_, err := ks.Download(&metav1.DownloadInfo{
		Target: "unknown",
		Path:   t.TempDir(),
	})
	require.Error(t, err)
	assert.EqualError(t, err, "unknown command to download")
}

// TestDownload_CreatesOutputDirectoryWithRestrictivePermissions guards
// against a regression back to os.ModePerm (0777, world-writable), and
// against Download() drifting from the 0700 policy customerloader.go's
// updateConfigFile() already enforces on ~/.kubescape - which is where
// Download() writes by default (setPathAndFilename falls back to
// getter.GetDefaultPath("") when no --output path is given), and which
// holds config.json's AccessKey. Download() applies that same 0700 to every
// path it creates, not just the default one, so this holds even though the
// test passes an explicit custom Path. Download() creates downloadInfo.Path
// before dispatching to the target-specific downloader, so an unknown
// target (which fails after directory creation) is enough to exercise the
// MkdirAll call in isolation.
//
// The 0-bits-outside-0700 assertion below is a meaningful guard only when
// the process umask doesn't already mask those bits out (see the identical
// caveat on printer.assertDirNotMorePermissiveThan0750); CI's default umask
// (022) makes it effective.
func TestDownload_CreatesOutputDirectoryWithRestrictivePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "download-dir")

	ks := NewKubescape(context.Background())
	_, err := ks.Download(&metav1.DownloadInfo{
		Target: "unknown",
		Path:   path,
	})
	require.Error(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		mode := info.Mode().Perm()
		assert.Zerof(t, mode&0o077, "directory %s has mode %o, more permissive than 0700", path, mode)
	}
}

func TestDownload_CreatesNestedCustomOutputDirectory(t *testing.T) {
	withTenantConfig(t, &fakeTenantConfig{})
	want := &reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "nsa"}}
	withPolicyGetter(t, &fakePolicyGetter{framework: want}, nil)

	origDownloadFunc := downloadFunc
	t.Cleanup(func() { downloadFunc = origDownloadFunc })

	tempDir := t.TempDir()
	nestedTargetDir := filepath.Join(tempDir, "custom", "nested", "reports")
	targetFilePath := filepath.Join(nestedTargetDir, "nsa.json")

	ks := NewKubescape(context.Background())
	res, err := ks.Download(&metav1.DownloadInfo{
		Target:     TargetFramework,
		Identifier: "nsa",
		Path:       targetFilePath,
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.Files, 1)

	assert.FileExists(t, targetFilePath)
	info, err := os.Stat(nestedTargetDir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())
	if runtime.GOOS != "windows" {
		mode := info.Mode().Perm()
		assert.Zerof(t, mode&0o077, "directory %s has mode %o, more permissive than 0700", nestedTargetDir, mode)
	}
}

func TestDownload_DirectoryCreationErrorWrapped(t *testing.T) {
	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "blocking-file")
	require.NoError(t, os.WriteFile(filePath, []byte("data"), 0600))

	// Attempting to create a directory under a file should fail
	invalidDirPath := filepath.Join(filePath, "sub-dir")

	ks := NewKubescape(context.Background())
	_, err := ks.Download(&metav1.DownloadInfo{
		Target: TargetFramework,
		Path:   invalidDirPath,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create download directory")
}

// TestDownload_BareJSONOutputPathIsRespected is a regression test for
// `kubescape download framework nsa --output nsa.json`: the CLI pre-splits a
// bare .json output into Path="" + FileName="nsa.json", which must resolve to
// the current directory (./nsa.json), not the default ~/.kubescape store.
// getter.DefaultLocalStore is redirected to a temp dir so the buggy and fixed
// behaviors are distinguishable without touching the real $HOME.
func TestDownload_BareJSONOutputPathIsRespected(t *testing.T) {
	withTenantConfig(t, &fakeTenantConfig{})
	want := &reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "nsa"}}
	withPolicyGetter(t, &fakePolicyGetter{framework: want}, nil)

	origDownloadFunc := downloadFunc
	t.Cleanup(func() { downloadFunc = origDownloadFunc })

	origStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() { getter.DefaultLocalStore = origStore })
	t.Chdir(t.TempDir())

	ks := NewKubescape(context.Background())
	_, err := ks.Download(&metav1.DownloadInfo{
		Target:     TargetFramework,
		Identifier: "nsa",
		FileName:   "nsa.json",
	})
	require.NoError(t, err)
	assert.FileExists(t, "nsa.json")
}

const downloadLoggerChildTest = "KUBESCAPE_DOWNLOAD_LOGGER_TEST"

func downloadTestCommand(t *testing.T, name string) *exec.Cmd {
	// Go matches slash-separated name components independently.
	pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(name), "/", "$/^") + "$"
	return exec.CommandContext(t.Context(), os.Args[0], "-test.run="+pattern, "-test.v") //nolint:gosec // G204: re-executes the running test binary with a literal test selector.
}

// Run logger-sensitive download tests in a child process because initializing a
// logger replaces the global backend and the logger API cannot restore it.
func runInDownloadLoggerProcess(t *testing.T) bool {
	t.Helper()
	if os.Getenv(downloadLoggerChildTest) == t.Name() {
		logger.InitLogger("pretty")
		logger.DisableColor(true)
		return true
	}
	cmd := downloadTestCommand(t, t.Name())
	cmd.Env = append(os.Environ(), downloadLoggerChildTest+"="+t.Name())
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	t.Logf("%s", output)
	return false
}

func TestDownload_BulkFrameworkOutputWarning(t *testing.T) {
	const diagnostic = "Ignoring output filename because bulk framework downloads write individual JSON files"
	for _, tt := range []struct {
		name       string
		output     string
		identifier string
		directory  string
		warn       bool
		preSplit   bool
	}{
		{name: "bare filename", output: "frameworks.json", directory: ".", warn: true},
		{name: "relative uppercase filename", output: filepath.Join("exports", "frameworks.JSON"), directory: "exports", warn: true, preSplit: true},
		{name: "absolute filename", output: filepath.Join(t.TempDir(), "frameworks.json"), warn: true},
		{name: "json bak filename", output: filepath.Join("exports", "frameworks.json.bak"), directory: "exports", warn: true},
		{name: "directory", output: "exports", directory: "exports"},
		{name: "default directory"},
		{name: "named framework", output: "frameworks.json", directory: ".", identifier: "nsa"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Let Go select the subtest in the parent before starting its child.
			if !runInDownloadLoggerProcess(t) {
				return
			}
			withTenantConfig(t, &fakeTenantConfig{})
			framework := reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "nsa"}}
			withPolicyGetter(t, &fakePolicyGetter{
				frameworks: []reporthandling.Framework{framework},
				framework:  &framework,
				named:      fakeSecurityViewFrameworks(),
			}, nil)

			t.Chdir(t.TempDir())
			originalStore := getter.DefaultLocalStore
			getter.DefaultLocalStore = t.TempDir()
			t.Cleanup(func() { getter.DefaultLocalStore = originalStore })
			readLog := verifyCaptureLog(t)

			directory := tt.directory
			switch {
			case tt.output == "":
				directory = getter.GetDefaultPath("")
			case filepath.IsAbs(tt.output):
				directory = filepath.Dir(tt.output)
			}
			info := &metav1.DownloadInfo{
				Target: TargetFramework, Path: tt.output, Identifier: tt.identifier,
			}
			if tt.preSplit {
				info.Path, info.FileName = filepath.Split(tt.output)
			}
			result, err := NewKubescape(context.Background()).Download(info)
			require.NoError(t, err)
			names := []string{"clusterscan.json", "nsa.json", "workloadscan.json"}
			if tt.identifier != "" {
				names = []string{tt.output}
			}
			var wantFiles []string
			for _, name := range names {
				wantFiles = append(wantFiles, filepath.Join(directory, name))
			}
			require.ElementsMatch(t, wantFiles, result.Files)
			require.Equal(t, names, dirEntryNames(t, directory))

			var diagnostics []string
			for _, line := range strings.Split(readLog(), "\n") {
				if strings.Contains(line, diagnostic) {
					diagnostics = append(diagnostics, strings.TrimSuffix(line, "\r"))
				}
			}
			if !tt.warn {
				require.Empty(t, diagnostics, "unexpected bulk framework destination diagnostic")
				return
			}
			require.Len(t, diagnostics, 1, "bulk framework destination diagnostic count")
			want := fmt.Sprintf("[warning] %s. Specify a framework name to write a single JSON file. filename: %s; directory: %s",
				diagnostic, filepath.Base(tt.output), directory)
			require.Equal(t, want, diagnostics[0], "bulk framework destination warning severity, message, filename, and directory")
			t.Log(diagnostics[0])
		})
	}
}

func TestDownload_LoggerSubtestSelection(t *testing.T) {
	const prefix = "TestDownload_BulkFrameworkOutputWarning/"
	const selected = prefix + "bare_filename"
	cmd := downloadTestCommand(t, selected)
	cmd.Env = append(os.Environ(), downloadLoggerChildTest+"=")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)

	var runs []string
	for _, line := range strings.Split(string(output), "\n") {
		_, name, found := strings.Cut(line, "=== RUN   "+prefix)
		if found {
			runs = append(runs, prefix+strings.TrimSpace(name))
		}
	}
	// The selected subtest runs in the parent and its logger-isolated child.
	require.Equal(t, []string{selected, selected}, runs, "%s", output)
}

// TestDownload_ArtifactsJSONOutputWritesToCurrentDirectory pins the behavior
// for `--output out.json` with the multi-file artifacts target: a single
// filename cannot hold four artifacts, so they are written to the current
// directory rather than the default store.
func TestDownload_ArtifactsJSONOutputWritesToCurrentDirectory(t *testing.T) {
	if !runInDownloadLoggerProcess(t) {
		return
	}
	withTenantConfig(t, &fakeTenantConfig{})
	withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"1"}}}, nil)
	withExceptionsGetter(t, &fakeExceptionsGetter{exceptions: []armotypes.PostureExceptionPolicy{{}}}, nil)
	withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: []v1alpha1.AttackTrack{{}}}, nil)
	withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{{PortalBase: armotypes.PortalBase{Name: "nsa"}}}, named: fakeSecurityViewFrameworks()}, nil)

	origDownloadFunc := downloadFunc
	t.Cleanup(func() { downloadFunc = origDownloadFunc })

	origStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() { getter.DefaultLocalStore = origStore })
	t.Chdir(t.TempDir())
	readLog := verifyCaptureLog(t)

	ks := NewKubescape(context.Background())
	_, err := ks.Download(&metav1.DownloadInfo{
		Target:   TargetArtifacts,
		FileName: "out.json",
	})
	require.NoError(t, err)
	assert.NotContains(t, readLog(), "Ignoring output filename")

	for _, want := range []string{"controls-inputs.json", "exceptions.json", "nsa.json", "attack-tracks.json"} {
		assert.FileExists(t, want)
	}
}

// ---------------------------------------------------------------------------
// Fakes for the getter interfaces, used together with the policyGetterFunc /
// exceptionsGetterFunc / attackTracksGetterFunc / configInputsGetterFunc /
// tenantConfigFunc seams so the download* functions below can be exercised
// without a network or cluster dependency.
// ---------------------------------------------------------------------------

type fakePolicyGetter struct {
	frameworks    []reporthandling.Framework
	frameworksErr error
	framework     *reporthandling.Framework
	frameworkErr  error
	// named answers GetFramework for specific names ahead of framework and
	// frameworkErr; requested records every name GetFramework was asked for.
	named           map[string]*reporthandling.Framework
	requested       []string
	control         *reporthandling.Control
	controlErr      error
	controlsList    []string
	controlsListErr error
}

func (f *fakePolicyGetter) GetFramework(name string) (*reporthandling.Framework, error) {
	f.requested = append(f.requested, name)
	if fw, ok := f.named[name]; ok {
		return fw, nil
	}
	return f.framework, f.frameworkErr
}

// fakeSecurityViewFrameworks answers the by-name requests a "download all"
// makes for getter.SecurityViewFrameworks, the way a real release does.
func fakeSecurityViewFrameworks() map[string]*reporthandling.Framework {
	named := make(map[string]*reporthandling.Framework, len(getter.SecurityViewFrameworks))
	for _, name := range getter.SecurityViewFrameworks {
		named[name] = &reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: name}}
	}
	return named
}
func (f *fakePolicyGetter) GetFrameworks() ([]reporthandling.Framework, error) {
	return f.frameworks, f.frameworksErr
}
func (f *fakePolicyGetter) GetControl(id string) (*reporthandling.Control, error) {
	if f.control != nil && f.control.ControlID != "" && f.control.ControlID != id {
		return nil, fmt.Errorf("control %q not found", id)
	}
	return f.control, f.controlErr
}
func (f *fakePolicyGetter) ListFrameworks() ([]string, error) { return nil, nil }
func (f *fakePolicyGetter) ListControls() ([]string, error)   { return f.controlsList, f.controlsListErr }

type fakeExceptionsGetter struct {
	exceptions []armotypes.PostureExceptionPolicy
	err        error
}

func (f *fakeExceptionsGetter) GetExceptions(ctx context.Context, clusterName string) ([]armotypes.PostureExceptionPolicy, error) {
	return f.exceptions, f.err
}

type fakeAttackTracksGetter struct {
	tracks []v1alpha1.AttackTrack
	err    error
}

func (f *fakeAttackTracksGetter) GetAttackTracks() ([]v1alpha1.AttackTrack, error) {
	return f.tracks, f.err
}

type fakeControlsInputsGetter struct {
	inputs map[string][]string
	err    error
}

func (f *fakeControlsInputsGetter) GetControlsInputs(ctx context.Context, clusterName string) (map[string][]string, error) {
	return f.inputs, f.err
}

// fakeTenantConfig is a minimal cautils.ITenantConfig that never touches disk,
// the network, or a Kubernetes cluster.
type fakeTenantConfig struct {
	accountID   string
	contextName string
}

var _ cautils.ITenantConfig = &fakeTenantConfig{}

func (f *fakeTenantConfig) UpdateCachedConfig() error                { return nil }
func (f *fakeTenantConfig) DeleteCachedConfig(context.Context) error { return nil }
func (f *fakeTenantConfig) GenerateAccountID() (string, error)       { return f.accountID, nil }
func (f *fakeTenantConfig) DeleteCredentials() error                 { return nil }
func (f *fakeTenantConfig) GetContextName() string                   { return f.contextName }
func (f *fakeTenantConfig) GetAccountID() string                     { return f.accountID }
func (f *fakeTenantConfig) GetAccessKey() string                     { return "" }
func (f *fakeTenantConfig) GetConfigObj() *cautils.ConfigObj         { return &cautils.ConfigObj{} }
func (f *fakeTenantConfig) GetCloudReportURL() string                { return "" }
func (f *fakeTenantConfig) GetCloudAPIURL() string                   { return "" }

// blockedDir returns a path that cannot be used as a directory (it is a
// regular file), so a getter.SaveInFile call underneath it fails with a
// non-NotExist error instead of silently mkdir-ing its way to success. The
// resulting *fs.PathError includes this file's name ("blocker") in its
// message, which the "SaveInFile fails" subtests below assert on.
func blockedDir(t *testing.T) string {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	return blocker
}

// ---------------------------------------------------------------------------
// Seam helpers. None of these are safe to use from a subtest that also calls
// t.Parallel(): they mutate the package-level *Func vars for the duration of
// the (sub)test and restore them on cleanup, so concurrent subtests would
// race on and clobber each other's stubs.
// ---------------------------------------------------------------------------

func withConfigInputsGetter(t *testing.T, g getter.IControlsInputsGetter, err error) {
	t.Helper()
	orig := configInputsGetterFunc
	configInputsGetterFunc = func(context.Context, string, string, *getter.DownloadReleasedPolicy, bool, bool) (getter.IControlsInputsGetter, bool, error) {
		return g, false, err
	}
	t.Cleanup(func() { configInputsGetterFunc = orig })
}

func withExceptionsGetter(t *testing.T, g getter.IExceptionsGetter, err error) {
	t.Helper()
	orig := exceptionsGetterFunc
	exceptionsGetterFunc = func(context.Context, string, string, *getter.DownloadReleasedPolicy, bool, bool) (getter.IExceptionsGetter, bool, error) {
		return g, false, err
	}
	t.Cleanup(func() { exceptionsGetterFunc = orig })
}

func withAttackTracksGetter(t *testing.T, g getter.IAttackTracksGetter, err error) {
	t.Helper()
	orig := attackTracksGetterFunc
	attackTracksGetterFunc = func(context.Context, string, string, *getter.DownloadReleasedPolicy, bool) (getter.IAttackTracksGetter, error) {
		return g, err
	}
	t.Cleanup(func() { attackTracksGetterFunc = orig })
}

func withPolicyGetter(t *testing.T, g getter.IPolicyGetter, err error) {
	t.Helper()
	orig := policyGetterFunc
	policyGetterFunc = func(context.Context, []string, string, bool, *getter.DownloadReleasedPolicy, bool, []cautils.PolicyIdentifier) (getter.IPolicyGetter, error) {
		return g, err
	}
	t.Cleanup(func() { policyGetterFunc = orig })
}

// withFrameworksCache redirects the local store to a temp dir holding one
// framework file per name, and stubs policyGetterFunc with the loader
// getDownloadReleasedPolicy falls back to when a release cannot be fetched.
func withFrameworksCache(t *testing.T, names ...string) {
	t.Helper()
	origStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() { getter.DefaultLocalStore = origStore })

	for _, name := range names {
		fw := reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: name}}
		require.NoError(t, getter.SaveInFile(fw, getter.GetDefaultPath(name+".json")))
	}
	withPolicyGetter(t, getter.NewLoadPolicy(getDefaultFrameworksPaths()), nil)
}

// withTenantConfig stubs tenantConfigFunc AND kubernetesAPIFunc so the
// download* functions never reach cautils.GetTenantConfig or
// getKubernetesApi. Both must be stubbed together: kubernetesAPIFunc() is
// evaluated eagerly as an argument to tenantConfigFunc(...), so leaving it
// real still probes a configured cluster (via discovery's
// ServerPreferredResources) even with tenantConfigFunc faked - reproduced
// locally by pointing KUBECONFIG at an unroutable address, which hangs
// TestDownloadConfigInputs for minutes without this stub. With no
// kubeconfig configured getKubernetesApi() already returns nil, but that's
// an accident of the test environment, not something these tests should
// depend on.
func withTenantConfig(t *testing.T, tc cautils.ITenantConfig) {
	t.Helper()
	origTenant := tenantConfigFunc
	tenantConfigFunc = func(context.Context, string, string, string, string, *k8sinterface.KubernetesApi) cautils.ITenantConfig {
		return tc
	}
	t.Cleanup(func() { tenantConfigFunc = origTenant })

	origK8s := kubernetesAPIFunc
	kubernetesAPIFunc = func() *k8sinterface.KubernetesApi { return nil }
	t.Cleanup(func() { kubernetesAPIFunc = origK8s })
}

func TestDownloadConfigInputs(t *testing.T) {
	t.Run("returns error from the getter constructor", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, nil, errors.New("boom"))

		_, err := downloadConfigInputs(context.Background(), &metav1.DownloadInfo{Target: TargetControlsInputs, Path: t.TempDir()})
		require.EqualError(t, err, "boom")
	})

	t.Run("returns error from GetControlsInputs", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{err: errors.New("fetch failed")}, nil)

		_, err := downloadConfigInputs(context.Background(), &metav1.DownloadInfo{Target: TargetControlsInputs, Path: t.TempDir()})
		require.EqualError(t, err, "fetch failed")
	})

	t.Run("returns error when controlInputs is nil", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: nil}, nil)

		_, err := downloadConfigInputs(context.Background(), &metav1.DownloadInfo{Target: TargetControlsInputs, Path: t.TempDir()})
		require.EqualError(t, err, "failed to download controlInputs - received empty objects")
	})

	t.Run("returns error when SaveInFile fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"b"}}}, nil)

		_, err := downloadConfigInputs(context.Background(), &metav1.DownloadInfo{Target: TargetControlsInputs, Path: blockedDir(t)})
		require.ErrorContains(t, err, "blocker")
	})

	t.Run("succeeds and defaults the filename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		want := map[string][]string{"alpha": {"1", "2"}}
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: want}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetControlsInputs, Path: dir}
		_, err := downloadConfigInputs(context.Background(), info)
		require.NoError(t, err)
		assert.Equal(t, "controls-inputs.json", info.FileName)

		var got map[string][]string
		readJSONFile(t, filepath.Join(dir, info.FileName), &got)
		assert.Equal(t, want, got)
	})
}

func TestDownloadExceptions(t *testing.T) {
	t.Run("returns error from the getter constructor", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withExceptionsGetter(t, nil, errors.New("boom"))

		_, err := downloadExceptions(context.Background(), &metav1.DownloadInfo{Target: TargetExceptions, Path: t.TempDir()})
		require.EqualError(t, err, "boom")
	})

	t.Run("returns error from GetExceptions", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withExceptionsGetter(t, &fakeExceptionsGetter{err: errors.New("fetch failed")}, nil)

		_, err := downloadExceptions(context.Background(), &metav1.DownloadInfo{Target: TargetExceptions, Path: t.TempDir()})
		require.EqualError(t, err, "fetch failed")
	})

	t.Run("returns error when SaveInFile fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withExceptionsGetter(t, &fakeExceptionsGetter{}, nil)

		_, err := downloadExceptions(context.Background(), &metav1.DownloadInfo{Target: TargetExceptions, Path: blockedDir(t)})
		require.ErrorContains(t, err, "blocker")
	})

	t.Run("succeeds and preserves an explicit filename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		want := []armotypes.PostureExceptionPolicy{{PolicyType: "exception"}}
		withExceptionsGetter(t, &fakeExceptionsGetter{exceptions: want}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetExceptions, Path: dir, FileName: "custom-exceptions.json"}
		_, err := downloadExceptions(context.Background(), info)
		require.NoError(t, err)
		assert.Equal(t, "custom-exceptions.json", info.FileName)

		var got []armotypes.PostureExceptionPolicy
		readJSONFile(t, filepath.Join(dir, info.FileName), &got)
		assert.Equal(t, want, got)
	})
}

func TestDownloadAttackTracks(t *testing.T) {
	t.Run("returns error from the getter constructor", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withAttackTracksGetter(t, nil, errors.New("boom"))

		_, err := downloadAttackTracks(context.Background(), &metav1.DownloadInfo{Target: TargetAttackTracks, Path: t.TempDir()})
		require.EqualError(t, err, "boom")
	})

	t.Run("returns error from GetAttackTracks", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withAttackTracksGetter(t, &fakeAttackTracksGetter{err: errors.New("fetch failed")}, nil)

		_, err := downloadAttackTracks(context.Background(), &metav1.DownloadInfo{Target: TargetAttackTracks, Path: t.TempDir()})
		require.EqualError(t, err, "fetch failed")
	})

	t.Run("returns error when SaveInFile fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withAttackTracksGetter(t, &fakeAttackTracksGetter{}, nil)

		_, err := downloadAttackTracks(context.Background(), &metav1.DownloadInfo{Target: TargetAttackTracks, Path: blockedDir(t)})
		require.ErrorContains(t, err, "blocker")
	})

	t.Run("succeeds and defaults the filename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		want := []v1alpha1.AttackTrack{{ApiVersion: "v1"}}
		withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: want}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetAttackTracks, Path: dir}
		_, err := downloadAttackTracks(context.Background(), info)
		require.NoError(t, err)
		assert.Equal(t, "attack-tracks.json", info.FileName)

		var got []v1alpha1.AttackTrack
		readJSONFile(t, filepath.Join(dir, info.FileName), &got)
		assert.Equal(t, want, got)
	})
}

// dirEntryNames returns the names of the entries in dir, sorted.
func dirEntryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestDownloadFramework(t *testing.T) {
	t.Run("returns error from the getter constructor", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, nil, errors.New("boom"))

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir()})
		require.EqualError(t, err, "boom")
	})

	t.Run("no identifier: returns error from GetFrameworks", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{frameworksErr: errors.New("fetch failed")}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir()})
		require.EqualError(t, err, "fetch failed")
	})

	t.Run("no identifier: skips a framework with an empty name and saves the rest", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{
			{PortalBase: armotypes.PortalBase{Name: ""}},
			{PortalBase: armotypes.PortalBase{Name: "nsa"}},
		}, named: fakeSecurityViewFrameworks()}, nil)

		dir := t.TempDir()
		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: dir})
		require.NoError(t, err)

		assert.Equal(t, []string{"clusterscan.json", "nsa.json", "workloadscan.json"}, dirEntryNames(t, dir))
	})

	// The default `kubescape scan` evaluates workloadscan (path) or clusterscan
	// (cluster), which GetFrameworks does not list. A "download all" that leaves
	// them out produces a bundle `scan --use-artifacts-from` cannot use (#4118).
	t.Run("no identifier: adds the security view frameworks GetFrameworks leaves out", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		g := &fakePolicyGetter{frameworks: []reporthandling.Framework{
			{PortalBase: armotypes.PortalBase{Name: "nsa"}},
		}, named: fakeSecurityViewFrameworks()}
		withPolicyGetter(t, g, nil)

		dir := t.TempDir()
		files, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: dir})
		require.NoError(t, err)

		assert.Equal(t, getter.SecurityViewFrameworks, g.requested)
		assert.Equal(t, []string{"clusterscan.json", "nsa.json", "workloadscan.json"}, dirEntryNames(t, dir))
		assert.Len(t, files, 3)

		var got reporthandling.Framework
		readJSONFile(t, filepath.Join(dir, "workloadscan.json"), &got)
		assert.Equal(t, "workloadscan", got.Name)
	})

	t.Run("no identifier: does not request a security view framework GetFrameworks already listed", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		g := &fakePolicyGetter{frameworks: []reporthandling.Framework{
			{PortalBase: armotypes.PortalBase{Name: "WorkloadScan"}},
		}, named: fakeSecurityViewFrameworks()}
		withPolicyGetter(t, g, nil)

		dir := t.TempDir()
		files, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: dir})
		require.NoError(t, err)

		assert.Equal(t, []string{"clusterscan"}, g.requested)
		assert.Equal(t, []string{"clusterscan.json", "workloadscan.json"}, dirEntryNames(t, dir))
		assert.Len(t, files, 2)
	})

	t.Run("no identifier: returns error when a security view framework cannot be fetched", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{
			{PortalBase: armotypes.PortalBase{Name: "nsa"}},
		}, frameworkErr: errors.New("fetch failed")}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir()})
		require.EqualError(t, err, "failed to download framework 'workloadscan': fetch failed")
	})

	t.Run("no identifier: returns error when a security view framework is nil", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{
			{PortalBase: armotypes.PortalBase{Name: "nsa"}},
		}}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir()})
		require.EqualError(t, err, "failed to download framework 'workloadscan' - received empty objects")
	})

	// The cache fallback loads the NativeFrameworks files only, and a LoadPolicy
	// looks nowhere but its own paths. With a release out of reach, a cache that
	// holds every framework still has to export all of them.
	t.Run("no identifier: exports a complete cache when the release cannot be fetched", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withFrameworksCache(t, slices.Concat(getter.NativeFrameworks, getter.SecurityViewFrameworks)...)

		dir := t.TempDir()
		files, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: dir})
		require.NoError(t, err)

		assert.Equal(t, []string{"allcontrols.json", "clusterscan.json", "mitre.json", "nsa.json", "workloadscan.json"}, dirEntryNames(t, dir))
		assert.Len(t, files, 5)

		var got reporthandling.Framework
		readJSONFile(t, filepath.Join(dir, "clusterscan.json"), &got)
		assert.Equal(t, "clusterscan", got.Name)
	})

	t.Run("no identifier: returns error when the cache lacks a security view framework", func(t *testing.T) {
		for _, missing := range getter.SecurityViewFrameworks {
			t.Run(missing, func(t *testing.T) {
				cached := slices.DeleteFunc(slices.Concat(getter.NativeFrameworks, getter.SecurityViewFrameworks), func(name string) bool { return name == missing })
				withTenantConfig(t, &fakeTenantConfig{})
				withFrameworksCache(t, cached...)

				dir := t.TempDir()
				_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: dir})
				require.ErrorIs(t, err, getter.ErrFrameworkNotMatching)
				require.ErrorContains(t, err, fmt.Sprintf("failed to download framework '%s'", missing))
				assert.Empty(t, dirEntryNames(t, dir))
			})
		}
	})

	t.Run("no identifier: returns error when SaveInFile fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{
			{PortalBase: armotypes.PortalBase{Name: "nsa"}},
		}, named: fakeSecurityViewFrameworks()}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: blockedDir(t)})
		require.ErrorContains(t, err, "blocker")
	})

	t.Run("with identifier: returns error from PolicyCacheFilename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir(), Identifier: "a/b"})
		require.ErrorContains(t, err, "path separators")
	})

	t.Run("with identifier: returns error from GetFramework", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{frameworkErr: errors.New("fetch failed")}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir(), Identifier: "nsa"})
		require.EqualError(t, err, "fetch failed")
	})

	t.Run("with identifier: returns error when the framework is nil", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{framework: nil}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: t.TempDir(), Identifier: "nsa"})
		require.EqualError(t, err, "failed to download framework - received empty objects")
	})

	t.Run("with identifier: succeeds and derives the filename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		want := &reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "nsa"}}
		withPolicyGetter(t, &fakePolicyGetter{framework: want}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetFramework, Path: dir, Identifier: "nsa"}
		_, err := downloadFramework(context.Background(), info)
		require.NoError(t, err)
		assert.Equal(t, "nsa.json", info.FileName)

		var got reporthandling.Framework
		readJSONFile(t, filepath.Join(dir, info.FileName), &got)
		assert.Equal(t, want.Name, got.Name)
	})

	t.Run("with identifier: returns error when SaveInFile fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{framework: &reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "nsa"}}}, nil)

		_, err := downloadFramework(context.Background(), &metav1.DownloadInfo{Target: TargetFramework, Path: blockedDir(t), Identifier: "nsa"})
		require.ErrorContains(t, err, "blocker")
	})
}

func TestDownloadControl(t *testing.T) {
	t.Run("returns error from the getter constructor", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, nil, errors.New("boom"))

		_, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir(), Identifier: "C-0001"})
		require.EqualError(t, err, "boom")
	})

	t.Run("returns error from ListControls when identifier is missing", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{controlsListErr: errors.New("list failed")}, nil)

		_, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir()})
		require.EqualError(t, err, "list failed")
	})

	t.Run("succeeds downloading all controls when identifier is missing", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		wantControl := &reporthandling.Control{ControlID: "C-0001"}
		withPolicyGetter(t, &fakePolicyGetter{
			controlsList: []string{"C-0001|control name|framework1, framework2"},
			control:      wantControl,
		}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetControl, Path: dir}
		_, err := downloadControl(context.Background(), info)
		require.NoError(t, err)

		var got reporthandling.Control
		readJSONFile(t, filepath.Join(dir, "c-0001.json"), &got)
		assert.Equal(t, wantControl.ControlID, got.ControlID)
	})

	t.Run("returns error when all control downloads fail", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		fetchErr := errors.New("fetch failed")
		withPolicyGetter(t, &fakePolicyGetter{
			controlsList: []string{"C-0001", "C-0002"},
			controlErr:   fetchErr,
		}, nil)

		files, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir()})
		require.ErrorIs(t, err, fetchErr)
		assert.ErrorContains(t, err, "C-0001")
		assert.ErrorContains(t, err, "C-0002")
		assert.Empty(t, files)
	})

	t.Run("saves successful control and returns error when one download fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		wantControl := &reporthandling.Control{ControlID: "C-0002"}
		withPolicyGetter(t, &fakePolicyGetter{
			controlsList: []string{"C-0001", "C-0002"},
			control:      wantControl,
		}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetControl, Path: dir}
		files, err := downloadControl(context.Background(), info)
		assert.ErrorContains(t, err, "C-0001")
		assert.Equal(t, []string{filepath.Join(dir, "c-0002.json")}, files)
		assert.Equal(t, []string{"c-0002.json"}, dirEntryNames(t, dir))

		var got reporthandling.Control
		readJSONFile(t, filepath.Join(dir, "c-0002.json"), &got)
		assert.Equal(t, wantControl.ControlID, got.ControlID)
	})

	t.Run("returns error when a bulk download receives a nil control", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{controlsList: []string{"C-0001"}}, nil)

		files, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir()})
		require.ErrorContains(t, err, "C-0001")
		assert.ErrorContains(t, err, "received empty objects")
		assert.Empty(t, files)
	})

	t.Run("returns error when a bulk download cannot derive a filename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{
			controlsList: []string{"a/b"},
			control:      &reporthandling.Control{ControlID: "a/b"},
		}, nil)

		dir := t.TempDir()
		files, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: dir})
		require.ErrorContains(t, err, "a/b")
		assert.ErrorContains(t, err, "path separators")
		assert.Empty(t, files)
		assert.Empty(t, dirEntryNames(t, dir))
	})

	t.Run("returns error from PolicyCacheFilename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{}, nil)

		_, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir(), Identifier: "a/b"})
		require.ErrorContains(t, err, "path separators")
	})

	t.Run("returns a wrapped error from GetControl", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{controlErr: errors.New("fetch failed")}, nil)

		_, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir(), Identifier: "C-0001"})
		require.ErrorContains(t, err, "C-0001")
		require.ErrorContains(t, err, "fetch failed")
	})

	t.Run("returns error when the control is nil", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{control: nil}, nil)

		_, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: t.TempDir(), Identifier: "C-0001"})
		require.ErrorContains(t, err, "C-0001")
		require.ErrorContains(t, err, "received empty objects")
	})

	t.Run("returns error when SaveInFile fails", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withPolicyGetter(t, &fakePolicyGetter{control: &reporthandling.Control{}}, nil)

		_, err := downloadControl(context.Background(), &metav1.DownloadInfo{Target: TargetControl, Path: blockedDir(t), Identifier: "C-0001"})
		require.ErrorContains(t, err, "blocker")
	})

	t.Run("succeeds and derives the filename", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		want := &reporthandling.Control{ControlID: "C-0001"}
		withPolicyGetter(t, &fakePolicyGetter{control: want}, nil)

		dir := t.TempDir()
		info := &metav1.DownloadInfo{Target: TargetControl, Path: dir, Identifier: "C-0001"}
		_, err := downloadControl(context.Background(), info)
		require.NoError(t, err)
		assert.Equal(t, "c-0001.json", info.FileName)

		var got reporthandling.Control
		readJSONFile(t, filepath.Join(dir, info.FileName), &got)
		assert.Equal(t, want.ControlID, got.ControlID)
	})
}

func TestDownloadArtifacts(t *testing.T) {
	t.Run("saves every artifact and always returns nil", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"1"}}}, nil)
		withExceptionsGetter(t, &fakeExceptionsGetter{exceptions: []armotypes.PostureExceptionPolicy{{}}}, nil)
		withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: []v1alpha1.AttackTrack{{}}}, nil)
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{{PortalBase: armotypes.PortalBase{Name: "nsa"}}}, named: fakeSecurityViewFrameworks()}, nil)

		dir := t.TempDir()
		_, err := downloadArtifacts(context.Background(), &metav1.DownloadInfo{Target: TargetArtifacts, Path: dir})
		require.NoError(t, err)

		for _, want := range []string{"controls-inputs.json", "exceptions.json", "nsa.json", "workloadscan.json", "clusterscan.json", "attack-tracks.json"} {
			_, statErr := os.Stat(filepath.Join(dir, want))
			assert.NoError(t, statErr, "expected %s to have been written", want)
		}
	})

	t.Run("saves the frameworks of a complete cache when the release cannot be fetched", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"1"}}}, nil)
		withExceptionsGetter(t, &fakeExceptionsGetter{exceptions: []armotypes.PostureExceptionPolicy{{}}}, nil)
		withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: []v1alpha1.AttackTrack{{}}}, nil)
		withFrameworksCache(t, slices.Concat(getter.NativeFrameworks, getter.SecurityViewFrameworks)...)

		dir := t.TempDir()
		_, err := downloadArtifacts(context.Background(), &metav1.DownloadInfo{Target: TargetArtifacts, Path: dir})
		require.NoError(t, err)

		for _, want := range []string{"allcontrols.json", "nsa.json", "mitre.json", "workloadscan.json", "clusterscan.json"} {
			_, statErr := os.Stat(filepath.Join(dir, want))
			assert.NoError(t, statErr, "expected %s to have been written", want)
		}
	})

	t.Run("continues after one artifact fails and reports the error", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"1"}}}, nil)
		withExceptionsGetter(t, nil, errors.New("boom"))
		withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: []v1alpha1.AttackTrack{{}}}, nil)
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{{PortalBase: armotypes.PortalBase{Name: "nsa"}}}, named: fakeSecurityViewFrameworks()}, nil)

		dir := t.TempDir()
		files, err := downloadArtifacts(context.Background(), &metav1.DownloadInfo{Target: TargetArtifacts, Path: dir})
		require.Error(t, err)
		assert.NotEmpty(t, files)

		_, statErr := os.Stat(filepath.Join(dir, "exceptions.json"))
		assert.True(t, os.IsNotExist(statErr), "exceptions.json should not have been written")
		_, statErr = os.Stat(filepath.Join(dir, "nsa.json"))
		assert.NoError(t, statErr, "nsa.json should still have been written")
	})

	t.Run("downloads artifacts in deterministic order", func(t *testing.T) {
		withTenantConfig(t, &fakeTenantConfig{})
		withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"1"}}}, nil)
		withExceptionsGetter(t, &fakeExceptionsGetter{exceptions: []armotypes.PostureExceptionPolicy{{}}}, nil)
		withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: []v1alpha1.AttackTrack{{}}}, nil)
		withPolicyGetter(t, &fakePolicyGetter{frameworks: []reporthandling.Framework{{PortalBase: armotypes.PortalBase{Name: "nsa"}}}, named: fakeSecurityViewFrameworks()}, nil)

		dir1 := t.TempDir()
		files1, err1 := downloadArtifacts(context.Background(), &metav1.DownloadInfo{Target: TargetArtifacts, Path: dir1})
		require.NoError(t, err1)

		dir2 := t.TempDir()
		files2, err2 := downloadArtifacts(context.Background(), &metav1.DownloadInfo{Target: TargetArtifacts, Path: dir2})
		require.NoError(t, err2)

		expectedBasenames := []string{
			"controls-inputs.json",
			"exceptions.json",
			"nsa.json",
			"workloadscan.json",
			"clusterscan.json",
			"attack-tracks.json",
		}

		basenames := func(files []string) []string {
			names := make([]string, len(files))
			for i, f := range files {
				names[i] = filepath.Base(f)
			}
			return names
		}

		assert.Equal(t, expectedBasenames, basenames(files1))
		assert.Equal(t, expectedBasenames, basenames(files2))
	})
}

// readJSONFile reads and unmarshals a JSON file, failing the test on error.
func readJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, v))
}

func TestDownload_NilDownloadInfoReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	res, err := ks.Download(nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized download parameters")
	assert.Nil(t, res)
}

func TestDownloadPinnedRelease(t *testing.T) {
	releases := newRegolibraryReleases(t)
	withTenantConfig(t, &fakeTenantConfig{})
	ks := NewKubescape(context.Background())
	const tag = "v2.0.301"

	dir := t.TempDir()
	result, err := ks.Download(&metav1.DownloadInfo{Target: TargetArtifacts, Path: dir, ControlsVersion: tag})
	require.NoError(t, err)
	require.Len(t, result.Files, 6)
	require.Equal(t, 1, releases.downloads(tag))
	require.Zero(t, releases.downloads("v2"))
	var nsa reporthandling.Framework
	readJSONFile(t, filepath.Join(dir, "nsa.json"), &nsa)
	require.Len(t, nsa.Controls, 3)
	t.Logf("bundle: requested %s once, latest zero times, NSA has %d controls", tag, len(nsa.Controls))

	id := nsa.Controls[0].ControlID
	result, err = ks.Download(&metav1.DownloadInfo{Target: TargetControl, Identifier: id, Path: dir, ControlsVersion: tag})
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(dir, strings.ToLower(id)+".json")}, result.Files)
	require.Equal(t, 2, releases.downloads(tag))
	require.Zero(t, releases.downloads("v2"))

	const missing = "v0.0.0-does-not-exist"
	emptyDir := t.TempDir()
	_, err = ks.Download(&metav1.DownloadInfo{Target: TargetArtifacts, Path: emptyDir, ControlsVersion: missing})
	require.ErrorContains(t, err, missing)
	require.Positive(t, releases.downloads(missing))
	require.Zero(t, releases.downloads("v2"))
	entries, err := os.ReadDir(emptyDir)
	require.NoError(t, err)
	require.Empty(t, entries)
	t.Logf("unavailable: requested %s, latest zero times, output directory empty", missing)

	_, err = ks.Download(&metav1.DownloadInfo{Target: TargetFramework, Identifier: "nsa", Path: dir})
	require.NoError(t, err)
	require.Equal(t, 1, releases.downloads("v2"))
	readJSONFile(t, filepath.Join(dir, "nsa.json"), &nsa)
	require.Greater(t, len(nsa.Controls), 3)
	t.Logf("default: requested latest once, NSA has %d controls", len(nsa.Controls))
}

func TestDownloadPinnedReleaseKeepsSharedCache(t *testing.T) {
	dir := t.TempDir()
	previous := getter.DefaultLocalStore
	t.Cleanup(func() { getter.DefaultLocalStore = previous })
	getter.DefaultLocalStore = dir
	withTenantConfig(t, &fakeTenantConfig{})
	withPolicyGetter(t, &fakePolicyGetter{framework: &reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "nsa"}}}, nil)
	ks := NewKubescape(context.Background())

	_, err := ks.Download(&metav1.DownloadInfo{Target: TargetFramework, Identifier: "nsa", Path: dir, ControlsVersion: "v2.0.36"})
	require.ErrorContains(t, err, "shared artifact cache")

	result, err := ks.Download(&metav1.DownloadInfo{Target: TargetFramework, Identifier: "nsa", ControlsVersion: "v2.0.36"})
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(dir, "releases", "v2.0.36", "nsa.json")}, result.Files)
	require.NoFileExists(t, filepath.Join(dir, "nsa.json"))
}
