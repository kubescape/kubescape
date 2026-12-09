package printer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/go-logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureLog redirects the shared logger to a temp file for the duration of
// fn and returns everything written to it, so tests can assert on log
// content instead of just "it didn't panic".
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	buf, err := os.CreateTemp(t.TempDir(), "log-*")
	require.NoError(t, err)
	// Registered before the writer restore so it runs after it (cleanups are
	// LIFO), and after t.TempDir's own removal was registered so it runs
	// before that. Windows refuses to delete a file that is still open, so
	// leaving the handle around fails the test in TempDir cleanup.
	t.Cleanup(func() { _ = buf.Close() })
	prev := logger.L().GetWriter()
	logger.L().SetWriter(buf)
	t.Cleanup(func() { logger.L().SetWriter(prev) })

	fn()

	require.NoError(t, buf.Sync())
	b, err := os.ReadFile(buf.Name())
	require.NoError(t, err)
	return string(b)
}

func TestGetWriter_EmptyFileName(t *testing.T) {
	ctx := context.Background()
	outputFile := ""
	file := GetWriter(ctx, outputFile)
	assert.Same(t, os.Stdout, file)
}

// Regression: GetWriterNoStdoutFallback must never hand back os.Stdout, even
// when the requested path is unwritable — the whole point is to protect TTYs
// from binary/markup formats. It must actually fall back to a usable temp
// file, not merely to "something that isn't stdout" (e.g. os.DevNull, which
// would silently discard the user's report).
func TestGetWriterNoStdoutFallback_UnwritableTargetFallsBackToTemp(t *testing.T) {
	ctx := context.Background()

	// os.Create on an existing directory fails with EISDIR regardless of uid,
	// so this exercises the failure path even when tests run as root.
	target := filepath.Join(t.TempDir(), "report.pdf")
	require.NoError(t, os.Mkdir(target, 0o755))

	f := GetWriterNoStdoutFallback(ctx, target, "kubescape-report-*.pdf")
	require.NotNil(t, f)
	t.Cleanup(func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	})

	assert.Equal(t, filepath.Clean(os.TempDir()), filepath.Dir(f.Name()))
	assert.True(t, strings.HasPrefix(filepath.Base(f.Name()), "kubescape-report-"))
	assert.True(t, strings.HasSuffix(f.Name(), ".pdf"))
	_, err := f.WriteString("pdf-bytes") // the handle must be usable, not a discard sink
	assert.NoError(t, err)
}

func TestGetWriterNoStdoutFallback_EmptyFileNameStillAvoidsStdout(t *testing.T) {
	ctx := context.Background()
	f := GetWriterNoStdoutFallback(ctx, "", "kubescape-report-*.pdf")
	if f != nil {
		t.Cleanup(func() {
			_ = f.Close()
			_ = os.Remove(f.Name())
		})
	}
	assert.NotNil(t, f)
	assert.NotEqual(t, os.Stdout.Name(), f.Name())
}

func TestGetWriter_ValidFileName(t *testing.T) {
	ctx := context.Background()
	target := filepath.Join(t.TempDir(), "nested", "report.json")

	f := GetWriter(ctx, target)
	require.NotNil(t, f)
	t.Cleanup(func() { _ = f.Close() })

	assert.Equal(t, target, f.Name())
	assertDirNotMorePermissiveThan0750(t, filepath.Dir(target))

	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

// assertDirNotMorePermissiveThan0750 fails the test if dir's permission bits
// grant group-write or any access to others - i.e. it is no more permissive
// than 0o750. This is a meaningful regression guard only when the process
// umask doesn't already mask out those bits: umask can strip bits from the
// mode MkdirAll requests but never add them, so under a restrictive umask
// (e.g. 077) even the old os.ModePerm (0777) code would satisfy this check,
// producing a false pass. CI's default umask (022) does make this
// effective; a locally reproducible false pass isn't worth the
// platform-specific (Unix-only) umask control it would take to close, given
// this repo also ships Windows builds.
func assertDirNotMorePermissiveThan0750(t *testing.T, dir string) {
	t.Helper()
	// Windows does not model POSIX permission bits at all: os.Stat reports
	// 0777 for every directory, so the check below can only fail there, never
	// catch anything. Return rather than t.Skip so the assertions the caller
	// already made still count.
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(dir)
	require.NoError(t, err)
	mode := info.Mode().Perm()
	assert.Zerof(t, mode&0o027, "directory %s has mode %o, more permissive than 0750", dir, mode)
}

// MkdirAll fails when a path component that should be a directory is actually
// a regular file - exercises GetWriter's directory-creation failure branch.
func TestGetWriter_MkdirAllFailsFallsBackToStdout(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	target := filepath.Join(blocker, "subdir", "report.json")

	f := GetWriter(context.Background(), target)
	assert.Same(t, os.Stdout, f)
}

func TestGetWriter_CreateFailsFallsBackToStdout(t *testing.T) {
	// os.Create on an existing directory fails with EISDIR regardless of uid,
	// so this exercises the failure path even when tests run as root.
	target := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.Mkdir(target, 0o755))

	f := GetWriter(context.Background(), target)
	assert.Same(t, os.Stdout, f)
}

// If a pre-existing file cannot be tightened to 0600 (e.g. it is owned by
// another user), no report may be written into it.
func TestGetWriterNoFallback_ChmodFailureReturnsError(t *testing.T) {
	target := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(target, []byte("old"), 0o600))
	oldChmod := chmodFile
	chmodFile = func(*os.File, os.FileMode) error { return os.ErrPermission }
	t.Cleanup(func() { chmodFile = oldChmod })

	f, err := GetWriterNoFallback(target)

	require.Error(t, err)
	assert.Nil(t, f)
	assert.ErrorIs(t, err, os.ErrPermission)

	assert.Same(t, os.Stdout, GetWriter(context.Background(), target))
	got, readErr := os.ReadFile(target)
	require.NoError(t, readErr)
	assert.Equal(t, "old", string(got), "the previous report must not be truncated when tightening fails")
}

func TestGetWriterNoFallback_ReturnsExplicitSetupError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	target := filepath.Join(blocker, "report.json")

	f, err := GetWriterNoFallback(target)

	require.Error(t, err)
	assert.Nil(t, f)
	assert.ErrorContains(t, err, "create output directory")
	assert.NoFileExists(t, target)
}

func TestGetWriterNoStdoutFallback_ValidFileName(t *testing.T) {
	ctx := context.Background()
	target := filepath.Join(t.TempDir(), "nested", "report.pdf")

	f := GetWriterNoStdoutFallback(ctx, target, "kubescape-report-*.pdf")
	require.NotNil(t, f)
	t.Cleanup(func() { _ = f.Close() })

	assert.Equal(t, target, f.Name())
	assert.NotEqual(t, os.Stdout.Name(), f.Name())
	assertDirNotMorePermissiveThan0750(t, filepath.Dir(target))

	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

// MkdirAll fails when a path component that should be a directory is actually
// a regular file - exercises the directory-creation failure branch, which is
// distinct from the "directory exists but is read-only" case already covered
// by TestGetWriterNoStdoutFallback_UnwritableTargetFallsBackToTemp.
func TestGetWriterNoStdoutFallback_MkdirAllFailsFallsBackToTemp(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	target := filepath.Join(blocker, "subdir", "report.pdf")

	f := GetWriterNoStdoutFallback(context.Background(), target, "kubescape-report-*.pdf")
	require.NotNil(t, f)
	t.Cleanup(func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	})

	assert.Equal(t, filepath.Clean(os.TempDir()), filepath.Dir(f.Name()))
	assert.True(t, strings.HasPrefix(filepath.Base(f.Name()), "kubescape-report-"))
	assert.True(t, strings.HasSuffix(f.Name(), ".pdf"))
	_, err := f.WriteString("pdf-bytes") // the handle must be usable, not a discard sink
	assert.NoError(t, err)
}

// An existing regular file with permissive mode (e.g. 0644) must be tightened
// to 0600 before a report is written into it. GetWriter's own success-path
// test only covers a newly created file; this exercises the pre-existing,
// looser-permission case explicitly (GHSA-5j8g-x5p8-6p6r / #4091).
func TestGetWriter_ExistingPermissiveFileIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not modeled on Windows")
	}
	target := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(target, []byte("old"), 0o600))
	require.NoError(t, os.Chmod(target, 0o644))

	f := GetWriter(context.Background(), target)
	require.NotNil(t, f)
	t.Cleanup(func() { _ = f.Close() })

	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// GetWriterNoFallback's existing tests only cover the chmod-failure error
// path (on a file already at 0600) and directory-creation failure; neither
// asserts the success-path permission policy a caller actually relies on.
func TestGetWriterNoFallback_NewFileHasSecurePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not modeled on Windows")
	}
	target := filepath.Join(t.TempDir(), "report.json")

	f, err := GetWriterNoFallback(target)
	require.NoError(t, err)
	require.NotNil(t, f)
	t.Cleanup(func() { _ = f.Close() })

	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestGetWriterNoFallback_ExistingPermissiveFileIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not modeled on Windows")
	}
	target := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(target, []byte("old"), 0o600))
	require.NoError(t, os.Chmod(target, 0o644))

	f, err := GetWriterNoFallback(target)
	require.NoError(t, err)
	require.NotNil(t, f)
	t.Cleanup(func() { _ = f.Close() })

	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// GetWriterNoStdoutFallback's existing ValidFileName test only covers a
// newly created file; a pre-existing, looser-permission file at the
// requested path must be tightened too, on the direct (non-fallback) path.
func TestGetWriterNoStdoutFallback_ExistingPermissiveFileIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not modeled on Windows")
	}
	target := filepath.Join(t.TempDir(), "report.pdf")
	require.NoError(t, os.WriteFile(target, []byte("old"), 0o600))
	require.NoError(t, os.Chmod(target, 0o644))

	f := GetWriterNoStdoutFallback(context.Background(), target, "kubescape-report-*.pdf")
	require.NotNil(t, f)
	t.Cleanup(func() { _ = f.Close() })

	assert.Equal(t, target, f.Name(), "must write into the requested path, not fall back")
	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// openFileForWrite must skip Chmod entirely for a non-regular sink such as
// /dev/null: tightening permissions on a device node is not this fix's
// concern and typically isn't even permitted for a non-owning process.
// Exercised through all three writer entry points sharing the helper.
func TestWriters_NonRegularSinkSkipsChmod(t *testing.T) {
	if f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err != nil {
		t.Skipf("os.DevNull unavailable in this environment: %v", err)
	} else {
		_ = f.Close()
	}

	var chmodCalls int
	oldChmod := chmodFile
	// The spy only counts calls and never reaches the real Chmod, so a
	// regression in the regular-file guard cannot alter /dev/null's mode.
	chmodFile = func(*os.File, os.FileMode) error {
		chmodCalls++
		return nil
	}
	t.Cleanup(func() { chmodFile = oldChmod })

	f := GetWriter(context.Background(), os.DevNull)
	require.NotNil(t, f)
	assert.NotSame(t, os.Stdout, f, "GetWriter should open the sink directly, not fall back to stdout")
	_ = f.Close()
	assert.Equal(t, 0, chmodCalls, "GetWriter must not Chmod a non-regular sink")

	f2, err := GetWriterNoFallback(os.DevNull)
	require.NoError(t, err)
	require.NotNil(t, f2)
	_ = f2.Close()
	assert.Equal(t, 0, chmodCalls, "GetWriterNoFallback must not Chmod a non-regular sink")

	f3 := GetWriterNoStdoutFallback(context.Background(), os.DevNull, "kubescape-report-*.pdf")
	require.NotNil(t, f3)
	_ = f3.Close()
	assert.Equal(t, 0, chmodCalls, "GetWriterNoStdoutFallback must not Chmod a non-regular sink")
}

func TestLogOutputFile(t *testing.T) {
	out := captureLog(t, func() { LogOutputFile(filepath.Join(t.TempDir(), "report.json")) })
	assert.Contains(t, out, "Scan results saved")

	for _, sink := range []string{os.Stdout.Name(), os.Stderr.Name(), os.DevNull} {
		out := captureLog(t, func() { LogOutputFile(sink) })
		assert.Empty(t, strings.TrimSpace(out), "expected no log for %s", sink)
	}
}

func TestFormatOutputExtCoversAllFormats(t *testing.T) {
	for _, format := range AllFormats {
		ext, ok := FormatOutputExt[format]
		assert.True(t, ok, "format %q has no entry in FormatOutputExt", format)
		assert.NotEmpty(t, ext, "format %q maps to an empty extension", format)
	}
}

func TestHasOutputExt(t *testing.T) {
	tests := []struct {
		name       string
		outputFile string
		ext        string
		want       bool
	}{
		{"exact lowercase match", "report.json", ".json", true},
		{"uppercase extension matches lowercase ext", "Report.JSON", ".json", true},
		{"mixed case extension matches", "Report.Json", ".json", true},
		{"different extension does not match", "report.yaml", ".json", false},
		{"no extension does not match", "report", ".json", false},
		{"empty outputFile does not match", "", ".json", false},
		{"compound lowercase match", "report.cdx.json", ".cdx.json", true},
		{"compound uppercase match", "Report.CDX.JSON", ".cdx.json", true},
		{"compound partial match", "report.cdx.json", ".json", true},
		{"compound different extension", "report.spdx.json", ".cdx.json", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, HasOutputExt(tt.outputFile, tt.ext))
		})
	}
}

func TestCsvImageCompanionPath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"results.csv", "results-vulnerabilities.csv"},
		{filepath.Join("out", "report.csv"), filepath.Join("out", "report-vulnerabilities.csv")},
		{filepath.Join("out.d", "report"), filepath.Join("out.d", "report-vulnerabilities.csv")},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, CsvImageCompanionPath(tt.in))
		})
	}
}

func TestResolveOutputFile(t *testing.T) {
	tests := []struct {
		name         string
		format       string
		outputFile   string
		defaultBase  string
		wantFile     string
		wantExplicit bool
	}{
		{
			name:         "empty output remains implicit",
			format:       JsonFormat,
			outputFile:   "",
			defaultBase:  "report",
			wantFile:     "",
			wantExplicit: false,
		},
		{
			name:         "whitespace explicit output uses default base",
			format:       JsonFormat,
			outputFile:   "   ",
			defaultBase:  "report",
			wantFile:     "report.json",
			wantExplicit: true,
		},
		{
			name:         "trims explicit output before appending extension",
			format:       JsonFormat,
			outputFile:   "  reports/scan  ",
			defaultBase:  "report",
			wantFile:     "reports/scan.json",
			wantExplicit: true,
		},
		{
			name:         "keeps existing extension case-insensitively",
			format:       JsonFormat,
			outputFile:   "Report.JSON",
			defaultBase:  "report",
			wantFile:     "Report.JSON",
			wantExplicit: true,
		},
		{
			name:         "keeps yaml extension",
			format:       YamlFormat,
			outputFile:   "report.yaml",
			defaultBase:  "report",
			wantFile:     "report.yaml",
			wantExplicit: true,
		},
		{
			name:         "keeps yml extension",
			format:       YamlFormat,
			outputFile:   "report.yml",
			defaultBase:  "report",
			wantFile:     "report.yml",
			wantExplicit: true,
		},
		{
			name:         "keeps the sarif.json extension SARIF allows",
			format:       SARIFFormat,
			outputFile:   "results.sarif.json",
			defaultBase:  "report",
			wantFile:     "results.sarif.json",
			wantExplicit: true,
		},
		{
			name:         "keeps the sarif extension",
			format:       SARIFFormat,
			outputFile:   "results.sarif",
			defaultBase:  "report",
			wantFile:     "results.sarif",
			wantExplicit: true,
		},
		{
			name:         "still appends sarif to a plain json name",
			format:       SARIFFormat,
			outputFile:   "results.json",
			defaultBase:  "report",
			wantFile:     "results.json.sarif",
			wantExplicit: true,
		},
		{
			name:         "keeps the htm extension",
			format:       HtmlFormat,
			outputFile:   "report.HTM",
			defaultBase:  "report",
			wantFile:     "report.HTM",
			wantExplicit: true,
		},
		{
			name:         "keeps the markdown extension",
			format:       MarkdownFormat,
			outputFile:   "report.markdown",
			defaultBase:  "report",
			wantFile:     "report.markdown",
			wantExplicit: true,
		},
		{
			name:         "keeps the prom extension the node_exporter textfile collector reads",
			format:       PrometheusFormat,
			outputFile:   "kubescape.prom",
			defaultBase:  "report",
			wantFile:     "kubescape.prom",
			wantExplicit: true,
		},
		{
			name:         "does not accept another format's alternative",
			format:       JsonFormat,
			outputFile:   "report.prom",
			defaultBase:  "report",
			wantFile:     "report.prom.json",
			wantExplicit: true,
		},
		{
			name:         "appends compound cyclonedx extension",
			format:       CycloneDXFormat,
			outputFile:   "sbom",
			defaultBase:  "report",
			wantFile:     "sbom.cdx.json",
			wantExplicit: true,
		},
		{
			name:         "keeps compound spdx extension case-insensitively",
			format:       SPDXFormat,
			outputFile:   "Report.SPDX.JSON",
			defaultBase:  "report",
			wantFile:     "Report.SPDX.JSON",
			wantExplicit: true,
		},
		{
			name:         "unknown format only trims and marks explicit",
			format:       "custom",
			outputFile:   "  report.custom  ",
			defaultBase:  "report",
			wantFile:     "report.custom",
			wantExplicit: true,
		},
		{
			name:         "stdout sink bypasses extension logic",
			format:       JsonFormat,
			outputFile:   os.Stdout.Name(),
			defaultBase:  "report",
			wantFile:     "",
			wantExplicit: false,
		},
		{
			name:         "stdout sink with surrounding whitespace is trimmed first",
			format:       JsonFormat,
			outputFile:   "  " + os.Stdout.Name() + "  ",
			defaultBase:  "report",
			wantFile:     "",
			wantExplicit: false,
		},
		{
			name:         "trailing separator writes default base inside the directory",
			format:       JsonFormat,
			outputFile:   "reports/",
			defaultBase:  "report",
			wantFile:     "reports/report.json",
			wantExplicit: true,
		},
		{
			name:         "trailing separator uses the printer's default base",
			format:       CycloneDXFormat,
			outputFile:   "  out/sboms/  ",
			defaultBase:  "sbom",
			wantFile:     "out/sboms/sbom.cdx.json",
			wantExplicit: true,
		},
		{
			name:         "trailing separator keeps parent components",
			format:       JsonFormat,
			outputFile:   "out/link/../",
			defaultBase:  "report",
			wantFile:     "out/link/../report.json",
			wantExplicit: true,
		},
		{
			name:         "dot writes default base inside the current directory",
			format:       JsonFormat,
			outputFile:   ".",
			defaultBase:  "report",
			wantFile:     filepath.FromSlash("./report.json"),
			wantExplicit: true,
		},
		{
			name:         "dot-dot writes default base inside the parent directory",
			format:       SARIFFormat,
			outputFile:   "  ..  ",
			defaultBase:  "report",
			wantFile:     filepath.FromSlash("../report.sarif"),
			wantExplicit: true,
		},
		{
			name:         "path ending in a dot element writes default base inside that directory",
			format:       JsonFormat,
			outputFile:   "out/link/..",
			defaultBase:  "report",
			wantFile:     filepath.FromSlash("out/link/../report.json"),
			wantExplicit: true,
		},
		{
			name:         "dot uses the printer's default base",
			format:       CycloneDXFormat,
			outputFile:   ".",
			defaultBase:  "sbom",
			wantFile:     filepath.FromSlash("./sbom.cdx.json"),
			wantExplicit: true,
		},
		{
			name:         "names that only start with a dot are still file names",
			format:       JsonFormat,
			outputFile:   "out/.scan",
			defaultBase:  "report",
			wantFile:     "out/.scan.json",
			wantExplicit: true,
		},
		{
			name:         "devnull sink keeps explicit path without extension",
			format:       JsonFormat,
			outputFile:   os.DevNull,
			defaultBase:  "report",
			wantFile:     os.DevNull,
			wantExplicit: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotFile, gotExplicit := ResolveOutputFile(tt.format, tt.outputFile, tt.defaultBase)
			assert.Equal(t, tt.wantFile, gotFile)
			assert.Equal(t, tt.wantExplicit, gotExplicit)
		})
	}
}

// symlinkThroughParent creates link -> target for tests that rely on "link/.."
// being resolved on the filesystem. Windows normalizes "link\.." in the path
// string before it reaches the filesystem, so those tests only hold on Unix.
func symlinkThroughParent(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves \"..\" lexically, before following symlinks")
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
}

// TestResolveOutputFile_DirectoryThroughSymlinkParent: "link/../" must resolve
// on the filesystem, through the symlink, not be cleaned lexically to the
// directory that holds the link.
func TestResolveOutputFile_DirectoryThroughSymlinkParent(t *testing.T) {
	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	reports := filepath.Join(storage, "reports")
	work := filepath.Join(root, "work")
	require.NoError(t, os.MkdirAll(reports, 0o755))
	require.NoError(t, os.MkdirAll(work, 0o755))
	symlinkThroughParent(t, reports, filepath.Join(work, "link"))

	// Built by hand: filepath.Join would clean "link/.." away before the test.
	sep := string(filepath.Separator)
	got, explicit := ResolveOutputFile(JsonFormat, work+sep+"link"+sep+".."+sep, "report")
	require.True(t, explicit)

	f, err := os.Create(got)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	assert.FileExists(t, filepath.Join(storage, "report.json"))
	assert.NoFileExists(t, filepath.Join(work, "report.json"))
}

// TestGetWriterNoFallback_NewDirectoryThroughSymlinkParent: the missing
// directory must be created where the file is opened, through the symlink.
func TestGetWriterNoFallback_NewDirectoryThroughSymlinkParent(t *testing.T) {
	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	reports := filepath.Join(storage, "reports")
	work := filepath.Join(root, "work")
	require.NoError(t, os.MkdirAll(reports, 0o755))
	require.NoError(t, os.MkdirAll(work, 0o755))
	symlinkThroughParent(t, reports, filepath.Join(work, "link"))

	sep := string(filepath.Separator)
	f, err := GetWriterNoFallback(work + sep + "link" + sep + ".." + sep + "newdir" + sep + "report.json")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	assert.FileExists(t, filepath.Join(storage, "newdir", "report.json"))
	assert.NoDirExists(t, filepath.Join(work, "newdir"))
}

// TestGetWriter_NewDirectoryThroughSymlinkParent: GetWriter must create the missing
// directory where the file is opened through the symlink, not under the lexical parent.
func TestGetWriter_NewDirectoryThroughSymlinkParent(t *testing.T) {
	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	reports := filepath.Join(storage, "reports")
	work := filepath.Join(root, "work")
	require.NoError(t, os.MkdirAll(reports, 0o755))
	require.NoError(t, os.MkdirAll(work, 0o755))
	symlinkThroughParent(t, reports, filepath.Join(work, "link"))

	sep := string(filepath.Separator)
	target := work + sep + "link" + sep + ".." + sep + "newdir" + sep + "report.json"
	f := GetWriter(context.Background(), target)
	require.NotNil(t, f)
	require.NotEqual(t, os.Stdout, f)
	require.NoError(t, f.Close())
	assert.FileExists(t, filepath.Join(storage, "newdir", "report.json"))
	assert.NoDirExists(t, filepath.Join(work, "newdir"))
}

// TestGetWriterNoStdoutFallback_NewDirectoryThroughSymlinkParent: GetWriterNoStdoutFallback
// must create the missing directory and file through the symlink without falling back to a temp file.
func TestGetWriterNoStdoutFallback_NewDirectoryThroughSymlinkParent(t *testing.T) {
	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	reports := filepath.Join(storage, "reports")
	work := filepath.Join(root, "work")
	require.NoError(t, os.MkdirAll(reports, 0o755))
	require.NoError(t, os.MkdirAll(work, 0o755))
	symlinkThroughParent(t, reports, filepath.Join(work, "link"))

	sep := string(filepath.Separator)
	target := work + sep + "link" + sep + ".." + sep + "newdir" + sep + "report.html"
	f := GetWriterNoStdoutFallback(context.Background(), target, "kubescape-report-*.html")
	require.NotNil(t, f)
	require.NotEqual(t, os.Stdout, f)
	require.NoError(t, f.Close())
	assert.FileExists(t, filepath.Join(storage, "newdir", "report.html"))
	assert.NoDirExists(t, filepath.Join(work, "newdir"))
}

func TestResolveDefaultOutputFile(t *testing.T) {
	assert.Equal(t, "report.html", ResolveDefaultOutputFile(HtmlFormat, "report"))
	assert.Equal(t, "report.pdf", ResolveDefaultOutputFile(PdfFormat, "report"))
	assert.Equal(t, "report.md", ResolveDefaultOutputFile(MarkdownFormat, "report"))
	assert.Equal(t, "report.yaml", ResolveDefaultOutputFile(PolicyReportFormat, "report"))
}

func TestDefaultBaseNameForFormat(t *testing.T) {
	assert.Equal(t, "sbom", DefaultBaseNameForFormat(CycloneDXFormat))
	assert.Equal(t, "sbom", DefaultBaseNameForFormat(SPDXFormat))
	assert.Equal(t, "exceptions", DefaultBaseNameForFormat(ExceptionsFormat))
	assert.Equal(t, "github-actions", DefaultBaseNameForFormat(GitHubActionsFormat))
	assert.Equal(t, "gl-code-quality-report", DefaultBaseNameForFormat(GitLabCodeQualityFormat))
	assert.Equal(t, "report", DefaultBaseNameForFormat(JsonFormat))
	assert.Equal(t, "report", DefaultBaseNameForFormat(PrettyFormat))
	assert.Equal(t, "report", DefaultBaseNameForFormat("unknown"))
}
