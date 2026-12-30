package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfirm(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "yes", input: "yes\n", want: true},
		{name: "y", input: "y\n", want: true},
		{name: "no", input: "no\n", want: false},
		{name: "n", input: "n\n", want: false},
		{name: "retries past blank lines then accepts", input: "\n\n  \ny\n", want: true},
		{name: "EOF before any answer is a decline", input: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := confirm(strings.NewReader(tt.input))
			assert.Equal(t, tt.want, got)
		})
	}
}

// errReader always fails with a non-EOF error, simulating a persistent I/O
// failure that confirm's error branch doesn't recognize as permanent (unlike
// io.EOF). It exists to pin the maxConfirmRetries backstop without waiting
// on 100 real reads' worth of wall-clock time.
type errReader struct {
	err   error
	calls int
}

func (r *errReader) Read([]byte) (int, error) {
	r.calls++
	return 0, r.err
}

// TestConfirm_ExhaustsRetriesOnPersistentNonEOFError locks in the
// maxConfirmRetries backstop: a read error that never resolves to EOF still
// isn't treated as retryable forever, so no future non-EOF, non-recoverable
// stdin state can reintroduce #2711's unbounded loop.
func TestConfirm_ExhaustsRetriesOnPersistentNonEOFError(t *testing.T) {
	r := &errReader{err: errors.New("simulated persistent read failure")}

	got := confirm(r)

	assert.False(t, got)
	assert.Equal(t, maxConfirmRetries, r.calls,
		"confirm must give up after exactly maxConfirmRetries reads, not loop forever")
}

// TestUserConfirmed_NonInteractiveStdinDeclines guards against #2711: on
// non-interactive stdin (closed, /dev/null, a redirected file, a pipe whose
// reads fail outright, ...) no answer can ever arrive, so userConfirmed must
// decline up front instead of ever entering the retry loop.
func TestUserConfirmed_NonInteractiveStdinDeclines(t *testing.T) {
	prevIsTerminal, prevIsCygwinTerminal := isTerminal, isCygwinTerminal
	t.Cleanup(func() { isTerminal, isCygwinTerminal = prevIsTerminal, prevIsCygwinTerminal })
	isTerminal = func(uintptr) bool { return false }
	isCygwinTerminal = func(uintptr) bool { return false }

	assert.False(t, userConfirmed())
}

// TestUserConfirmed_MinttyStdinPrompts guards against a regression on the
// isTerminal fix itself: on Windows under mintty (Git Bash, MSYS2), stdin is
// a named pipe, so isatty.IsTerminal returns false even at a real
// interactive session — only IsCygwinTerminal reports true there. If
// userConfirmed only checked isTerminal, a real mintty user would be
// silently declined on every `kubescape fix` regardless of what they typed.
func TestUserConfirmed_MinttyStdinPrompts(t *testing.T) {
	prevIsTerminal, prevIsCygwinTerminal := isTerminal, isCygwinTerminal
	t.Cleanup(func() { isTerminal, isCygwinTerminal = prevIsTerminal, prevIsCygwinTerminal })
	isTerminal = func(uintptr) bool { return false }
	isCygwinTerminal = func(uintptr) bool { return true }

	originalStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { os.Stdin = originalStdin })
	os.Stdin = r

	_, err = w.WriteString("y\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	assert.True(t, userConfirmed())
}

// TestUserConfirmed_InteractiveReadsStdin checks the (small) wiring in
// userConfirmed itself — that it reads from os.Stdin once isTerminal says
// stdin is interactive — since TestConfirm exercises the retry/parsing logic
// directly and wouldn't catch a wiring mistake here.
func TestUserConfirmed_InteractiveReadsStdin(t *testing.T) {
	prevIsTerminal := isTerminal
	t.Cleanup(func() { isTerminal = prevIsTerminal })
	isTerminal = func(uintptr) bool { return true }

	originalStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { os.Stdin = originalStdin })
	os.Stdin = r

	_, err = w.WriteString("y\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	assert.True(t, userConfirmed())
}

// --- Fix() orchestration -----------------------------------------------

// buildFixableReport writes a Deployment manifest (privileged: true) plus a
// matching PostureReport JSON into dir, with one failed control whose FixPath
// flips privileged to false. Returns the report file path.
func buildFixableReport(t *testing.T, dir string) string {
	t.Helper()
	return buildFixableReportAt(t, dir, "deploy.yaml")
}

// buildFixableReportAt is buildFixableReport with the manifest at manifestName,
// a slash-separated path relative to dir, so a test can place it in a nested
// directory.
func buildFixableReportAt(t *testing.T, dir, manifestName string) string {
	t.Helper()

	manifestPath := filepath.Join(dir, filepath.FromSlash(manifestName))
	require.NoError(t, os.MkdirAll(filepath.Dir(manifestPath), 0750))
	require.NoError(t, os.WriteFile(manifestPath, []byte(
		"apiVersion: apps/v1\n"+
			"kind: Deployment\n"+
			"metadata:\n"+
			"  name: demo\n"+
			"spec:\n"+
			"  template:\n"+
			"    spec:\n"+
			"      containers:\n"+
			"      - name: demo\n"+
			"        securityContext:\n"+
			"          privileged: true\n"), 0600))

	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{},
			},
		},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath(manifestName + ":0")

	resource := reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir},
	}

	result := resourcesresults.Result{
		ResourceID: resource.ResourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0057",
				Name:      "Privileged container",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-privileged",
						Status: apis.StatusFailed,
						Paths: []armotypes.PosturePaths{
							{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
						},
					},
				},
			},
		},
	}

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Results:   []resourcesresults.Result{result},
		Resources: []reporthandling.Resource{resource},
	}

	return writeReportFile(t, dir, report)
}

// buildTwoInputReport writes a privileged Deployment to apps/web/k8s/deploy.yaml
// and infra/db/k8s/deploy.yaml under dir and a report shaped like the scanner's
// for `kubescape scan apps/web/k8s infra/db/k8s` outside a git repository: each
// input is its own root, so both files are recorded as "deploy.yaml", and the
// report-wide base path is the first input only.
func buildTwoInputReport(t *testing.T, dir string) string {
	t.Helper()

	var resources []reporthandling.Resource
	var results []resourcesresults.Result
	var firstRoot string
	for _, input := range []struct{ dir, name string }{{"apps/web/k8s", "web"}, {"infra/db/k8s", "db"}} {
		root := filepath.Join(dir, filepath.FromSlash(input.dir))
		require.NoError(t, os.MkdirAll(root, 0750))
		require.NoError(t, os.WriteFile(filepath.Join(root, "deploy.yaml"), []byte(
			"apiVersion: apps/v1\n"+
				"kind: Deployment\n"+
				"metadata:\n"+
				"  name: "+input.name+"\n"+
				"spec:\n"+
				"  template:\n"+
				"    spec:\n"+
				"      containers:\n"+
				"      - name: demo\n"+
				"        securityContext:\n"+
				"          privileged: true\n"), 0600))
		if firstRoot == "" {
			firstRoot = root
		}

		lw := localworkload.NewLocalWorkload(map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]any{"name": input.name},
			"spec":       map[string]any{"template": map[string]any{"spec": map[string]any{}}},
		})
		lw.SetPath("deploy.yaml:0")
		resources = append(resources, reporthandling.Resource{
			ResourceID: lw.GetID(),
			Object:     lw.GetObject(),
			Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: root},
		})
		results = append(results, resourcesresults.Result{
			ResourceID: lw.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0057",
				Name:      "Privileged container",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:   "rule-privileged",
					Status: apis.StatusFailed,
					Paths: []armotypes.PosturePaths{
						{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
					},
				}},
			}},
		})
	}

	return writeReportFile(t, dir, &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: firstRoot},
			},
		},
		Results:   results,
		Resources: resources,
	})
}

func writeReportFile(t *testing.T, dir string, report *reporthandlingv2.PostureReport) string {
	t.Helper()

	b, err := json.Marshal(report)
	require.NoError(t, err)

	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, b, 0600))
	return reportPath
}

func manifestContent(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "deploy.yaml"))
	require.NoError(t, err)
	return string(b)
}

// withStdin simulates an interactive user typing input at the confirmation
// prompt: it stubs isTerminal to true (userConfirmed's non-interactive
// short-circuit would otherwise decline before ever reading from the pipe)
// and feeds input through os.Stdin.
func withStdin(t *testing.T, input string, fn func()) {
	t.Helper()

	prevIsTerminal := isTerminal
	isTerminal = func(uintptr) bool { return true }
	t.Cleanup(func() { isTerminal = prevIsTerminal })

	originalStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdin = r
	defer func() { os.Stdin = originalStdin }()

	go func() {
		fmt.Fprintln(w, input)
	}()

	fn()
}

func TestFix_InvalidReportFile(t *testing.T) {
	dir := t.TempDir()
	ks := &Kubescape{Ctx: context.Background()}

	err := ks.Fix(&metav1.FixInfo{ReportFile: filepath.Join(dir, "does-not-exist.json")})

	require.Error(t, err)
}

func reportWithoutFixes(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
	}
	return writeReportFile(t, dir, report)
}

func TestFix_NoResourcesToFix(t *testing.T) {
	reportPath := reportWithoutFixes(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, NoConfirm: true})

	assert.NoError(t, err)
}

func TestFix_DryRunDoesNotModifyFile(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, DryRun: true})

	assert.NoError(t, err)
	assert.Equal(t, before, manifestContent(t, dir), "dry-run must not modify the file on disk")
}

func TestFix_DeclineViaStdinDoesNotModifyFile(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	withStdin(t, "n", func() {
		err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath})
		assert.NoError(t, err)
	})

	assert.Equal(t, before, manifestContent(t, dir), "declining the confirmation prompt must not modify the file")
}

func TestFix_InteractiveNoConfirmSkipsPrompt(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	// No stdin provided! If it prompts, it will fail or block or use non-interactive short-circuit.
	// But NoConfirm should skip the prompt entirely and apply changes.
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, Interactive: true, NoConfirm: true})
	assert.NoError(t, err)

	assert.NotEqual(t, before, manifestContent(t, dir), "NoConfirm should bypass interactive prompts and apply the fix")
}

func TestFix_InteractiveDecline(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	withStdin(t, "n\n", func() {
		err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, Interactive: true})
		assert.NoError(t, err)
	})

	assert.Equal(t, before, manifestContent(t, dir), "declining the interactive prompt must not modify the file")
}

func TestFix_NoConfirmAppliesChanges(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, NoConfirm: true})

	assert.NoError(t, err)
	assert.Contains(t, manifestContent(t, dir), "privileged: false",
		"NoConfirm must apply the planned fix to the file on disk")
}

func TestFix_ReturnsErrorWhenApplyFails(t *testing.T) {
	if os.Geteuid() == 0 {
		// A read-only file mode does not stop a process with CAP_DAC_OVERRIDE
		// (e.g. root) from writing to it, so this chmod-based failure
		// injection cannot be enforced when the test runs as root. Be honest
		// about that instead of asserting on an outcome the setup can't
		// actually guarantee.
		t.Skip("chmod-based write failure is not enforced for root")
	}

	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	// Make the target file unwritable so ApplyChanges fails for it.
	require.NoError(t, os.Chmod(filepath.Join(dir, "deploy.yaml"), 0444))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "deploy.yaml"), 0644) })

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, NoConfirm: true})

	assert.Error(t, err)
}

// captureLoggerOutput redirects the package logger to a file for the duration
// of the test and returns a reader for whatever was written to it.
func captureLoggerOutput(t *testing.T) func() string {
	t.Helper()

	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })

	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	t.Cleanup(func() { logger.L().SetWriter(prev) })

	return func() string {
		require.NoError(t, f.Sync())
		b, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		return string(b)
	}
}

// fileContent reads one file of a test's tree.
func fileContent(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

// TestFix_OutputDirWritesFixedCopiesAndLeavesTheOriginals covers #3847. With
// --output-dir a file-based report is fixed into the directory rather than in
// place: the copy keeps the manifest's path relative to the scanned directory,
// nested directories included, and the manifest the scan read is not touched.
//
// NoConfirm is left false on a non-interactive stdin, which declines the
// confirmation prompt. The copy being written anyway pins that this path never
// reaches the prompt: it guards in-place edits, and none are made.
func TestFix_OutputDirWritesFixedCopiesAndLeavesTheOriginals(t *testing.T) {
	prevIsTerminal, prevIsCygwinTerminal := isTerminal, isCygwinTerminal
	t.Cleanup(func() { isTerminal, isCygwinTerminal = prevIsTerminal, prevIsCygwinTerminal })
	isTerminal = func(uintptr) bool { return false }
	isCygwinTerminal = func(uintptr) bool { return false }

	dir := t.TempDir()
	reportPath := buildFixableReportAt(t, dir, "k8s/prod/deploy.yaml")
	original := filepath.Join(dir, "k8s", "prod", "deploy.yaml")
	before := fileContent(t, original)
	outputDir := filepath.Join(t.TempDir(), "fixed")

	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir}))

	fixedCopy := filepath.Join(outputDir, "k8s", "prod", "deploy.yaml")
	require.FileExists(t, fixedCopy, "the copy must mirror the manifest's path under the scanned directory")
	assert.Contains(t, fileContent(t, fixedCopy), "privileged: false", "the copy must carry the fix")
	assert.Equal(t, before, fileContent(t, original), "the scanned manifest must not be modified")
	assert.Contains(t, readLog(), "The original files were not modified",
		"the summary must say the originals are untouched, or the copies read as an in-place fix that also left files behind")
}

// TestFix_OutputDirRefusesANonEmptyDirectory pins the guard the cluster path
// already applies: a stray --output-dir must not scatter manifests over a
// directory that has content, unless --no-confirm says that is intended.
func TestFix_OutputDirRefusesANonEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)
	outputDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outputDir, "unrelated.txt"), []byte("keep me"), 0600))

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not empty")
	assert.NoFileExists(t, filepath.Join(outputDir, "deploy.yaml"))
	assert.Equal(t, before, manifestContent(t, dir))

	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir, NoConfirm: true}),
		"--no-confirm must allow writing into a directory that has content")
	assert.Contains(t, fileContent(t, filepath.Join(outputDir, "deploy.yaml")), "privileged: false")
	assert.Equal(t, "keep me", fileContent(t, filepath.Join(outputDir, "unrelated.txt")))
}

// TestFix_OutputDirRefusesTheScannedDirectory: an output directory that is the
// scanned one maps every copy onto its own source, which is an in-place fix
// under another name — the one outcome the flag exists to avoid. It has to be
// refused even with --no-confirm, and for that reason rather than as "not
// empty; pass --no-confirm", advice that would lead straight to the overwrite.
func TestFix_OutputDirRefusesTheScannedDirectory(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	for _, noConfirm := range []bool{false, true} {
		err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: dir, NoConfirm: noConfirm})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "would overwrite")
		assert.NotContains(t, err.Error(), "--no-confirm")
		assert.Equal(t, before, manifestContent(t, dir), "the scanned manifest must not be modified")
	}
}

// TestFix_OutputDirDryRunWritesNothing: --dry-run promises no changes anywhere,
// and creating the output directory is a change.
func TestFix_OutputDirDryRunWritesNothing(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)
	outputDir := filepath.Join(t.TempDir(), "fixed")

	ks := &Kubescape{Ctx: context.Background()}
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir, DryRun: true}))

	assert.NoDirExists(t, outputDir)
	assert.Equal(t, before, manifestContent(t, dir))
}

func TestFix_WhitespaceOutputDirRefused(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: "   "})
	require.Error(t, err)
	assert.EqualError(t, err, "--output-dir needs a directory path")
	assert.Equal(t, before, manifestContent(t, dir), "the scanned manifest must not be modified")
}

func TestFix_EmptyReportFileRefused(t *testing.T) {
	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: "   "})
	require.Error(t, err)
	assert.EqualError(t, err, "report output file is required")

	err = ks.Fix(nil)
	require.Error(t, err)
	assert.EqualError(t, err, "uninitialized fix parameters")
}

func TestFix_ControlSelectionValidation(t *testing.T) {
	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: "report.json", IncludeControls: []string{""}})
	require.Error(t, err)
	assert.EqualError(t, err, "--include-controls contains an empty control identifier")

	err = ks.Fix(&metav1.FixInfo{ReportFile: "report.json", SkipControls: []string{"   "}})
	require.Error(t, err)
	assert.EqualError(t, err, "--skip-controls contains an empty control identifier")
}

func TestFix_BasePathValidation(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)
	ks := &Kubescape{Ctx: context.Background()}

	// Whitespace-only BasePath values must be rejected before any fix operation occurs
	for _, blank := range []string{"   ", "\t", "\n", " \t \n "} {
		err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, BasePath: blank, NoConfirm: true})
		require.Error(t, err)
		assert.EqualError(t, err, "--base-path needs a directory path")
		assert.Equal(t, before, manifestContent(t, dir), "no manifest modification must occur when BasePath is invalid")
	}

	// Genuinely empty BasePath preserves existing behavior
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, BasePath: "", DryRun: true})
	require.NoError(t, err, "empty BasePath preserves existing behavior")

	// Valid non-empty BasePath containing the scanned directory succeeds
	err = ks.Fix(&metav1.FixInfo{ReportFile: reportPath, BasePath: dir, DryRun: true})
	require.NoError(t, err, "valid containing BasePath succeeds")

	// Valid non-empty BasePath outside the scanned directory is rejected by containment
	outsideDir := t.TempDir()
	err = ks.Fix(&metav1.FixInfo{ReportFile: reportPath, BasePath: outsideDir, DryRun: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outside --base-path")
}

func TestFix_PostRendererDirValidation(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)
	ks := &Kubescape{Ctx: context.Background()}

	// Whitespace-only PostRendererDir values must be rejected before any fix operation occurs
	for _, blank := range []string{"   ", "\t", "\n"} {
		err := ks.Fix(&metav1.FixInfo{
			ReportFile:      reportPath,
			PostRendererDir: blank,
			NoConfirm:       true,
		})
		require.Error(t, err)
		assert.EqualError(t, err, "--output-post-renderer needs a directory path")
		assert.Equal(t, before, manifestContent(t, dir), "no manifest modification must occur when PostRendererDir is invalid")
	}

	// Genuinely empty PostRendererDir preserves existing behavior
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:      reportPath,
		PostRendererDir: "",
		DryRun:          true,
	})
	require.NoError(t, err, "empty PostRendererDir preserves existing behavior")

	// Valid PostRendererDir with KustomizeDir succeeds and writes scripts
	helmDir := t.TempDir()
	helmReportPath := buildFixableHelmReport(t, helmDir)
	kustDir := filepath.Join(t.TempDir(), "kust-output")
	postDir := filepath.Join(t.TempDir(), "post-output")
	err = ks.Fix(&metav1.FixInfo{
		ReportFile:      helmReportPath,
		KustomizeDir:    kustDir,
		PostRendererDir: postDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(helmDir, "values.yaml")},
		},
	})
	require.NoError(t, err, "valid PostRendererDir succeeds")
	assert.FileExists(t, filepath.Join(postDir, "renderer.sh"))
}

func TestFix_ContainerProfilePathValidation(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	before := manifestContent(t, dir)
	ks := &Kubescape{Ctx: context.Background()}

	// Whitespace-only ContainerProfilePath values must be rejected before any fix operation occurs
	for _, blank := range []string{"   ", "\t", "\n"} {
		err := ks.Fix(&metav1.FixInfo{
			ReportFile:           reportPath,
			ContainerProfilePath: blank,
			NoConfirm:            true,
		})
		require.Error(t, err)
		assert.EqualError(t, err, "--container-profile needs a file path")
		assert.Equal(t, before, manifestContent(t, dir), "no manifest modification must occur when ContainerProfilePath is invalid")
	}

	// Genuinely empty ContainerProfilePath preserves existing behavior
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:           reportPath,
		ContainerProfilePath: "",
		DryRun:               true,
	})
	require.NoError(t, err, "empty ContainerProfilePath preserves existing behavior")

	// Valid ContainerProfilePath with a valid profile file succeeds
	profileFile := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(profileFile, []byte(`{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"ContainerProfile"}`), 0o600))
	err = ks.Fix(&metav1.FixInfo{
		ReportFile:           reportPath,
		ContainerProfilePath: profileFile,
		DryRun:               true,
	})
	require.NoError(t, err, "valid ContainerProfilePath succeeds")
}

// writeProfileFile writes content to a profile file in a fresh directory and
// returns its path.
func writeProfileFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// With drift remediation enabled, a --container-profile that cannot be read or
// parsed must stop fix before any manifest is written, with an error naming the
// profile and the reason, rather than a warning followed by the control fixes
// (#5943).
func TestFix_UnusableContainerProfileFailsBeforeWriting(t *testing.T) {
	tests := []struct {
		name       string
		profile    string
		wantPrefix string
		wantIs     error
		wantReason string
	}{
		{name: "nonexistent file", profile: filepath.Join(t.TempDir(), "missing-profile.json"), wantPrefix: "failed to read --container-profile", wantIs: fs.ErrNotExist},
		{name: "directory", profile: t.TempDir(), wantPrefix: "failed to read --container-profile", wantIs: fixhandler.ErrManifestNotRegular},
		{name: "truncated JSON", profile: writeProfileFile(t, `{"kind":"ContainerProfile",`), wantPrefix: "failed to parse --container-profile", wantReason: "unexpected end of JSON input"},
		{name: "not a JSON object", profile: writeProfileFile(t, `["not","a","profile"]`), wantPrefix: "failed to parse --container-profile", wantReason: "cannot unmarshal array"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			reportPath := buildFixableReport(t, dir)
			before := manifestContent(t, dir)
			ks := &Kubescape{Ctx: context.Background()}

			err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, ContainerProfilePath: tt.profile, NoConfirm: true})

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantPrefix)
			assert.Contains(t, err.Error(), fmt.Sprintf("%q", tt.profile), "the error must name the profile path")
			if tt.wantIs != nil {
				assert.ErrorIs(t, err, tt.wantIs, "the error must carry why the profile could not be read")
			}
			if tt.wantReason != "" {
				assert.Contains(t, err.Error(), tt.wantReason, "the error must say why the profile could not be parsed")
			}
			assert.Equal(t, before, manifestContent(t, dir), "an otherwise fixable manifest must be left byte-for-byte unchanged")
		})
	}
}

// A valid profile with nothing in it is still a profile: it must be accepted,
// and the control fixes applied as usual (#5943).
func TestFix_EmptyContainerProfileIsAccepted(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	profile := writeProfileFile(t, `{"kind":"ContainerProfile"}`)
	ks := &Kubescape{Ctx: context.Background()}

	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, ContainerProfilePath: profile, NoConfirm: true})

	require.NoError(t, err)
	after := manifestContent(t, dir)
	assert.Contains(t, after, "privileged: false")
	assert.NotContains(t, after, "privileged: true")
}

// --include-controls and --skip-controls disable drift remediation, so the
// profile is not read at all: a missing or malformed one is not an error, a
// single warning says why it was ignored, and the selected control fix is still
// applied (#5943).
func TestFix_ControlFilterSkipsContainerProfile(t *testing.T) {
	tests := []struct {
		name    string
		include []string
		skip    []string
		profile string
		flag    string
	}{
		{name: "include-controls with a missing profile", include: []string{"C-0057"}, profile: filepath.Join(t.TempDir(), "missing-profile.json"), flag: "--include-controls"},
		{name: "skip-controls with a malformed profile", skip: []string{"C-9999"}, profile: writeProfileFile(t, `not json`), flag: "--skip-controls"},
		{name: "both filters with a directory as profile", include: []string{"c-0057"}, skip: []string{"C-0001"}, profile: t.TempDir(), flag: "--include-controls/--skip-controls"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			reportPath := buildFixableReport(t, dir)
			logs := captureLoggerOutput(t)
			ks := &Kubescape{Ctx: context.Background()}

			err := ks.Fix(&metav1.FixInfo{
				ReportFile:           reportPath,
				ContainerProfilePath: tt.profile,
				IncludeControls:      tt.include,
				SkipControls:         tt.skip,
				NoConfirm:            true,
			})

			require.NoError(t, err)
			out := logs()
			assert.Equal(t, 1, strings.Count(out, "disables drift remediation"), "the filter warning must be emitted exactly once:\n%s", out)
			assert.Contains(t, out, tt.flag+" disables drift remediation")
			assert.NotContains(t, out, "Failed to read container profile", "the profile must not be read")
			assert.NotContains(t, out, "Failed to unmarshal container profile", "the profile must not be parsed")
			assert.NotContains(t, out, "failed to read --container-profile")
			assert.NotContains(t, out, "failed to parse --container-profile")
			after := manifestContent(t, dir)
			assert.Contains(t, after, "privileged: false", "the selected control fix must still be applied")
			assert.NotContains(t, after, "privileged: true")
		})
	}
}

func buildMixedFixableReport(t *testing.T, dir string) string {
	t.Helper()

	manifestPath := filepath.Join(dir, "deploy.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(
		"apiVersion: apps/v1\n"+
			"kind: Deployment\n"+
			"metadata:\n"+
			"  name: demo\n"+
			"  namespace: ns1\n"+
			"spec:\n"+
			"  template:\n"+
			"    spec:\n"+
			"      containers:\n"+
			"      - name: demo1\n"+
			"        securityContext:\n"+
			"          privileged: true\n"+
			"---\n"+
			"apiVersion: apps/v1\n"+
			"kind: Deployment\n"+
			"metadata:\n"+
			"  name: demo\n"+
			"  namespace: ns2\n"+
			"spec:\n"+
			"  template:\n"+
			"    spec:\n"+
			"      containers:\n"+
			"      - name: demo2\n"+
			"        securityContext:\n"+
			"          privileged: true\n"+
			"---\n"+
			"apiVersion: apps/v1\n"+
			"kind: Deployment\n"+
			"metadata:\n"+
			"  name: demo\n"+
			"  namespace: ns3\n"+
			"spec:\n"+
			"  template:\n"+
			"    spec:\n"+
			"      containers:\n"+
			"      - name: demo3\n"+
			"        securityContext:\n"+
			"          privileged: true\n"), 0600))

	obj1 := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo", "namespace": "ns1"},
	}
	lw1 := localworkload.NewLocalWorkload(obj1)
	lw1.SetPath("deploy.yaml:0")

	resource1 := reporthandling.Resource{
		ResourceID: lw1.GetID(),
		Object:     lw1.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir},
	}

	result1 := resourcesresults.Result{
		ResourceID: resource1.ResourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0057",
				Name:      "Privileged container",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-privileged",
						Status: apis.StatusFailed,
						Paths: []armotypes.PosturePaths{
							{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
						},
					},
				},
			},
		},
	}

	obj2 := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo", "namespace": "ns2"},
	}
	lw2 := localworkload.NewLocalWorkload(obj2)
	lw2.SetPath("deploy.yaml:1")

	resource2 := reporthandling.Resource{
		ResourceID: lw2.GetID(),
		Object:     lw2.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir},
	}

	result2 := resourcesresults.Result{
		ResourceID: resource2.ResourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{ // Fixable
				ControlID: "C-0057",
				Name:      "Privileged container",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-privileged",
						Status: apis.StatusFailed,
						Paths: []armotypes.PosturePaths{
							{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
						},
					},
				},
			},
			{ // Unfixable
				ControlID: "C-0001",
				Name:      "Unfixable control",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-unfixable",
						Status: apis.StatusFailed,
					},
				},
			},
		},
	}

	obj3 := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo", "namespace": "ns3"},
	}
	lw3 := localworkload.NewLocalWorkload(obj3)
	lw3.SetPath("deploy.yaml:2")

	resource3 := reporthandling.Resource{
		ResourceID: lw3.GetID(),
		Object:     lw3.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir},
	}

	result3 := resourcesresults.Result{
		ResourceID: resource3.ResourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{ // Fixable
				ControlID: "C-0057",
				Name:      "Privileged container",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-privileged",
						Status: apis.StatusFailed,
						Paths: []armotypes.PosturePaths{
							{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
						},
					},
				},
			},
			{ // Unfixable
				ControlID: "C-0001",
				Name:      "Unfixable control",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-unfixable",
						Status: apis.StatusFailed,
					},
				},
			},
		},
	}

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Results:   []resourcesresults.Result{result1, result2, result3},
		Resources: []reporthandling.Resource{resource1, resource2, resource3},
	}

	return writeReportFile(t, dir, report)
}

func TestFix_InteractiveMixedAcceptDecline(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildMixedFixableReport(t, dir)

	b, _ := os.ReadFile(filepath.Join(dir, "deploy.yaml"))
	before := string(b)

	ks := &Kubescape{Ctx: context.Background()}

	rPipe, wPipe, _ := os.Pipe()
	oldWriter := logger.L().GetWriter()
	logger.L().SetWriter(wPipe)
	defer logger.L().SetWriter(oldWriter)

	// we supply "y" for the first resource (ns1), "n" for the second (ns2), "n" for the third (ns3).
	withStdin(t, "y\nn\nn\n", func() {
		err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, Interactive: true})
		assert.NoError(t, err)
	})

	wPipe.Close()
	var outBuf bytes.Buffer
	io.Copy(&outBuf, rPipe)
	out := outBuf.String()

	a, _ := os.ReadFile(filepath.Join(dir, "deploy.yaml"))
	after := string(a)

	assert.NotEqual(t, before, after, "File should have been modified")
	// Verify that ONLY ns1 was modified
	assert.Contains(t, after, "namespace: ns1\nspec:\n  template:\n    spec:\n      containers:\n      - name: demo1\n        securityContext:\n          privileged: false")
	assert.Contains(t, after, "namespace: ns2\nspec:\n  template:\n    spec:\n      containers:\n      - name: demo2\n        securityContext:\n          privileged: true")
	assert.Contains(t, after, "namespace: ns3\nspec:\n  template:\n    spec:\n      containers:\n      - name: demo3\n        securityContext:\n          privileged: true")

	// Assert the correct total: ns1 accepted (1), ns2 declined (1 fixable + 1 unfixable = 2), ns3 declined (1 fixable + 1 unfixable = 2). Total = 5.
	// But wait! Does it double-count the identical failure across ns2 and ns3 if it uses dedupUnfixedControlsForAccounting?
	// It shouldn't double count if they are the SAME resource, but here they are DIFFERENT resources (different ResourceID).
	// So 2 + 2 = 4 unfixed controls. Plus 1 fixed = 5 total.
	assert.Contains(t, out, "Auto-fixed 1 of 5 flagged control instances.")
	assert.Contains(t, out, "skipped: user declined the interactive prompt")

	// Assert distinct prompt headers for multi-resource interactive fix
	assert.Contains(t, out, "Namespace: ns1\nDocument index: 0")
	assert.Contains(t, out, "Namespace: ns2\nDocument index: 1")
	assert.Contains(t, out, "Namespace: ns3\nDocument index: 2")
}

// TestFix_MultiInputScanOutsideGit covers #4042 end to end. Both inputs hold a
// deploy.yaml recorded under the same relative path. Fixed in place, both files
// must be fixed; with --output-dir, the copies must recreate the tree below the
// directory the inputs share instead of both claiming fixed/deploy.yaml.
func TestFix_MultiInputScanOutsideGit(t *testing.T) {
	inputs := []string{"apps/web/k8s/deploy.yaml", "infra/db/k8s/deploy.yaml"}

	t.Run("in place", func(t *testing.T) {
		dir := t.TempDir()
		reportPath := buildTwoInputReport(t, dir)

		ks := &Kubescape{Ctx: context.Background()}
		require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, NoConfirm: true}))

		for _, input := range inputs {
			assert.Contains(t, fileContent(t, filepath.Join(dir, filepath.FromSlash(input))), "privileged: false", input)
		}
	})

	t.Run("output dir", func(t *testing.T) {
		dir := t.TempDir()
		reportPath := buildTwoInputReport(t, dir)
		outputDir := filepath.Join(t.TempDir(), "fixed")

		ks := &Kubescape{Ctx: context.Background()}
		require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir}))

		for _, input := range inputs {
			assert.Contains(t, fileContent(t, filepath.Join(outputDir, filepath.FromSlash(input))), "privileged: false", input)
			assert.Contains(t, fileContent(t, filepath.Join(dir, filepath.FromSlash(input))), "privileged: true", "the source must not be modified")
		}
	})
}

func buildFixableHelmReport(t *testing.T, dir string) string {
	t.Helper()

	chartYaml := "apiVersion: v2\nname: demo-chart\nversion: 0.1.0\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chartYaml), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("service:\n  type: ClusterIP\n"), 0600))
	templatesDir := filepath.Join(dir, "templates")
	require.NoError(t, os.MkdirAll(templatesDir, 0750))
	serviceYaml := `apiVersion: v1
kind: Service
metadata:
  name: demo-service
  namespace: default
  labels:
    app: demo
spec:
  type: {{ .Values.service.type }}
  ports:
  - port: 80
`
	require.NoError(t, os.WriteFile(filepath.Join(templatesDir, "service.yaml"), []byte(serviceYaml), 0600))

	helmObj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   map[string]any{"name": "demo-service", "namespace": "default", "labels": map[string]any{"app": "demo"}},
		"spec": map[string]any{
			"type": "ClusterIP",
			"ports": []any{
				map[string]any{
					"port": 80,
				},
			},
		},
	}

	helmRes := reporthandling.Resource{
		Object: helmObj,
		Source: &reporthandling.Source{
			FileType:         reporthandling.SourceTypeHelmChart,
			HelmPath:         dir,
			HelmChartName:    "demo-chart",
			HelmTemplateFile: "templates/service.yaml",
			HelmValuesPaths:  []string{"service.type"},
		},
	}
	helmRes.ResourceID = helmRes.GetID()

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Resources: []reporthandling.Resource{helmRes},
		Results: []resourcesresults.Result{
			{
				ResourceID: helmRes.ResourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0001",
						Name:      "Service label check",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "rule-service-label",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{FixPath: armotypes.FixPath{Path: "metadata.labels.patched", Value: "true"}},
								},
							},
						},
					},
				},
			},
		},
	}

	return writeReportFile(t, dir, report)
}

func buildFixableContainerHelmReport(t *testing.T, dir string) string {
	t.Helper()

	chartYaml := "apiVersion: v2\nname: demo-chart\nversion: 0.1.0\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chartYaml), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("image:\n  tag: latest\n"), 0600))
	templatesDir := filepath.Join(dir, "templates")
	require.NoError(t, os.MkdirAll(templatesDir, 0750))
	deploymentYaml := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo-helm
  namespace: default
spec:
  template:
    spec:
      containers:
      - name: demo
        securityContext:
          privileged: true
`
	require.NoError(t, os.WriteFile(filepath.Join(templatesDir, "deployment.yaml"), []byte(deploymentYaml), 0600))

	helmObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo-helm", "namespace": "default"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name": "demo",
							"securityContext": map[string]any{
								"privileged": true,
							},
						},
					},
				},
			},
		},
	}

	helmRes := reporthandling.Resource{
		Object: helmObj,
		Source: &reporthandling.Source{
			FileType:         reporthandling.SourceTypeHelmChart,
			HelmPath:         dir,
			HelmChartName:    "demo-chart",
			HelmTemplateFile: "templates/deployment.yaml",
			HelmValuesPaths:  []string{"image.tag"},
		},
	}
	helmRes.ResourceID = helmRes.GetID()

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Resources: []reporthandling.Resource{helmRes},
		Results: []resourcesresults.Result{
			{
				ResourceID: helmRes.ResourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0057",
						Name:      "Privileged container",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "rule-privileged",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
								},
							},
						},
					},
				},
			},
		},
	}

	return writeReportFile(t, dir, report)
}

func TestFix_DryRunOutputKustomizeWritesNothing(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "kust-output")

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		DryRun:       true,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	assert.NoError(t, err)

	assert.NoDirExists(t, kustDir, "DryRun must not create KustomizeDir output")
}

func TestFix_OutputKustomizeErrorPropagated(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)

	// An invalid destination (e.g. creating a directory inside a regular file) will fail MkdirAll
	filePath := filepath.Join(t.TempDir(), "a-regular-file")
	require.NoError(t, os.WriteFile(filePath, []byte("data"), 0600))
	invalidDir := filepath.Join(filePath, "cannot-create-dir-here")

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: invalidDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	assert.Error(t, err, "Fix must return an error when Kustomize patch emission fails")
}

func TestFix_OutputKustomizeSuccess(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "kust-output")

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	assert.DirExists(t, kustDir)
	assert.FileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
	assert.FileExists(t, filepath.Join(kustDir, "base.yaml"))
}

func TestFix_OutputKustomizeDeclinesContainerResourceWithoutProvenance(t *testing.T) {
	// P2 contract: Container-bearing Helm resources from ordinary scan reports
	// are declined by the CLI because environment configuration is redacted
	// and ordinary report producers do not supply programmatic provenance
	// (UnredactedBase or FidelityProvenance).
	dir := t.TempDir()
	reportPath := buildFixableContainerHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "kust-output")

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	assert.NoError(t, err)
	assert.NoDirExists(t, kustDir, "Declined container resources must not emit Kustomize output directory")
}

func TestFix_OutputKustomizeDoesNotAdvertiseStaleOverlay(t *testing.T) {
	// P2 blocker: When generation is declined because fidelity cannot be proven
	// or placeholders are present, fix must not advertise an existing non-empty
	// directory as current or print apply instructions.
	dir := t.TempDir()
	// Build report where resource contains placeholder "XXXXXX" and chart cannot be loaded
	redactedObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo-helm", "namespace": "default"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  "demo",
							"image": "XXXXXX",
						},
					},
				},
			},
		},
	}
	helmRes := reporthandling.Resource{
		Object: redactedObj,
		Source: &reporthandling.Source{
			FileType: reporthandling.SourceTypeHelmChart,
			HelmPath: filepath.Join(dir, "nonexistent-chart"),
		},
	}
	helmRes.ResourceID = helmRes.GetID()
	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Resources: []reporthandling.Resource{helmRes},
		Results: []resourcesresults.Result{
			{
				ResourceID: helmRes.ResourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0057",
						Name:      "Privileged container",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "rule-privileged",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
								},
							},
						},
					},
				},
			},
		},
	}
	reportPath := writeReportFile(t, dir, report)

	kustDir := filepath.Join(t.TempDir(), "stale-overlay")
	require.NoError(t, os.MkdirAll(kustDir, 0700))
	staleContent := "resources:\n  - base.yaml\n"
	require.NoError(t, os.WriteFile(filepath.Join(kustDir, "kustomization.yaml"), []byte(staleContent), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(kustDir, "base.yaml"), []byte("apiVersion: apps/v1\nkind: Deployment\n"), 0600))

	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, KustomizeDir: kustDir, NoConfirm: true})
	require.NoError(t, err)

	logs := readLog()
	assert.Contains(t, logs, "skipped Kustomize patch generation")
	assert.Contains(t, logs, "No Kustomize patches were emitted")
	assert.NotContains(t, logs, "Apply with: kustomize build")
}

// TestRereview4034HelmReadHonorsBasePath verifies that Kubescape.Fix enforces --base-path
// on report-controlled Source.HelmPath, refusing to read or copy an outside chart's content
// into base.yaml even when the scan directory claim is inside the allowed root.
func TestRereview4034HelmReadHonorsBasePath(t *testing.T) {
	allowedRoot := t.TempDir()
	outsideRoot := t.TempDir()

	// External chart outside allowed root with a synthetic sentinel value
	require.NoError(t, os.WriteFile(filepath.Join(outsideRoot, "Chart.yaml"), []byte("apiVersion: v2\nname: sentinelchart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(outsideRoot, "values.yaml"), []byte("\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(outsideRoot, "templates"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(outsideRoot, "templates", "secret.yaml"), []byte(`apiVersion: v1
kind: Secret
metadata:
  name: outside-secret
stringData:
  SENTINEL: outside-sentinel-value-xyz
`), 0600))

	// Scanned report inside allowed root claiming Source.HelmPath is in outsideRoot
	helmRes := reporthandling.Resource{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata":   map[string]any{"name": "outside-secret"},
			"stringData": map[string]any{"SENTINEL": "outside-sentinel-value-xyz"},
		},
		Source: &reporthandling.Source{
			FileType: reporthandling.SourceTypeHelmChart,
			HelmPath: outsideRoot,
		},
	}
	helmRes.ResourceID = helmRes.GetID()

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: allowedRoot},
			},
		},
		Resources: []reporthandling.Resource{helmRes},
		Results: []resourcesresults.Result{
			{
				ResourceID: helmRes.ResourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0001",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "rule-1",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{FixPath: armotypes.FixPath{Path: "metadata.labels.remediated", Value: "true"}},
								},
							},
						},
					},
				},
			},
		},
	}
	reportPath := writeReportFile(t, allowedRoot, report)

	kustDir := filepath.Join(t.TempDir(), "kust-output")
	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		BasePath:     allowedRoot,
	})
	require.NoError(t, err)

	logs := readLog()
	assert.Contains(t, logs, "skipped Kustomize patch generation")
	assert.Contains(t, logs, "outside allowed base path")
	assert.Contains(t, logs, "No Kustomize patches were emitted")
	assert.NotContains(t, logs, "Apply with: kustomize build")

	// Ensure outside sentinel was not copied into base.yaml
	basePath := filepath.Join(kustDir, "base.yaml")
	if data, err := os.ReadFile(basePath); err == nil {
		assert.NotContains(t, string(data), "outside-sentinel-value-xyz", "outside chart content must not be copied into base.yaml")
	}
}

// TestFix_OutputPostRendererWithoutKustomizeLogsWarning verifies that specifying
// --output-post-renderer without --output-kustomize logs a warning and declines emission.
func TestFix_OutputPostRendererWithoutKustomizeLogsWarning(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	postDir := filepath.Join(t.TempDir(), "post-output")

	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:      reportPath,
		PostRendererDir: postDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	logs := readLog()
	assert.Contains(t, logs, "--output-post-renderer was passed without --output-kustomize")
	assert.NoFileExists(t, filepath.Join(postDir, "renderer.sh"))
}

func TestFix_OutputPostRendererNoFixes(t *testing.T) {
	for _, tc := range []struct {
		name             string
		renderer, dryRun bool
	}{
		{"requested", true, false},
		{"dry run", true, true},
		{"patches only", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := t.TempDir()
			files := []string{"renderer.sh", "renderer.bat", "kustomization.yaml", "api-patch.yaml"}
			for _, name := range files {
				require.NoError(t, os.WriteFile(filepath.Join(output, name), []byte("old "+name), 0o600))
			}
			info := &metav1.FixInfo{
				ReportFile:   reportWithoutFixes(t),
				KustomizeDir: output,
				DryRun:       tc.dryRun,
				NoConfirm:    true,
			}
			if tc.renderer {
				info.PostRendererDir = output
			}
			readLog := captureLoggerOutput(t)
			ks := &Kubescape{Ctx: context.Background()}
			require.NoError(t, ks.Fix(info))
			logs := readLog()
			assert.Contains(t, logs, noResourcesToFix)
			assert.NotContains(t, logs, "Helm post-renderer script written")
			if tc.renderer && !tc.dryRun {
				assert.Contains(t, logs, "no new Kustomize patches or Helm post-renderer")
				assert.Contains(t, logs, "without the old renderer")
				assert.Contains(t, logs, "remove --post-renderer")
			} else {
				assert.NotContains(t, logs, "--output-post-renderer")
			}
			for _, name := range files {
				assert.Equal(t, "old "+name, fileContent(t, filepath.Join(output, name)))
			}
		})
	}
}

// TestFix_OutputPostRendererSuccess verifies that specifying both --output-kustomize
// and --output-post-renderer successfully produces the Kustomize overlay and executable
// post-renderer script with usage instructions.
func TestFix_OutputPostRendererSuccess(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "kust-output")
	postDir := filepath.Join(t.TempDir(), "post-output")

	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:      reportPath,
		KustomizeDir:    kustDir,
		PostRendererDir: postDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	assert.DirExists(t, kustDir)
	assert.FileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
	assert.FileExists(t, filepath.Join(kustDir, "base.yaml"))

	shPath := filepath.Join(postDir, "renderer.sh")
	assert.FileExists(t, shPath)
	assert.FileExists(t, filepath.Join(postDir, "renderer.bat"))

	info, err := os.Stat(shPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0755), info.Mode().Perm())
	}

	logs := readLog()
	assert.Contains(t, logs, "Kustomize patches written to")
	assert.Contains(t, logs, "Helm post-renderer script written to")
	assert.NotContains(t, logs, "remove --post-renderer")
	assert.Contains(t, logs, "--post-renderer")
}

// TestFix_OutputPostRendererSkippedWhenNoPatchesEmitted verifies that specifying
// both --output-kustomize and --output-post-renderer skips script emission and logs
// a warning when no Kustomize patches are emitted (e.g. when all resources are declined).
func TestFix_OutputPostRendererSkippedWhenNoPatchesEmitted(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableContainerHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "kust-output")
	postDir := filepath.Join(t.TempDir(), "post-output")

	readLog := captureLoggerOutput(t)

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:      reportPath,
		KustomizeDir:    kustDir,
		PostRendererDir: postDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	logs := readLog()
	assert.Contains(t, logs, "--output-post-renderer: no Kustomize patches were emitted; skipping post-renderer script emission")
	assert.Contains(t, logs, "without the old renderer")
	assert.NoFileExists(t, filepath.Join(postDir, "renderer.sh"))
	assert.NoFileExists(t, filepath.Join(postDir, "renderer.bat"))
}

// TestFix_OutputKustomizeNonInteractiveRefusesOverwriteWhenEmittingWithoutNoConfirm verifies that
// when Kustomize files already exist, stdin is not a terminal, --no-confirm is unset, and emittable
// patches exist, Fix refuses to overwrite existing files and returns an error.
func TestFix_OutputKustomizeNonInteractiveRefusesOverwriteWhenEmittingWithoutNoConfirm(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-kust")
	require.NoError(t, os.MkdirAll(kustDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(kustDir, "kustomization.yaml"), []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"), 0600))

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already contains Kustomize files; pass --no-confirm to overwrite them")
}

// TestFix_OutputKustomizeNonInteractiveDoesNotRefuseWhenNoPatchesEmitted verifies that
// when no Kustomize patches can be emitted (e.g. all resources are declined), Fix skips
// patch generation without failing or prompting for existing files.
func TestFix_OutputKustomizeNonInteractiveDoesNotRefuseWhenNoPatchesEmitted(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableContainerHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-kust")
	require.NoError(t, os.MkdirAll(kustDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(kustDir, "kustomization.yaml"), []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"), 0600))

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)
}

func getGeneratedPatchFileName(t *testing.T, reportPath string, valuesFile string) string {
	tempDir := t.TempDir()
	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: tempDir,
		NoConfirm:    true,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{valuesFile},
		},
	})
	require.NoError(t, err)
	entries, err := os.ReadDir(tempDir)
	require.NoError(t, err)
	for _, e := range entries {
		name := e.Name()
		if name != "base.yaml" && name != "kustomization.yaml" && strings.HasSuffix(name, ".yaml") {
			return name
		}
	}
	t.Fatalf("no patch file found in %s", tempDir)
	return ""
}

// TestFix_OutputKustomizeRefusesNonEmptyDirWithGeneratedPatchWithoutNoConfirm verifies that
// when a non-empty directory contains a same-named generated patch but neither base.yaml nor
// kustomization.yaml, Fix refuses to overwrite the patch without --no-confirm.
func TestFix_OutputKustomizeRefusesNonEmptyDirWithGeneratedPatchWithoutNoConfirm(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-kust-patch")
	require.NoError(t, os.MkdirAll(kustDir, 0700))

	patchFileName := getGeneratedPatchFileName(t, reportPath, filepath.Join(dir, "values.yaml"))
	existingPatchContent := "ORIGINAL_PATCH_CONTENT"
	patchPath := filepath.Join(kustDir, patchFileName)
	require.NoError(t, os.WriteFile(patchPath, []byte(existingPatchContent), 0600))

	// Ensure neither base.yaml nor kustomization.yaml exists in kustDir
	require.NoFileExists(t, filepath.Join(kustDir, "base.yaml"))
	require.NoFileExists(t, filepath.Join(kustDir, "kustomization.yaml"))

	ks := &Kubescape{Ctx: context.Background()}

	// 1. Without --no-confirm: Fix must refuse to overwrite the existing patch
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already contains Kustomize files; pass --no-confirm to overwrite them")

	// Ensure original patch file was preserved and no base/kustomization were written
	content, readErr := os.ReadFile(patchPath)
	require.NoError(t, readErr)
	assert.Equal(t, existingPatchContent, string(content))
	assert.NoFileExists(t, filepath.Join(kustDir, "base.yaml"))
	assert.NoFileExists(t, filepath.Join(kustDir, "kustomization.yaml"))

	// 2. With --no-confirm: Fix succeeds and overwrites the patch
	err = ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		NoConfirm:    true,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	content, readErr = os.ReadFile(patchPath)
	require.NoError(t, readErr)
	assert.NotEqual(t, existingPatchContent, string(content))
	assert.FileExists(t, filepath.Join(kustDir, "base.yaml"))
	assert.FileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
}

// TestFix_OutputKustomizeInteractivePromptOverwritesWhenConfirmed verifies that
// when Kustomize patch files exist and stdin is a terminal, answering 'y' overwrites them.
func TestFix_OutputKustomizeInteractivePromptOverwritesWhenConfirmed(t *testing.T) {
	prevIsTerminal := isTerminal
	t.Cleanup(func() { isTerminal = prevIsTerminal })
	isTerminal = func(uintptr) bool { return true }

	originalStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { os.Stdin = originalStdin })
	os.Stdin = r

	_, err = w.WriteString("y\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-kust-patch")
	require.NoError(t, os.MkdirAll(kustDir, 0700))

	patchFileName := getGeneratedPatchFileName(t, reportPath, filepath.Join(dir, "values.yaml"))
	existingPatchContent := "ORIGINAL_PATCH_CONTENT"
	patchPath := filepath.Join(kustDir, patchFileName)
	require.NoError(t, os.WriteFile(patchPath, []byte(existingPatchContent), 0600))

	ks := &Kubescape{Ctx: context.Background()}
	err = ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	content, readErr := os.ReadFile(patchPath)
	require.NoError(t, readErr)
	assert.NotEqual(t, existingPatchContent, string(content))
	assert.FileExists(t, filepath.Join(kustDir, "base.yaml"))
	assert.FileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
}

// TestFix_OutputKustomizeInteractivePromptCancelsWhenDeclined verifies that
// when Kustomize patch files exist and stdin is a terminal, answering 'n' cancels generation.
func TestFix_OutputKustomizeInteractivePromptCancelsWhenDeclined(t *testing.T) {
	prevIsTerminal := isTerminal
	t.Cleanup(func() { isTerminal = prevIsTerminal })
	isTerminal = func(uintptr) bool { return true }

	originalStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { os.Stdin = originalStdin })
	os.Stdin = r

	_, err = w.WriteString("n\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-kust-patch")
	require.NoError(t, os.MkdirAll(kustDir, 0700))

	patchFileName := getGeneratedPatchFileName(t, reportPath, filepath.Join(dir, "values.yaml"))
	existingPatchContent := "ORIGINAL_PATCH_CONTENT"
	patchPath := filepath.Join(kustDir, patchFileName)
	require.NoError(t, os.WriteFile(patchPath, []byte(existingPatchContent), 0600))

	ks := &Kubescape{Ctx: context.Background()}
	err = ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.NoError(t, err)

	content, readErr := os.ReadFile(patchPath)
	require.NoError(t, readErr)
	assert.Equal(t, existingPatchContent, string(content))
	assert.NoFileExists(t, filepath.Join(kustDir, "base.yaml"))
	assert.NoFileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
}

// TestFix_OutputKustomizeRefusesNonEmptyDirWithArbitraryFileWithoutNoConfirm verifies that
// when an output directory contains an arbitrary non-Kustomize file, Fix refuses it without --no-confirm.
func TestFix_OutputKustomizeRefusesNonEmptyDirWithArbitraryFileWithoutNoConfirm(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-arbitrary-dir")
	require.NoError(t, os.MkdirAll(kustDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(kustDir, "my-note.txt"), []byte("preserve me"), 0600))

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:   reportPath,
		KustomizeDir: kustDir,
		HelmValueOptions: cautils.HelmValueOptions{
			ValueFiles: []string{filepath.Join(dir, "values.yaml")},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not empty; pass --no-confirm to write into it anyway")
	assert.FileExists(t, filepath.Join(kustDir, "my-note.txt"))
	assert.NoFileExists(t, filepath.Join(kustDir, "base.yaml"))
	assert.NoFileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
}

func buildClusterReport(t *testing.T, dir string) string {
	t.Helper()
	return buildClusterReportFrom(t, dir, "v4.0.24")
}

// buildClusterReportFrom writes a cluster report that names version as the
// release which made it.
func buildClusterReportFrom(t *testing.T, dir, version string) string {
	t.Helper()

	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "nginx",
			"namespace": "default",
		},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":            "nginx",
							"image":           "nginx:latest",
							"securityContext": map[string]any{"privileged": true},
						},
					},
				},
			},
		},
	}
	resource := reporthandling.Resource{
		ResourceID: "/apps/v1/default/Deployment/nginx",
		Object:     obj,
	}

	result := resourcesresults.Result{
		ResourceID:  resource.GetID(),
		RawResource: &resource,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0057",
				Name:      "Privileged container",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{
						Name:   "rule-privileged",
						Status: apis.StatusFailed,
						Paths: []armotypes.PosturePaths{
							{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
						},
					},
				},
			},
		},
	}

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Cluster, KubescapeVersion: version},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{ContextName: "kind-kind"},
			},
		},
		Results:   []resourcesresults.Result{result},
		Resources: []reporthandling.Resource{resource},
	}

	return writeReportFile(t, dir, report)
}

func TestFix_HonorsWriterForClusterFixes(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildClusterReport(t, dir)

	ks := NewKubescape(context.Background())
	var buf bytes.Buffer
	err := ks.Fix(&metav1.FixInfo{
		ReportFile: reportPath,
		Writer:     &buf,
	})
	require.NoError(t, err)

	out := buf.String()
	assert.Contains(t, out, "# default/Deployment/nginx")
	assert.Contains(t, out, "privileged: false")
}

func TestFix_ClusterFixHonorsOutputDirOverWriter(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildClusterReport(t, dir)

	outputDir := filepath.Join(dir, "fixes")
	ks := NewKubescape(context.Background())
	var buf bytes.Buffer
	err := ks.Fix(&metav1.FixInfo{
		ReportFile: reportPath,
		OutputDir:  outputDir,
		Writer:     &buf,
	})
	require.NoError(t, err)

	assert.Empty(t, buf.String(), "writer buffer must remain empty when output directory is specified")
	entries, err := os.ReadDir(outputDir)
	require.NoError(t, err)
	assert.NotEmpty(t, entries)
}

func TestIsAffirmative(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"y", true},
		{"Y", true},
		{"yes", true},
		{"YES", true},
		{"Yes", true},
		{"  yes  ", true},
		{"  y  ", true},
		{"n", false},
		{"no", false},
		{"NO", false},
		{"", false},
		{"   ", false},
		{"random", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.want, isAffirmative(tt.input))
		})
	}
}

// TestFix_OutputKustomizeInteractiveConfirmYes verifies that entering "yes" at the interactive
// confirmation prompt allows overwriting existing Kustomize files.
func TestFix_OutputKustomizeInteractiveConfirmYes(t *testing.T) {
	for _, affirmative := range []string{"yes", "y", "YES", "Y"} {
		t.Run(affirmative, func(t *testing.T) {
			dir := t.TempDir()
			reportPath := buildFixableHelmReport(t, dir)
			kustDir := filepath.Join(t.TempDir(), "existing-kust")
			require.NoError(t, os.MkdirAll(kustDir, 0700))
			origKust := []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n# original\n")
			require.NoError(t, os.WriteFile(filepath.Join(kustDir, "kustomization.yaml"), origKust, 0600))

			ks := &Kubescape{Ctx: context.Background()}
			withStdin(t, affirmative+"\n", func() {
				err := ks.Fix(&metav1.FixInfo{
					ReportFile:   reportPath,
					KustomizeDir: kustDir,
					HelmValueOptions: cautils.HelmValueOptions{
						ValueFiles: []string{filepath.Join(dir, "values.yaml")},
					},
				})
				require.NoError(t, err)
			})

			assert.FileExists(t, filepath.Join(kustDir, "base.yaml"))
			assert.FileExists(t, filepath.Join(kustDir, "kustomization.yaml"))
		})
	}
}

// TestFix_OutputKustomizeInteractiveDeclineNo verifies that entering "no" at the interactive
// confirmation prompt cancels Kustomize patch generation without error or modifying existing files.
func TestFix_OutputKustomizeInteractiveDeclineNo(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableHelmReport(t, dir)
	kustDir := filepath.Join(t.TempDir(), "existing-kust")
	require.NoError(t, os.MkdirAll(kustDir, 0700))
	origKust := []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n# original\n")
	require.NoError(t, os.WriteFile(filepath.Join(kustDir, "kustomization.yaml"), origKust, 0600))

	ks := &Kubescape{Ctx: context.Background()}
	withStdin(t, "no\n", func() {
		err := ks.Fix(&metav1.FixInfo{
			ReportFile:   reportPath,
			KustomizeDir: kustDir,
			HelmValueOptions: cautils.HelmValueOptions{
				ValueFiles: []string{filepath.Join(dir, "values.yaml")},
			},
		})
		require.NoError(t, err)
	})

	content, err := os.ReadFile(filepath.Join(kustDir, "kustomization.yaml"))
	require.NoError(t, err)
	assert.Equal(t, string(origKust), string(content))
	assert.NoFileExists(t, filepath.Join(kustDir, "base.yaml"))
}

// TestFix_HelmValuesRefusesAFixedCopyDestination: one run can write a Helm
// values file and fixed copies. When the values path is a copy's destination,
// both exports want the same file: the run is refused before either is
// written, instead of the copy replacing the values YAML.
func TestFix_HelmValuesRefusesAFixedCopyDestination(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildFixableReport(t, dir)
	outputDir := filepath.Join(t.TempDir(), "fixed")
	colliding := filepath.Join(outputDir, "deploy.yaml")

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir, HelmValuesFile: colliding})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "different path")
	assert.NoFileExists(t, colliding, "nothing is written when the two exports collide")
	assert.NoFileExists(t, filepath.Join(dir, "deploy.yaml.bak"))
}

// TestCheckCompanionCollisionsRefusesTwoOutputsOfOneRun: the values file and a
// post-renderer script can name the same file. The run is refused before any
// of them is written.
func TestCheckCompanionCollisionsRefusesTwoOutputsOfOneRun(t *testing.T) {
	dir := t.TempDir()
	fixInfo := &metav1.FixInfo{
		KustomizeDir:    dir,
		PostRendererDir: dir,
		HelmValuesFile:  filepath.Join(dir, "renderer.sh"),
	}

	err := checkCompanionCollisions(fixInfo, nil, nil, nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "renderer.sh")
}

// TestCheckCompanionCollisionsRefusesAValuesFileOnAFixedCopy: the values file
// must not name a destination the fixed copies write.
func TestCheckCompanionCollisionsRefusesAValuesFileOnAFixedCopy(t *testing.T) {
	dir := t.TempDir()
	fixInfo := &metav1.FixInfo{HelmValuesFile: filepath.Join(dir, "deploy.yaml")}
	fixedCopies := map[string]string{"deploy.yaml": filepath.Join(dir, "deploy.yaml")}

	err := checkCompanionCollisions(fixInfo, nil, fixedCopies, nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "fixed copy")
}

func TestCheckCompanionCollisionsRefusesAnOverlayPatchOnTheValuesFile(t *testing.T) {
	dir := t.TempDir()
	valuesFile := filepath.Join(dir, "patches", "deploy-patch.yaml")
	fixInfo := &metav1.FixInfo{HelmValuesFile: valuesFile}

	err := checkCompanionCollisions(fixInfo, nil, nil, []string{valuesFile})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "--output-helm-values")
}

func TestCheckCompanionCollisionsAllowsAnOverlayPatchBesideAFixedCopy(t *testing.T) {
	dir := t.TempDir()
	fixInfo := &metav1.FixInfo{HelmValuesFile: filepath.Join(dir, "values.yaml")}
	// The overlay patch is written under --output-dir, beside the fixed copies
	// of the same tree; that is its normal destination, not a collision.
	fixedCopies := map[string]string{
		"deploy.yaml": filepath.Join(dir, "deploy.yaml"),
	}
	overlayOutputs := []string{filepath.Join(dir, "patches", "deploy-patch.yaml")}

	assert.NoError(t, checkCompanionCollisions(fixInfo, nil, fixedCopies, overlayOutputs))
}

// TestCheckCompanionCollisionsAllowsDistinctOutputs keeps the valid case
// working: a values file, a patch and a fixed copy in different files.
func TestCheckCompanionCollisionsAllowsDistinctOutputs(t *testing.T) {
	dir := t.TempDir()
	fixInfo := &metav1.FixInfo{
		HelmValuesFile: filepath.Join(dir, "values.yaml"),
		OutputPatch:    filepath.Join(dir, "changes.diff"),
	}
	fixedCopies := map[string]string{"deploy.yaml": filepath.Join(dir, "deploy.yaml")}

	assert.NoError(t, checkCompanionCollisions(fixInfo, nil, fixedCopies, nil))
}

// End-to-end: a chart scanned with non-default Helm values (--set mode=production)
// must not be verified against defaults. fix refuses until the same scan-time
// options are supplied, then writes the verified override.
func TestFix_HelmValuesRequiresScanRenderOptions(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: demo-chart\nversion: 0.1.0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("mode: development\nsecurityContext:\n  privileged: true\n"), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0750))
	deploymentYaml := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo-helm
  namespace: default
spec:
  replicas: {{ if eq .Values.mode "production" }}3{{ else }}1{{ end }}
  template:
    spec:
      containers:
      - name: demo
        image: nginx
        securityContext:
          privileged: {{ .Values.securityContext.privileged }}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(deploymentYaml), 0600))

	helmObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo-helm", "namespace": "default"},
		"spec": map[string]any{
			"replicas": float64(3),
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":            "demo",
							"image":           "nginx",
							"securityContext": map[string]any{"privileged": true},
						},
					},
				},
			},
		},
	}
	helmRes := reporthandling.Resource{
		Object: helmObj,
		Source: &reporthandling.Source{
			FileType:         reporthandling.SourceTypeHelmChart,
			HelmPath:         dir,
			HelmChartName:    "demo-chart",
			HelmTemplateFile: "templates/deployment.yaml",
			HelmValuesPaths:  []string{"mode", "securityContext.privileged"},
		},
	}
	helmRes.ResourceID = helmRes.GetID()
	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Resources: []reporthandling.Resource{helmRes},
		Results: []resourcesresults.Result{
			{
				ResourceID: helmRes.ResourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0057",
						Name:      "Privileged container",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "rule-privileged",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{FixPath: armotypes.FixPath{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}},
								},
							},
						},
					},
				},
			},
		},
	}
	reportPath := writeReportFile(t, dir, report)
	out := filepath.Join(t.TempDir(), "proposed-values.yaml")

	ks := &Kubescape{Ctx: context.Background()}
	err := ks.Fix(&metav1.FixInfo{
		ReportFile:       reportPath,
		HelmValuesFile:   out,
		NoConfirm:        true,
		HelmValueOptions: cautils.HelmValueOptions{},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match the scan report")
	assert.NoFileExists(t, out)

	err = ks.Fix(&metav1.FixInfo{
		ReportFile:       reportPath,
		HelmValuesFile:   out,
		NoConfirm:        true,
		HelmValueOptions: cautils.HelmValueOptions{Values: []string{"mode=production"}},
	})
	require.NoError(t, err)
	content, readErr := os.ReadFile(out)
	require.NoError(t, readErr)
	assert.Contains(t, string(content), "privileged: false")
}

func TestFix_LegacyClusterReportRefusesAUsedOutputDir(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildClusterReportFrom(t, dir, "v4.0.23")
	outputDir := t.TempDir()
	stale := filepath.Join(outputDir, "default_Deployment_nginx.yaml")
	require.NoError(t, os.WriteFile(stale, []byte("stale"), 0600))

	ks := NewKubescape(context.Background())
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not empty")
	assert.FileExists(t, stale)
}

func TestFix_LegacyClusterReportWritesNothing(t *testing.T) {
	for _, noConfirm := range []bool{false, true} {
		t.Run(fmt.Sprintf("noConfirm=%v", noConfirm), func(t *testing.T) {
			dir := t.TempDir()
			reportPath := buildClusterReportFrom(t, dir, "v4.0.23")
			outputDir := filepath.Join(dir, "fixes")

			ks := NewKubescape(context.Background())
			require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir, NoConfirm: noConfirm}))

			entries, err := os.ReadDir(outputDir)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

func TestFix_OutputPatchRefusesALegacyClusterReport(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildClusterReportFrom(t, dir, "v4.0.23")
	patchPath := filepath.Join(t.TempDir(), "remediation.patch")

	ks := NewKubescape(context.Background())
	err := ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputPatch: patchPath, NoConfirm: true})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "--output-patch")
	assert.NoFileExists(t, patchPath)
}

// A reused output directory can hold the manifest of a workload that this run
// skips. The user must not be told to apply the whole directory then.
func TestFix_ClusterOutputDirWithEarlierManifestsNamesOnlyThisRun(t *testing.T) {
	dir := t.TempDir()
	reportPath := buildClusterReportFrom(t, dir, "v4.0.23")

	// A Role has no containers, so a legacy report can still fix it.
	raw, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	var report reporthandlingv2.PostureReport
	require.NoError(t, json.Unmarshal(raw, &report))
	role := reporthandling.Resource{
		ResourceID: "rbac.authorization.k8s.io/v1/default/Role/reader",
		Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "Role",
			"metadata":   map[string]any{"name": "reader", "namespace": "default"},
			"rules":      []any{map[string]any{"verbs": []any{"*"}}},
		},
	}
	report.Results = append(report.Results, resourcesresults.Result{
		ResourceID:  role.GetID(),
		RawResource: &role,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
			ControlID: "C-0187",
			Name:      "Wildcard use in Roles",
			Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name:   "rule-wildcard",
				Status: apis.StatusFailed,
				Paths:  []armotypes.PosturePaths{{FixPath: armotypes.FixPath{Path: "rules[0].verbs[0]", Value: "get"}}},
			}},
		}},
	})
	report.Resources = append(report.Resources, role)
	reportPath = writeReportFile(t, dir, &report)

	outputDir := filepath.Join(dir, "fixes")
	require.NoError(t, os.MkdirAll(outputDir, 0700))
	stale := filepath.Join(outputDir, "earlier-deployment.yaml")
	require.NoError(t, os.WriteFile(stale, []byte("kind: Deployment\n"), 0600))

	logs := captureLoggerOutput(t)
	ks := NewKubescape(context.Background())
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir, NoConfirm: true}))

	entries, err := os.ReadDir(outputDir)
	require.NoError(t, err)
	require.Len(t, entries, 2, "only the Role is written beside the earlier file")
	var written string
	for _, entry := range entries {
		if entry.Name() != filepath.Base(stale) {
			written = filepath.Join(outputDir, entry.Name())
		}
	}

	out := logs()
	assert.Contains(t, out, "not from this run")
	assert.Contains(t, out, filepath.Base(stale))
	quote := "'"
	if runtime.GOOS == "windows" {
		quote = `"`
	}
	assert.Contains(t, out, "apply only those with: kubectl apply -f "+quote+written+quote)
	assert.NotContains(t, out, "kubectl apply -f "+quote+outputDir+quote)
}

// local/link/.. is local once cleaned, but the system reads it as the parent of
// the link's target. A stale manifest in the directory that is written to must
// be seen either way.
func TestFix_ClusterOutputDirThroughSymlinkParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves .. before it follows links")
	}
	dir := t.TempDir()
	reportPath := buildClusterReportFrom(t, dir, "v4.0.24")
	local, actual := filepath.Join(dir, "local"), filepath.Join(dir, "actual")
	require.NoError(t, os.MkdirAll(local, 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(actual, "sub"), 0700))
	require.NoError(t, os.Symlink(filepath.Join(actual, "sub"), filepath.Join(local, "link")))
	require.NoError(t, os.WriteFile(filepath.Join(local, "stale.yaml"), []byte("kind: Deployment\n"), 0600))
	outputDir := local + "/link/.."

	logs := captureLoggerOutput(t)
	ks := NewKubescape(context.Background())
	require.NoError(t, ks.Fix(&metav1.FixInfo{ReportFile: reportPath, OutputDir: outputDir, NoConfirm: true}))

	entries, err := os.ReadDir(actual)
	require.NoError(t, err)
	require.Len(t, entries, 1, "nothing is written beside the link's target")
	manifests, err := filepath.Glob(filepath.Join(local, "*.yaml"))
	require.NoError(t, err)
	require.Len(t, manifests, 2, "the patched manifest is written beside the stale one")

	out := logs()
	assert.Contains(t, out, "do not apply the whole directory: stale.yaml")
	assert.Contains(t, out, "apply only those with: kubectl apply -f '"+local+"/")
	assert.NotContains(t, out, "kubectl apply -f '"+local+"'")
}

// The printed command is meant to be copied, so the shell must read the
// directory as one word.
func TestFix_ClusterOutputDirApplyHintIsQuoted(t *testing.T) {
	const fallback = "then apply that directory with kubectl"

	tests := []struct {
		name        string
		outputDir   string
		wantUnix    string
		wantWindows string
	}{
		{
			name:        "spaces",
			outputDir:   "my fixes",
			wantUnix:    "then apply with: kubectl apply -f 'my fixes'",
			wantWindows: `then apply with: kubectl apply -f "my fixes"`,
		},
		{
			name:        "apostrophe",
			outputDir:   "my team's fixes",
			wantUnix:    `then apply with: kubectl apply -f 'my team'\''s fixes'`,
			wantWindows: `then apply with: kubectl apply -f "my team's fixes"`,
		},
		{
			name:        "comma",
			outputDir:   "my, fixes",
			wantUnix:    fallback,
			wantWindows: fallback,
		},
		{
			name:        "dollar",
			outputDir:   "my $fixes",
			wantUnix:    "then apply with: kubectl apply -f 'my $fixes'",
			wantWindows: fallback,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			reportPath := buildClusterReportFrom(t, dir, "v4.0.24")

			// Use a controlled relative output path so the expected hint
			// does not depend on characters in the system temporary root.
			t.Chdir(dir)

			logs := captureLoggerOutput(t)
			ks := NewKubescape(context.Background())
			require.NoError(t, ks.Fix(&metav1.FixInfo{
				ReportFile: reportPath,
				OutputDir:  tt.outputDir,
				NoConfirm:  true,
			}))

			want := tt.wantUnix
			if runtime.GOOS == "windows" {
				want = tt.wantWindows
			}

			out := logs()
			assert.Contains(t, out, want)

			if want == fallback {
				assert.NotContains(t, out, "then apply with: kubectl apply")
			} else {
				assert.NotContains(t, out, fallback)
			}
		})
	}
}
