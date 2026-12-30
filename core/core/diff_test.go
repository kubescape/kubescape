package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingCloser struct {
	err error
}

func (c failingCloser) Close() error {
	return c.err
}

// writeReport writes raw scan-report JSON to a temp file and returns its path.
func writeReport(t *testing.T, json string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "report-*.json")
	require.NoError(t, err)
	_, err = f.WriteString(json)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return f.Name()
}

// TestDiff_ReturnsNewFailureCount verifies that Diff returns the number of new or incomparable failures at or above the severity threshold.
func TestDiff_ReturnsNewFailureCount(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}},
			{"controlID":"C-LOW","name":"Low","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{
			"C-HIGH":{"scoreFactor":7.0},
			"C-LOW":{"scoreFactor":2.0}
		}}
	}`)

	ks := NewKubescape(context.Background())
	outDir := t.TempDir()

	t.Run("no threshold counts all new failures", func(t *testing.T) {
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base,
			HeadFile: head,
			Format:   "json",
			Output:   filepath.Join(outDir, "all.json"),
		})
		require.NoError(t, err)
		assert.Equal(t, 2, count)
	})

	t.Run("high threshold counts only high+ new failures", func(t *testing.T) {
		out := filepath.Join(outDir, "high.json")
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile:          base,
			HeadFile:          head,
			Format:            "json",
			SeverityThreshold: "high",
			Output:            out,
		})
		require.NoError(t, err)
		assert.Equal(t, 1, count)

		// The deferred writer close must have run: the output file is present and non-empty.
		data, err := os.ReadFile(out)
		require.NoError(t, err)
		assert.NotEmpty(t, data)
	})

	t.Run("no new failures returns zero", func(t *testing.T) {
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: head,
			HeadFile: head,
			Format:   "json",
			Output:   filepath.Join(outDir, "same.json"),
		})
		require.NoError(t, err)
		assert.Equal(t, 0, count)
	})

	t.Run("scope mismatch counts incomparable failures", func(t *testing.T) {
		baseScoped := writeReport(t, `{
			"results":[{"resourceID":"res1","controls":[
				{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
			]}],
			"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}},
			"metadata":{"scanMetadata":{"excludedNamespaces":["kube-system"]}}
		}`)
		headScoped := writeReport(t, `{
			"results":[{"resourceID":"res1","controls":[
				{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
			]}],
			"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}},
			"metadata":{"scanMetadata":{"excludedNamespaces":["kube-system","monitoring"]}}
		}`)

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile:          baseScoped,
			HeadFile:          headScoped,
			Format:            "json",
			SeverityThreshold: "high",
			Output:            filepath.Join(outDir, "scope.json"),
		})
		require.NoError(t, err)
		assert.Equal(t, 1, count)
	})
}

// TestDiff_PrettyFormatWritesOutput verifies the pretty-printer output path.
func TestDiff_PrettyFormatWritesOutput(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`)
	ks := NewKubescape(context.Background())
	out := filepath.Join(t.TempDir(), "pretty.out")
	count, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "pretty-printer",
		Output:   out,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Contains(t, string(data), "New failures")
}

func TestDiff_MachineFormatsWriteExpectedOutputFiles(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`)

	tests := []struct {
		name       string
		format     string
		outputBase string
		wantFile   string
		wantText   string
	}{
		{
			name:       "sarif appends extension",
			format:     "sarif",
			outputBase: "kubescape-diff",
			wantFile:   "kubescape-diff.sarif",
			wantText:   `"version": "2.1.0"`,
		},
		{
			name:       "junit appends extension",
			format:     "junit",
			outputBase: "kubescape-diff",
			wantFile:   "kubescape-diff.xml",
			wantText:   `<testsuites name="Kubescape Diff" tests="1" failures="1" errors="0">`,
		},
		{
			name:       "gitlab-sast appends json extension",
			format:     "gitlab-sast",
			outputBase: "gl-sast-report",
			wantFile:   "gl-sast-report.json",
			wantText:   `"version": "15.2.4"`,
		},
		{
			name:       "summary-json appends json extension",
			format:     "summary-json",
			outputBase: "kubescape-diff-summary",
			wantFile:   "kubescape-diff-summary.json",
			wantText:   `"regressions":`,
		},
		{
			name:       "summary-yaml appends yaml extension",
			format:     "summary-yaml",
			outputBase: "kubescape-diff-summary",
			wantFile:   "kubescape-diff-summary.yaml",
			wantText:   "regressions:",
		},
		{
			name:       "summary-csv appends csv extension",
			format:     "summary-csv",
			outputBase: "kubescape-diff-summary",
			wantFile:   "kubescape-diff-summary.csv",
			wantText:   "section,key,bucket,severity,control_id,control_name,resource_id,count",
		},
		{
			name:       "markdown appends extension",
			format:     "markdown",
			outputBase: "kubescape-diff",
			wantFile:   "kubescape-diff.md",
			wantText:   "# Kubescape Diff Regressions",
		},
		{
			name:       "yaml accepts yml extension",
			format:     "yaml",
			outputBase: "kubescape-diff.yml",
			wantFile:   "kubescape-diff.yml",
			wantText:   "new:",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			outDir := t.TempDir()
			ks := NewKubescape(context.Background())
			count, err := ks.Diff(&metav1.DiffInfo{
				BaseFile: base,
				HeadFile: head,
				Format:   test.format,
				Output:   filepath.Join(outDir, test.outputBase),
			})

			require.NoError(t, err)
			assert.Equal(t, 1, count)

			data, err := os.ReadFile(filepath.Join(outDir, test.wantFile))
			require.NoError(t, err)
			assert.Contains(t, string(data), test.wantText)
		})
	}
}

func TestDiffOutputPath(t *testing.T) {
	tests := []struct {
		name         string
		format       string
		outputFile   string
		want         string
		wantExplicit bool
	}{
		{"empty output stays empty", "sarif", "", "", false},
		{"blank output stays explicit", "sarif", " ", "", true},
		{"whitespace is trimmed", "sarif", " report ", "report.sarif", true},
		{"known extension is appended", "sarif", "report", "report.sarif", true},
		{"existing extension is preserved", "sarif", "report.sarif", "report.sarif", true},
		{"existing extension comparison is case-insensitive", "sarif", "report.SARIF", "report.SARIF", true},
		{"sarif keeps the sarif.json extension SARIF allows", "sarif", "report.sarif.json", "report.sarif.json", true},
		{"markdown keeps the markdown extension", "markdown", "report.markdown", "report.markdown", true},
		{"summary-json appends json extension", "summary-json", "report", "report.json", true},
		{"summary-json preserves json extension", "summary-json", "report.JSON", "report.JSON", true},
		{"summary-yaml appends yaml extension", "summary-yaml", "report", "report.yaml", true},
		{"summary-yaml preserves yaml extension", "summary-yaml", "report.YAML", "report.YAML", true},
		{"summary-yaml preserves yml extension", "summary-yaml", "report.yml", "report.yml", true},
		{"summary-yaml preserves uppercase yml extension", "summary-yaml", "report.YML", "report.YML", true},
		{"summary-csv appends csv extension", "summary-csv", "report", "report.csv", true},
		{"summary-csv preserves csv extension", "summary-csv", "report.CSV", "report.CSV", true},
		{"pretty output path stays exact", "pretty-printer", "pretty.out", "pretty.out", true},
		{"yaml accepts yml", "yaml", "report.yml", "report.yml", true},
		{"yaml accepts uppercase yml", "yaml", "report.YML", "report.YML", true},
		{"yaml accepts mixed case yml", "yaml", "report.Yml", "report.Yml", true},
		{"unknown format is untouched", "unknown", "report", "report", true},
		{"stdout sink resolves to no file", "json", os.Stdout.Name(), "", false},
		{"pretty stdout sink resolves to no file", "pretty-printer", os.Stdout.Name(), "", false},
		{"devnull sink keeps exact path", "sarif", os.DevNull, os.DevNull, true},
		{"summary-json stdout sink resolves to no file", "summary-json", os.Stdout.Name(), "", false},
		{"trailing separator writes inside the directory", "json", "out/", "out/diff.json", true},
		{"trailing separator with summary format", "summary-yaml", " out/ ", "out/diff.yaml", true},
		{"trailing separator with pretty output", "pretty-printer", "out/", "out/diff", true},
		{"trailing separator keeps parent components", "json", "out/link/../", "out/link/../diff.json", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, gotExplicit := diffOutputPath(test.format, test.outputFile)
			assert.Equal(t, test.want, got)
			assert.Equal(t, test.wantExplicit, gotExplicit)
		})
	}
}

// TestDiffOutputPath_DirectoryThroughSymlinkParent: "link/../" must resolve on
// the filesystem, through the symlink, not be cleaned lexically to the
// directory that holds the link.
func TestDiffOutputPath_ExistingDirectoryWithoutTrailingSlash(t *testing.T) {
	dir := t.TempDir()
	got, explicit := diffOutputPath("json", dir)
	require.True(t, explicit)
	assert.Equal(t, filepath.Join(dir, "diff.json"), got)

	gotYaml, explicitYaml := diffOutputPath("summary-yaml", dir)
	require.True(t, explicitYaml)
	assert.Equal(t, filepath.Join(dir, "diff.yaml"), gotYaml)
}

func TestDiffOutputPath_DirectoryThroughSymlinkParent(t *testing.T) {
	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	reports := filepath.Join(storage, "reports")
	work := filepath.Join(root, "work")
	require.NoError(t, os.MkdirAll(reports, 0o755))
	require.NoError(t, os.MkdirAll(work, 0o755))
	// Windows normalizes "link\.." in the path string before it reaches the
	// filesystem, so this only holds on Unix.
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves \"..\" lexically, before following symlinks")
	}
	if err := os.Symlink(reports, filepath.Join(work, "link")); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}

	// Built by hand: filepath.Join would clean "link/.." away before the test.
	sep := string(filepath.Separator)
	got, explicit := diffOutputPath("json", work+sep+"link"+sep+".."+sep)
	require.True(t, explicit)

	f, err := os.Create(got)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	assert.FileExists(t, filepath.Join(storage, "diff.json"))
	assert.NoFileExists(t, filepath.Join(work, "diff.json"))
}

// TestDiff_StdoutSinkWritesThroughExistingStdout checks the writer behind the
// stdout sink, not just the path it resolves to: the diff must go through the
// descriptor os.Stdout already holds, appending to whatever stdout was
// redirected to instead of reopening and truncating that path, and the
// borrowed descriptor must still be usable after Diff returns.
func TestDiff_StdoutSinkWritesThroughExistingStdout(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`)

	const prelude = "written before the diff\n"
	redirect := filepath.Join(t.TempDir(), "redirected-stdout")
	require.NoError(t, os.WriteFile(redirect, []byte(prelude), 0o600))
	fakeStdout, err := os.OpenFile(redirect, os.O_WRONLY|os.O_APPEND, 0o600)
	require.NoError(t, err)

	realStdout := os.Stdout
	os.Stdout = fakeStdout
	defer func() {
		os.Stdout = realStdout
		_ = fakeStdout.Close()
	}()

	ks := NewKubescape(context.Background())
	count, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "json",
		Output:   os.Stdout.Name(),
	})
	require.NoError(t, err)
	assert.Equal(t, 1, count)

	// Diff borrowed this descriptor, so it must not have closed it.
	_, err = os.Stdout.WriteString("written after the diff\n")
	require.NoError(t, err, "Diff closed the process stdout descriptor")

	require.NoError(t, fakeStdout.Sync())
	data, err := os.ReadFile(redirect)
	require.NoError(t, err)
	written := string(data)
	assert.True(t, strings.HasPrefix(written, prelude), "stdout redirection was truncated: %q", written)
	assert.Contains(t, written, "C-HIGH")
	assert.Contains(t, written, "written after the diff")
}

func TestDiff_ExplicitOutputSetupFailureIsReturned(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)

	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("not a directory"), 0o600))

	ks := NewKubescape(context.Background())
	_, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "pretty-printer",
		Output:   filepath.Join(blocker, "diff.out"),
	})
	require.ErrorContains(t, err, "opening diff output")
}

func TestDiff_PrettyWriteFailureIsReturned(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("requires /dev/full")
	}

	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`)

	ks := NewKubescape(context.Background())
	_, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "pretty-printer",
		Output:   "/dev/full",
	})
	require.ErrorContains(t, err, "writing pretty diff")
}

func TestCloseDiffOutput_JoinsCloseError(t *testing.T) {
	writeErr := errors.New("write failed")
	closeErr := errors.New("close failed")

	err := closeDiffOutput(failingCloser{err: closeErr}, writeErr)
	require.ErrorIs(t, err, writeErr)
	require.ErrorIs(t, err, closeErr)
}

const (
	imageReportBase = `{"matches":[
		{"vulnerability":{"id":"CVE-OLD","severity":"High","fix":{"versions":[]}},"artifact":{"name":"openssl","version":"3.0.1","type":"apk"}}
	],"source":{"target":{"userInput":"app:1.0"}}}`
	imageReportHead = `{"matches":[
		{"vulnerability":{"id":"CVE-NEW-HIGH","severity":"High","fix":{"versions":["2.0"]}},"artifact":{"name":"curl","version":"1.0","type":"apk"}},
		{"vulnerability":{"id":"CVE-NEW-LOW","severity":"Low","fix":{"versions":[]}},"artifact":{"name":"zlib","version":"1.2","type":"apk"}}
	],"source":{"target":{"userInput":"app:1.1"}}}`
	postureReport = `{"results":[],"summaryDetails":{"controls":{}}}`
)

func TestDiff_ImageReportsCompareVulnerabilities(t *testing.T) {
	base := writeReport(t, imageReportBase)
	head := writeReport(t, imageReportHead)
	ks := NewKubescape(context.Background())

	t.Run("counts every new vulnerability without a threshold", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "diff.json")
		count, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "json", Output: output})
		require.NoError(t, err)
		assert.Equal(t, 2, count)

		raw, err := os.ReadFile(output)
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"id": "CVE-NEW-HIGH"`)
		assert.Contains(t, string(raw), `"id": "CVE-OLD"`)
	})

	t.Run("honours the severity threshold", func(t *testing.T) {
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base, HeadFile: head, Format: "json",
			Output: filepath.Join(t.TempDir(), "diff.json"), SeverityThreshold: "high",
		})
		require.NoError(t, err)
		assert.Equal(t, 1, count)
	})

	t.Run("writes markdown for a pull request comment", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "diff.md")
		count, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "markdown", Output: output, SeverityThreshold: "high"})
		require.NoError(t, err)
		assert.Equal(t, 1, count)
		content, err := os.ReadFile(output)
		require.NoError(t, err)
		assert.Contains(t, string(content), "| High | CVE-NEW-HIGH | curl | 1.0 | apk | 2.0 |")
		assert.NotContains(t, string(content), "CVE-NEW-LOW")
	})

	t.Run("writes junit with one failure per new vulnerability", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "diff.xml")
		count, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "junit", Output: output})
		require.NoError(t, err)
		assert.Equal(t, 2, count)
		content, err := os.ReadFile(output)
		require.NoError(t, err)
		assert.Contains(t, string(content), `tests="2" failures="2"`)
		assert.Contains(t, string(content), `name="CVE-NEW-HIGH (curl 1.0) [apk]"`)
	})

	t.Run("writes sarif for code scanning", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "diff.sarif")
		count, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "sarif", Output: output, SeverityThreshold: "high"})
		require.NoError(t, err)
		assert.Equal(t, 1, count)
		content, err := os.ReadFile(output)
		require.NoError(t, err)
		assert.Contains(t, string(content), `"ruleId": "CVE-NEW-HIGH"`)
		assert.NotContains(t, string(content), "CVE-NEW-LOW")
	})

	t.Run("writes a summary that matches the exit count", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "summary.json")
		count, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "summary-json", Output: output, SeverityThreshold: "high"})
		require.NoError(t, err)
		assert.Equal(t, 1, count)
		content, err := os.ReadFile(output)
		require.NoError(t, err)
		var summary diff.VulnerabilitySummary
		require.NoError(t, json.Unmarshal(content, &summary))
		assert.Equal(t, count, summary.Regressions)
		assert.Equal(t, 1, summary.FixableRegressions)
		assert.Equal(t, diff.VulnerabilityBuckets{New: 1, Resolved: 1}, summary.Total)
	})

	t.Run("writes a csv summary", func(t *testing.T) {
		output := filepath.Join(t.TempDir(), "summary.csv")
		_, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "summary-csv", Output: output})
		require.NoError(t, err)
		content, err := os.ReadFile(output)
		require.NoError(t, err)
		assert.Contains(t, string(content), "regressions,all,new,,,,2")
	})

	t.Run("rejects a format the vulnerability diff cannot write", func(t *testing.T) {
		_, err := ks.Diff(&metav1.DiffInfo{BaseFile: base, HeadFile: head, Format: "gitlab-sast"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `format "gitlab-sast" is not supported for image vulnerability reports`)
	})
}

func TestDiff_RejectsMixedReportKinds(t *testing.T) {
	ks := NewKubescape(context.Background())
	_, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: writeReport(t, postureReport),
		HeadFile: writeReport(t, imageReportHead),
		Format:   "json",
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, diff.ErrMixedReportKinds))
}

func TestDiff_UnreadableReportKeepsLoaderError(t *testing.T) {
	ks := NewKubescape(context.Background())

	t.Run("missing base file", func(t *testing.T) {
		_, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: filepath.Join(t.TempDir(), "missing.json"),
			HeadFile: writeReport(t, imageReportHead),
			Format:   "json",
		})
		require.Error(t, err)
		assert.NotErrorIs(t, err, diff.ErrMixedReportKinds)
		assert.Contains(t, err.Error(), "loading base report")
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("missing head file", func(t *testing.T) {
		_, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: writeReport(t, imageReportBase),
			HeadFile: filepath.Join(t.TempDir(), "missing.json"),
			Format:   "json",
		})
		require.Error(t, err)
		assert.NotErrorIs(t, err, diff.ErrMixedReportKinds)
		assert.Contains(t, err.Error(), "loading head report")
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("truncated base file", func(t *testing.T) {
		_, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: writeReport(t, `{"results":[]`),
			HeadFile: writeReport(t, imageReportHead),
			Format:   "json",
		})
		require.Error(t, err)
		assert.NotErrorIs(t, err, diff.ErrMixedReportKinds)
		assert.Contains(t, err.Error(), "loading base report")
	})

	t.Run("truncated head file", func(t *testing.T) {
		_, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: writeReport(t, imageReportBase),
			HeadFile: writeReport(t, `{"results":[]`),
			Format:   "json",
		})
		require.Error(t, err)
		assert.NotErrorIs(t, err, diff.ErrMixedReportKinds)
		assert.Contains(t, err.Error(), "loading head report")
	})
}

func TestDiff_HonorsDiffInfoWriter(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`)

	ks := NewKubescape(context.Background())
	var buf bytes.Buffer
	count, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "json",
		Writer:   &buf,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	assert.Contains(t, buf.String(), "C-HIGH")
}

func TestDiff_ExplicitOutputTakesPrecedenceOverWriter(t *testing.T) {
	base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
	head := writeReport(t, `{
		"results":[{"resourceID":"res1","controls":[
			{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}
		]}],
		"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
	}`)

	ks := NewKubescape(context.Background())
	var buf bytes.Buffer
	outFile := filepath.Join(t.TempDir(), "diff.json")
	count, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "json",
		Output:   outFile,
		Writer:   &buf,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	assert.Empty(t, buf.String(), "writer buffer must remain empty when explicit output file is set")

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assert.Contains(t, string(data), "C-HIGH")
}

func TestDiff_VulnerabilityDiffHonorsWriter(t *testing.T) {
	base := writeReport(t, imageReportBase)
	head := writeReport(t, imageReportHead)

	ks := NewKubescape(context.Background())
	var buf bytes.Buffer
	count, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Format:   "json",
		Writer:   &buf,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	assert.NotEmpty(t, buf.String(), "vulnerability diff must be written to DiffInfo.Writer")
	assert.Contains(t, buf.String(), "CVE-NEW-HIGH")
}

func TestDiff_VulnerabilityDiffDefaultFormat(t *testing.T) {
	base := writeReport(t, imageReportBase)
	head := writeReport(t, imageReportHead)

	ks := NewKubescape(context.Background())
	var buf bytes.Buffer
	count, err := ks.Diff(&metav1.DiffInfo{
		BaseFile: base,
		HeadFile: head,
		Writer:   &buf,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	assert.Contains(t, buf.String(), "New vulnerabilities")
	assert.Contains(t, buf.String(), "CVE-NEW-HIGH")
}

func TestDiff_FormatNormalization(t *testing.T) {
	t.Run("vulnerability diff normalizes uppercase format", func(t *testing.T) {
		base := writeReport(t, imageReportBase)
		head := writeReport(t, imageReportHead)

		ks := NewKubescape(context.Background())
		var buf bytes.Buffer
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base,
			HeadFile: head,
			Format:   "  JSON  ",
			Writer:   &buf,
		})
		require.NoError(t, err)
		assert.Equal(t, 2, count)
		assert.Contains(t, buf.String(), `"id": "CVE-NEW-HIGH"`)
	})

	t.Run("posture diff normalizes uppercase format", func(t *testing.T) {
		base := writeReport(t, `{"results":[],"summaryDetails":{"controls":{}}}`)
		head := writeReport(t, `{
			"results":[{"resourceID":"res1","controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}]}],
			"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}
		}`)

		ks := NewKubescape(context.Background())
		var buf bytes.Buffer
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base,
			HeadFile: head,
			Format:   " JSON ",
			Writer:   &buf,
		})
		require.NoError(t, err)
		assert.Equal(t, 1, count)
		assert.Contains(t, buf.String(), `"controlID": "C-HIGH"`)
	})
}

func TestDiff_OutputSafety(t *testing.T) {
	const baseContent = `{"results":[],"summaryDetails":{"controls":{}}}`
	const headContent = `{"results":[{"resourceID":"res1","controls":[{"controlID":"C-HIGH","name":"High","status":{"status":"failed"}}]}],"summaryDetails":{"controls":{"C-HIGH":{"scoreFactor":7.0}}}}`

	ks := NewKubescape(context.Background())

	t.Run("output matching base report is rejected and preserves file", func(t *testing.T) {
		base := writeReport(t, baseContent)
		head := writeReport(t, headContent)

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base,
			HeadFile: head,
			Format:   "json",
			Output:   base,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite base report")

		content, readErr := os.ReadFile(base)
		require.NoError(t, readErr)
		assert.Equal(t, baseContent, string(content), "base report must not be truncated or overwritten")
	})

	t.Run("output matching head report is rejected and preserves file", func(t *testing.T) {
		base := writeReport(t, baseContent)
		head := writeReport(t, headContent)

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base,
			HeadFile: head,
			Format:   "json",
			Output:   head,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		content, readErr := os.ReadFile(head)
		require.NoError(t, readErr)
		assert.Equal(t, headContent, string(content), "head report must not be truncated or overwritten")
	})

	t.Run("output matching head report via relative path is rejected", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		relHead := filepath.Join(tempDir, ".", "head.json")
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   relHead,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		content, readErr := os.ReadFile(headPath)
		require.NoError(t, readErr)
		assert.Equal(t, headContent, string(content))
	})

	t.Run("output resolving to head report without extension is rejected", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		// Without extension, Format "json" appends ".json"
		noExtHead := filepath.Join(tempDir, "head")
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   noExtHead,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")
	})

	t.Run("output matching head report via symlink is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require admin privileges on windows")
		}
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		symlinkPath := filepath.Join(tempDir, "symlink_head.json")
		require.NoError(t, os.Symlink(headPath, symlinkPath))

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   symlinkPath,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		content, readErr := os.ReadFile(headPath)
		require.NoError(t, readErr)
		assert.Equal(t, headContent, string(content))
	})

	t.Run("output matching base report via hardlink is rejected", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		hardlinkPath := filepath.Join(tempDir, "hardlink_base.json")
		require.NoError(t, os.Link(basePath, hardlinkPath))

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   hardlinkPath,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite base report")

		content, readErr := os.ReadFile(basePath)
		require.NoError(t, readErr)
		assert.Equal(t, baseContent, string(content))
	})

	t.Run("vulnerability report diff matching head report is rejected", func(t *testing.T) {
		base := writeReport(t, imageReportBase)
		head := writeReport(t, imageReportHead)

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: base,
			HeadFile: head,
			Format:   "json",
			Output:   head,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		content, readErr := os.ReadFile(head)
		require.NoError(t, readErr)
		assert.Equal(t, imageReportHead, string(content))
	})

	t.Run("output reaching base report via missing parent directory and .. is rejected", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		missingDir := filepath.Join(tempDir, "missing")
		aliasBase := missingDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "base.json"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   aliasBase,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite base report")

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "missing directory must not be created when output is rejected")

		content, readErr := os.ReadFile(basePath)
		require.NoError(t, readErr)
		assert.Equal(t, baseContent, string(content))
	})

	t.Run("output reaching head report via missing parent directory without extension is rejected", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		missingDir := filepath.Join(tempDir, "missing")
		aliasNoExtHead := missingDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "head"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   aliasNoExtHead,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		content, readErr := os.ReadFile(headPath)
		require.NoError(t, readErr)
		assert.Equal(t, headContent, string(content))
	})

	t.Run("output reaching base report via symlinked parent, .., and missing parent is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves \"..\" lexically before following symlinks")
		}
		tempDir := t.TempDir()
		realDir := filepath.Join(tempDir, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(tempDir, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		basePath := filepath.Join(realDir, "base.json")
		headPath := filepath.Join(realDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		aliasThroughLink := filepath.Join(workDir, "link") + "/../missing/../base.json"
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   aliasThroughLink,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite base report")

		_, statErr := os.Stat(filepath.Join(realDir, "missing"))
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		content, readErr := os.ReadFile(basePath)
		require.NoError(t, readErr)
		assert.Equal(t, baseContent, string(content))
	})

	t.Run("vulnerability report diff reaching head report via missing parent directory and .. is rejected", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(imageReportBase), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(imageReportHead), 0o600))

		missingDir := filepath.Join(tempDir, "missing")
		aliasHead := missingDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "head.json"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   aliasHead,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		content, readErr := os.ReadFile(headPath)
		require.NoError(t, readErr)
		assert.Equal(t, imageReportHead, string(content))
	})

	t.Run("output via missing parent directory to distinct file succeeds and preserves inputs", func(t *testing.T) {
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		distinctOut := filepath.Join(tempDir, "missing") + string(filepath.Separator) + ".." + string(filepath.Separator) + "diff-out.json"
		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   distinctOut,
		})
		require.NoError(t, err)
		assert.Equal(t, 1, count)

		outBytes, readErr := os.ReadFile(filepath.Join(tempDir, "diff-out.json"))
		require.NoError(t, readErr)
		assert.Contains(t, string(outBytes), `"controlID": "C-HIGH"`)

		gotBase, err := os.ReadFile(basePath)
		require.NoError(t, err)
		assert.Equal(t, baseContent, string(gotBase))

		gotHead, err := os.ReadFile(headPath)
		require.NoError(t, err)
		assert.Equal(t, headContent, string(gotHead))
	})

	t.Run("output reaching dangling symlink resolved after missing parent creation is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves \"..\" lexically before following symlinks")
		}
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		linkPath := filepath.Join(tempDir, "link.json")
		// Dangling target becomes valid once missing/ is created by the writer.
		if err := os.Symlink("missing/../base.json", linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		missingDir := filepath.Join(tempDir, "missing")
		outputPath := missingDir + "/../link.json"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   outputPath,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite base report")

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "missing directory must not be created when dangling symlink resolves to input")

		content, readErr := os.ReadFile(basePath)
		require.NoError(t, readErr)
		assert.Equal(t, baseContent, string(content))
	})

	t.Run("chained dangling directory and file symlinks resolving to head report are rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves \"..\" lexically before following symlinks")
		}
		tempDir := t.TempDir()
		realDir := filepath.Join(tempDir, "real")
		require.NoError(t, os.MkdirAll(realDir, 0o755))
		basePath := filepath.Join(realDir, "base.json")
		headPath := filepath.Join(realDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		dirLink := filepath.Join(tempDir, "dirlink")
		if err := os.Symlink("missing/../real", dirLink); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		fileLink := filepath.Join(tempDir, "chain.json")
		require.NoError(t, os.Symlink("dirlink/head.json", fileLink))

		missingDir := filepath.Join(tempDir, "missing")
		outputPath := missingDir + "/../chain.json"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   outputPath,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		content, readErr := os.ReadFile(headPath)
		require.NoError(t, readErr)
		assert.Equal(t, headContent, string(content))
	})

	t.Run("symlink loop through missing parent terminates safely and rejects output", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves \"..\" lexically before following symlinks")
		}
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		loopA := filepath.Join(tempDir, "loop-a.json")
		loopB := filepath.Join(tempDir, "loop-b.json")
		if err := os.Symlink("missing/../loop-b.json", loopA); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		require.NoError(t, os.Symlink("missing/../loop-a.json", loopB))

		missingDir := filepath.Join(tempDir, "missing")
		outputPath := missingDir + "/../loop-a.json"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   outputPath,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "missing directory must not be created on symlink loop")

		gotBase, err := os.ReadFile(basePath)
		require.NoError(t, err)
		assert.Equal(t, baseContent, string(gotBase))
	})

	t.Run("vulnerability report diff reaching dangling symlink resolved after missing parent creation is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows resolves \"..\" lexically before following symlinks")
		}
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(imageReportBase), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(imageReportHead), 0o600))

		linkPath := filepath.Join(tempDir, "link.json")
		if err := os.Symlink("missing/../head.json", linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		missingDir := filepath.Join(tempDir, "missing")
		outputPath := missingDir + "/../link.json"

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   outputPath,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "would overwrite head report")

		_, statErr := os.Stat(missingDir)
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		gotHead, readErr := os.ReadFile(headPath)
		require.NoError(t, readErr)
		assert.Equal(t, imageReportHead, string(gotHead))
	})

	t.Run("output whose path reads like a loop error is written", func(t *testing.T) {
		for name, rel := range map[string]string{
			"file name":   "too many links.json",
			"folder name": filepath.Join("too many links", "diff.json"),
		} {
			t.Run(name, func(t *testing.T) {
				tempDir := t.TempDir()
				require.NoError(t, os.MkdirAll(filepath.Join(tempDir, "too many links"), 0o700))
				outputPath := filepath.Join(tempDir, rel)

				_, err := ks.Diff(&metav1.DiffInfo{
					BaseFile: writeReport(t, baseContent),
					HeadFile: writeReport(t, headContent),
					Format:   "json",
					Output:   outputPath,
				})
				require.NoError(t, err)
				_, statErr := os.Stat(outputPath)
				assert.NoError(t, statErr, "the diff is written")
			})
		}
	})

	t.Run("direct symlink loop output is rejected safely", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require admin privileges on windows")
		}
		tempDir := t.TempDir()
		basePath := filepath.Join(tempDir, "base.json")
		headPath := filepath.Join(tempDir, "head.json")
		require.NoError(t, os.WriteFile(basePath, []byte(baseContent), 0o600))
		require.NoError(t, os.WriteFile(headPath, []byte(headContent), 0o600))

		loopA := filepath.Join(tempDir, "loop-a.json")
		loopB := filepath.Join(tempDir, "loop-b.json")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		require.NoError(t, os.Symlink(loopA, loopB))

		count, err := ks.Diff(&metav1.DiffInfo{
			BaseFile: basePath,
			HeadFile: headPath,
			Format:   "json",
			Output:   loopA,
		})
		require.Error(t, err)
		assert.Equal(t, 0, count)
		assert.Contains(t, err.Error(), "cannot be resolved safely")
	})
}

func TestIsDiffSymlinkLoopError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "resolver loop", err: errDiffOutputSymlinkLoop, want: true},
		{name: "wrapped resolver loop", err: fmt.Errorf("resolve: %w", errDiffOutputSymlinkLoop), want: true},
		{name: "missing file whose path reads like a loop", err: &os.PathError{Op: "stat", Path: "out/too many links.json", Err: syscall.ENOENT}, want: false},
		{name: "other error whose text reads like a loop", err: errors.New("too many links"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isDiffSymlinkLoopError(tt.err))
		})
	}
}

func TestDiff_NilDiffInfoReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	failures, err := ks.Diff(nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized diff parameters")
	assert.Equal(t, 0, failures)
}
