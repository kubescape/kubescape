package prioritize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/lsp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sampleAnswer = `{
  "scope": {"namespace": "all namespaces", "min_severity": "High"},
  "total": 2, "returned": 1, "truncated": true,
  "items": [{
    "rank": 1, "score": 105,
    "workload": {"namespace": "shop", "kind": "Deployment", "name": "web"},
    "exposure": {"value": "external", "via": ["Service shop/web (NodePort)"]},
    "blast_radius": {"value": "unknown", "reason": "the RBAC analysis did not cover this workload"},
    "findings": {"total": 7, "critical_high": 3, "loaded": 2, "loaded_fixable": 1},
    "top_findings": [{"id": "CVE-2024-1", "package": "openssl", "version": "3.0.1", "severity": "Critical", "fixable": true, "fixed_in": "3.0.2", "loaded": "yes", "score": 105}]
  }],
  "warnings": ["Services could not all be listed"]
}`

func runCommand(t *testing.T, answer string, rankErr error, args ...string) (stdout, stderr string, got map[string]any, err error) {
	t.Helper()
	original := ranker
	t.Cleanup(func() { ranker = original })
	ranker = func(_ context.Context, a map[string]any) ([]byte, error) {
		got = a
		if rankErr != nil {
			return nil, rankErr
		}
		return []byte(answer), nil
	}
	cmd := GetPrioritizeCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), got, err
}

func TestFlagsBecomeToolArguments(t *testing.T) {
	_, _, got, err := runCommand(t, sampleAnswer, nil,
		"--namespace", "shop", "--min-severity", "Critical", "--exposure", "external,open",
		"--loaded-only", "--fixable-only", "--limit", "5", "--top-findings", "0")
	require.NoError(t, err)
	require.Equal(t, map[string]any{
		"namespace":    "shop",
		"min_severity": "Critical",
		"exposure":     "external,open",
		"loaded_only":  true,
		"fixable_only": true,
		"limit":        5,
		"top_findings": 0,
	}, got)
}

func TestUnsetFlagsLeaveTheToolDefaults(t *testing.T) {
	_, _, got, err := runCommand(t, sampleAnswer, nil)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestTableShowsRankWorkloadAndFindings(t *testing.T) {
	stdout, stderr, _, err := runCommand(t, sampleAnswer, nil)
	require.NoError(t, err)
	for _, want := range []string{
		"RANK", "shop/Deployment/web", "external", "105",
		"CVE-2024-1", "openssl 3.0.1", "3.0.2",
		"blast radius is unknown: the RBAC analysis did not cover this workload",
		"Showing 1 of 2 workloads",
	} {
		require.Contains(t, stdout, want)
	}
	require.NotContains(t, stdout, "Services could not all be listed", "warnings belong on stderr")
	require.Contains(t, stderr, "Services could not all be listed")
}

func TestEmptyRankingSaysSo(t *testing.T) {
	stdout, _, _, err := runCommand(t, `{"scope":{"namespace":"shop","min_severity":"High"},"total":0,"returned":0,"truncated":false,"items":[]}`, nil)
	require.NoError(t, err)
	require.Equal(t, "No vulnerabilities at High or above were found in namespace shop.\n", stdout)
}

func TestJSONFormatPrintsTheWholeAnswer(t *testing.T) {
	stdout, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "json")
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &decoded))
	require.Equal(t, float64(2), decoded["total"])
	require.Contains(t, decoded, "warnings")
}

func TestOutputFileMatchesStdout(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		flag string
	}{
		{name: "table", flag: "--output"},
		{name: "json", args: []string{"--format", "json"}, flag: "-o"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantReport, wantWarnings, _, err := runCommand(t, sampleAnswer, nil, tc.args...)
			require.NoError(t, err)
			require.Contains(t, wantWarnings, "Services could not all be listed")

			path := filepath.Join(t.TempDir(), "report."+tc.name)
			stdout, stderr, _, err := runCommand(t, sampleAnswer, nil, append(tc.args, tc.flag, path)...)
			require.NoError(t, err)
			require.Empty(t, stdout)
			require.Equal(t, wantWarnings, stderr)
			report, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, wantReport, string(report))
		})
	}
}

func TestEmptyOutputPathIsRefused(t *testing.T) {
	for _, path := range []string{"", " \t"} {
		stdout, _, got, err := runCommand(t, sampleAnswer, nil, "--output", path)
		require.ErrorContains(t, err, "output file path cannot be empty")
		require.Contains(t, stdout, "Usage:")
		require.Nil(t, got)
	}
}

func TestInvalidOutputPathIsReturned(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{dir, filepath.Join(dir, "missing", "report.json")} {
		stdout, _, _, err := runCommand(t, sampleAnswer, nil, "--output", path)
		var pathErr *os.PathError
		require.ErrorAs(t, err, &pathErr)
		require.Equal(t, path, pathErr.Path)
		require.Empty(t, stdout)
	}
}

func TestInvalidRankingLeavesOutputFileUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte("previous report"), 0o600))
	_, _, _, err := runCommand(t, "invalid JSON", nil, "--format", "json", "-o", path)
	require.ErrorContains(t, err, "could not read the ranking")
	report, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "previous report", string(report))
}

func TestFailedOutputWritePreservesExistingReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce directory write permissions for this failure mode")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, []byte("previous report"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	stdout, _, _, err := runCommand(t, sampleAnswer, nil, "--output", path)
	require.Error(t, err)
	require.Empty(t, stdout)
	report, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, "previous report", string(report))
}

func TestOutputPathFollowsSymlinkedParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(`Windows resolves ".." lexically before following symlinks`)
	}

	separator := string(os.PathSeparator)
	targetUnder := func(base string) string {
		return base + separator + "a" + separator + "link" + separator + ".." +
			separator + "missing" + separator + "report.json"
	}
	setup := func(t *testing.T) (string, string) {
		t.Helper()
		base := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(base, "a"), 0o750))
		require.NoError(t, os.MkdirAll(filepath.Join(base, "b", "sub"), 0o750))
		require.NoError(t, os.Symlink(filepath.Join(base, "b", "sub"), filepath.Join(base, "a", "link")))
		return base, targetUnder(base)
	}

	t.Run("missing actual parent is rejected even when the cleaned parent exists", func(t *testing.T) {
		base, target := setup(t)
		require.NoError(t, os.Mkdir(filepath.Join(base, "a", "missing"), 0o750))

		err := writeOutputFile(target, []byte("report"))
		require.Error(t, err)
		var pathErr *os.PathError
		require.ErrorAs(t, err, &pathErr)
		assert.Equal(t, target, pathErr.Path)
		_, statErr := os.Stat(filepath.Join(base, "b", "missing", "report.json"))
		assert.True(t, os.IsNotExist(statErr))
	})

	t.Run("existing actual parent is used even when the cleaned parent is missing", func(t *testing.T) {
		base, target := setup(t)
		actualParent := filepath.Join(base, "b", "missing")
		require.NoError(t, os.Mkdir(actualParent, 0o750))

		require.NoError(t, writeOutputFile(target, []byte("report")))
		report, err := os.ReadFile(filepath.Join(actualParent, "report.json"))
		require.NoError(t, err)
		assert.Equal(t, "report", string(report))
	})
}

func TestOutputFileWritesThroughDestinationSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.json")
	link := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(target, []byte("old report"), 0o600))
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	require.NoError(t, writeOutputFile(link, []byte("new report")))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the destination symlink must be preserved")
	report, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new report", string(report))
}

func TestOutputFileWritesDanglingSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "future.json")
	link := filepath.Join(dir, "report.json")
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	require.NoError(t, writeOutputFile(link, []byte("new report")))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the destination symlink must be preserved")
	report, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new report", string(report))
}

func TestOutputFileRejectsSymlinkToDirectory(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	link := filepath.Join(dir, "report.json")
	require.NoError(t, os.Mkdir(targetDir, 0o750))
	if err := os.Symlink(targetDir, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	err := writeOutputFile(link, []byte("report"))
	require.Error(t, err)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	assert.Equal(t, link, pathErr.Path)
	assert.Contains(t, err.Error(), "is a directory")
	info, statErr := os.Lstat(link)
	require.NoError(t, statErr)
	assert.NotZero(t, info.Mode()&os.ModeSymlink)
}

func TestOutputFilePreservesReadOnlyReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce POSIX read permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file write permissions")
	}

	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte("previous report"), 0o600))
	require.NoError(t, os.Chmod(path, 0o400))
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	err := writeOutputFile(path, []byte("new report"))
	require.Error(t, err)
	report, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Equal(t, "previous report", string(report))
}

func TestUnsupportedFormatIsRefused(t *testing.T) {
	stdout, _, got, err := runCommand(t, sampleAnswer, nil, "--format", "yaml")
	require.ErrorContains(t, err, `unsupported format "yaml"`)
	require.Contains(t, stdout, "Usage:")
	require.Nil(t, got, "the cluster is not read for a bad flag")
}

func TestRankingErrorIsReturned(t *testing.T) {
	_, _, _, err := runCommand(t, "", errors.New("INVALID_ARGUMENT: min_severity must be one of Critical, High, Medium, Low, Negligible (got \"x\")"), "--min-severity", "x")
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "min_severity"))
}

func TestRankingErrorDoesNotPrintUsage(t *testing.T) {
	stdout, _, _, err := runCommand(t, "", errors.New("K8S_CLIENT_ERROR: failed to connect to Kubescape storage"))
	require.Error(t, err)
	require.NotContains(t, stdout, "Usage:")
}

func TestUnknownFlagPrintsUsage(t *testing.T) {
	stdout, _, _, err := runCommand(t, sampleAnswer, nil, "--no-such-flag")
	require.Error(t, err)
	require.Contains(t, stdout, "Usage:")
}

func TestJSONFormatWritesWarningsToStderr(t *testing.T) {
	stdout, stderr, _, err := runCommand(t, sampleAnswer, nil, "--format", "json")
	require.NoError(t, err)
	require.Contains(t, stderr, "Services could not all be listed")
	require.Contains(t, stdout, "Services could not all be listed", "the JSON keeps the warnings")
}

func TestUnknownLoadedStateShowsItsReason(t *testing.T) {
	answer := `{"scope":{"namespace":"all namespaces","min_severity":"High"},"total":1,"returned":1,"items":[{
	  "rank":1,"score":90,"workload":{"namespace":"demo","kind":"Deployment","name":"web"},
	  "exposure":{"value":"open"},"blast_radius":{"value":"none"},
	  "findings":{"total":2,"critical_high":2,"loaded":0,"loaded_fixable":0},
	  "top_findings":[
	    {"id":"CVE-1","package":"a","severity":"Critical","loaded":"unknown","loaded_reason":"relevancy is off","score":90},
	    {"id":"CVE-2","package":"b","severity":"High","loaded":"unknown","loaded_reason":"relevancy is off","score":80}]}]}`
	stdout, _, _, err := runCommand(t, answer, nil)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(stdout, "loaded is unknown: relevancy is off"), "one line per distinct reason")
}

func TestFilteredEmptyRankingDoesNotClaimNoVulnerabilities(t *testing.T) {
	stdout, _, _, err := runCommand(t, `{"scope":{"namespace":"shop","min_severity":"High","fixable_only":true},"total":0,"returned":0,"items":[]}`, nil, "--fixable-only")
	require.NoError(t, err)
	require.Equal(t, "No workloads in namespace shop match the ranking filters.\n", stdout)
}

func TestWorkloadExplanationsSurviveZeroTopFindings(t *testing.T) {
	answer := `{"scope":{"namespace":"all namespaces","min_severity":"High"},"total":1,"returned":1,"items":[{
	  "rank":1,"score":90,"workload":{"namespace":"demo","kind":"Deployment","name":"web"},
	  "exposure":{"value":"open"},
	  "blast_radius":{"value":"unknown","reason":"the RBAC analysis did not cover this workload"},
	  "findings":{"total":2,"critical_high":2,"loaded":0,"loaded_fixable":0},
	  "top_findings":[]}]}`
	stdout, _, _, err := runCommand(t, answer, nil, "--top-findings", "0")
	require.NoError(t, err)
	require.Contains(t, stdout, "blast radius is unknown: the RBAC analysis did not cover this workload")
}

func TestControlCharactersInReportTextAreNotPrinted(t *testing.T) {
	answer := `{"scope":{"namespace":"all namespaces","min_severity":"High"},"total":1,"returned":1,"warnings":["bad\u001b[2Jwarning"],"items":[{
	  "rank":1,"score":90,"workload":{"namespace":"demo","kind":"Deployment","name":"web"},
	  "exposure":{"value":"open"},"blast_radius":{"value":"none"},
	  "findings":{"total":1,"critical_high":1,"loaded":0,"loaded_fixable":0},
	  "top_findings":[{"id":"CVE-1","package":"evil\u001b[2Jpkg\nFAKE ROW","version":"1\t2","severity":"Critical","loaded":"yes","score":90}]}]}`
	stdout, stderr, _, err := runCommand(t, answer, nil)
	require.NoError(t, err)
	require.NotContains(t, stdout, "\x1b")
	require.NotContains(t, stderr, "\x1b")
	require.Contains(t, stdout, `evil\x1b[2Jpkg\x0aFAKE ROW 1\x092`)
	require.Contains(t, stderr, `bad\x1b[2Jwarning`)
}

func TestEmptyRankingWithWarningsIsNotACleanBill(t *testing.T) {
	stdout, stderr, _, err := runCommand(t, `{"scope":{"namespace":"all namespaces","min_severity":"High"},"total":0,"returned":0,"items":[],"warnings":["summaries could not be listed"]}`, nil)
	require.NoError(t, err)
	require.NotContains(t, stdout, "No vulnerabilities at")
	require.Contains(t, stdout, "may be incomplete")
	require.Contains(t, stderr, "summaries could not be listed")
}

type failingWriter struct{ after int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.after <= 0 {
		return 0, errors.New("broken pipe")
	}
	w.after--
	return len(p), nil
}

func TestTableReportsAWriteError(t *testing.T) {
	var r ranking
	require.NoError(t, json.Unmarshal([]byte(sampleAnswer), &r))
	// Every write after the first fails, including the explanation lines.
	require.ErrorContains(t, r.writeTable(&failingWriter{after: 1}, &bytes.Buffer{}), "broken pipe")
}

func TestCommandKeepsStartupLogsOffStdout(t *testing.T) {
	require.Equal(t, "true", GetPrioritizeCmd().Annotations[lsp.StdoutAnnotation])
}

func TestUnexpectedArgumentPrintsUsage(t *testing.T) {
	stdout, _, _, err := runCommand(t, sampleAnswer, nil, "extra")
	require.Error(t, err)
	require.Contains(t, stdout, "Usage:")
}
