package prioritize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/lsp"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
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

// lastRankedEvery says whether the last runCommand asked for every finding.
var lastRankedEvery bool

func runCommand(t *testing.T, answer string, rankErr error, args ...string) (stdout, stderr string, got map[string]any, err error) {
	t.Helper()
	original, originalEvery := ranker, everyFindingRanker
	t.Cleanup(func() { ranker, everyFindingRanker = original, originalEvery })
	fake := func(every bool) func(context.Context, map[string]any) ([]byte, error) {
		return func(_ context.Context, a map[string]any) ([]byte, error) {
			got, lastRankedEvery = a, every
			if rankErr != nil {
				return nil, rankErr
			}
			return []byte(answer), nil
		}
	}
	// Both are replaced, so no test reads a cluster.
	ranker, everyFindingRanker = fake(false), fake(true)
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

func TestExistingReportIsPreservedWhenReplacementWriteFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, []byte("previous report"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	probe := filepath.Join(dir, ".probe")
	if err := os.WriteFile(probe, []byte("probe"), 0o600); err == nil {
		_ = os.Remove(probe)
		t.Skip("directory write permissions do not block temporary file creation")
	}

	_, _, _, err := runCommand(t, sampleAnswer, nil, "-o", path)
	require.ErrorContains(t, err, "write ranking report")

	report, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, "previous report", string(report))
	entries, readErr := os.ReadDir(dir)
	require.NoError(t, readErr)
	require.Len(t, entries, 1, "a failed replacement must not leave temporary files behind")
}

func TestDirectorySymlinkOutputIsRefused(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target-dir")
	require.NoError(t, os.MkdirAll(targetDir, 0o700))
	link := filepath.Join(dir, "report.json")
	if err := os.Symlink(targetDir, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	_, _, _, err := runCommand(t, sampleAnswer, nil, "-o", link)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	require.Equal(t, link, pathErr.Path)
	require.ErrorIs(t, err, syscall.EISDIR)

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the directory symlink must remain unchanged")
}

func TestOutputSymlinkUpdatesItsTargetAndKeepsTheLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	require.NoError(t, os.WriteFile(target, []byte("previous report"), 0o600))
	link := filepath.Join(dir, "report.json")
	if err := os.Symlink("target.txt", link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	want, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "json")
	require.NoError(t, err)
	_, _, _, err = runCommand(t, sampleAnswer, nil, "--format", "json", "-o", link)
	require.NoError(t, err)

	targetBytes, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, want, string(targetBytes), "the symlink target must receive the report")

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the output symlink must remain in place")
}

func TestOutputSymlinkInSubdirectoryUpdatesRelativeTarget(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "reports")
	require.NoError(t, os.Mkdir(sub, 0o700))
	target := filepath.Join(dir, "target.json")
	require.NoError(t, os.WriteFile(target, []byte("previous report"), 0o600))
	link := filepath.Join(sub, "report.json")
	if err := os.Symlink(filepath.Join("..", "target.json"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	want, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "json")
	require.NoError(t, err)
	_, _, _, err = runCommand(t, sampleAnswer, nil, "--format", "json", "-o", link)
	require.NoError(t, err)

	targetBytes, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, want, string(targetBytes))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the output symlink must remain in place")
}

func TestDanglingOutputSymlinkCreatesItsTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "report.json")
	if err := os.Symlink("target.json", link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	want, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "json")
	require.NoError(t, err)
	_, _, _, err = runCommand(t, sampleAnswer, nil, "--format", "json", "-o", link)
	require.NoError(t, err)

	targetBytes, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, want, string(targetBytes), "a dangling symlink must create its target")
	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the output symlink must remain in place")
}

func TestOutputSymlinkLoopIsRefused(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.json")
	second := filepath.Join(dir, "second.json")
	if err := os.Symlink("second.json", first); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	require.NoError(t, os.Symlink("first.json", second))

	_, _, _, err := runCommand(t, sampleAnswer, nil, "-o", first)
	require.ErrorIs(t, err, syscall.ELOOP)
	info, statErr := os.Lstat(first)
	require.NoError(t, statErr)
	require.NotZero(t, info.Mode()&os.ModeSymlink)
}

func makeSymlinkChain(t *testing.T, dir, target string, links int) string {
	t.Helper()
	names := make([]string, links)
	for i := range names {
		names[i] = fmt.Sprintf("link-%02d", i)
	}
	for i, name := range names {
		next := target
		if i+1 < len(names) {
			next = names[i+1]
		}
		require.NoError(t, os.Symlink(next, filepath.Join(dir, name)))
	}
	return filepath.Join(dir, names[0])
}

func TestOutputSymlinkDepthBoundary(t *testing.T) {
	want, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "json")
	require.NoError(t, err)
	for _, tc := range []struct {
		name    string
		links   int
		wantErr bool
	}{
		{name: "forty links updates target", links: 40},
		{name: "forty-one links is refused", links: 41, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target.json")
			require.NoError(t, os.WriteFile(target, []byte("previous report"), 0o600))
			link := makeSymlinkChain(t, dir, "target.json", tc.links)

			_, _, _, err := runCommand(t, sampleAnswer, nil, "--format", "json", "-o", link)
			if tc.wantErr {
				require.ErrorIs(t, err, syscall.ELOOP)
				report, readErr := os.ReadFile(target)
				require.NoError(t, readErr)
				require.Equal(t, "previous report", string(report), "a too-long chain must not touch the target")
				return
			}
			require.NoError(t, err)

			report, readErr := os.ReadFile(target)
			require.NoError(t, readErr)
			require.Equal(t, want, string(report))
			info, statErr := os.Lstat(link)
			require.NoError(t, statErr)
			require.NotZero(t, info.Mode()&os.ModeSymlink, "the first link must remain in place")
		})
	}
}

func TestUnsupportedFormatIsRefused(t *testing.T) {
	stdout, _, got, err := runCommand(t, sampleAnswer, nil, "--format", "yaml")
	require.ErrorContains(t, err, `unsupported format "yaml": use table, json or sarif`)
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

// answerWithScores is a ranking whose items have these scores, highest first,
// out of total ranked workloads.
func answerWithScores(total int, scores ...int) string {
	items := make([]string, 0, len(scores))
	for i, s := range scores {
		items = append(items, fmt.Sprintf(`{"rank":%d,"score":%d,"workload":{"namespace":"shop","kind":"Deployment","name":"w%d"},"exposure":{"value":"open"},"blast_radius":{"value":"none"},"findings":{"total":1}}`, i+1, s, i+1))
	}
	return fmt.Sprintf(`{"scope":{"namespace":"all namespaces","min_severity":"High"},"total":%d,"returned":%d,"truncated":%t,"items":[%s]}`, total, len(scores), total > len(scores), strings.Join(items, ","))
}

func TestFailOnScore(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  string
		args    []string
		wantErr string
	}{
		{"off by default", answerWithScores(1, 130), nil, ""},
		{"below", answerWithScores(2, 99, 80), []string{"--fail-on-score", "100"}, ""},
		{"equal fails", answerWithScores(2, 100, 80), []string{"--fail-on-score", "100"}, "1 workload(s) score 100 or more (--fail-on-score); the highest is shop/Deployment/w1 with 100"},
		{"counts those shown", answerWithScores(3, 120, 105, 80), []string{"--fail-on-score", "100"}, "2 workload(s) score 100 or more"},
		// --limit left workloads out, and every one shown is over: more may be.
		{"at least when truncated", answerWithScores(9, 120, 105), []string{"--fail-on-score", "100", "--limit", "2"}, "at least 2 of 9 workloads score 100 or more"},
		{"empty ranking passes", answerWithScores(0), []string{"--fail-on-score", "1"}, ""},
		{"json fails the same", answerWithScores(1, 110), []string{"--fail-on-score", "100", "--format", "json"}, "1 workload(s) score 100 or more"},
		{"lowest threshold", answerWithScores(1, 1), []string{"--fail-on-score", "1"}, "score 1 or more"},
		{"highest threshold", answerWithScores(1, 130), []string{"--fail-on-score", "130"}, "score 130 or more"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, _, err := runCommand(t, tc.answer, nil, tc.args...)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
			require.Equal(t, 1, shared.ExitCode(err))
			require.NotEmpty(t, stdout, "the answer is printed before the command fails")
			require.NotContains(t, stdout, "Usage:", "a failed gate is not a mistake in the command line")
		})
	}
}

func TestFailOnScoreOutOfRangeIsRefused(t *testing.T) {
	for _, v := range []string{"-1", "131", "999"} {
		stdout, _, got, err := runCommand(t, sampleAnswer, nil, "--fail-on-score", v)
		require.ErrorContains(t, err, "--fail-on-score must be between 1 and 130", v)
		require.Contains(t, stdout, "Usage:")
		require.Nil(t, got, "the cluster is not read for a bad flag")
	}
	_, _, _, err := runCommand(t, sampleAnswer, nil, "--fail-on-score", "high")
	require.ErrorContains(t, err, "invalid argument")
}

// The flag is the command's own: it is not passed to the ranking.
func TestFailOnScoreIsNotAToolArgument(t *testing.T) {
	_, _, got, err := runCommand(t, answerWithScores(1, 10), nil, "--fail-on-score", "100")
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestMaxScoreIsTheHighestPoints(t *testing.T) {
	require.Equal(t, 40+30+25+25+10, maxScore(prioritize.DefaultWeights()))
}

// With --output, a workload over --fail-on-score still writes the report,
// so the pipeline that fails keeps the ranking that made it fail.
func TestFailOnScoreStillWritesTheOutputFile(t *testing.T) {
	for _, format := range []string{"table", "json"} {
		t.Run(format, func(t *testing.T) {
			want, _, _, err := runCommand(t, sampleAnswer, nil, "--format", format)
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), "report")
			stdout, _, _, err := runCommand(t, sampleAnswer, nil, "--format", format, "--fail-on-score", "100", "-o", path)
			require.ErrorContains(t, err, "at least 1 of 2 workloads score 100 or more (--fail-on-score); the highest is shop/Deployment/web with 105")
			require.Equal(t, 1, shared.ExitCode(err))
			require.Empty(t, stdout)
			report, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, want, string(report))
		})
	}
}

func TestIncludeControls(t *testing.T) {
	const answer = `{
		"scope":{"include_controls":true}, "total":1, "returned":1,
		"items":[{
			"workload":{"namespace":"shop","kind":"Deployment","name":"web"},
			"findings":{"total":7,"controls":3},
			"top_findings":[
				{"kind":"control","id":"C-0004","severity":"High","loaded":"yes","fixable":true,"score":85},
				{"id":"CVE-2024-1","package":"openssl","version":"3.0.1","severity":"High","score":70}
			]
		}]
	}`
	stdout, _, args, err := runCommand(t, answer, nil, "--include-controls")
	require.NoError(t, err)
	require.Equal(t, map[string]any{"include_controls": true}, args)
	require.Contains(t, stdout, "7 (controls: 3)")
	require.Contains(t, strings.Join(strings.Fields(stdout), " "), "85 C-0004 High control yes yes")
	require.Contains(t, stdout, "openssl 3.0.1")

	stdout, _, _, err = runCommand(t, answer, nil, "--include-controls", "--format", "json")
	require.NoError(t, err)
	require.JSONEq(t, answer, stdout)

	stdout, _, args, err = runCommand(t, sampleAnswer, nil, "--include-controls=false")
	require.NoError(t, err)
	require.NotContains(t, args, "include_controls")
	require.NotContains(t, stdout, "controls:")
}

func TestEmptyRankingWithControls(t *testing.T) {
	stdout, _, _, err := runCommand(t, `{"scope":{"namespace":"shop","include_controls":true},"items":[]}`, nil, "--include-controls")
	require.NoError(t, err)
	require.Equal(t, "No workloads in namespace shop match the ranking filters.\n", stdout)
}

func TestFailOnScoreIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name      string
		answer    string
		threshold string
		want      string
	}{
		{"empty", `{"incomplete":true,"items":[]}`, "100", "inconclusive"},
		{"below", `{"incomplete":true,"items":[{"score":90}]}`, "100", "inconclusive"},
		{"threshold reached", `{"incomplete":true,"items":[{"score":100}]}`, "100", "score 100 or more"},
		{"disabled", `{"incomplete":true,"items":[]}`, "0", ""},
		{"unrelated warning", `{"warnings":["Services could not all be listed"],"items":[]}`, "100", ""},
		{"complete", answerWithScores(1, 90), "100", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ranking.json")
			_, _, _, err := runCommand(t, tc.answer, nil, "--fail-on-score", tc.threshold, "--format", "json", "--output", path)
			report, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			require.JSONEq(t, tc.answer, string(report))
			t.Logf("exit=%d report saved=true error=%v", shared.ExitCode(err), err)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
			require.Equal(t, 1, shared.ExitCode(err))
		})
	}
}
