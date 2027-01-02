package policy

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()

	root := &cobra.Command{Use: "kubescape"}
	root.AddCommand(GetPolicyCmd())

	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs(args)

	err := root.Execute()
	return out.String(), err
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		require.NoError(t, err)
	}
}

func TestPolicyInit_ScaffoldsRuleThatPassesTest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")

	out, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "wrote")
	assert.Contains(t, out, "raw.rego")
	assert.Contains(t, out, "expected.json")

	out, err = runCmd(t, "policy", "test", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "2/2 cases passed")
}

func TestPolicyInit_ScaffoldsCELPolicyWithFindings(t *testing.T) {
	for _, kind := range []string{"Deployment", "Pod", "CronJob", "DaemonSet", "StatefulSet", "Job"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "no-privileged-containers")
			out, err := runCmd(t, "policy", "init", dir, "--language", "CEL", "--kind", kind)
			require.NoError(t, err)
			assert.Contains(t, out, "policy.yaml")
			assert.NoFileExists(t, filepath.Join(dir, "raw.rego"))

			flagged, err := os.ReadFile(filepath.Join(dir, "test", "flagged", "expected.json"))
			require.NoError(t, err)
			assert.Contains(t, string(flagged), "Containers must not run as privileged")
			clean, err := os.ReadFile(filepath.Join(dir, "test", "clean", "expected.json"))
			require.NoError(t, err)
			assert.JSONEq(t, "[]", string(clean))

			out, err = runCmd(t, "policy", "test", dir)
			require.NoError(t, err)
			assert.Contains(t, out, "2/2 cases passed")
		})
	}
}

func TestPolicyInit_RejectsChangingRuleLanguage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir, "--language", "cel")
	require.NoError(t, err)
	_, err = runCmd(t, "policy", "init", dir, "--force")
	require.ErrorContains(t, err, "different rule language")
	assert.NoFileExists(t, filepath.Join(dir, "raw.rego"))
}

func TestPolicyInit_HonoursKindFlag(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-pods")

	_, err := runCmd(t, "policy", "init", dir, "--kind", "Pod")
	require.NoError(t, err)

	metadata, err := os.ReadFile(filepath.Join(dir, "rule.metadata.json"))
	require.NoError(t, err)
	assert.Contains(t, string(metadata), `"Pod"`)

	_, err = runCmd(t, "policy", "test", dir)
	require.NoError(t, err)
}

func TestPolicyInit_RejectsUnsupportedKind(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "check-service")

	_, err := runCmd(t, "policy", "init", dir, "--kind", "Service")
	require.ErrorContains(t, err, "unsupported kind")
}

func TestPolicyTestUpdate_RewritesExpectations(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)

	expected := filepath.Join(dir, "test", "flagged", "expected.json")
	require.NoError(t, os.WriteFile(expected, []byte("[]\n"), 0o600))

	_, err = runCmd(t, "policy", "test", dir)
	require.Error(t, err)

	out, err := runCmd(t, "policy", "test", dir, "--update")
	require.NoError(t, err)
	assert.Contains(t, out, "UPDATED")
	assert.Contains(t, out, "1 case(s) updated")

	_, err = runCmd(t, "policy", "test", dir)
	require.NoError(t, err)
}

func TestPolicyTestUpdate_IsIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)

	out, err := runCmd(t, "policy", "test", dir, "--update")
	require.NoError(t, err)
	assert.Contains(t, out, "UNCHANGED")
	assert.Contains(t, out, "0 case(s) updated")
}

func TestPolicyTest_RunSelectsMatchingCases(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)
	// Break the case --run leaves out, so the first run only passes if it is skipped.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "test", "flagged", "expected.json"), []byte("[]\n"), 0o600))

	out, err := runCmd(t, "policy", "test", dir, "--run", "^no-privileged-containers/clean$")
	require.NoError(t, err, out)
	assert.Contains(t, out, "PASS no-privileged-containers/clean")
	assert.NotContains(t, out, "flagged")
	assert.Contains(t, out, "1/1 cases passed")

	out, err = runCmd(t, "policy", "test", dir, "--run", "flagged")
	require.ErrorContains(t, err, "1 test case(s) failed")
	assert.Contains(t, out, "FAIL no-privileged-containers/flagged")
	assert.NotContains(t, out, "/clean")
}

func TestPolicyTestUpdate_RunRewritesOnlyMatchingCases(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)

	flagged := filepath.Join(dir, "test", "flagged", "expected.json")
	clean := filepath.Join(dir, "test", "clean", "expected.json")
	require.NoError(t, os.WriteFile(flagged, []byte("[]\n"), 0o600))
	require.NoError(t, os.WriteFile(clean, []byte("not json\n"), 0o600))

	out, err := runCmd(t, "policy", "test", dir, "--update", "--run", "/flagged$")
	require.NoError(t, err, out)
	assert.Contains(t, out, "UPDATED no-privileged-containers/flagged")
	assert.NotContains(t, out, "/clean")
	assert.Contains(t, out, "1 case(s) updated")

	got, err := os.ReadFile(clean)
	require.NoError(t, err)
	assert.Equal(t, "not json\n", string(got), "a case --run does not select must be left untouched")

	_, err = runCmd(t, "policy", "test", dir, "--run", "/flagged$")
	require.NoError(t, err)
}

func TestPolicyTestUpdate_RejectsSharedCaseBaseline(t *testing.T) {
	root := t.TempDir()
	ruleADir := filepath.Join(root, "rule-a")
	ruleBDir := filepath.Join(root, "rule-b")
	_, err := runCmd(t, "policy", "init", ruleADir)
	require.NoError(t, err)
	_, err = runCmd(t, "policy", "init", ruleBDir)
	require.NoError(t, err)

	aliasDir := filepath.Join(ruleADir, "test", "alias")
	symlinkOrSkip(t, filepath.Join(ruleBDir, "test", "flagged"), aliasDir)

	out, err := runCmd(t, "policy", "test", root, "--run", "^rule-a/alias$")
	require.NoError(t, err, out)
	assert.Contains(t, out, "PASS rule-a/alias")

	raw, err := os.ReadFile(filepath.Join(ruleADir, "raw.rego"))
	require.NoError(t, err)
	changed := strings.Replace(string(raw), "runs as privileged", "runs as privileged (rule-a)", 1)
	require.NotEqual(t, string(raw), changed)
	require.NoError(t, os.WriteFile(filepath.Join(ruleADir, "raw.rego"), []byte(changed), 0o600)) //nolint:gosec // G703: test-only; the rule directory is created under t.TempDir()

	baselinePath := filepath.Join(ruleBDir, "test", "flagged", "expected.json")
	baseline, err := os.ReadFile(baselinePath)
	require.NoError(t, err)

	out, err = runCmd(t, "policy", "test", root, "--update", "--run", "^rule-a/alias$")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot update case rule-a/alias")
	assert.Contains(t, err.Error(), "rule-b/flagged")
	assert.NotContains(t, out, "UPDATED")

	after, err := os.ReadFile(baselinePath)
	require.NoError(t, err)
	assert.Equal(t, string(baseline), string(after), "the unselected case baseline must not change")

	out, err = runCmd(t, "policy", "test", root, "--update", "--run", "^rule-b/clean$")
	require.NoError(t, err, out)
	assert.Contains(t, out, "UNCHANGED rule-b/clean")
}

func TestPolicyTest_RunWithoutMatchesReturnsError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)

	for _, args := range [][]string{
		{"policy", "test", dir, "--run", "no-such-case"},
		{"policy", "test", dir, "--run", "no-such-case", "--update"},
	} {
		t.Run(strings.Join(args[3:], " "), func(t *testing.T) {
			out, err := runCmd(t, args...)
			require.ErrorContains(t, err, `match --run "no-such-case"`)
			assert.NotContains(t, out, "Usage:")
			assert.NotContains(t, out, "cases passed")
			assert.NotContains(t, out, "case(s) updated")
		})
	}
}

func TestPolicyTest_RejectsInvalidRunPattern(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)

	out, err := runCmd(t, "policy", "test", dir, "--run", "flagged(")
	require.ErrorContains(t, err, "invalid --run pattern")
	assert.Contains(t, out, "Usage:")
}

// junitReport is the subset of a JUnit XML report the command tests check.
type junitReport struct {
	Tests    int `xml:"tests,attr"`
	Failures int `xml:"failures,attr"`
	Errors   int `xml:"errors,attr"`
	Suites   []struct {
		Name  string `xml:"name,attr"`
		Cases []struct {
			Name      string `xml:"name,attr"`
			ClassName string `xml:"classname,attr"`
			Failure   *struct {
				Text string `xml:",chardata"`
			} `xml:"failure"`
			Error *struct {
				Message string `xml:"message,attr"`
			} `xml:"error"`
		} `xml:"testcase"`
	} `xml:"testsuite"`
}

func readJUnitReport(t *testing.T, path string) junitReport {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var report junitReport
	require.NoError(t, xml.Unmarshal(data, &report))
	return report
}

func TestPolicyTest_JUnitReportRecordsEveryCase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "test", "flagged", "expected.json"), []byte("[]\n"), 0o600))
	// The report directory does not exist yet: the command creates it.
	reportPath := filepath.Join(t.TempDir(), "reports", "policy.xml")

	out, err := runCmd(t, "policy", "test", dir, "--junit-report", reportPath)
	require.ErrorContains(t, err, "1 test case(s) failed", "a failing case must still fail the command")
	assert.Contains(t, out, "1/2 cases passed")

	report := readJUnitReport(t, reportPath)
	assert.Equal(t, 2, report.Tests)
	assert.Equal(t, 1, report.Failures)
	assert.Equal(t, 0, report.Errors)
	require.Len(t, report.Suites, 1)
	suite := report.Suites[0]
	assert.Equal(t, "no-privileged-containers", suite.Name)
	require.Len(t, suite.Cases, 2)

	byName := map[string]int{}
	for i, c := range suite.Cases {
		assert.Equal(t, "no-privileged-containers", c.ClassName)
		byName[c.Name] = i
	}
	require.Contains(t, byName, "clean")
	require.Contains(t, byName, "flagged")
	assert.Nil(t, suite.Cases[byName["clean"]].Failure)
	require.NotNil(t, suite.Cases[byName["flagged"]].Failure)
	assert.NotEmpty(t, suite.Cases[byName["flagged"]].Failure.Text, "the failure must carry the diff policy test prints")

	info, err := os.Stat(reportPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestPolicyTest_JUnitReportRecordsCasesThatCannotBeEvaluated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "test", "flagged", "input", "resource.yaml"), []byte("bad: [yaml\n"), 0o600))
	reportPath := filepath.Join(t.TempDir(), "policy.xml")

	_, err = runCmd(t, "policy", "test", dir, "--junit-report", reportPath)
	require.ErrorContains(t, err, "1 test case(s) failed")

	report := readJUnitReport(t, reportPath)
	assert.Equal(t, 2, report.Tests)
	assert.Equal(t, 0, report.Failures)
	assert.Equal(t, 1, report.Errors)
	require.Len(t, report.Suites, 1)
	for _, c := range report.Suites[0].Cases {
		if c.Name == "flagged" {
			require.NotNil(t, c.Error)
			assert.Contains(t, c.Error.Message, "load input")
			assert.Nil(t, c.Failure)
		}
	}
}

func TestPolicyTest_JUnitReportOnPassingRunCoversSelectedCases(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)
	reportPath := filepath.Join(t.TempDir(), "policy.xml")
	// A stale report from an earlier run is replaced, not appended to.
	require.NoError(t, os.WriteFile(reportPath, []byte("stale"), 0o600))

	out, err := runCmd(t, "policy", "test", dir, "--run", "/clean$", "--junit-report", reportPath)
	require.NoError(t, err, out)

	report := readJUnitReport(t, reportPath)
	assert.Equal(t, 1, report.Tests)
	assert.Equal(t, 0, report.Failures)
	assert.Equal(t, 0, report.Errors)
	require.Len(t, report.Suites, 1)
	require.Len(t, report.Suites[0].Cases, 1)
	assert.Equal(t, "clean", report.Suites[0].Cases[0].Name)
}

func TestPolicyTest_JUnitReportInvalidUse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "no-privileged-containers")
	_, err := runCmd(t, "policy", "init", dir)
	require.NoError(t, err)
	flagged := filepath.Join(dir, "test", "flagged", "expected.json")
	require.NoError(t, os.WriteFile(flagged, []byte("[]\n"), 0o600))
	reportPath := filepath.Join(t.TempDir(), "policy.xml")

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "empty path",
			args:    []string{"policy", "test", dir, "--junit-report", ""},
			wantErr: "--junit-report requires a file path",
		},
		{
			name:    "whitespace path",
			args:    []string{"policy", "test", dir, "--junit-report", "  "},
			wantErr: "--junit-report requires a file path",
		},
		{
			name:    "with --update",
			args:    []string{"policy", "test", dir, "--update", "--junit-report", reportPath},
			wantErr: "--junit-report cannot be used with --update",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runCmd(t, tt.args...)
			require.ErrorContains(t, err, tt.wantErr)
			assert.Contains(t, out, "Usage:")
			assert.NotContains(t, out, "cases passed")
			assert.NotContains(t, out, "case(s) updated")
		})
	}

	got, err := os.ReadFile(flagged)
	require.NoError(t, err)
	assert.Equal(t, "[]\n", string(got), "a rejected invocation must not rewrite fixtures")
	assert.NoFileExists(t, reportPath)
}

func TestPolicyTest_JUnitReportNotWrittenWithoutRules(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "policy.xml")

	_, err := runCmd(t, "policy", "test", t.TempDir(), "--junit-report", reportPath)
	require.ErrorContains(t, err, "no rule directories")
	assert.NoFileExists(t, reportPath)
}

func TestPolicyTest_ReportsMissingRules(t *testing.T) {
	_, err := runCmd(t, "policy", "test", t.TempDir())
	require.ErrorContains(t, err, "no rule directories")
}

func TestPolicy_RuntimeFailuresDoNotPrintUsage(t *testing.T) {
	scaffold := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "no-privileged-containers")
		_, err := runCmd(t, "policy", "init", dir)
		require.NoError(t, err)
		return dir
	}

	tests := []struct {
		name    string
		args    func(t *testing.T) []string
		wantErr string
	}{
		{
			name: "test with a failing case",
			args: func(t *testing.T) []string {
				dir := scaffold(t)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "test", "flagged", "expected.json"), []byte("[]\n"), 0o600))
				return []string{"policy", "test", dir}
			},
			wantErr: "1 test case(s) failed",
		},
		{
			name: "test --update with a case that cannot be evaluated",
			args: func(t *testing.T) []string {
				dir := scaffold(t)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "test", "flagged", "input", "resource.yaml"), []byte("bad: [yaml\n"), 0o600))
				return []string{"policy", "test", dir, "--update"}
			},
			wantErr: "1 test case(s) could not be evaluated",
		},
		{
			name: "test without rules",
			args: func(t *testing.T) []string {
				return []string{"policy", "test", t.TempDir()}
			},
			wantErr: "no rule directories",
		},
		{
			name: "test with a JUnit report that cannot be written",
			args: func(t *testing.T) []string {
				// A directory cannot be replaced by the report file.
				return []string{"policy", "test", scaffold(t), "--junit-report", t.TempDir()}
			},
			wantErr: "write JUnit report",
		},
		{
			name: "init over an existing rule",
			args: func(t *testing.T) []string {
				return []string{"policy", "init", scaffold(t)}
			},
			wantErr: "--force",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runCmd(t, tt.args(t)...)
			require.ErrorContains(t, err, tt.wantErr)
			assert.NotContains(t, out, "Usage:")
		})
	}
}

func TestPolicy_ArgumentErrorsPrintUsage(t *testing.T) {
	for _, args := range [][]string{
		{"policy", "test"},
		{"policy", "init"},
		{"policy", "init", "one", "two"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			out, err := runCmd(t, args...)
			require.Error(t, err)
			assert.Contains(t, out, "Usage:")
		})
	}
}

func TestGetPolicyCmd_FlagCompletions(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected []string
		excluded []string
	}{
		{
			name:     "init language lists rego and cel",
			args:     []string{"__complete", "policy", "init", "--language", ""},
			expected: []string{"rego", "cel"},
		},
		{
			name:     "init language preserves uppercase prefix",
			args:     []string{"__complete", "policy", "init", "--language", "C"},
			expected: []string{"Cel"},
			excluded: []string{"rego"},
		},
		{
			name:     "init kind lists supported kinds",
			args:     []string{"__complete", "policy", "init", "--kind", ""},
			expected: []string{"Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob"},
		},
		{
			name:     "init kind filters by prefix",
			args:     []string{"__complete", "policy", "init", "--kind", "D"},
			expected: []string{"DaemonSet", "Deployment"},
			excluded: []string{"Pod", "Job"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetPolicyCmd())

			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&bytes.Buffer{})
			root.SetArgs(tt.args)
			require.NoError(t, root.Execute())

			lines := strings.Split(strings.TrimSpace(output.String()), "\n")
			for _, exp := range tt.expected {
				assert.Contains(t, lines, exp)
			}
			for _, exc := range tt.excluded {
				assert.NotContains(t, lines, exc)
			}
		})
	}
}

func TestPolicyTest_RegoPackageValidationWithRunUpdateAndJUnit(t *testing.T) {
	root := t.TempDir()

	validDir := filepath.Join(root, "valid-rule")
	_, err := runCmd(t, "policy", "init", validDir)
	require.NoError(t, err)

	wrongDir := filepath.Join(root, "wrong-pkg")
	wrongCase := filepath.Join(wrongDir, "test", "empty-expected")
	require.NoError(t, os.MkdirAll(filepath.Join(wrongCase, "input"), 0o750))
	require.NoError(t, os.WriteFile(
		filepath.Join(wrongDir, "rule.metadata.json"),
		[]byte(`{"name":"wrong-pkg","ruleLanguage":"rego","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`+"\n"),
		0o600,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(wrongDir, "raw.rego"),
		[]byte("package mycompany.rules\n\ndeny[{\"alertMessage\": msg}] {\n\tmsg := \"finding\"\n}\n"),
		0o600,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(wrongCase, "input", "pod.yaml"),
		[]byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      image: nginx:latest\n"),
		0o600,
	))
	require.NoError(t, os.WriteFile(filepath.Join(wrongCase, "expected.json"), []byte("[]\n"), 0o600))

	t.Run("unselected wrong-package sibling does not block --run", func(t *testing.T) {
		out, err := runCmd(t, "policy", "test", root, "--run", "^valid-rule/")
		require.NoError(t, err, out)
		assert.Contains(t, out, "PASS valid-rule/clean")
		assert.Contains(t, out, "PASS valid-rule/flagged")
		assert.Contains(t, out, "2/2 cases passed")
		assert.NotContains(t, out, "wrong-pkg")
	})

	t.Run("unselected wrong-package sibling does not block --update --run and still guards shared baselines", func(t *testing.T) {
		validFlaggedExpected := filepath.Join(validDir, "test", "flagged", "expected.json")
		require.NoError(t, os.WriteFile(validFlaggedExpected, []byte("[]\n"), 0o600))

		out, err := runCmd(t, "policy", "test", root, "--update", "--run", "^valid-rule/flagged$")
		require.NoError(t, err, out)
		assert.Contains(t, out, "UPDATED valid-rule/flagged")
		assert.Contains(t, out, "1 case(s) updated")

		aliasDir := filepath.Join(validDir, "test", "alias")
		symlinkOrSkip(t, wrongCase, aliasDir)
		t.Cleanup(func() { _ = os.Remove(aliasDir) })

		out, err = runCmd(t, "policy", "test", root, "--update", "--run", "^valid-rule/alias$")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cannot update case valid-rule/alias")
		assert.Contains(t, err.Error(), "wrong-pkg/empty-expected")
		assert.NotContains(t, out, "UPDATED")
	})

	t.Run("selected wrong-package rule fails case and writes fresh JUnit error report", func(t *testing.T) {
		reportPath := filepath.Join(t.TempDir(), "policy.xml")
		require.NoError(t, os.WriteFile(reportPath, []byte("stale"), 0o600))

		out, err := runCmd(t, "policy", "test", root, "--run", "^wrong-pkg/", "--junit-report", reportPath)
		require.ErrorContains(t, err, "1 test case(s) failed")
		assert.Contains(t, out, "FAIL wrong-pkg/empty-expected:")
		assert.Contains(t, out, `package "mycompany.rules" is never evaluated`)
		assert.Contains(t, out, "0/1 cases passed")

		report := readJUnitReport(t, reportPath)
		assert.Equal(t, 1, report.Tests)
		assert.Equal(t, 0, report.Failures)
		assert.Equal(t, 1, report.Errors)
		require.Len(t, report.Suites, 1)
		assert.Equal(t, "wrong-pkg", report.Suites[0].Name)
		require.Len(t, report.Suites[0].Cases, 1)
		c := report.Suites[0].Cases[0]
		assert.Equal(t, "empty-expected", c.Name)
		assert.Equal(t, "wrong-pkg", c.ClassName)
		assert.Nil(t, c.Failure)
		require.NotNil(t, c.Error)
		assert.Contains(t, c.Error.Message, `package "mycompany.rules" is never evaluated`)
	})

	t.Run("selected wrong-package rule fails --update without rewriting expected.json", func(t *testing.T) {
		expectedPath := filepath.Join(wrongCase, "expected.json")
		require.NoError(t, os.WriteFile(expectedPath, []byte(`[{"alertMessage":"keep"}]`+"\n"), 0o600))

		out, err := runCmd(t, "policy", "test", wrongDir, "--update")
		require.ErrorContains(t, err, "1 test case(s) could not be evaluated")
		assert.Contains(t, out, "ERROR wrong-pkg/empty-expected:")
		assert.Contains(t, out, `package "mycompany.rules" is never evaluated`)
		assert.Contains(t, out, "0 case(s) updated")

		got, err := os.ReadFile(expectedPath)
		require.NoError(t, err)
		assert.Equal(t, `[{"alertMessage":"keep"}]`+"\n", string(got))
	})
}
