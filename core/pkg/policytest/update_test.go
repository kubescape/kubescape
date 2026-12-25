package policytest

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scaffoldedRuleUnderTest(t *testing.T) RuleUnderTest {
	t.Helper()
	dir := scaffoldRule(t, "update-target", ScaffoldOptions{})
	rules, err := DiscoverPath(dir)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	return rules[0]
}

func caseByName(t *testing.T, rule RuleUnderTest, name string) Case {
	t.Helper()
	for _, c := range rule.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("case %q not found", name)
	return Case{}
}

func TestEvaluateCase_DoesNotRequireExpectedFile(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)
	require.NoError(t, os.Remove(filepath.Join(c.Dir, expectedFileName)))

	responses, err := EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)
	assert.Len(t, responses, 1)
}

func TestWriteExpected_ReportsChangeOnlyWhenContentDiffers(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)

	responses, err := EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)

	changed, err := WriteExpected(c, responses)
	require.NoError(t, err)
	assert.False(t, changed, "Scaffold already recorded the evaluator's output")

	require.NoError(t, os.WriteFile(filepath.Join(c.Dir, expectedFileName), []byte("[]\n"), 0o600))
	changed, err = WriteExpected(c, responses)
	require.NoError(t, err)
	assert.True(t, changed)
}

// TestWriteExpected_PathOrderDoesNotDependOnStaleFile: the equality check
// against an existing expected.json must not reorder the responses that are
// then written, or the same rule output would be recorded differently
// depending on whether a stale file was there to compare against.
func TestWriteExpected_PathOrderDoesNotDependOnStaleFile(t *testing.T) {
	newResponses := func() []reporthandling.RuleResponse {
		return []reporthandling.RuleResponse{{
			AlertMessage: "alert",
			AssistedRemediation: reporthandling.AssistedRemediation{
				FailedPaths: []string{"spec.z", "spec.a"},
			},
		}}
	}
	path := func(c Case) string { return filepath.Join(c.Dir, expectedFileName) }

	missing := Case{Name: "missing", Dir: t.TempDir()}
	changed, err := WriteExpected(missing, newResponses())
	require.NoError(t, err)
	require.True(t, changed)

	stale := Case{Name: "stale", Dir: t.TempDir()}
	require.NoError(t, os.WriteFile(path(stale), []byte("[]\n"), 0o600))
	changed, err = WriteExpected(stale, newResponses())
	require.NoError(t, err)
	require.True(t, changed)

	fromMissing, err := os.ReadFile(path(missing))
	require.NoError(t, err)
	fromStale, err := os.ReadFile(path(stale))
	require.NoError(t, err)
	assert.Equal(t, string(fromMissing), string(fromStale))
}

func TestWriteExpected_CreatesMissingFileWithEmptyList(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, cleanCaseName)
	path := filepath.Join(c.Dir, expectedFileName)
	require.NoError(t, os.Remove(path))

	changed, err := WriteExpected(c, nil)
	require.NoError(t, err)
	assert.True(t, changed)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "[]\n", string(raw))
}

func TestUpdateRule_RepairsBrokenExpectations(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)
	require.NoError(t, os.WriteFile(filepath.Join(c.Dir, expectedFileName), []byte("[]\n"), 0o600))

	for _, result := range RunRule(context.Background(), rule) {
		if result.CaseName == flaggedCaseName {
			require.False(t, result.Passed, "precondition: the case must be failing")
		}
	}

	changedCases := map[string]bool{}
	for _, result := range UpdateRule(context.Background(), rule) {
		require.NoError(t, result.Err)
		changedCases[result.CaseName] = result.Changed
	}
	assert.True(t, changedCases[flaggedCaseName])
	assert.False(t, changedCases[cleanCaseName])

	for _, result := range RunRule(context.Background(), rule) {
		require.NoError(t, result.Err)
		assert.True(t, result.Passed, result.Diff)
	}
}

func TestUpdateRule_ReportsEvaluationFailure(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	rule.Rule.Rule = "package armo_builtins\nthis is not valid rego {{{"

	results := UpdateRule(context.Background(), rule)
	require.NotEmpty(t, results)
	for _, result := range results {
		assert.Error(t, result.Err)
		assert.False(t, result.Changed)
	}
}

func TestWriteExpected_OutputRoundTripsThroughLoad(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)

	responses, err := EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)
	_, err = WriteExpected(c, responses)
	require.NoError(t, err)

	loaded, err := LoadCaseExpected(c.Dir)
	require.NoError(t, err)
	assert.Empty(t, Compare(responses, loaded))
	assert.IsType(t, []reporthandling.RuleResponse{}, loaded)
}

func TestCheckUpdateDestinationsRejectsSharedCaseBaseline(t *testing.T) {
	root := t.TempDir()
	ruleACase := filepath.Join(root, "rule-a", "test", "alias")
	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(filepath.Dir(ruleACase), 0o750))
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(ruleBCase, expectedFileName), []byte("[]\n"), 0o600))
	symlinkOrSkip(t, ruleBCase, ruleACase)

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/alias$"))

	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/alias")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
	assert.Contains(t, updateErr.Error(), expectedFileName)

	resolved, err := filepath.EvalSymlinks(filepath.Join(ruleBCase, expectedFileName))
	require.NoError(t, err)
	assert.Contains(t, updateErr.Error(), resolved)
}

func TestCheckUpdateDestinationsAllowsIndependentCases(t *testing.T) {
	root := t.TempDir()
	ruleA := RuleUnderTest{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: filepath.Join(root, "rule-a", "test", "flagged")}}}
	ruleB := RuleUnderTest{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: filepath.Join(root, "rule-b", "test", "flagged")}}}
	allRules := []RuleUnderTest{ruleA, ruleB}
	require.NoError(t, os.MkdirAll(ruleA.Cases[0].Dir, 0o750))
	require.NoError(t, os.MkdirAll(ruleB.Cases[0].Dir, 0o750))

	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	assert.NoError(t, CheckUpdateDestinations(allRules, selected))
}

func TestCheckUpdateDestinationsRejectsDanglingSharedBaseline(t *testing.T) {
	root := t.TempDir()
	ruleACase := filepath.Join(root, "rule-a", "test", "alias")
	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(ruleACase, 0o750))
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	symlinkOrSkip(t, filepath.Join(ruleBCase, expectedFileName), filepath.Join(ruleACase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/alias$"))

	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/alias")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
	assert.Contains(t, updateErr.Error(), filepath.Join(ruleBCase, expectedFileName))
}

func TestCheckUpdateDestinationsRejectsDanglingLinksToSameMissingBaseline(t *testing.T) {
	root := t.TempDir()
	ruleACase := filepath.Join(root, "rule-a", "test", "alias")
	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(ruleACase, 0o750))
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	missing := filepath.Join(root, "shared-expected.json")
	symlinkOrSkip(t, missing, filepath.Join(ruleACase, expectedFileName))
	symlinkOrSkip(t, missing, filepath.Join(ruleBCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/alias$"))

	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/alias")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
	assert.Contains(t, updateErr.Error(), missing)
}

func TestCheckUpdateDestinationsResolvesDirectorySymlinkBeforeDotDot(t *testing.T) {
	root := t.TempDir()
	suite := filepath.Join(root, "suite")
	ruleACase := filepath.Join(suite, "rule-a", "test", "alias")
	ruleBCase := filepath.Join(suite, "rule-b", "test", "flagged")
	subdir := filepath.Join(ruleBCase, "subdir")
	require.NoError(t, os.MkdirAll(ruleACase, 0o750))
	require.NoError(t, os.MkdirAll(subdir, 0o750))
	jump := filepath.Join(suite, "jump")
	symlinkOrSkip(t, subdir, jump)
	target := jump + string(filepath.Separator) + ".." + string(filepath.Separator) + expectedFileName
	symlinkOrSkip(t, target, filepath.Join(ruleACase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/alias$"))

	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/alias")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
	assert.Contains(t, updateErr.Error(), filepath.Join(ruleBCase, expectedFileName))
}

func TestCheckUpdateDestinationsIgnoresUnselectedLinkThroughMissingComponent(t *testing.T) {
	root := t.TempDir()
	selectedCase := filepath.Join(root, "rule-a", "test", "flagged")
	unselectedCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(selectedCase, 0o750))
	require.NoError(t, os.MkdirAll(unselectedCase, 0o750))
	target := selectedCase + string(filepath.Separator) + "missing" + string(filepath.Separator) + ".." + string(filepath.Separator) + expectedFileName
	symlinkOrSkip(t, target, filepath.Join(unselectedCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: selectedCase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: unselectedCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	assert.NoError(t, CheckUpdateDestinations(allRules, selected))
}

func TestCheckUpdateDestinationsIgnoresUnselectedLinkThroughRegularFile(t *testing.T) {
	root := t.TempDir()
	selectedCase := filepath.Join(root, "rule-a", "test", "flagged")
	unselectedCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(selectedCase, 0o750))
	require.NoError(t, os.MkdirAll(unselectedCase, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(selectedCase, "blocker"), []byte("x"), 0o600))
	target := selectedCase + string(filepath.Separator) + "blocker" + string(filepath.Separator) + ".." + string(filepath.Separator) + expectedFileName
	symlinkOrSkip(t, target, filepath.Join(unselectedCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: selectedCase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: unselectedCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	assert.NoError(t, CheckUpdateDestinations(allRules, selected))
}

func TestCheckUpdateDestinationsCanonicalizesWindowsParentCase(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("path case canonicalization is Windows-specific")
	}
	root := t.TempDir()
	selectedCase := filepath.Join(root, "rule-a", "test", "flagged")
	unselectedCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(selectedCase, 0o750))
	require.NoError(t, os.MkdirAll(unselectedCase, 0o750))
	target := filepath.Join(filepath.Dir(unselectedCase), "FLAGGED", expectedFileName)
	symlinkOrSkip(t, target, filepath.Join(selectedCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: selectedCase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: unselectedCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/flagged")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
}

func TestCheckUpdateDestinationsFoldsWindowsMissingFilenameCase(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("filename case folding is Windows-specific")
	}
	root := t.TempDir()
	selectedCase := filepath.Join(root, "rule-a", "test", "flagged")
	unselectedCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(selectedCase, 0o750))
	require.NoError(t, os.MkdirAll(unselectedCase, 0o750))
	target := filepath.Join(unselectedCase, "EXPECTED.JSON")
	symlinkOrSkip(t, target, filepath.Join(selectedCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: selectedCase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: unselectedCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/flagged")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
}

func TestCheckUpdateDestinationsRejectsHardLinkedBaseline(t *testing.T) {
	root := t.TempDir()
	ruleACase := filepath.Join(root, "rule-a", "test", "flagged")
	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(ruleACase, 0o750))
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(ruleBCase, expectedFileName), []byte("[]\n"), 0o600))
	require.NoError(t, os.Link(filepath.Join(ruleBCase, expectedFileName), filepath.Join(ruleACase, expectedFileName)))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: ruleACase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))

	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/flagged")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
}

func TestCheckUpdateDestinationsIgnoresUnresolvableUnselectedBaseline(t *testing.T) {
	root := t.TempDir()
	selectedCase := filepath.Join(root, "rule-a", "test", "flagged")
	brokenCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(selectedCase, 0o750))
	require.NoError(t, os.MkdirAll(brokenCase, 0o750))
	symlinkOrSkip(t, expectedFileName, filepath.Join(brokenCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: selectedCase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: brokenCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	assert.NoError(t, CheckUpdateDestinations(allRules, selected))
}

func TestCheckUpdateDestinationsRejectsSelectedUnresolvableBaseline(t *testing.T) {
	root := t.TempDir()
	brokenCase := filepath.Join(root, "rule-a", "test", "flagged")
	require.NoError(t, os.MkdirAll(brokenCase, 0o750))
	symlinkOrSkip(t, expectedFileName, filepath.Join(brokenCase, expectedFileName))

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "flagged", Dir: brokenCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/flagged$"))
	err := CheckUpdateDestinations(allRules, selected)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule-a/flagged")
	assert.Contains(t, err.Error(), expectedFileName)
}

func TestWriteExpected_LeavesCosmeticallyDifferentFixtureAlone(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)

	responses, err := EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)

	compact, err := json.Marshal(responses)
	require.NoError(t, err)
	path := filepath.Join(c.Dir, expectedFileName)
	require.NoError(t, os.WriteFile(path, compact, 0o600))

	changed, err := WriteExpected(c, responses)
	require.NoError(t, err)
	assert.False(t, changed, "a semantically equal fixture must not be rewritten")

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(compact), string(raw), "the file must be left byte-for-byte alone")
}

// A fixture may leave out a list the rule writes as empty, as a hand-written
// expected.json usually does. The scaffolded rule writes "fixPaths": [].
func TestFixtureOmittingEmptyListMatchesRuleOutput(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)
	path := filepath.Join(c.Dir, expectedFileName)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var fixture []map[string]any
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.Len(t, fixture, 1)
	require.Empty(t, fixture[0]["fixPaths"], "precondition: the rule must write an empty fixPaths")
	require.Contains(t, fixture[0], "fixPaths")
	delete(fixture[0], "fixPaths")
	omitted, err := json.Marshal(fixture)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, omitted, 0o600))

	for _, result := range RunRule(context.Background(), rule) {
		require.NoError(t, result.Err)
		assert.True(t, result.Passed, result.Diff)
	}

	responses, err := EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)
	changed, err := WriteExpected(c, responses)
	require.NoError(t, err)
	assert.False(t, changed, "--update must not rewrite the fixture over an omitted empty list")
}

func TestUpdateRule_IsNoOpForInTreeRules(t *testing.T) {
	rules, err := Discover(rulesRoot(t))
	require.NoError(t, err)
	require.NotEmpty(t, rules)

	for _, rule := range rules {
		for _, result := range UpdateRule(context.Background(), rule) {
			require.NoError(t, result.Err)
			assert.False(t, result.Changed, "%s/%s: committed fixture must not be rewritten", result.RuleName, result.CaseName)
		}
	}
}

type fakeSymlinkInfo struct{}

func (fakeSymlinkInfo) Name() string       { return expectedFileName }
func (fakeSymlinkInfo) Size() int64        { return 0 }
func (fakeSymlinkInfo) Mode() fs.FileMode  { return fs.ModeSymlink }
func (fakeSymlinkInfo) ModTime() time.Time { return time.Time{} }
func (fakeSymlinkInfo) IsDir() bool        { return false }
func (fakeSymlinkInfo) Sys() any           { return nil }

func TestResolvePath_WindowsRootedAndDriveRelativeSymlinks(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rooted and drive-relative symlink targets are Windows-specific")
	}

	root := t.TempDir()
	vol := filepath.VolumeName(root)
	require.NotEmpty(t, vol)

	ruleACase := filepath.Join(root, "rule-a", "test", "alias")
	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(ruleACase, 0o750))
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	linkPath := filepath.Join(ruleACase, expectedFileName)
	want := filepath.Join(ruleBCase, expectedFileName)

	origLstat := lstatPath
	origReadlink := readlinkPath
	origDriveWorkingDir := driveWorkingDir
	t.Cleanup(func() {
		lstatPath = origLstat
		readlinkPath = origReadlink
		driveWorkingDir = origDriveWorkingDir
	})

	driveRoot := filepath.Join(root, "rule-b", "test")
	rootWithoutVol := ruleBCase[len(vol):]

	cases := []struct {
		name      string
		target    string
		driveErr  error
		wantErrIs error
	}{
		{
			name:   "rooted backslash target",
			target: rootWithoutVol + `\` + expectedFileName,
		},
		{
			name:   "rooted slash target",
			target: filepath.ToSlash(rootWithoutVol) + "/" + expectedFileName,
		},
		{
			name:   "drive-relative target",
			target: vol + `flagged\` + expectedFileName,
		},
		{
			name:      "drive-relative lookup error",
			target:    vol + `flagged\` + expectedFileName,
			driveErr:  errors.New("drive cwd failed"),
			wantErrIs: errors.New("drive cwd failed"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lstatPath = func(path string) (os.FileInfo, error) {
				if strings.EqualFold(path, linkPath) {
					return fakeSymlinkInfo{}, nil
				}
				return origLstat(path)
			}
			readlinkPath = func(path string) (string, error) {
				if strings.EqualFold(path, linkPath) {
					return tc.target, nil
				}
				return origReadlink(path)
			}
			driveWorkingDir = func(volume string) (string, error) {
				assert.True(t, strings.EqualFold(vol, volume), "expected volume %q, got %q", vol, volume)
				if tc.driveErr != nil {
					return "", tc.driveErr
				}
				return driveRoot, nil
			}

			got, err := resolvePath(linkPath)
			if tc.wantErrIs != nil {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErrIs.Error())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestCheckUpdateDestinationsRejectsRootedWindowsSymlink(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rooted symlink targets are Windows-specific")
	}

	root := t.TempDir()
	vol := filepath.VolumeName(root)
	require.NotEmpty(t, vol)

	ruleACase := filepath.Join(root, "rule-a", "test", "alias")
	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	require.NoError(t, os.MkdirAll(ruleACase, 0o750))
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	linkPath := filepath.Join(ruleACase, expectedFileName)
	target := ruleBCase[len(vol):] + `\` + expectedFileName

	origLstat := lstatPath
	origReadlink := readlinkPath
	t.Cleanup(func() {
		lstatPath = origLstat
		readlinkPath = origReadlink
	})
	lstatPath = func(path string) (os.FileInfo, error) {
		if strings.EqualFold(path, linkPath) {
			return fakeSymlinkInfo{}, nil
		}
		return origLstat(path)
	}
	readlinkPath = func(path string) (string, error) {
		if strings.EqualFold(path, linkPath) {
			return target, nil
		}
		return origReadlink(path)
	}

	allRules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
	}
	selected := FilterCases(allRules, regexp.MustCompile("^rule-a/alias$"))

	updateErr := CheckUpdateDestinations(allRules, selected)
	require.Error(t, updateErr)
	assert.Contains(t, updateErr.Error(), "rule-a/alias")
	assert.Contains(t, updateErr.Error(), "rule-b/flagged")
	assert.Contains(t, updateErr.Error(), filepath.Join(ruleBCase, expectedFileName))
}

func TestCheckUpdateDestinations_RealWindowsSymlinkTargets(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rooted and drive-relative symlink targets are Windows-specific")
	}

	root := t.TempDir()
	vol := filepath.VolumeName(root)
	if len(vol) != 2 || vol[1] != ':' {
		t.Skip("test requires a drive-letter volume")
	}

	ruleBCase := filepath.Join(root, "rule-b", "test", "flagged")
	ruleBExpected := filepath.Join(ruleBCase, expectedFileName)
	require.NoError(t, os.MkdirAll(ruleBCase, 0o750))
	require.NoError(t, os.WriteFile(ruleBExpected, []byte("[]\n"), 0o600))
	tail := strings.TrimPrefix(ruleBExpected, vol)

	t.Run("rooted backslash target", func(t *testing.T) {
		ruleACase := filepath.Join(root, "rule-a-backslash", "test", "alias")
		require.NoError(t, os.MkdirAll(ruleACase, 0o750))
		link := filepath.Join(ruleACase, expectedFileName)
		target := `\` + strings.TrimPrefix(tail, `\`)
		symlinkOrSkip(t, target, link)

		rawTarget, err := os.Readlink(link)
		require.NoError(t, err)
		t.Logf("created=%q readlink=%q", target, rawTarget)

		allRules := []RuleUnderTest{
			{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
			{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
		}
		for _, sel := range []string{"^rule-a/alias$", "^rule-b/flagged$"} {
			err := CheckUpdateDestinations(allRules, FilterCases(allRules, regexp.MustCompile(sel)))
			require.Error(t, err, sel)
			assert.Contains(t, err.Error(), "rule-a/alias")
			assert.Contains(t, err.Error(), "rule-b/flagged")
		}
	})

	t.Run("rooted slash target", func(t *testing.T) {
		ruleACase := filepath.Join(root, "rule-a-slash", "test", "alias")
		require.NoError(t, os.MkdirAll(ruleACase, 0o750))
		link := filepath.Join(ruleACase, expectedFileName)
		target := "/" + strings.TrimPrefix(filepath.ToSlash(tail), "/")
		symlinkOrSkip(t, target, link)

		rawTarget, err := os.Readlink(link)
		require.NoError(t, err)
		t.Logf("created=%q readlink=%q", target, rawTarget)

		allRules := []RuleUnderTest{
			{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
			{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
		}
		for _, sel := range []string{"^rule-a/alias$", "^rule-b/flagged$"} {
			err := CheckUpdateDestinations(allRules, FilterCases(allRules, regexp.MustCompile(sel)))
			require.Error(t, err, sel)
			assert.Contains(t, err.Error(), "rule-a/alias")
			assert.Contains(t, err.Error(), "rule-b/flagged")
		}
	})

	t.Run("drive-relative target raw readlink behavior", func(t *testing.T) {
		ruleBTestDir := filepath.Dir(ruleBCase)
		t.Chdir(ruleBTestDir)

		ruleACase := filepath.Join(root, "rule-a-drive", "test", "alias")
		require.NoError(t, os.MkdirAll(ruleACase, 0o750))
		link := filepath.Join(ruleACase, expectedFileName)
		target := vol + `flagged\` + expectedFileName
		symlinkOrSkip(t, target, link)

		rawTarget, err := os.Readlink(link)
		require.NoError(t, err)
		t.Logf("cwd=%q created=%q readlink=%q isAbs=%v", ruleBTestDir, target, rawTarget, filepath.IsAbs(rawTarget))

		allRules := []RuleUnderTest{
			{Name: "rule-a", Cases: []Case{{Name: "alias", Dir: ruleACase}}},
			{Name: "rule-b", Cases: []Case{{Name: "flagged", Dir: ruleBCase}}},
		}
		for _, sel := range []string{"^rule-a/alias$", "^rule-b/flagged$"} {
			err := CheckUpdateDestinations(allRules, FilterCases(allRules, regexp.MustCompile(sel)))
			require.Error(t, err, sel)
			assert.Contains(t, err.Error(), "rule-a/alias")
			assert.Contains(t, err.Error(), "rule-b/flagged")
		}
	})
}
