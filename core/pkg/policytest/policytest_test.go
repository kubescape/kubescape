package policytest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/ruledir"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		require.NoError(t, err)
	}
}

func rulesRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../../rules")
	require.NoError(t, err)
	return root
}

func TestDiscover_FindsRuleDirectories(t *testing.T) {
	rules, err := Discover(rulesRoot(t))
	require.NoError(t, err)
	require.NotEmpty(t, rules)

	names := make(map[string]bool, len(rules))
	for _, r := range rules {
		names[r.Name] = true
		assert.NotEmpty(t, r.Rule.Rule, "rule %s: raw.rego must be loaded into PolicyRule.Rule", r.Name)
	}
	assert.True(t, names["modify-node-status-v1"])
}

func TestDiscoverPath_SingleRuleDirectory(t *testing.T) {
	dir := filepath.Join(rulesRoot(t), "modify-node-status-v1")
	rules, err := DiscoverPath(dir)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, "modify-node-status-v1", rules[0].Name)
	assert.NotEmpty(t, rules[0].Cases)
}

func TestDiscoverPath_DirectoryOfRules(t *testing.T) {
	rules, err := DiscoverPath(rulesRoot(t))
	require.NoError(t, err)
	assert.Greater(t, len(rules), 1)
}

func TestDiscoverFollowsSymlinkedRuleAndCaseDirectories(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "linked-rule")
	require.NoError(t, os.MkdirAll(filepath.Join(target, "test", "real-case"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(target, ruledir.MetadataFileName), []byte(`{"name":"linked-rule","ruleLanguage":"Rego"}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(target, ruledir.RegoFileName), []byte("package armo_builtins\n"), 0o600))

	caseTarget := filepath.Join(t.TempDir(), "linked-case")
	require.NoError(t, os.MkdirAll(filepath.Join(caseTarget, "input"), 0o750))
	symlinkOrSkip(t, caseTarget, filepath.Join(target, "test", "linked-case"))
	symlinkOrSkip(t, target, filepath.Join(root, "linked-rule"))

	rules, err := Discover(root)

	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, "linked-rule", rules[0].Name)
	assert.Equal(t, filepath.Join(root, "linked-rule"), rules[0].Dir)
	require.Len(t, rules[0].Cases, 2)
	assert.Equal(t, "linked-case", rules[0].Cases[0].Name)
	assert.Equal(t, "real-case", rules[0].Cases[1].Name)
}

func TestFilterCases(t *testing.T) {
	rules := []RuleUnderTest{
		{Name: "rule-a", Cases: []Case{{Name: "clean"}, {Name: "flagged"}}},
		{Name: "rule-b", Cases: []Case{{Name: "flagged"}}},
		{Name: "rule-c"},
	}

	names := func(filtered []RuleUnderTest) []string {
		var out []string
		for _, r := range filtered {
			for _, c := range r.Cases {
				out = append(out, r.Name+"/"+c.Name)
			}
		}
		return out
	}

	tests := []struct {
		name    string
		pattern string
		want    []string
	}{
		{name: "rule name selects all its cases", pattern: "^rule-a/", want: []string{"rule-a/clean", "rule-a/flagged"}},
		{name: "case name selects across rules", pattern: "/flagged$", want: []string{"rule-a/flagged", "rule-b/flagged"}},
		{name: "full name selects one case", pattern: "^rule-b/flagged$", want: []string{"rule-b/flagged"}},
		{name: "unanchored pattern matches a substring", pattern: "lea", want: []string{"rule-a/clean"}},
		{name: "rule without cases is dropped", pattern: "rule-c", want: nil},
		{name: "no match", pattern: "missing", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FilterCases(rules, regexp.MustCompile(tt.pattern))
			assert.Equal(t, tt.want, names(got))
			for _, r := range got {
				assert.NotEmpty(t, r.Cases, "rule %s: a rule without matching cases must be dropped", r.Name)
			}
		})
	}

	assert.Len(t, rules[0].Cases, 2, "FilterCases must not modify its input")
}

func TestRunRule_KnownGoodCasePasses(t *testing.T) {
	dir := filepath.Join(rulesRoot(t), "modify-node-status-v1")
	rules, err := DiscoverPath(dir)
	require.NoError(t, err)
	require.Len(t, rules, 1)

	results := RunRule(context.Background(), rules[0])
	require.NotEmpty(t, results)
	for _, r := range results {
		assert.NoError(t, r.Err, "case %s", r.CaseName)
		assert.True(t, r.Passed, "case %s: %s", r.CaseName, r.Diff)
	}
}

func TestCompare_IgnoresPathOrderAndResponseOrder(t *testing.T) {
	a := reporthandling.RuleResponse{
		AlertMessage: "alert A",
		AssistedRemediation: reporthandling.AssistedRemediation{
			FailedPaths: []string{"spec.foo", "spec.bar"},
		},
	}
	b := reporthandling.RuleResponse{
		AlertMessage: "alert B",
		AssistedRemediation: reporthandling.AssistedRemediation{
			FailedPaths: []string{"spec.baz"},
		},
	}
	aReordered := a
	aReordered.FailedPaths = []string{"spec.bar", "spec.foo"}

	got := []reporthandling.RuleResponse{b, aReordered}
	want := []reporthandling.RuleResponse{a, b}

	assert.Empty(t, Compare(got, want), "response order and path order must not affect equality")
}

// TestCompare_DoesNotReorderCallerSlices guards the shallow copy in normalize:
// sorting must happen on clones, not on the path lists the caller still owns.
func TestCompare_DoesNotReorderCallerSlices(t *testing.T) {
	newResponse := func() reporthandling.RuleResponse {
		return reporthandling.RuleResponse{
			AlertMessage: "alert",
			AssistedRemediation: reporthandling.AssistedRemediation{
				FailedPaths: []string{"spec.z", "spec.a"},
				ReviewPaths: []string{"spec.y", "spec.b"},
				DeletePaths: []string{"spec.x", "spec.c"},
				FixPaths: []armotypes.FixPath{
					{Path: "spec.w", Value: "true"},
					{Path: "spec.d", Value: "false"},
				},
			},
		}
	}
	got := []reporthandling.RuleResponse{newResponse()}
	want := []reporthandling.RuleResponse{newResponse()}

	require.Empty(t, Compare(got, want))

	for name, responses := range map[string][]reporthandling.RuleResponse{"got": got, "want": want} {
		assert.Equal(t, newResponse(), responses[0], "Compare must leave %s as the caller passed it", name)
	}
}

// TestCompare_TreatsNilAndEmptyListsAsEqual covers each list a rule's response
// can carry: a rule that writes "fixPaths": [] produces an empty list, while a
// fixture that leaves the field out produces nil.
func TestCompare_TreatsNilAndEmptyListsAsEqual(t *testing.T) {
	tests := []struct {
		name  string
		empty reporthandling.RuleResponse
	}{
		{"failedPaths", reporthandling.RuleResponse{AssistedRemediation: reporthandling.AssistedRemediation{FailedPaths: []string{}}}},
		{"reviewPaths", reporthandling.RuleResponse{AssistedRemediation: reporthandling.AssistedRemediation{ReviewPaths: []string{}}}},
		{"deletePaths", reporthandling.RuleResponse{AssistedRemediation: reporthandling.AssistedRemediation{DeletePaths: []string{}}}},
		{"fixPaths", reporthandling.RuleResponse{AssistedRemediation: reporthandling.AssistedRemediation{FixPaths: []armotypes.FixPath{}}}},
		{"relatedObjects", reporthandling.RuleResponse{RelatedObjects: []reporthandling.RelatedObject{}}},
		{"context", reporthandling.RuleResponse{Context: []string{}}},
		{"k8sApiObjects", reporthandling.RuleResponse{AlertObject: reporthandling.AlertObject{K8SApiObjects: []map[string]any{}}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			empty := []reporthandling.RuleResponse{tt.empty}
			absent := []reporthandling.RuleResponse{{}}

			assert.Empty(t, Compare(empty, absent))
			assert.Empty(t, Compare(absent, empty))
		})
	}
}

// TestCompare_NilAndEmptyListsSortTogether proves that the two forms of an
// empty list do not change where a response sorts: x and y are tied up to
// failedPaths, which they carry in different forms, and only differ after it.
func TestCompare_NilAndEmptyListsSortTogether(t *testing.T) {
	response := func(failedPaths []string, reviewPath string) reporthandling.RuleResponse {
		return reporthandling.RuleResponse{
			AlertMessage: "same alert",
			AssistedRemediation: reporthandling.AssistedRemediation{
				FailedPaths: failedPaths,
				ReviewPaths: []string{reviewPath},
			},
		}
	}

	got := []reporthandling.RuleResponse{response(nil, "spec.b"), response([]string{}, "spec.a")}
	want := []reporthandling.RuleResponse{response(nil, "spec.a"), response([]string{}, "spec.b")}

	assert.Empty(t, Compare(got, want))
}

func TestCompare_ReportsRealDifference(t *testing.T) {
	got := []reporthandling.RuleResponse{{AlertMessage: "alert A"}}
	want := []reporthandling.RuleResponse{{AlertMessage: "alert B"}}

	assert.NotEmpty(t, Compare(got, want))
}

// TestCompare_SameMessageAndPathCountSortsByContent proves that two
// responses sharing an AlertMessage and the same number of FailedPaths, but
// different path contents, still sort deterministically: reversing their
// order in got must not produce a false diff against want.
func TestCompare_SameMessageAndPathCountSortsByContent(t *testing.T) {
	x := reporthandling.RuleResponse{
		AlertMessage: "same alert",
		AssistedRemediation: reporthandling.AssistedRemediation{
			FailedPaths: []string{"spec.a"},
		},
	}
	y := reporthandling.RuleResponse{
		AlertMessage: "same alert",
		AssistedRemediation: reporthandling.AssistedRemediation{
			FailedPaths: []string{"spec.b"},
		},
	}

	want := []reporthandling.RuleResponse{x, y}
	got := []reporthandling.RuleResponse{y, x}

	assert.Empty(t, Compare(got, want), "reversed order of same-message, same-count responses must still compare equal")
}

// TestCompare_TiedOnPathsDistinguishedByFixPaths covers the exact tie the
// earlier fix missed: two responses with identical AlertMessage, FailedPaths,
// ReviewPaths, and DeletePaths, differing only in FixPaths. A sort key that
// ignores FixPaths treats them as equal and leaves their relative order to
// sort.Slice's unspecified tie-breaking, which can then disagree between got
// and want even though both sets are logically equal.
func TestCompare_TiedOnPathsDistinguishedByFixPaths(t *testing.T) {
	base := reporthandling.RuleResponse{
		AlertMessage: "same alert",
		AssistedRemediation: reporthandling.AssistedRemediation{
			FailedPaths: []string{"spec.a"},
		},
	}
	x := base
	x.FixPaths = []armotypes.FixPath{{Path: "spec.a", Value: "true"}}
	y := base
	y.FixPaths = []armotypes.FixPath{{Path: "spec.a", Value: "false"}}

	want := []reporthandling.RuleResponse{x, y}
	got := []reporthandling.RuleResponse{y, x}

	assert.Empty(t, Compare(got, want), "reversed order of responses tied on paths but distinct FixPaths must still compare equal")
}

// TestCompareFixPathsWithSamePath verifies that values break path-order ties without hiding real differences or duplicate counts.
func TestCompareFixPathsWithSamePath(t *testing.T) {
	first := armotypes.FixPath{Path: "spec.mode", Value: "first"}
	second := armotypes.FixPath{Path: "spec.mode", Value: "second"}
	tests := []struct {
		name  string
		got   []armotypes.FixPath
		want  []armotypes.FixPath
		equal bool
	}{
		{name: "reversed values", got: []armotypes.FixPath{second, first}, want: []armotypes.FixPath{first, second}, equal: true},
		{name: "reordered duplicates", got: []armotypes.FixPath{second, first, first}, want: []armotypes.FixPath{first, second, first}, equal: true},
		{name: "changed value", got: []armotypes.FixPath{first}, want: []armotypes.FixPath{second}},
		{name: "missing duplicate", got: []armotypes.FixPath{first, second}, want: []armotypes.FixPath{first, first, second}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := []reporthandling.RuleResponse{{AssistedRemediation: reporthandling.AssistedRemediation{FixPaths: tt.got}}}
			want := []reporthandling.RuleResponse{{AssistedRemediation: reporthandling.AssistedRemediation{FixPaths: tt.want}}}
			assert.Equal(t, tt.equal, Compare(got, want) == "")
		})
	}
}

// TestRunRuleIgnoresFixPathValueOrder exercises real evaluation and fixture updates when equal-path fixes are reordered.
func TestRunRuleIgnoresFixPathValueOrder(t *testing.T) {
	rule := scaffoldedRuleUnderTest(t)
	c := caseByName(t, rule, flaggedCaseName)
	rule.Rule.Rule = strings.Replace(rule.Rule.Rule, `"fixPaths": [],`, `"fixPaths": [{"path": "spec.mode", "value": "first"}, {"path": "spec.mode", "value": "second"}],`, 1)

	responses, err := EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)
	require.Len(t, responses, 1)
	require.Len(t, responses[0].FixPaths, 2)
	responses[0].FixPaths[0], responses[0].FixPaths[1] = responses[0].FixPaths[1], responses[0].FixPaths[0]
	expected, err := json.MarshalIndent(responses, "", "  ")
	require.NoError(t, err)
	expectedPath := filepath.Join(c.Dir, expectedFileName)
	require.NoError(t, os.WriteFile(expectedPath, expected, 0o600))

	for _, result := range RunRule(context.Background(), rule) {
		require.NoError(t, result.Err)
		assert.True(t, result.Passed, "case %s: %s", result.CaseName, result.Diff)
	}
	responses, err = EvaluateCase(context.Background(), rule, c)
	require.NoError(t, err)
	changed, err := WriteExpected(c, responses)
	require.NoError(t, err)
	assert.False(t, changed, "reordering equal-path fixes must not rewrite expected.json")
	actual, err := os.ReadFile(expectedPath)
	require.NoError(t, err)
	assert.Equal(t, string(expected), string(actual))
}

func TestDiscover_MissingRuleMetadataReturnsError(t *testing.T) {
	root := t.TempDir()
	healthyDir := filepath.Join(root, "healthy")
	_, err := Scaffold(context.Background(), healthyDir, ScaffoldOptions{})
	require.NoError(t, err)

	incompleteDir := filepath.Join(root, "incomplete")
	_, err = Scaffold(context.Background(), incompleteDir, ScaffoldOptions{})
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(incompleteDir, "rule.metadata.json")))

	// Unrelated directories without raw.rego or policy.yaml should still be ignored.
	require.NoError(t, os.MkdirAll(filepath.Join(root, "helpers"), 0o750))

	_, err = Discover(root)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "incomplete")
	assert.Contains(t, err.Error(), "rule.metadata.json")

	_, err = DiscoverPath(incompleteDir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "incomplete")
	assert.Contains(t, err.Error(), "rule.metadata.json")

	metaOnlyDir := filepath.Join(root, "meta-only")
	_, err = Scaffold(context.Background(), metaOnlyDir, ScaffoldOptions{})
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(metaOnlyDir, "raw.rego")))

	_, err = DiscoverPath(metaOnlyDir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "meta-only")
	assert.Contains(t, err.Error(), "raw.rego")
}

func TestEvaluateAndRunRule_RegoPackageValidation(t *testing.T) {
	const (
		podInput = `apiVersion: v1
kind: Pod
metadata:
  name: demo
spec:
  containers:
    - name: app
      image: nginx:latest
`
		celPolicy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-app-label
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  validations:
    - expression: "has(object.metadata.labels) && 'app' in object.metadata.labels"
      message: "pod must carry an app label"
`
		denyBody = `deny[{"alertMessage": msg}] { msg := "finding" }`
	)

	writeRegoRule := func(t *testing.T, parent, name, metadata, regoSource string) string {
		t.Helper()
		dir := filepath.Join(parent, name)
		caseDir := filepath.Join(dir, "test", "empty-expected")
		require.NoError(t, os.MkdirAll(filepath.Join(caseDir, "input"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, ruledir.MetadataFileName), []byte(metadata), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, ruledir.RegoFileName), []byte(regoSource), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(caseDir, "input", "pod.yaml"), []byte(podInput), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(caseDir, expectedFileName), []byte("[]\n"), 0o600))
		return dir
	}

	for _, lang := range []string{"Rego", "rego"} {
		t.Run("rejects non-armo_builtins package with "+lang+" language", func(t *testing.T) {
			root := t.TempDir()
			meta := `{"name":"wrong-pkg","ruleLanguage":"` + lang + `","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
			ruleDir := writeRegoRule(t, root, "wrong-pkg", meta, "package mycompany.rules\n\n"+denyBody+"\n")

			rules, err := DiscoverPath(ruleDir)
			require.NoError(t, err)
			require.Len(t, rules, 1)

			// RunRule must fail the case instead of falsely passing against expected.json: [].
			results := RunRule(context.Background(), rules[0])
			require.Len(t, results, 1)
			assert.False(t, results[0].Passed)
			require.Error(t, results[0].Err)
			assert.Contains(t, results[0].Err.Error(), ruledir.RegoFileName)
			assert.Contains(t, results[0].Err.Error(), `package "mycompany.rules" is never evaluated`)
			assert.Contains(t, results[0].Err.Error(), "package armo_builtins")

			// UpdateRule must fail the case and leave expected.json untouched.
			expectedPath := filepath.Join(ruleDir, "test", "empty-expected", expectedFileName)
			require.NoError(t, os.WriteFile(expectedPath, []byte(`[{"alertMessage":"keep"}]`+"\n"), 0o600))
			updateResults := UpdateRule(context.Background(), rules[0])
			require.Len(t, updateResults, 1)
			assert.False(t, updateResults[0].Changed)
			require.Error(t, updateResults[0].Err)
			assert.Contains(t, updateResults[0].Err.Error(), `package "mycompany.rules" is never evaluated`)
			gotExpected, err := os.ReadFile(expectedPath)
			require.NoError(t, err)
			assert.Equal(t, `[{"alertMessage":"keep"}]`+"\n", string(gotExpected))
		})
	}

	for _, lang := range []string{"Rego", "rego"} {
		t.Run("accepts armo_builtins package with "+lang+" language", func(t *testing.T) {
			root := t.TempDir()
			meta := `{"name":"valid-pkg","ruleLanguage":"` + lang + `","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
			ruleDir := writeRegoRule(t, root, "valid-pkg", meta, "package armo_builtins\n\n"+denyBody+"\n")

			rules, err := DiscoverPath(ruleDir)
			require.NoError(t, err)
			require.Len(t, rules, 1)

			responses, err := EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
			require.NoError(t, err)
			require.Len(t, responses, 1)
			assert.Equal(t, "finding", responses[0].AlertMessage)
		})
	}

	t.Run("EvaluateCase rejects non-armo_builtins rule constructed directly", func(t *testing.T) {
		caseDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(caseDir, "input"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(caseDir, "input", "pod.yaml"), []byte(podInput), 0o600))

		rule := RuleUnderTest{
			Name: "direct-wrong-pkg",
			Rule: reporthandling.PolicyRule{
				RuleLanguage: reporthandling.RegoLanguage2,
				Rule:         "package other\n\n" + denyBody + "\n",
			},
			Cases: []Case{{Name: "c1", Dir: caseDir}},
		}

		_, err := EvaluateCase(context.Background(), rule, rule.Cases[0])
		require.Error(t, err)
		assert.Contains(t, err.Error(), `package "other" is never evaluated`)
	})

	t.Run("CEL policy.yaml rule directory is accepted and evaluated", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "require-app-label")
		caseDir := filepath.Join(dir, "test", "missing-label")
		require.NoError(t, os.MkdirAll(filepath.Join(caseDir, "input"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, ruledir.CELPolicyFileName), []byte(celPolicy), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(caseDir, "input", "pod.yaml"), []byte(podInput), 0o600))

		rules, err := DiscoverPath(dir)
		require.NoError(t, err)
		require.Len(t, rules, 1)
		assert.Equal(t, reporthandling.CELLanguage, rules[0].Rule.RuleLanguage)

		responses, err := EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
		require.NoError(t, err)
		require.Len(t, responses, 1)
		assert.Contains(t, responses[0].AlertMessage, "pod must carry an app label")
	})

	t.Run("rule directory declaring ruleLanguage CEL is not checked for a Rego package", func(t *testing.T) {
		root := t.TempDir()
		meta := `{"name":"cel-metadata","ruleLanguage":"CEL","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
		ruleDir := writeRegoRule(t, root, "cel-metadata", meta, "package other\n\n"+denyBody+"\n")

		rules, err := DiscoverPath(ruleDir)
		require.NoError(t, err)
		require.Len(t, rules, 1)

		_, err = EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "is never evaluated")
	})

	t.Run("omitted ruleLanguage is left to the evaluator", func(t *testing.T) {
		root := t.TempDir()
		meta := `{"name":"no-lang","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
		ruleDir := writeRegoRule(t, root, "no-lang", meta, "package other\n\n"+denyBody+"\n")

		rules, err := DiscoverPath(ruleDir)
		require.NoError(t, err)
		require.Len(t, rules, 1)

		_, err = EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not supported")
		assert.NotContains(t, err.Error(), "is never evaluated")
	})

	t.Run("unparseable Rego rule is left to the evaluator", func(t *testing.T) {
		root := t.TempDir()
		meta := `{"name":"broken-rego","ruleLanguage":"Rego","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
		ruleDir := writeRegoRule(t, root, "broken-rego", meta, "package other\n\ndeny[ {\n")

		rules, err := DiscoverPath(ruleDir)
		require.NoError(t, err)
		require.Len(t, rules, 1)

		_, err = EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "is never evaluated")
	})

	t.Run("omitted ruleLanguage is rejected even with an empty input directory", func(t *testing.T) {
		root := t.TempDir()
		meta := `{"name":"no-lang-empty","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
		ruleDir := writeRegoRule(t, root, "no-lang-empty", meta, "package armo_builtins\n\n"+denyBody+"\n")
		require.NoError(t, os.Remove(filepath.Join(ruleDir, "test", "empty-expected", "input", "pod.yaml")))

		rules, err := DiscoverPath(ruleDir)
		require.NoError(t, err)
		require.Len(t, rules, 1)

		_, err = EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not supported")

		results := RunRule(context.Background(), rules[0])
		require.Len(t, results, 1)
		assert.False(t, results[0].Passed)
		require.Error(t, results[0].Err)
		assert.Contains(t, results[0].Err.Error(), "not supported")
	})

	t.Run("unparseable Rego rule is rejected even with an empty input directory", func(t *testing.T) {
		root := t.TempDir()
		meta := `{"name":"broken-rego-empty","ruleLanguage":"Rego","match":[{"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"]}]}`
		ruleDir := writeRegoRule(t, root, "broken-rego-empty", meta, "package armo_builtins\n\ndeny[ {\n")
		require.NoError(t, os.Remove(filepath.Join(ruleDir, "test", "empty-expected", "input", "pod.yaml")))

		rules, err := DiscoverPath(ruleDir)
		require.NoError(t, err)
		require.Len(t, rules, 1)

		_, err = EvaluateCase(context.Background(), rules[0], rules[0].Cases[0])
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "is never evaluated")

		results := RunRule(context.Background(), rules[0])
		require.Len(t, results, 1)
		assert.False(t, results[0].Passed)
		require.Error(t, results[0].Err)
	})
}
