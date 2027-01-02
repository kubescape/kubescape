package printer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/owenrumney/go-sarif/v2/sarif"
	"github.com/sergi/go-diff/diffmatchpatch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_scoreToSeverityLevel(t *testing.T) {
	tc := []struct {
		Name               string
		ScoreFactor        float32
		ExpectedSARIFLevel sarifSeverityLevel
	}{
		{"Score factor 1.0 should map to 'note' SARIF level", 1.0, sarifSeverityLevelNote},
		{"Score facore 4.0 should map to 'warning' SARIF level", 4.0, sarifSeverityLevelWarning},
		{"Score facore 7.0 should map to 'warning' SARIF level", 7.0, sarifSeverityLevelWarning},
		{"Score facore 9.0 should map to 'error' SARIF level", 9.0, sarifSeverityLevelError},
	}

	for _, testCase := range tc {
		t.Run(testCase.Name, func(t *testing.T) {
			got := scoreFactorToSARIFSeverityLevel(testCase.ScoreFactor)
			want := testCase.ExpectedSARIFLevel

			if got != want {
				t.Errorf("got %s, want %s", got, want)
			}
		})
	}
}

func Test_collectDiffs(t *testing.T) {
	tc := []struct {
		Name        string
		fileString  string
		fixedString string
		region      [][4]int
		text        []string
	}{
		{
			"Collect diffs should work for fix object in sarif",

			`apiVersion: v1
kind: Pod
metadata:
  name: test

spec:
  containers:
  - name: nginx_container
    image: nginx
    securityContext:
      capabilities:
        drop: [NET_RAW]
      runAsRoot: true`,

			`apiVersion: v1
kind: Pod
metadata:
  name: test

spec:
  containers:
  - name: nginx_container
    image: nginx
    securityContext:
      capabilities:
        drop: [NET_RAW, SYS_ADM]
      runAsRoot: false
      allowPrivilegeEscalation: false`,
			[][4]int{
				{12, 23, 12, 23},
				{13, 18, 13, 19},
				{13, 20, 13, 21},
			},
			[]string{
				", SYS_ADM",
				`false
      allowP`,
				"ivilegeEscalation: fals",
			},
		},
	}

	for _, testCase := range tc {
		t.Run(testCase.Name, func(t *testing.T) {
			dmp := diffmatchpatch.New()
			diffs := dmp.DiffMain(testCase.fileString, testCase.fixedString, false)
			run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)
			result := run.CreateResultForRule("0")
			collectDiffs(dmp, diffs, result, "", testCase.fileString)
			// one edit is one fix, however many regions it touches
			require.Len(t, result.Fixes, 1)
			require.Len(t, result.Fixes[0].ArtifactChanges, 1)
			replacements := result.Fixes[0].ArtifactChanges[0].Replacements
			require.Len(t, replacements, len(testCase.region))
			for index, replacement := range replacements {
				region := replacement.DeletedRegion
				assert.Equal(t, testCase.region[index], [4]int{*region.StartLine, *region.StartColumn, *region.EndLine, *region.EndColumn})
				assert.Equal(t, testCase.text[index], *replacement.InsertedContent.Text)
			}
		})
	}
}

// Every fix has to give the fixed manifest when it is the only one applied.
func TestCollectDiffs_FixAppliesByItself(t *testing.T) {
	tests := []struct{ name, before, after string }{
		{"value sharing letters with the old one", "strategy:\n  type: Recreate\n", "strategy:\n  type: RollingUpdate\n"},
		{"pod security level", "enforce: privileged\n", "enforce: baseline\n"},
		{"null replaced by a mapping", "resources: null\nname: a\n", "resources: {limits: {cpu: 100m}}\nname: a\n"},
		{"edits on several lines", "a: true\nb: é\nc: true\n", "a: false\nb: é\nc: false\nd: 1\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dmp := diffmatchpatch.New()
			result := sarif.NewRuleResult("0")
			collectDiffs(dmp, dmp.DiffMain(tt.before, tt.after, false), result, "a.yaml", tt.before)

			require.NotEmpty(t, result.Fixes)
			for _, fix := range result.Fixes {
				require.Len(t, fix.ArtifactChanges, 1)
				assert.Equal(t, tt.after, applyReplacements(tt.before, fix.ArtifactChanges[0].Replacements))
			}
		})
	}
}

// applyReplacements applies replacements given in document order, from the last
// to the first so that the earlier regions keep their positions.
func applyReplacements(content string, replacements []*sarif.Replacement) string {
	offset := func(line, column int) int {
		at := 0
		for ; line > 1; line-- {
			at += strings.IndexByte(content[at:], '\n') + 1
		}
		return at + len(string([]rune(content[at:])[:column-1]))
	}
	for _, r := range slices.Backward(replacements) {
		region := r.DeletedRegion
		start, end := offset(*region.StartLine, *region.StartColumn), offset(*region.EndLine, *region.EndColumn)
		content = content[:start] + *r.InsertedContent.Text + content[end:]
	}
	return content
}

// TestDiffRegions_InsertedTextIsExact checks that a fix region carries the
// inserted text exactly. DiffToDelta writes an escaped "+" back as a literal
// one, which used to be decoded as a space.
func TestDiffRegions_InsertedTextIsExact(t *testing.T) {
	tc := []struct {
		name   string
		before string
		after  string
	}{
		{"plus in an image tag", "image: nginx\n", "image: nginx:1.27+build\n"},
		{"plus in a flow sequence", "args: []\n", "args: [\"a+b\"]\n"},
		{"plus in base64", "data: {}\n", "data: {key: dGVzdA+/dGVzdA==}\n"},
		{"space", "x: 1\n", "x: 1 2\n"},
		{"percent sign", "cpu: 1\n", "cpu: 1 # 50%\n"},
		{"escaped plus written literally", "v: a\n", "v: a%2Bb\n"},
		{"plus and non-ASCII", "name: a\n", "name: aé+ü\n"},
	}

	for _, testCase := range tc {
		t.Run(testCase.name, func(t *testing.T) {
			dmp := diffmatchpatch.New()
			diffs := dmp.DiffMain(testCase.before, testCase.after, false)

			var wantInserted strings.Builder
			for _, d := range diffs {
				if d.Type == diffmatchpatch.DiffInsert {
					wantInserted.WriteString(d.Text)
				}
			}
			var gotInserted strings.Builder
			for _, region := range diffRegions(dmp, diffs, testCase.before) {
				gotInserted.WriteString(region.text)
			}

			require.NotEmpty(t, wantInserted.String())
			assert.Equal(t, wantInserted.String(), gotInserted.String())
		})
	}
}

// The function correctly converts a string to an integer and returns the new line and column position based on the input string and current line and column position.
func TestCalculateMove(t *testing.T) {
	str := "5"
	file := []string{"line 1", "line 2", "line 3"}
	endColumn := 3
	endLine := 2

	newColumn, newLine, success := calculateMove(str, file, endColumn, endLine)

	assert.True(t, success)
	assert.Equal(t, 3, newColumn)
	assert.Equal(t, 1, newLine)
}

// The function handles the case where the end line is greater than the length of the file and returns false.
func TestCalculateMove_EndLineGreaterThanFileLength(t *testing.T) {
	str := "5"
	file := []string{"line 1", "line 2", "line 3"}
	endColumn := 3
	endLine := 5

	_, _, success := calculateMove(str, file, endColumn, endLine)

	assert.False(t, success)
}

// The input string is an empty string and returns false.
func TestCalculateMove_EmptyString(t *testing.T) {
	str := ""
	file := []string{"line 1", "line 2", "line 3"}
	endColumn := 3
	endLine := 2

	_, _, success := calculateMove(str, file, endColumn, endLine)

	assert.False(t, success)
}

// The input file is an empty array and returns false.
func TestCalculateMove_EmptyFile(t *testing.T) {
	str := "5"
	file := []string{}
	endColumn := 3
	endLine := 2

	endLine, endColumn, success := calculateMove(str, file, endColumn, endLine)

	assert.Equal(t, 0, endLine)
	assert.Equal(t, 0, endColumn)
	assert.False(t, success)
}

// The input file contains an empty line and adjusts the end line and column accordingly.
func TestCalculateMove_InvalidString(t *testing.T) {
	str := "abc"
	file := []string{"line 1", "line 2", "line 3"}
	endColumn := 3
	endLine := 2

	_, _, success := calculateMove(str, file, endColumn, endLine)

	assert.False(t, success)
}

// Lines containing multi-byte characters must be measured in runes, not bytes,
// or the computed position drifts past the line's actual length.
func TestCalculateMove_MultiByteRunes(t *testing.T) {
	str := "10"
	file := []string{"héllo world", "line 2", "line 3"}
	endColumn := 5
	endLine := 1

	newLine, newColumn, success := calculateMove(str, file, endColumn, endLine)

	assert.True(t, success)
	assert.Equal(t, 2, newLine)
	assert.Equal(t, 3, newColumn)
}

// The end line is 1-indexed, so values below 1 are as out of range as values past the end of the file and both return false.
func TestCalculateMove_EndLineOutOfRange(t *testing.T) {
	file := []string{"line 1", "line 2", "line 3"}

	tc := []struct {
		name      string
		file      []string
		endLine   int
		endColumn int
	}{
		{"zero end line, as left behind by a failed move", file, 0, 0},
		{"negative end line", file, -1, 1},
		{"end line one past the last line", file, 4, 1},
		{"any end line into an empty file", []string{}, 1, 1},
	}

	for _, testCase := range tc {
		t.Run(testCase.name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				newLine, newColumn, success := calculateMove("5", testCase.file, testCase.endColumn, testCase.endLine)

				assert.False(t, success)
				assert.Equal(t, 0, newLine)
				assert.Equal(t, 0, newColumn)
			})
		})
	}
}

// A move that claims more characters than the file holds walks past the last line and returns false.
func TestCalculateMove_WalkPastLastLine(t *testing.T) {
	file := []string{"line 1", "line 2", "line 3"}

	assert.NotPanics(t, func() {
		newLine, newColumn, success := calculateMove("50", file, 1, 3)

		assert.False(t, success)
		assert.Equal(t, 0, newLine)
		assert.Equal(t, 0, newColumn)
	})
}

// A move that fails mid-delta leaves the position untouched, so later fixes keep 1-indexed regions instead of landing on line 0.
func TestCollectDiffs_FailedMoveKeepsRegionOneIndexed(t *testing.T) {
	// the equality run claims more content than the file holds, so the first move fails
	diffs := []diffmatchpatch.Diff{
		{Type: diffmatchpatch.DiffEqual, Text: strings.Repeat("a", 44)},
		{Type: diffmatchpatch.DiffInsert, Text: "x"},
	}

	run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)
	result := run.CreateResultForRule("0")

	assert.NotPanics(t, func() {
		collectDiffs(diffmatchpatch.New(), diffs, result, "", "short")
	})

	require.Len(t, result.Fixes, 1)
	replacements := result.Fixes[0].ArtifactChanges[0].Replacements
	require.Len(t, replacements, 1)

	region := replacements[0].DeletedRegion
	assert.Equal(t, 1, *region.StartLine)
	assert.Equal(t, 1, *region.StartColumn)
	assert.Equal(t, 1, *region.EndLine)
	assert.Equal(t, 1, *region.EndColumn)
}

// An empty diff set yields a single empty delta segment and collects no fixes.
func TestCollectDiffs_EmptyDelta(t *testing.T) {
	dmp := diffmatchpatch.New()
	diffs := dmp.DiffMain("", "", false)
	require.Empty(t, diffs)

	run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)
	result := run.CreateResultForRule("0")

	assert.NotPanics(t, func() {
		collectDiffs(dmp, diffs, result, "", "")
	})

	assert.Empty(t, result.Fixes)
}

// The region lookahead reports the last segment and an equality run as closing, and tolerates an empty neighbor.
func TestClosesFixRegion(t *testing.T) {
	tc := []struct {
		name     string
		delta    []string
		index    int
		expected bool
	}{
		{"last segment closes the region", []string{"+abc", "=5"}, 1, true},
		{"next segment resumes unchanged content", []string{"+abc", "=5"}, 0, true},
		{"next segment continues the edit", []string{"+abc", "-5"}, 0, false},
		{"trailing empty segment leaves no operation to resume", []string{"+abc", ""}, 0, true},
		{"empty segments skipped before an equality run", []string{"+abc", "", "", "=5"}, 0, true},
		{"empty segments skipped before a further edit", []string{"+abc", "", "-5"}, 0, false},
		{"index past the end of the delta", []string{"+abc"}, 5, true},
	}

	for _, testCase := range tc {
		t.Run(testCase.name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				assert.Equal(t, testCase.expected, closesFixRegion(testCase.delta, testCase.index))
			})
		})
	}
}

// Adds a new fix to the result with the given filepath, start and end positions, and text.
func TestAddFixRegions_AddsNewFixToResult(t *testing.T) {
	result := sarif.Result{}
	filepath := "example/file.txt"
	startLine := 1
	startColumn := 1
	endLine := 2
	endColumn := 5
	text := "example text"

	addFixRegions(&result, filepath, []fixRegion{{startLine, startColumn, endLine, endColumn, text}})

	expectedFix := sarif.NewFix().WithArtifactChanges([]*sarif.ArtifactChange{
		sarif.NewArtifactChange(
			sarif.NewSimpleArtifactLocation(filepath),
		).WithReplacement(
			sarif.NewReplacement(sarif.NewRegion().
				WithStartLine(startLine).
				WithStartColumn(startColumn).
				WithEndLine(endLine).
				WithEndColumn(endColumn),
			).WithInsertedContent(
				sarif.NewArtifactContent().WithText(text),
			),
		),
	})

	assert.Equal(t, expectedFix, result.Fixes[0])
}

// TestAddRule_SetsSecuritySeverity is the regression test for
// kubescape/kubescape#2394: SARIF rules omitted properties["security-severity"],
// so GitHub Code Scanning had no severity to display or filter on. The value must
// mirror the control's score factor, formatted the same way grype emits it.
func TestAddRule_SetsSecuritySeverity(t *testing.T) {
	run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)

	control := &reportsummary.ControlSummary{
		ControlID:   "C-0001",
		Name:        "Test control",
		Description: "a test control",
		Remediation: "do the thing",
		ScoreFactor: 8.5,
	}

	sp := NewSARIFPrinter(false)
	sp.addRule(run, control)

	require.Len(t, run.Tool.Driver.Rules, 1)
	rule := run.Tool.Driver.Rules[0]
	require.NotNil(t, rule.Properties, "rule properties must be set")
	assert.Equal(t, "8.5", rule.Properties["security-severity"],
		"security-severity must mirror the control score factor")
}

func TestAddResult_AnnotatesInitAndEphemeralContainerNames(t *testing.T) {
	control := &reportsummary.ControlSummary{
		ControlID:   "C-0057",
		Name:        "Privileged container",
		Description: "Privileged containers should be avoided",
		ScoreFactor: 8.0,
	}

	sp := NewSARIFPrinter(false)

	ac := makeControlWithPaths(privilegedInitAndEphemeralPaths(), nil)
	ac.ControlID = "C-0057"

	result := sp.createResult(control, "pod.yaml", "pod.yaml", locationresolver.Location{Line: 1, Column: 1}, ac, "apps/v1/Deployment/default/demo", privilegedInitAndEphemeralPod(), nil, nil)
	require.NotNil(t, result.Message)
	require.NotNil(t, result.Message.Text)
	for _, path := range privilegedInitAndEphemeralNamedPaths() {
		assert.Contains(t, *result.Message.Text, path)
	}
	require.NotNil(t, result.PartialFingerprints)
	assert.NotEmpty(t, result.PartialFingerprints["kubescapeFindingFingerprint"])
}

// TestAddResult_RedactsSecretFixPathValueUnlessShowSecrets is a regression
// test: SARIF is routinely uploaded to CI code-scanning dashboards or
// committed as a pipeline artifact, so a Secret's plaintext fix-path value
// must be redacted by default the same way the pretty-printer and resource
// table already are, and only revealed when the caller explicitly opts in
// via --show-secrets.
func TestAddResult_RedactsSecretFixPathValueUnlessShowSecrets(t *testing.T) {
	control := &reportsummary.ControlSummary{
		ControlID:   "C-0012",
		Name:        "Credentials in env var",
		Description: "test",
		ScoreFactor: 8.0,
	}
	resource := &mockResource{kind: "Secret", obj: map[string]any{}}
	ac := &resourcesresults.ResourceAssociatedControl{
		ControlID: "C-0012",
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{
				{FixPath: armotypes.FixPath{Path: "data.password", Value: "s3cr3t-plaintext-password"}},
			}},
		},
	}

	t.Run("redacted by default", func(t *testing.T) {
		sp := NewSARIFPrinter(false)
		result := sp.createResult(control, "secret.yaml", "secret.yaml", locationresolver.Location{Line: 1, Column: 1}, ac, "v1/Secret/default/demo", resource, nil, nil)
		require.NotNil(t, result.Message.Text)
		assert.NotContains(t, *result.Message.Text, "s3cr3t-plaintext-password")
		assert.Contains(t, *result.Message.Text, "[redacted]")
	})

	t.Run("revealed with showSecrets", func(t *testing.T) {
		sp := NewSARIFPrinter(true)
		result := sp.createResult(control, "secret.yaml", "secret.yaml", locationresolver.Location{Line: 1, Column: 1}, ac, "v1/Secret/default/demo", resource, nil, nil)
		require.NotNil(t, result.Message.Text)
		assert.Contains(t, *result.Message.Text, "s3cr3t-plaintext-password")
	})
}

func TestSARIFCreateResult_PrioritizedResourceProperties(t *testing.T) {
	control := &reportsummary.ControlSummary{
		ControlID:   "C-0012",
		Name:        "Test Control",
		Description: "Test Description",
		ScoreFactor: 8.0,
	}
	resource := &mockResource{kind: "Deployment", obj: map[string]any{}}
	ac := &resourcesresults.ResourceAssociatedControl{
		ControlID: "C-0012",
	}
	sp := NewSARIFPrinter(false)

	t.Run("populates priority properties when prioritized resource exists", func(t *testing.T) {
		prioritized := &prioritization.PrioritizedResource{
			ResourceID: "apps/v1/Deployment/default/demo",
			Score:      8.5,
			Severity:   apis.SeverityHigh,
			PriorityVector: []prioritization.ControlsVector{
				{Score: 8.5},
			},
		}

		result := sp.createResult(control, "deploy.yaml", "deploy.yaml", locationresolver.Location{Line: 1, Column: 1}, ac, prioritized.ResourceID, resource, nil, prioritized)
		require.NotNil(t, result)
		require.NotNil(t, result.Properties)
		assert.Equal(t, "8.50", result.Properties["priority-score"])
		assert.Equal(t, apis.SeverityNumberToString(apis.SeverityHigh), result.Properties["priority-severity"])
		assert.Equal(t, "1", result.Properties["priority-vector-count"])
	})

	t.Run("omits priority properties when prioritized resource is nil", func(t *testing.T) {
		result := sp.createResult(control, "deploy.yaml", "deploy.yaml", locationresolver.Location{Line: 1, Column: 1}, ac, "apps/v1/Deployment/default/demo", resource, nil, nil)
		require.NotNil(t, result)
		if result.Properties != nil {
			assert.Nil(t, result.Properties["priority-score"])
			assert.Nil(t, result.Properties["priority-severity"])
			assert.Nil(t, result.Properties["priority-vector-count"])
		}
	})

	t.Run("handles prioritized resource without vectors", func(t *testing.T) {
		prioritized := &prioritization.PrioritizedResource{
			ResourceID: "apps/v1/Deployment/default/demo",
			Score:      3.2,
			Severity:   apis.SeverityLow,
		}

		result := sp.createResult(control, "deploy.yaml", "deploy.yaml", locationresolver.Location{Line: 1, Column: 1}, ac, prioritized.ResourceID, resource, nil, prioritized)
		require.NotNil(t, result)
		require.NotNil(t, result.Properties)
		assert.Equal(t, "3.20", result.Properties["priority-score"])
		assert.Equal(t, apis.SeverityNumberToString(apis.SeverityLow), result.Properties["priority-severity"])
		assert.Nil(t, result.Properties["priority-vector-count"])
	})
}

// Consumers comparing with older reports rely on the original key and
// the distinctions it makes between positions and review paths.
func TestSARIFLegacyFingerprintCompatibility(t *testing.T) {
	const first = "spec.template.spec.containers[0].securityContext.privileged"
	const second = "spec.template.spec.containers[1].securityContext.privileged"
	control := &reportsummary.ControlSummary{ControlID: "C-0057"}
	sp := NewSARIFPrinter(false)
	fingerprint := func(line, column int, reviewPath string) string {
		t.Helper()
		ac := fingerprintControlWithRules(fingerprintRule("rule-a", "", reviewPath))
		result := sp.createResult(control, "deploy.yaml", "deploy.yaml",
			locationresolver.Location{Line: line, Column: column}, &ac,
			"apps/v1/Deployment/default/demo", nil, nil, nil)
		return fingerprintOf(t, result)
	}

	// Captured from the location-sensitive writer before adding any new key.
	original := fingerprint(12, 9, first)
	require.Equal(t, "50b24f302fea8766a5a57fdb06960b3a33c04495447e6137be232a9d51186b7a", original)
	assert.NotEqual(t, original, fingerprint(13, 9, first), "line shift")
	assert.NotEqual(t, original, fingerprint(12, 12, first), "more precise column")
	assert.NotEqual(t, original, fingerprint(12, 9, second), "different container at the same primary location")
}

func TestSARIFFindingFingerprintStableAcrossEvidenceOrdering(t *testing.T) {
	left := fingerprintControlWithRules(
		fingerprintRule("rule-b", "spec.template.spec.containers[1].image", "spec.template.spec.containers[1].securityContext.privileged"),
		fingerprintRule("rule-a", "spec.template.spec.containers[0].image", "spec.template.spec.containers[0].securityContext.privileged"),
	)
	right := fingerprintControlWithRules(
		fingerprintRule("rule-a", "spec.template.spec.containers[0].image", "spec.template.spec.containers[0].securityContext.privileged"),
		fingerprintRule("rule-b", "spec.template.spec.containers[1].image", "spec.template.spec.containers[1].securityContext.privileged"),
	)

	leftFingerprint := sarifFindingFingerprint("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml", locationresolver.Location{Line: 12, Column: 9}, &left)
	rightFingerprint := sarifFindingFingerprint("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml", locationresolver.Location{Line: 12, Column: 9}, &right)

	assert.Equal(t, leftFingerprint, rightFingerprint)
}

func TestSARIFFindingFingerprintChangesWithIdentity(t *testing.T) {
	base := fingerprintControlWithRules(
		fingerprintRule("rule-a", "spec.template.spec.containers[0].image", "spec.template.spec.containers[0].securityContext.privileged"),
	)
	baseFingerprint := sarifFindingFingerprint("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml", locationresolver.Location{Line: 12, Column: 9}, &base)

	tests := []struct {
		name        string
		controlID   string
		resourceID  string
		path        string
		location    locationresolver.Location
		association resourcesresults.ResourceAssociatedControl
	}{
		{
			name:        "control id changes",
			controlID:   "C-9999",
			resourceID:  "apps/v1/Deployment/default/demo",
			path:        "deploy.yaml",
			location:    locationresolver.Location{Line: 12, Column: 9},
			association: base,
		},
		{
			name:        "resource id changes",
			controlID:   "C-0057",
			resourceID:  "apps/v1/Deployment/default/other",
			path:        "deploy.yaml",
			location:    locationresolver.Location{Line: 12, Column: 9},
			association: base,
		},
		{
			name:        "artifact path changes",
			controlID:   "C-0057",
			resourceID:  "apps/v1/Deployment/default/demo",
			path:        "nested/deploy.yaml",
			location:    locationresolver.Location{Line: 12, Column: 9},
			association: base,
		},
		{
			name:        "primary location changes",
			controlID:   "C-0057",
			resourceID:  "apps/v1/Deployment/default/demo",
			path:        "deploy.yaml",
			location:    locationresolver.Location{Line: 13, Column: 9},
			association: base,
		},
		{
			name:       "evidence path changes",
			controlID:  "C-0057",
			resourceID: "apps/v1/Deployment/default/demo",
			path:       "deploy.yaml",
			location:   locationresolver.Location{Line: 12, Column: 9},
			association: fingerprintControlWithRules(
				fingerprintRule("rule-a", "spec.template.spec.containers[0].image", "spec.template.spec.containers[1].securityContext.privileged"),
			),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := sarifFindingFingerprint(test.controlID, test.resourceID, test.path, test.location, &test.association)
			assert.NotEqual(t, baseFingerprint, got)
		})
	}
}

func TestSARIFFindingFingerprintStableAcrossRemediationChanges(t *testing.T) {
	left := fingerprintControlWithRules(
		resourcesresults.ResourceAssociatedRule{
			Name:   "rule-a",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{
					ReviewPath: "spec.template.spec.containers[0].securityContext.privileged",
					FailedPath: "spec.template.spec.containers[0].securityContext.privileged",
					FixCommand: "kubectl patch deployment demo --type json",
					FixPath: armotypes.FixPath{
						Path:  "spec.template.spec.containers[0].securityContext.privileged",
						Value: "false",
					},
				},
			},
		},
	)
	right := fingerprintControlWithRules(
		resourcesresults.ResourceAssociatedRule{
			Name:   "rule-a",
			Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{
				{
					ReviewPath: "spec.template.spec.containers[0].securityContext.privileged",
					FailedPath: "spec.template.spec.containers[0].securityContext.privileged",
					FixCommand: "kubectl edit deployment demo",
					FixPath: armotypes.FixPath{
						Path:  "spec.template.spec.initContainers[0].securityContext.privileged",
						Value: "null",
					},
				},
			},
		},
	)

	leftFingerprint := sarifFindingFingerprint("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml", locationresolver.Location{Line: 12, Column: 9}, &left)
	rightFingerprint := sarifFindingFingerprint("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml", locationresolver.Location{Line: 12, Column: 9}, &right)

	assert.Equal(t, leftFingerprint, rightFingerprint)
}

func TestSARIFEvidenceIdentityNormalizesAndDeduplicates(t *testing.T) {
	ac := fingerprintControlWithRules(
		resourcesresults.ResourceAssociatedRule{
			Name:   " rule-a ",
			Status: apis.StatusFailed,
			RelatedResourcesIDs: []string{
				"apps/v1/Deployment/default/demo",
				" apps/v1/Deployment/default/demo ",
			},
			Paths: []armotypes.PosturePaths{
				{
					ReviewPath: " spec.template.spec.containers[0].image ",
					FailedPath: "spec.template.spec.containers[0].image",
					DeletePath: " spec.template.spec.containers[0].env[0] ",
					FixCommand: "kubectl patch deployment demo",
					FixPath: armotypes.FixPath{
						Path:  "spec.template.spec.containers[0].image",
						Value: "nginx:1.25",
					},
				},
				{
					ReviewPath: "spec.template.spec.containers[0].image",
					FailedPath: "spec.template.spec.containers[0].image",
					DeletePath: "spec.template.spec.containers[0].env[0]",
					FixCommand: " kubectl patch deployment demo ",
					FixPath: armotypes.FixPath{
						Path:  " spec.template.spec.containers[0].image ",
						Value: "nginx:1.25",
					},
				},
			},
		},
	)

	got := sarifEvidenceIdentity(&ac)

	require.Len(t, got, 1)
	assert.Equal(t, "rule-a", got[0].RuleName)
	assert.Equal(t, []string{"spec.template.spec.containers[0].image"}, got[0].ReviewPaths)
	assert.Equal(t, []string{"spec.template.spec.containers[0].image"}, got[0].FailedPaths)
	assert.Equal(t, []string{"spec.template.spec.containers[0].env[0]"}, got[0].DeletePaths)
	assert.Equal(t, []string{"apps/v1/Deployment/default/demo"}, got[0].RelatedResourcesIDs)
}

func TestSARIFEvidenceIdentityIgnoresPassingRules(t *testing.T) {
	ac := fingerprintControlWithRules(
		resourcesresults.ResourceAssociatedRule{
			Name:   "passing",
			Status: apis.StatusPassed,
			Paths:  []armotypes.PosturePaths{{ReviewPath: "spec.template.spec.containers[0].image"}},
		},
		fingerprintRule("failed", "spec.template.spec.containers[0].image", "spec.template.spec.containers[0].securityContext.privileged"),
	)

	got := sarifEvidenceIdentity(&ac)

	require.Len(t, got, 1)
	assert.Equal(t, "failed", got[0].RuleName)
}

func TestNormalizeSARIFIdentityPartUsesSlashPaths(t *testing.T) {
	assert.Equal(t, "dir/file.yaml", normalizeSARIFIdentityPart(" dir\\file.yaml "))
}

func TestAddImageSARIFFingerprintsAddsMissingFingerprint(t *testing.T) {
	run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)
	result := imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
		imageSARIFLocation("pkg/catalog.json", 14, 3),
	)
	run.Results = []*sarif.Result{result, nil}

	addImageSARIFFingerprints(run)

	require.NotNil(t, result.PartialFingerprints)
	assert.NotEmpty(t, result.PartialFingerprints["kubescapeImageFindingFingerprint"])
}

func TestAddImageSARIFFingerprintsPreservesExistingFingerprint(t *testing.T) {
	run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)
	result := imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
		imageSARIFLocation("pkg/catalog.json", 14, 3),
	)
	result.PartialFingerprints = map[string]interface{}{"upstream": "fingerprint"}
	run.Results = []*sarif.Result{result}

	addImageSARIFFingerprints(run)

	assert.Equal(t, map[string]interface{}{"upstream": "fingerprint"}, result.PartialFingerprints)
}

func TestImageSARIFFindingFingerprintStableAcrossLocationOrdering(t *testing.T) {
	left := imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
		imageSARIFLocation("pkg/catalog.json", 14, 3),
		imageSARIFLocation("pkg/manifest.json", 20, 5),
	)
	right := imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
		imageSARIFLocation("pkg/manifest.json", 20, 5),
		imageSARIFLocation("pkg/catalog.json", 14, 3),
	)
	left.AnalysisTarget = sarif.NewSimpleArtifactLocation("registry.example.com/team/app:1.0.0")
	right.AnalysisTarget = sarif.NewSimpleArtifactLocation("registry.example.com/team/app:1.0.0")

	assert.Equal(t, imageSARIFFindingFingerprint(left), imageSARIFFindingFingerprint(right))
}

func TestImageSARIFFindingFingerprintChangesWithIdentity(t *testing.T) {
	base := imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
		imageSARIFLocation("pkg/catalog.json", 14, 3),
	)
	base.AnalysisTarget = sarif.NewSimpleArtifactLocation("registry.example.com/team/app:1.0.0")
	baseFingerprint := imageSARIFFindingFingerprint(base)

	tests := []struct {
		name   string
		result *sarif.Result
	}{
		{
			name: "rule id changes",
			result: imageSARIFResult("CVE-2026-0002-libssl", "error", "libssl has a critical vulnerability",
				imageSARIFLocation("pkg/catalog.json", 14, 3),
			),
		},
		{
			name: "level changes",
			result: imageSARIFResult("CVE-2026-0001-libssl", "warning", "libssl has a critical vulnerability",
				imageSARIFLocation("pkg/catalog.json", 14, 3),
			),
		},
		{
			name: "message changes",
			result: imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl vulnerability is fixed upstream",
				imageSARIFLocation("pkg/catalog.json", 14, 3),
			),
		},
		{
			name: "location uri changes",
			result: imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
				imageSARIFLocation("pkg/other.json", 14, 3),
			),
		},
		{
			name: "location region changes",
			result: imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
				imageSARIFLocation("pkg/catalog.json", 18, 3),
			),
		},
		{
			name: "analysis target changes",
			result: imageSARIFResult("CVE-2026-0001-libssl", "error", "libssl has a critical vulnerability",
				imageSARIFLocation("pkg/catalog.json", 14, 3),
			),
		},
	}
	tests[len(tests)-1].result.AnalysisTarget = sarif.NewSimpleArtifactLocation("registry.example.com/team/app:2.0.0")

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.result.AnalysisTarget == nil {
				test.result.AnalysisTarget = sarif.NewSimpleArtifactLocation("registry.example.com/team/app:1.0.0")
			}
			assert.NotEqual(t, baseFingerprint, imageSARIFFindingFingerprint(test.result))
		})
	}
}

func TestSARIFLocationIdentitiesSkipEmptyLocations(t *testing.T) {
	got := sarifLocationIdentities([]*sarif.Location{
		nil,
		sarif.NewLocation(),
		imageSARIFLocation("pkg/catalog.json", 14, 3),
	})

	require.Len(t, got, 1)
	assert.Equal(t, sarifLocationIdentity{
		URI:         "pkg/catalog.json",
		StartLine:   14,
		StartColumn: 3,
	}, got[0])
}

func TestSARIFMessageTextFallbacks(t *testing.T) {
	assert.Equal(t, "plain text", sarifMessageText(*sarif.NewTextMessage(" plain text ")))
	assert.Equal(t, "markdown text", sarifMessageText(*sarif.NewMarkdownMessage(" markdown text ")))
	assert.Equal(t, "message-id", sarifMessageText(*sarif.NewMessage().WithID(" message-id ")))
	assert.Equal(t, "arg-a\x00arg-b", sarifMessageText(*sarif.NewMessage().WithArguments([]string{"arg-a", "arg-b"})))
}

func fingerprintControlWithRules(rules ...resourcesresults.ResourceAssociatedRule) resourcesresults.ResourceAssociatedControl {
	return resourcesresults.ResourceAssociatedControl{
		ControlID:               "C-0057",
		Status:                  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: rules,
	}
}

func fingerprintRule(name, fixPath, reviewPath string) resourcesresults.ResourceAssociatedRule {
	return resourcesresults.ResourceAssociatedRule{
		Name:   name,
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{
				ReviewPath: reviewPath,
				FixPath: armotypes.FixPath{
					Path:  fixPath,
					Value: "false",
				},
			},
		},
	}
}

func imageSARIFResult(ruleID, level, message string, locations ...*sarif.Location) *sarif.Result {
	return sarif.NewRuleResult(ruleID).
		WithLevel(level).
		WithMessage(sarif.NewTextMessage(message)).
		WithLocations(locations)
}

func imageSARIFLocation(uri string, line, column int) *sarif.Location {
	return sarif.NewLocationWithPhysicalLocation(
		sarif.NewPhysicalLocation().
			WithArtifactLocation(sarif.NewSimpleArtifactLocation(uri)).
			WithRegion(sarif.NewRegion().WithStartLine(line).WithStartColumn(column)),
	)
}

func TestPrintConfigurationScan_MissingControl(t *testing.T) {
	resourceID := "apps/v1/Deployment/default/my-deployment"

	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-MISSING",
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	result := resourcesresults.Result{
		ResourceID:         resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{ac},
	}
	require.True(t, result.GetStatus(nil).IsFailed())

	session := cautils.NewOPASessionObjMock()
	session.ResourcesResult[resourceID] = result
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {RelativePath: "deploy.yaml"},
	}
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{},
		},
	}

	tmp, err := os.CreateTemp("", "sarif-missing-*.sarif")
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	}()

	sp := NewSARIFPrinter(false)
	sp.writer = tmp

	assert.NotPanics(t, func() {
		err := sp.printConfigurationScan(context.Background(), session)
		assert.NoError(t, err)
	})
}

// TestPrintConfigurationScan_SkipsResourcesWithoutRelativePath verifies that a resource
// with no relative path is dropped even when a base path is available: the SARIF
// location is written from the relative path alone, so such a result would carry an
// empty artifact location, which GitHub Code Scanning rejects on upload.
func TestPrintConfigurationScan_SkipsResourcesWithoutRelativePath(t *testing.T) {
	const controlID = "C-0057"
	resourceID := "apps/v1/Deployment/default/demo"

	tests := []struct {
		name           string
		resourceSource reporthandling.Source
	}{
		{name: "no anchor at all", resourceSource: reporthandling.Source{}},
		{name: "resource path set", resourceSource: reporthandling.Source{Path: t.TempDir()}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Metadata = &reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{
					ScanningTarget: reporthandlingv2.Directory,
				},
				ContextMetadata: reporthandlingv2.ContextMetadata{
					DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
						BasePath: t.TempDir(),
					},
				},
			}
			session.ResourcesResult[resourceID] = resourcesresults.Result{
				ResourceID: resourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: controlID,
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
					},
				},
			}
			session.ResourceSource = map[string]reporthandling.Source{resourceID: tt.resourceSource}
			session.Report = &reporthandlingv2.PostureReport{
				SummaryDetails: reportsummary.SummaryDetails{
					Controls: reportsummary.ControlSummaries{
						controlID: reportsummary.ControlSummary{
							ControlID:   controlID,
							Name:        "Privileged container",
							Description: "Do not run privileged containers",
							ScoreFactor: 8.0,
						},
					},
				},
			}

			// the base path is non-empty, so only the missing relative path can skip this finding
			require.NotEmpty(t, getBasePathFromMetadata(session))

			tmp, err := os.CreateTemp("", "sarif-norelpath-*.sarif")
			require.NoError(t, err)
			defer func() {
				assert.NoError(t, os.Remove(tmp.Name()))
			}()

			sp := NewSARIFPrinter(false)
			sp.writer = tmp
			require.NoError(t, sp.printConfigurationScan(context.Background(), session))
			require.NoError(t, tmp.Close())

			raw, err := os.ReadFile(tmp.Name())
			require.NoError(t, err)

			var report struct {
				Runs []struct {
					Results []json.RawMessage `json:"results"`
				} `json:"runs"`
			}
			require.NoError(t, json.Unmarshal(raw, &report))
			require.Len(t, report.Runs, 1)
			assert.Empty(t, report.Runs[0].Results, "a result with no file location must not be emitted")
		})
	}
}

// TestPrintConfigurationScan_ClusterScanSynthesizesVirtualLocation verifies that
// during a live cluster scan (where resources have no local manifest file or RelativePath),
// findings are not dropped, and canonical virtual paths like
// cluster/<namespace>/<kind>/<name>.yaml are synthesized.
func TestPrintConfigurationScan_ClusterScanSynthesizesVirtualLocation(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{
			ScanningTarget: reporthandlingv2.Cluster,
		},
	}
	// Mimic a live cluster scan where ResourceSource is empty (no local files)
	session.ResourceSource = map[string]reporthandling.Source{}

	// 1. Namespaced workload
	deployObj := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "my-app",
			"namespace": "production",
		},
	})
	deployID := deployObj.GetID()
	session.SetResource(deployObj)

	// 2. Cluster-scoped workload (no namespace)
	clusterRoleObj := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": map[string]any{
			"name": "cluster-admin-role",
		},
	})
	clusterRoleID := clusterRoleObj.GetID()
	session.SetResource(clusterRoleObj)

	// 3. Workload with mixed-case and reserved characters (#) in name
	specialObj := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRole",
		"metadata": map[string]any{
			"name": "Audit#Ops",
		},
	})
	specialID := specialObj.GetID()
	session.SetResource(specialObj)

	// 4. Fallback: resourceID not in catalog (with reserved character)
	fallbackID := "custom.io/v1/unknown#resource"

	const control1 = "C-0057"
	const control2 = "C-0012"
	const control3 = "C-0001"
	const control4 = "C-0002"

	session.ResourcesResult[deployID] = resourcesresults.Result{
		ResourceID: deployID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: control1,
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			},
		},
	}
	session.ResourcesResult[clusterRoleID] = resourcesresults.Result{
		ResourceID: clusterRoleID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: control2,
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			},
		},
	}
	session.ResourcesResult[specialID] = resourcesresults.Result{
		ResourceID: specialID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: control3,
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			},
		},
	}
	session.ResourcesResult[fallbackID] = resourcesresults.Result{
		ResourceID: fallbackID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: control4,
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			},
		},
	}

	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				control1: reportsummary.ControlSummary{
					ControlID:   control1,
					Name:        "Privileged container",
					Description: "Do not run privileged containers",
					ScoreFactor: 8.0,
				},
				control2: reportsummary.ControlSummary{
					ControlID:   control2,
					Name:        "Cluster-admin binding",
					Description: "Minimize cluster-admin permissions",
					ScoreFactor: 9.0,
				},
				control3: reportsummary.ControlSummary{
					ControlID:   control3,
					Name:        "Audit role permissions",
					Description: "Check audit role permissions",
					ScoreFactor: 7.0,
				},
				control4: reportsummary.ControlSummary{
					ControlID:   control4,
					Name:        "Generic rule",
					Description: "Generic rule description",
					ScoreFactor: 5.0,
				},
			},
		},
	}

	tmp, err := os.CreateTemp("", "sarif-cluster-*.sarif")
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, os.Remove(tmp.Name()))
	}()

	sp := NewSARIFPrinter(false)
	sp.writer = tmp
	require.NoError(t, sp.printConfigurationScan(context.Background(), session))
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)

	// Findings must NOT be dropped! All 4 findings must be present.
	results := report.Runs[0].Results
	require.Len(t, results, 4, "cluster scan findings must not be dropped from SARIF report")

	uriByRule := make(map[string]string)
	for _, res := range results {
		require.NotEmpty(t, res.Locations)
		require.NotNil(t, res.Locations[0].PhysicalLocation)
		require.NotNil(t, res.Locations[0].PhysicalLocation.ArtifactLocation)
		require.NotNil(t, res.Locations[0].PhysicalLocation.Region)
		assert.Equal(t, 1, *res.Locations[0].PhysicalLocation.Region.StartLine, "virtual locations must default to line 1")
		assert.Equal(t, 1, *res.Locations[0].PhysicalLocation.Region.StartColumn, "virtual locations must default to column 1")
		uri := *res.Locations[0].PhysicalLocation.ArtifactLocation.URI
		uriByRule[*res.RuleID] = uri
	}

	assert.Equal(t, "cluster/production/deployment/my-app.yaml", uriByRule[control1])
	assert.Equal(t, "cluster/_cluster/clusterrole/cluster-admin-role.yaml", uriByRule[control2])
	assert.Equal(t, "cluster/_cluster/clusterrole/Audit%23Ops.yaml", uriByRule[control3], "case preserved and # percent-encoded")
	assert.Equal(t, "cluster/resources/custom.io/v1/unknown%23resource.yaml", uriByRule[control4], "fallback ID percent-encoded")
}

// TestPrintConfigurationScan_PopulatesInvocations is the regression test for
// the SARIF half of kubescape/kubescape#2325: runs[].invocations was absent
// from every SARIF report, so GitHub code-scanning ingestion collapsed every
// upload to "scanned just now" and there was no startTimeUtc/endTimeUtc.
func TestPrintConfigurationScan_PopulatesInvocations(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{},
		},
	}

	tmp, err := os.CreateTemp("", "sarif-invocations-*.sarif")
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	}()

	sp := NewSARIFPrinter(false)
	sp.writer = tmp

	before := time.Now().UTC()
	require.NoError(t, sp.printConfigurationScan(context.Background(), session))
	after := time.Now().UTC()

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)

	invocations := report.Runs[0].Invocations
	require.Len(t, invocations, 1, "exactly one invocation must be recorded per run")

	inv := invocations[0]
	require.NotNil(t, inv.StartTimeUTC, "startTimeUtc must be populated")
	require.NotNil(t, inv.EndTimeUTC, "endTimeUtc must be populated")
	require.NotNil(t, inv.ExecutionSuccessful)
	assert.True(t, *inv.ExecutionSuccessful)

	// endTime is set just before the SARIF file is written, so it must fall
	// inside the [before, after] window observed by this test.
	assert.False(t, inv.EndTimeUTC.Before(before), "endTimeUtc precedes the test's before-marker")
	assert.False(t, inv.EndTimeUTC.After(after), "endTimeUtc is after the test's after-marker")
	assert.False(t, inv.EndTimeUTC.Before(*inv.StartTimeUTC), "endTimeUtc must be >= startTimeUtc")
}

// TestPrintConfigurationScan_InvocationStartTimeUsesReportGenerationTime
// verifies the start-time fallback chain: when ReportGenerationTime is already
// set (e.g. by FinalizeResults running earlier on the same session), the SARIF
// invocation uses it as startTimeUtc instead of "now". This keeps the JSON and
// SARIF outputs reporting the same scan start for the same scan.
func TestPrintConfigurationScan_InvocationStartTimeUsesReportGenerationTime(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	preset := time.Date(2024, 3, 14, 9, 15, 26, 0, time.UTC)
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{},
		},
		ReportGenerationTime: preset,
	}

	tmp, err := os.CreateTemp("", "sarif-start-*.sarif")
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	}()

	sp := NewSARIFPrinter(false)
	sp.writer = tmp

	require.NoError(t, sp.printConfigurationScan(context.Background(), session))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Invocations, 1)

	inv := report.Runs[0].Invocations[0]
	require.NotNil(t, inv.StartTimeUTC)
	assert.True(t, inv.StartTimeUTC.Equal(preset),
		"startTimeUtc must reuse ReportGenerationTime, got %s want %s", inv.StartTimeUTC, preset)
}

// TestGetDocIndex_PathContainingColon guards against a regression where
// getDocIndex parsed LocalWorkload.GetPath() ("<file path>:<document
// index>") with strings.Split(path, ":")[1] instead of splitting on the last
// colon. That silently picked the wrong segment whenever the file path
// itself contained more than one colon (e.g. a Windows path like
// "C:\repo\deploy.yaml:0"), so strconv.Atoi failed on a non-numeric segment
// and getDocIndex reported "no document index" even though one exists. This
// must match how fixhandler.getFilePathAndIndex parses the same convention
// (splitting on the last colon).
func TestGetDocIndex_PathContainingColon(t *testing.T) {
	resourceID := "apps/v1/Deployment/default/demo"
	obj := map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "demo"},
		"spec":       map[string]interface{}{},
	}

	tests := []struct {
		name      string
		path      string
		wantIndex int
		wantOk    bool
	}{
		{name: "plain relative path, no colon in file path", path: "deploy.yaml:0", wantIndex: 0, wantOk: true},
		{name: "nested relative path", path: "charts/app/deploy.yaml:2", wantIndex: 2, wantOk: true},
		{name: "file path itself contains a colon", path: `C:\repo\deploy.yaml:3`, wantIndex: 3, wantOk: true},
		{name: "no colon at all", path: "deploy.yaml", wantIndex: 0, wantOk: false},
		{name: "trailing colon with non-numeric suffix", path: "deploy.yaml:abc", wantIndex: 0, wantOk: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lw := localworkload.NewLocalWorkload(obj)
			lw.SetPath(tt.path)

			session := cautils.NewOPASessionObjMock()
			session.AllResources[resourceID] = lw

			gotIndex, gotOk := getDocIndex(session, resourceID)
			assert.Equal(t, tt.wantOk, gotOk)
			if tt.wantOk {
				assert.Equal(t, tt.wantIndex, gotIndex)
			}
		})
	}
}

func TestGetBasePathFromMetadata(t *testing.T) {
	tempDir := t.TempDir()
	absFilePath := filepath.Join(tempDir, "deploy.yaml")

	tests := []struct {
		name    string
		session *cautils.OPASessionObj
		want    string
	}{
		{
			name: "GitLocal",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.GitLocal,
					},
					ContextMetadata: reporthandlingv2.ContextMetadata{
						RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{
							LocalRootPath: tempDir,
						},
					},
				},
			},
			want: tempDir,
		},
		{
			name: "GitLocal without repository metadata",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.GitLocal,
					},
				},
			},
			want: "",
		},
		{
			name:    "missing metadata",
			session: &cautils.OPASessionObj{},
			want:    "",
		},
		{
			name: "Directory",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.Directory,
					},
					ContextMetadata: reporthandlingv2.ContextMetadata{
						DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
							BasePath: tempDir,
						},
					},
				},
			},
			want: tempDir,
		},
		{
			name: "File",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.File,
					},
					ContextMetadata: reporthandlingv2.ContextMetadata{
						FileContextMetadata: &reporthandlingv2.FileContextMetadata{
							FilePath: absFilePath,
						},
					},
				},
			},
			want: tempDir,
		},
		{
			name: "File without metadata",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.File,
					},
				},
			},
			want: "",
		},
		{
			name: "Directory without metadata",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.Directory,
					},
				},
			},
			want: "",
		},
		{
			name: "Cluster",
			session: &cautils.OPASessionObj{
				Metadata: &reporthandlingv2.Metadata{
					ScanMetadata: reporthandlingv2.ScanMetadata{
						ScanningTarget: reporthandlingv2.Cluster,
					},
				},
			},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, getBasePathFromMetadata(tt.session))
		})
	}
}

// TestEffectiveBasePath verifies that a resource's own Source.Path wins over the
// scan-wide base path, because it is the root its RelativePath was computed from,
// while the scan-wide path covers only the first input pattern of a multi-input scan.
func TestEffectiveBasePath(t *testing.T) {
	tests := []struct {
		name           string
		resourceSource reporthandling.Source
		basePath       string
		want           string
	}{
		{
			name:           "resource path wins over the scan-wide base path",
			resourceSource: reporthandling.Source{Path: "/repo", RelativePath: "workloads/deploy.yaml"},
			basePath:       "/repo/workloads",
			want:           "/repo",
		},
		{
			name:           "sources without a path fall back to the scan-wide base path",
			resourceSource: reporthandling.Source{RelativePath: "deploy.yaml"},
			basePath:       "/repo",
			want:           "/repo",
		},
		{
			name:           "no anchor at all",
			resourceSource: reporthandling.Source{RelativePath: "deploy.yaml"},
			want:           "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, effectiveBasePath(tt.resourceSource, tt.basePath))
		})
	}
}

// TestPrintConfigurationScan_FileScanResolvesLineNumbers is the regression test
// for absolute-path single-file scans: SARIF must resolve real line numbers even
// when cwd differs from the manifest directory (common in CI).
func TestPrintConfigurationScan_FileScanResolvesLineNumbers(t *testing.T) {
	const privilegedLine = 13

	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "deploy.yaml")
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata: {name: demo, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: demo}}
  template:
    metadata: {labels: {app: demo}}
    spec:
      containers:
      - name: app
        image: nginx:1.23
        securityContext: {privileged: true}
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0600))

	resourceID := "apps/v1/Deployment/default/demo"
	obj := map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      "demo",
			"namespace": "default",
		},
		"spec": map[string]interface{}{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath("deploy.yaml:0")

	controlID := "C-0001"
	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "privileged-container",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{
						FixPath: armotypes.FixPath{
							Path:  "spec.template.spec.containers[0].securityContext.privileged",
							Value: "false",
						},
					},
				},
			},
		},
	}

	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{
			ScanningTarget: reporthandlingv2.File,
		},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			FileContextMetadata: &reporthandlingv2.FileContextMetadata{
				FilePath: manifestPath,
			},
		},
	}
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID:         resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{ac},
	}
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {
			Path:         manifestDir,
			RelativePath: "deploy.yaml",
			FileType:     reporthandling.SourceTypeYaml,
		},
	}
	session.AllResources[resourceID] = lw
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{
					ControlID:   controlID,
					Name:        "Privileged container",
					Description: "Do not run privileged containers",
					Remediation: "Set privileged to false",
					ScoreFactor: 8.0,
				},
			},
		},
	}

	tmp, err := os.CreateTemp("", "sarif-file-scan-*.sarif")
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	}()

	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	otherWD := t.TempDir()
	require.NoError(t, os.Chdir(otherWD))

	sp := NewSARIFPrinter(false)
	sp.writer = tmp
	require.NoError(t, sp.printConfigurationScan(context.Background(), session))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	require.NotEmpty(t, report.Runs[0].Results)

	var startLines []int
	for _, result := range report.Runs[0].Results {
		require.NotEmpty(t, result.Locations)
		require.NotNil(t, result.Locations[0].PhysicalLocation)
		require.NotNil(t, result.Locations[0].PhysicalLocation.Region)
		startLines = append(startLines, *result.Locations[0].PhysicalLocation.Region.StartLine)
	}

	assert.Contains(t, startLines, privilegedLine,
		"SARIF must resolve the privileged field to line %d, got startLines=%v", privilegedLine, startLines)
	assert.NotEqual(t, []int{1}, startLines,
		"all findings must not collapse to line 1 for absolute-path file scans")
}

// TestPrintConfigurationScan_FixSuggestionRedactsSecretValueUnlessShowSecrets
// is a regression test: collectFixes builds SARIF's "fixes" suggestions
// (result.fixes[].artifactChanges[].replacements[].insertedContent) from
// the same FixPath.Value that addResult's Message.Text already redacts --
// but it is a second, independent place that value gets serialized into the
// report, so it needs its own isSensitivePath check rather than relying on
// the Message.Text filtering having already happened. This drives a full
// serialized-SARIF report through printConfigurationScan and unmarshals it
// back, the same way TestPrintConfigurationScan_FileScanResolvesLineNumbers
// does, so it catches the fixes array specifically, not just the message.
func TestPrintConfigurationScan_FixSuggestionRedactsSecretValueUnlessShowSecrets(t *testing.T) {
	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "secret.yaml")
	manifest := `apiVersion: v1
kind: Secret
metadata: {name: demo, namespace: default}
data:
  password: "0000000000000000"
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0600))

	resourceID := "v1/Secret/default/demo"
	obj := map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]interface{}{
			"name":      "demo",
			"namespace": "default",
		},
		"data": map[string]interface{}{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath("secret.yaml:0")

	const secretValue = "s3cr3t-plaintext-password"
	controlID := "C-0012"
	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "credentials-in-env-var",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{
						FixPath: armotypes.FixPath{
							Path:  "data.password",
							Value: secretValue,
						},
					},
				},
			},
		},
	}

	buildSession := func() *cautils.OPASessionObj {
		session := cautils.NewOPASessionObjMock()
		session.Metadata = &reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.File,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				FileContextMetadata: &reporthandlingv2.FileContextMetadata{
					FilePath: manifestPath,
				},
			},
		}
		session.ResourcesResult[resourceID] = resourcesresults.Result{
			ResourceID:         resourceID,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{ac},
		}
		session.ResourceSource = map[string]reporthandling.Source{
			resourceID: {
				Path:         manifestDir,
				RelativePath: "secret.yaml",
				FileType:     reporthandling.SourceTypeYaml,
			},
		}
		session.AllResources[resourceID] = lw
		session.Report = &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{
					controlID: reportsummary.ControlSummary{
						ControlID:   controlID,
						Name:        "Credentials in env var",
						Description: "test",
						Remediation: "redact the credential",
						ScoreFactor: 8.0,
					},
				},
			},
		}
		return session
	}

	insertedTexts := func(t *testing.T, sp *SARIFPrinter, session *cautils.OPASessionObj) []string {
		t.Helper()
		tmp, err := os.CreateTemp("", "sarif-fix-redaction-*.sarif")
		require.NoError(t, err)
		defer func() {
			assert.NoError(t, tmp.Close())
			assert.NoError(t, os.Remove(tmp.Name()))
		}()
		sp.writer = tmp
		require.NoError(t, sp.printConfigurationScan(context.Background(), session))

		raw, err := os.ReadFile(tmp.Name())
		require.NoError(t, err)
		var report sarif.Report
		require.NoError(t, json.Unmarshal(raw, &report))
		require.Len(t, report.Runs, 1)
		require.NotEmpty(t, report.Runs[0].Results)

		var texts []string
		for _, result := range report.Runs[0].Results {
			for _, fix := range result.Fixes {
				for _, change := range fix.ArtifactChanges {
					for _, replacement := range change.Replacements {
						if replacement.InsertedContent != nil && replacement.InsertedContent.Text != nil {
							texts = append(texts, *replacement.InsertedContent.Text)
						}
					}
				}
			}
		}
		return texts
	}

	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	otherWD := t.TempDir()
	require.NoError(t, os.Chdir(otherWD))

	t.Run("redacted by default", func(t *testing.T) {
		texts := insertedTexts(t, NewSARIFPrinter(false), buildSession())
		require.NotEmpty(t, texts, "collectFixes must still produce a fix suggestion")
		joined := strings.Join(texts, " ")
		assert.NotContains(t, joined, secretValue)
		assert.Contains(t, joined, redactedValue)
	})

	t.Run("revealed with showSecrets", func(t *testing.T) {
		texts := insertedTexts(t, NewSARIFPrinter(true), buildSession())
		require.NotEmpty(t, texts)
		assert.Contains(t, strings.Join(texts, " "), secretValue)
	})
}

// TestPrintConfigurationScan_ReviewPathGetsRelatedLocation is a regression test for evidence
// locations: a control's ReviewPath previously had no location of its own in SARIF output - only
// the (possibly different) FixPath got the primary Locations entry. This asserts the ReviewPath
// now resolves to its own relatedLocations entry, pointing at the actual line the failing field
// lives on, independent of where the fix would apply.
func TestPrintConfigurationScan_ReviewPathGetsRelatedLocation(t *testing.T) {
	const (
		imageLine      = 12
		privilegedLine = 13
	)

	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "deploy.yaml")
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata: {name: demo, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: demo}}
  template:
    metadata: {labels: {app: demo}}
    spec:
      containers:
      - name: app
        image: nginx:1.23
        securityContext: {privileged: true}
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0600))

	resourceID := "apps/v1/Deployment/default/demo"
	obj := map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      "demo",
			"namespace": "default",
		},
		"spec": map[string]interface{}{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath("deploy.yaml:0")

	controlID := "C-0001"
	// FixPath targets a different field (image) than ReviewPath (privileged), so their
	// resolved locations diverge - the test would pass by coincidence if they matched.
	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "privileged-container",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{
						ReviewPath: "spec.template.spec.containers[0].securityContext.privileged",
						FixPath: armotypes.FixPath{
							Path:  "spec.template.spec.containers[0].image",
							Value: "nginx:1.25",
						},
					},
				},
			},
		},
	}

	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{
			ScanningTarget: reporthandlingv2.File,
		},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			FileContextMetadata: &reporthandlingv2.FileContextMetadata{
				FilePath: manifestPath,
			},
		},
	}
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID:         resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{ac},
	}
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {
			Path:         manifestDir,
			RelativePath: "deploy.yaml",
			FileType:     reporthandling.SourceTypeYaml,
		},
	}
	session.AllResources[resourceID] = lw
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{
					ControlID:   controlID,
					Name:        "Privileged container",
					Description: "Do not run privileged containers",
					Remediation: "Set privileged to false",
					ScoreFactor: 8.0,
				},
			},
		},
	}

	tmp, err := os.CreateTemp("", "sarif-related-location-*.sarif")
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	}()

	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	otherWD := t.TempDir()
	require.NoError(t, os.Chdir(otherWD))

	sp := NewSARIFPrinter(false)
	sp.writer = tmp
	require.NoError(t, sp.printConfigurationScan(context.Background(), session))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Results, 1)

	result := report.Runs[0].Results[0]

	// Primary location follows the fix path (image), as before this change.
	require.NotEmpty(t, result.Locations)
	require.NotNil(t, result.Locations[0].PhysicalLocation.Region)
	assert.Equal(t, imageLine, *result.Locations[0].PhysicalLocation.Region.StartLine,
		"primary location should still resolve to the FixPath's line")

	// The ReviewPath now gets its own relatedLocations entry, at its own line.
	require.Len(t, result.RelatedLocations, 1)
	relatedLoc := result.RelatedLocations[0]
	require.NotNil(t, relatedLoc.PhysicalLocation)
	require.NotNil(t, relatedLoc.PhysicalLocation.Region)
	assert.Equal(t, privilegedLine, *relatedLoc.PhysicalLocation.Region.StartLine,
		"relatedLocations must resolve the ReviewPath to its own line, distinct from the fix location")
	require.NotNil(t, relatedLoc.Message)
	assert.Equal(t, "spec.template.spec.containers[0].securityContext.privileged", *relatedLoc.Message.Text)
}

// TestPrintImageScan_WriterIsNonSeekablePipe is a regression test for image
// SARIF output hanging when the destination is a pipe (e.g. stdout in a Unix
// pipeline). printImageScan used to render the report to sp.writer, then
// reopen sp.writer.Name() to patch the driver name and write it back. For a
// pipe there is nothing meaningful to reopen by name, so the fix renders and
// patches the report in memory and writes it to sp.writer exactly once. This
// test uses a real os.Pipe() as the writer, with a concurrent reader (playing
// the role of a downstream consumer like `tee` or `jq`), and asserts
// ActionPrint returns promptly with a correctly patched report.
func TestPrintImageScan_WriterIsNonSeekablePipe(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)

	sp := NewSARIFPrinter(false)
	sp.writer = w

	imageScanData := buildSeverityExceptionImageScanData()

	printDone := make(chan error, 1)
	go func() {
		printDone <- sp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{imageScanData})
	}()

	readDone := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(r)
		readDone <- data
	}()

	select {
	case err := <-printDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ActionPrint did not return within 5s: image SARIF output is hanging on a pipe writer")
	}

	require.NoError(t, w.Close())

	var raw []byte
	select {
	case raw = <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading the piped SARIF output")
	}

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	assert.Equal(t, "Kubescape", report.Runs[0].Tool.Driver.Name, "driver name must still be patched when writing to a pipe")
}

func TestPrintImageScan_MultipleImagesAggregatesRuns(t *testing.T) {
	tmp, err := os.CreateTemp("", "sarif-multiimage-*.sarif")
	require.NoError(t, err)
	defer func() { _ = os.Remove(tmp.Name()) }()

	sp := NewSARIFPrinter(false)
	sp.writer = tmp

	scan1 := buildSeverityExceptionImageScanData()
	scan2 := buildSeverityExceptionImageScanData()

	err = sp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{scan1, scan2})
	require.NoError(t, err)
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 2, "SARIF report must contain a run for each scanned image")
	for i, run := range report.Runs {
		require.NotNil(t, run.Tool.Driver)
		assert.Equal(t, "Kubescape", run.Tool.Driver.Name, "driver name must be Kubescape for run %d", i)
	}
}

func TestSARIFActionPrintNilReport(t *testing.T) {
	sp := NewSARIFPrinter(false)
	tmp, err := os.CreateTemp("", "sarif-nil-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	})
	sp.writer = tmp

	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := sp.ActionPrint(context.Background(), session, nil)
		assert.Error(t, err)
		assert.Equal(t, "failed to write results in sarif format: no data provided", err.Error())
	})
}

func TestSARIFActionPrint_NilReport_FallbackToImageScan(t *testing.T) {
	sp := NewSARIFPrinter(false)
	tmp, err := os.CreateTemp(t.TempDir(), "sarif-image-fallback-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tmp.Close()
	})
	sp.writer = tmp

	session := &cautils.OPASessionObj{Report: nil}
	imageScanData := []cautils.ImageScanData{buildSeverityExceptionImageScanData()}

	require.NoError(t, sp.ActionPrint(context.Background(), session, imageScanData))
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1, "SARIF report must contain a run for the scanned image")
	require.NotNil(t, report.Runs[0].Tool.Driver)
	assert.Equal(t, "Kubescape", report.Runs[0].Tool.Driver.Name)

	var ruleIDs []string
	for _, rule := range report.Runs[0].Tool.Driver.Rules {
		ruleIDs = append(ruleIDs, rule.ID)
	}
	assert.Contains(t, ruleIDs, "CVE-KEPT-pkg-CVE-KEPT")
	assert.NotEmpty(t, report.Runs[0].Results)
}

// TestSARIFMultipleImageRunsHaveDistinctCategories pins what GitHub Code Scanning
// requires of a file with several runs: since July 2025 it rejects an upload in
// which two runs share a tool and a category. Every image run has the same driver
// name, so each needs its own automationDetails.id. The trailing slash makes the
// whole id the category; without it GitHub reads the last segment as a run ID.
func TestSARIFMultipleImageRunsHaveDistinctCategories(t *testing.T) {
	imageA, imageB := buildSeverityExceptionImageScanData(), buildSeverityExceptionImageScanData()
	imageA.Image = "registry.example.com/team/api:1.0"
	imageB.Image = "registry.example.com/team/web:1.0"

	cases := []struct {
		name    string
		session *cautils.OPASessionObj
		images  []cautils.ImageScanData
		// imageRuns is the part of the report the images occupy.
		firstImageRun int
	}{
		{name: "image scan", images: []cautils.ImageScanData{imageA, imageB}},
		{name: "combined scan", session: configurationOutputFixture(t, 1), images: []cautils.ImageScanData{imageA, imageB}, firstImageRun: 1},
		{name: "combined scan with single image", session: configurationOutputFixture(t, 1), images: []cautils.ImageScanData{imageA}, firstImageRun: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp, err := os.CreateTemp(t.TempDir(), "sarif-categories-*.sarif")
			require.NoError(t, err)
			sp := NewSARIFPrinter(false)
			sp.writer = tmp
			require.NoError(t, sp.ActionPrint(context.Background(), tc.session, tc.images))
			require.NoError(t, tmp.Close())

			raw, err := os.ReadFile(tmp.Name())
			require.NoError(t, err)
			requireValidSARIF(t, raw)

			var report sarif.Report
			require.NoError(t, json.Unmarshal(raw, &report))
			require.Len(t, report.Runs, tc.firstImageRun+len(tc.images))

			seen := map[string]bool{}
			for _, run := range report.Runs[tc.firstImageRun:] {
				require.NotNil(t, run.AutomationDetails, "run for an image has no category, so it collides with the other image run")
				require.NotNil(t, run.AutomationDetails.ID)
				id := *run.AutomationDetails.ID
				assert.True(t, strings.HasSuffix(id, "/"), "id %q would be split into a category and a run ID", id)
				assert.False(t, seen[id], "two runs share category %q", id)
				seen[id] = true
			}
			if tc.firstImageRun > 0 {
				configCategory := ""
				if report.Runs[0].AutomationDetails != nil && report.Runs[0].AutomationDetails.ID != nil {
					configCategory = *report.Runs[0].AutomationDetails.ID
				}
				for _, run := range report.Runs[tc.firstImageRun:] {
					assert.NotEqual(t, configCategory, *run.AutomationDetails.ID, "image run category collides with configuration run")
				}
			}
		})
	}
}

// TestSARIFSingleImageRunHasNoCategory pins that a report GitHub already accepts
// is left alone, so upload-sarif's own category input keeps applying to it.
func TestSARIFSingleImageRunHasNoCategory(t *testing.T) {
	tmp, err := os.CreateTemp(t.TempDir(), "sarif-single-*.sarif")
	require.NoError(t, err)
	sp := NewSARIFPrinter(false)
	sp.writer = tmp
	require.NoError(t, sp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{buildSeverityExceptionImageScanData()}))
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)
	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 1)
	assert.Nil(t, report.Runs[0].AutomationDetails)
}

func TestConfigurationSARIFStreamingStructureAndOrdering(t *testing.T) {
	for _, count := range []int{0, 1, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			s := configurationOutputFixture(t, count)
			before := snapshotJSONSession(t, s)
			sp := NewSARIFPrinter(false)
			var output bytes.Buffer
			require.NoError(t, sp.writeConfigurationSARIF(context.Background(), &output, s))
			require.NoError(t, checkJSONDocument(output.Bytes()))
			var report sarif.Report
			require.NoError(t, json.Unmarshal(output.Bytes(), &report))
			expectedEnvelope, err := sarif.New(sarif.Version210)
			require.NoError(t, err)
			require.Equal(t, expectedEnvelope.Version, report.Version)
			require.Equal(t, expectedEnvelope.Schema, report.Schema)
			require.Len(t, report.Runs, 1)
			run := report.Runs[0]
			require.NotNil(t, run.Results, "empty results must be [] rather than null")
			require.Len(t, run.Results, count*10)
			if count > 0 {
				require.Len(t, run.Tool.Driver.Rules, 10)
			}
			for i, result := range run.Results {
				require.NotNil(t, result.RuleIndex)
				require.Less(t, *result.RuleIndex, uint(len(run.Tool.Driver.Rules)))
				require.Equal(t, *result.RuleID, run.Tool.Driver.Rules[*result.RuleIndex].ID)
				require.Equal(t, fmt.Sprintf("C-%04d", i%10), *result.RuleID)
				require.NotEmpty(t, result.PartialFingerprints["kubescapeFindingFingerprint"])
				require.Equal(t, "pod.yaml", *result.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			}
			require.Len(t, run.Invocations, 1)
			require.Equal(t, s.Report.ReportGenerationTime, *run.Invocations[0].StartTimeUTC)
			require.True(t, *run.Invocations[0].ExecutionSuccessful)
			require.Equal(t, before, snapshotJSONSession(t, s))
			for id, r := range s.ResourcesResult {
				slices.Reverse(r.AssociatedControls)
				delete(s.ResourcesResult, id)
				s.ResourcesResult[id] = r
			}
			var again bytes.Buffer
			require.NoError(t, sp.writeConfigurationSARIF(context.Background(), &again, s))
			require.NoError(t, checkJSONDocument(again.Bytes()))
			var next sarif.Report
			require.NoError(t, json.Unmarshal(again.Bytes(), &next))
			report.Runs[0].Invocations[0].EndTimeUTC = nil
			next.Runs[0].Invocations[0].EndTimeUTC = nil
			require.Equal(t, report, next)
		})
	}
}

func TestConfigurationSARIFStreamingSkipsIneligibleFindings(t *testing.T) {
	s := configurationOutputFixture(t, 3)
	delete(s.Report.SummaryDetails.Controls, "C-0000")
	delete(s.ResourceSource, "resource-000000")
	for i := range s.ResourcesResult["resource-000001"].AssociatedControls {
		s.ResourcesResult["resource-000001"].AssociatedControls[i].Status = apis.StatusInfo{InnerStatus: apis.StatusPassed}
	}
	var output bytes.Buffer
	require.NoError(t, NewSARIFPrinter(false).writeConfigurationSARIF(context.Background(), &output, s))
	require.NoError(t, checkJSONDocument(output.Bytes()))
	var report sarif.Report
	require.NoError(t, json.Unmarshal(output.Bytes(), &report))
	require.Len(t, report.Runs[0].Results, 9)
	require.Len(t, report.Runs[0].Tool.Driver.Rules, 9)
}

func TestConfigurationSARIFWriteFailures(t *testing.T) {
	s := configurationOutputFixture(t, 2)
	before := snapshotJSONSession(t, s)
	sp := NewSARIFPrinter(false)
	var output bytes.Buffer
	require.NoError(t, sp.writeConfigurationSARIF(context.Background(), &output, s))
	cuts := []int{0, 1}
	for _, marker := range []string{`"tool":`, `"results": [`, `"kubescapeFindingFingerprint":`, `"invocations":`} {
		index := strings.Index(output.String(), marker)
		require.NotEqual(t, -1, index)
		cuts = append(cuts, index, index+len(marker)+1)
	}
	for _, cut := range cuts {
		w := &failAfterWriter{remaining: cut}
		require.ErrorIs(t, sp.writeConfigurationSARIF(context.Background(), w, s), errOutputTest)
		require.Zero(t, w.callsAfterFailure)
		require.Equal(t, before, snapshotJSONSession(t, s))
	}
	closing := &stopAtResultWriter{marker: "\n    }\n  ]\n}\n"}
	require.ErrorIs(t, sp.writeConfigurationSARIF(context.Background(), closing, s), errOutputTest)
	require.ErrorIs(t, sp.writeConfigurationSARIF(context.Background(), shortOutputWriter{}, s), io.ErrShortWrite)
	var buffer bytes.Buffer
	stream := newJSONStream(&buffer)
	result := sarif.NewRuleResult("C-0000")
	result.Properties = sarif.Properties{"unsupported": make(chan int)}
	stream.value(result)
	require.Error(t, stream.err)
	stream.raw("}")
	require.Empty(t, buffer.String(), "encoding failures must stop framing too")
}

func TestConfigurationSARIFStopsBeforeTransformingLaterResources(t *testing.T) {
	s := configurationOutputFixture(t, 2)
	w := &stopAtResultWriter{marker: `"kubescapeFindingFingerprint":`}
	reads := [2]int{}
	for i := range reads {
		id := fmt.Sprintf("resource-%06d", i)
		s.AllResources[id] = observedResource{s.AllResources[id], func() {
			require.Contains(t, w.String(), `"results": [`)
			reads[i]++
		}}
	}
	require.ErrorIs(t, NewSARIFPrinter(false).writeConfigurationSARIF(context.Background(), w, s), errOutputTest)
	require.Positive(t, reads[0])
	require.Zero(t, reads[1])
}

func TestPrintConfigurationScan_DegradedCoverageInvocations(t *testing.T) {
	s := configurationOutputFixture(t, 1)
	s.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.0,
		EvaluatedControls: 17,
		TotalControls:     20,
		Degraded:          true,
	}

	sp := NewSARIFPrinter(false)
	var output bytes.Buffer
	require.NoError(t, sp.writeConfigurationSARIF(context.Background(), &output, s))

	var report sarif.Report
	require.NoError(t, json.Unmarshal(output.Bytes(), &report))
	require.Len(t, report.Runs, 1)
	run := report.Runs[0]
	require.Len(t, run.Invocations, 1)
	inv := run.Invocations[0]

	// Properties
	require.NotNil(t, inv.Properties)
	assert.Equal(t, "85.00", inv.Properties["coverageScore"])
	assert.Equal(t, "17", inv.Properties["evaluatedControls"])
	assert.Equal(t, "20", inv.Properties["totalControls"])
	assert.Equal(t, "true", inv.Properties["degraded"])

	// ToolExecutionNotifications
	require.NotEmpty(t, inv.ToolExecutionNotifications)
	var foundDegradedWarning bool
	for _, notif := range inv.ToolExecutionNotifications {
		if notif.Message != nil && strings.Contains(*notif.Message.Text, "Scan coverage is degraded") {
			foundDegradedWarning = true
			assert.Equal(t, "warning", notif.Level)
			assert.Contains(t, *notif.Message.Text, "85.00%")
			assert.Contains(t, *notif.Message.Text, "17 of 20")
		}
	}
	assert.True(t, foundDegradedWarning, "expected degraded scan coverage warning notification")
}

func TestPrintConfigurationScan_UnevaluatedControlsInNotifications(t *testing.T) {
	s := configurationOutputFixture(t, 1)
	s.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     90.0,
		EvaluatedControls: 9,
		TotalControls:     10,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "C-0099",
				Reason:    "missing: apps/v1/deployments",
			},
		},
	}
	// Also add a skipped control in SummaryDetails.Controls
	ctrl98 := reportsummary.ControlSummary{
		ControlID: "C-0098",
		Name:      "Configuration control",
	}
	ctrl98.SetStatus(&apis.StatusInfo{
		InnerStatus: apis.StatusSkipped,
		SubStatus:   apis.SubStatusConfiguration,
		InnerInfo:   "disabled in config",
	})
	s.Report.SummaryDetails.Controls["C-0098"] = ctrl98

	sp := NewSARIFPrinter(false)
	var output bytes.Buffer
	require.NoError(t, sp.writeConfigurationSARIF(context.Background(), &output, s))

	var report sarif.Report
	require.NoError(t, json.Unmarshal(output.Bytes(), &report))
	require.Len(t, report.Runs, 1)
	run := report.Runs[0]

	// Rules should include C-0098 and C-0099
	ruleMap := make(map[string]*sarif.ReportingDescriptor)
	for _, rule := range run.Tool.Driver.Rules {
		ruleMap[rule.ID] = rule
	}
	assert.Contains(t, ruleMap, "C-0099", "rule descriptor for C-0099 must be registered")
	assert.Contains(t, ruleMap, "C-0098", "rule descriptor for C-0098 must be registered")

	require.Len(t, run.Invocations, 1)
	inv := run.Invocations[0]

	notificationsByRule := make(map[string]*sarif.Notification)
	for _, notif := range inv.ToolExecutionNotifications {
		if notif.AssociatedRule != nil && notif.AssociatedRule.Id != nil {
			notificationsByRule[*notif.AssociatedRule.Id] = notif
		}
	}

	require.Contains(t, notificationsByRule, "C-0099")
	notif99 := notificationsByRule["C-0099"]
	assert.Equal(t, "warning", notif99.Level)
	require.NotNil(t, notif99.Message.Text)
	assert.Contains(t, *notif99.Message.Text, "Control C-0099 was not evaluated")
	assert.Contains(t, *notif99.Message.Text, "missing: apps/v1/deployments")

	require.Contains(t, notificationsByRule, "C-0098")
	notif98 := notificationsByRule["C-0098"]
	assert.Equal(t, "warning", notif98.Level)
	require.NotNil(t, notif98.Message.Text)
	assert.Contains(t, *notif98.Message.Text, "Control C-0098 was not evaluated")
	assert.Contains(t, *notif98.Message.Text, "configuration: disabled in config")
}

func TestPrintConfigurationScan_FullCoverageOmitsDegradedWarning(t *testing.T) {
	s := configurationOutputFixture(t, 1)
	s.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     100.0,
		EvaluatedControls: 10,
		TotalControls:     10,
		Degraded:          false,
	}
	ctrl98 := reportsummary.ControlSummary{
		ControlID: "C-0098",
		Name:      "Configuration control",
	}
	ctrl98.SetStatus(&apis.StatusInfo{
		InnerStatus: apis.StatusSkipped,
		SubStatus:   apis.SubStatusConfiguration,
		InnerInfo:   "disabled in config",
	})
	s.Report.SummaryDetails.Controls["C-0098"] = ctrl98

	sp := NewSARIFPrinter(false)
	var output bytes.Buffer
	require.NoError(t, sp.writeConfigurationSARIF(context.Background(), &output, s))

	var report sarif.Report
	require.NoError(t, json.Unmarshal(output.Bytes(), &report))
	require.Len(t, report.Runs, 1)
	run := report.Runs[0]
	require.Len(t, run.Invocations, 1)
	inv := run.Invocations[0]

	assert.Equal(t, "100.00", inv.Properties["coverageScore"])
	assert.Equal(t, "false", inv.Properties["degraded"])

	assert.Empty(t, inv.ToolExecutionNotifications, "full coverage scans must omit notifications for skipped controls")
}

// TestSARIFActionPrint_CombinedScanAggregatesPostureAndImageRuns tests that ActionPrint
// aggregates both posture evaluation results and container image vulnerability runs
// into the top-level runs array when both scan types are present.
func TestSARIFActionPrint_CombinedScanAggregatesPostureAndImageRuns(t *testing.T) {
	tmp, err := os.CreateTemp("", "sarif-combined-*.sarif")
	require.NoError(t, err)
	defer func() { _ = os.Remove(tmp.Name()) }()

	sp := NewSARIFPrinter(false)
	sp.writer = tmp

	session := configurationOutputFixture(t, 1)
	imageScan := buildSeverityExceptionImageScanData()

	err = sp.ActionPrint(context.Background(), session, []cautils.ImageScanData{imageScan})
	require.NoError(t, err)
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	require.NoError(t, checkJSONDocument(raw))

	var report sarif.Report
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Runs, 2, "SARIF report must contain both posture run and image run in combined scan")

	// Posture run
	postureRun := report.Runs[0]
	require.NotNil(t, postureRun.Tool.Driver)
	assert.Equal(t, "kubescape", postureRun.Tool.Driver.Name)
	assert.NotEmpty(t, postureRun.Results)

	// Image run
	imageRun := report.Runs[1]
	require.NotNil(t, imageRun.Tool.Driver)
	assert.Equal(t, "Kubescape", imageRun.Tool.Driver.Name)
	assert.NotEmpty(t, imageRun.Results)
}

// TestSARIFActionPrint_NoDataReturnsError asserts that ActionPrint returns a clear error
// when neither an OPA session object nor image scan data is provided.
func TestSARIFActionPrint_NoDataReturnsError(t *testing.T) {
	tmpFile, err := os.CreateTemp(t.TempDir(), "sarif-*.sarif")
	require.NoError(t, err)
	defer tmpFile.Close()

	sp := NewSARIFPrinter(false)
	sp.writer = tmpFile
	err = sp.ActionPrint(context.Background(), nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no data provided")
}

func TestSARIFActionPrint_NilWriterReturnsError(t *testing.T) {
	ctx := context.Background()
	sp := NewSARIFPrinter(false)
	require.Nil(t, sp.writer)

	// Posture scan data with nil writer returns descriptive error and does not panic
	session := configurationOutputFixture(t, 1)
	err := sp.ActionPrint(ctx, session, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output writer is nil")

	// Image scan data with nil writer returns descriptive error and does not panic
	imageScan := buildSeverityExceptionImageScanData()
	err = sp.ActionPrint(ctx, nil, []cautils.ImageScanData{imageScan})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output writer is nil")
}

func TestSARIF_NilReceiverSafety(t *testing.T) {
	var sp *SARIFPrinter

	assert.NotPanics(t, func() {
		err := sp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		err := sp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := sp.SetWriter(context.Background(), "")
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		sp.Score(100)
		sp.PrintNextSteps()
	})
}

func TestSARIFSortKeysPreserveEncodedOrder(t *testing.T) {
	ac := fingerprintControlWithRules(
		fingerprintRule("rule\nsuffix", "spec.z", ""),
		fingerprintRule("rule\"", "spec.y", ""),
		fingerprintRule("rule", "spec.x", ""),
		fingerprintRule("rule", "spec.x", ""),
		fingerprintRule("rule", "spec.a", ""),
	)
	fragments := sarifEvidenceIdentity(&ac)
	require.Len(t, fragments, 5)
	assertSARIFEncodedOrder(t, fragments)

	locations := sarifLocationIdentities([]*sarif.Location{
		imageSARIFLocation("pkg/x.json", 2, 1),
		imageSARIFLocation("pkg/x.json", 10, 1),
		nil,
		imageSARIFLocation("pkg/<escaped>.json", 1, 1),
		imageSARIFLocation("pkg/x.json", 2, 1),
	})
	require.Len(t, locations, 4)
	assertSARIFEncodedOrder(t, locations)
	require.Equal(t, 10, locations[1].StartLine, "JSON numeric order differs from numeric field order")
}

func assertSARIFEncodedOrder[T any](t *testing.T, values []T) {
	t.Helper()
	keys := make([]string, 0, len(values))
	for _, value := range values {
		encoded, err := json.Marshal(value)
		require.NoError(t, err)
		keys = append(keys, string(encoded))
	}
	require.True(t, slices.IsSorted(keys), "SARIF fingerprint inputs must retain their JSON order")
}

func BenchmarkSARIFFingerprintSort(b *testing.B) {
	for _, size := range []int{1, 8, 64} {
		b.Run(fmt.Sprintf("evidence-%d", size), func(b *testing.B) {
			rules := make([]resourcesresults.ResourceAssociatedRule, size)
			for i := range rules {
				rules[i] = fingerprintRule(fmt.Sprintf("rule-%03d", size-i), "spec.template.spec.containers[0].image", "spec.ports[0].name")
			}
			control := fingerprintControlWithRules(rules...)
			b.ReportAllocs()
			for b.Loop() {
				sarifEvidenceIdentity(&control)
			}
		})
		b.Run(fmt.Sprintf("locations-%d", size), func(b *testing.B) {
			locations := make([]*sarif.Location, size)
			for i := range locations {
				locations[i] = imageSARIFLocation(fmt.Sprintf("pkg/manifest-%03d.json", size-i), i+1, 3)
			}
			b.ReportAllocs()
			for b.Loop() {
				sarifLocationIdentities(locations)
			}
		})
	}
}

func TestSARIFSnapshotFindingCorrelation(t *testing.T) {
	const id = "apps/v1/Deployment/default/demo"
	const locationKey = "kubescapeFindingFingerprint"
	const logicalKey = "kubescapeLogicalFindingFingerprint"
	render := func(snapshot, shifted bool, container int) *sarif.Result {
		t.Helper()
		session := gitLabSessionFixture(t, "C-0057", 8.0)
		source := session.ResourceSource[id]
		path := filepath.Join(source.Path, source.RelativePath)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		data = append(data, []byte("      - name: sidecar\n        image: nginx:1.23\n        securityContext: {privileged: true}\n")...)
		if shifted {
			data = append([]byte("# comment\n"), data...)
		}
		require.NoError(t, os.WriteFile(path, data, 0600)) // #nosec G703 -- temporary fixture
		if snapshot {
			session.ManifestDigests = cautils.ManifestDigests{path: sha256.Sum256(data)}
		}
		paths := session.ResourcesResult[id].AssociatedControls[0].ResourceAssociatedRules[0].Paths
		paths[0].ReviewPath = fmt.Sprintf("spec.template.spec.containers[%d].securityContext.privileged", container)
		paths[0].FixPath.Path = paths[0].ReviewPath

		var output bytes.Buffer
		require.NoError(t, NewSARIFPrinter(false).writeConfigurationSARIF(context.Background(), &output, session))
		var report sarif.Report
		require.NoError(t, json.Unmarshal(output.Bytes(), &report))
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 1)
		return report.Runs[0].Results[0]
	}

	legacy := render(false, false, 0)
	before := render(true, false, 0)
	after := render(true, true, 0)
	other := render(true, true, 1)
	require.NotContains(t, legacy.PartialFingerprints, logicalKey)
	require.NotEmpty(t, legacy.PartialFingerprints[locationKey])
	require.Equal(t, legacy.PartialFingerprints[locationKey], before.PartialFingerprints[locationKey])
	require.Equal(t, 13, *before.Locations[0].PhysicalLocation.Region.StartLine)
	require.Equal(t, 14, *after.Locations[0].PhysicalLocation.Region.StartLine)
	require.NotEmpty(t, after.PartialFingerprints[locationKey])
	require.NotEqual(t, before.PartialFingerprints[locationKey], after.PartialFingerprints[locationKey])
	require.NotEmpty(t, before.PartialFingerprints[logicalKey])
	require.Equal(t, before.PartialFingerprints[logicalKey], after.PartialFingerprints[logicalKey])
	require.NotEmpty(t, other.PartialFingerprints[logicalKey])
	require.NotEqual(t, after.PartialFingerprints[logicalKey], other.PartialFingerprints[logicalKey])
}

func TestSARIFSnapshotFingerprintRequiresResolvedField(t *testing.T) {
	for _, tc := range []struct {
		name    string
		line    int
		precise bool
	}{
		{"resolved field", 13, true},
		{"document fallback", 2, false},
		{"ancestor fallback", 5, false},
		{"unmatched workload", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "apps/v1/Deployment/default/demo"
			session := gitLabSessionFixture(t, "C-0057", 8.0)
			source := session.ResourceSource[id]
			path := filepath.Join(source.Path, source.RelativePath)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			switch tc.name {
			case "document fallback":
				entry := session.ResourcesResult[id].AssociatedControls[0].ResourceAssociatedRules[0].Paths
				entry[0].FixPath = armotypes.FixPath{}
			case "ancestor fallback":
				entry := session.ResourcesResult[id].AssociatedControls[0].ResourceAssociatedRules[0].Paths
				entry[0].FixPath = armotypes.FixPath{Path: "spec.missing.field", Value: "false"}
			case "unmatched workload":
				data = append([]byte("values: true\r---\rapiVersion: v1\rkind: Pod\rmetadata:\r  name: a\n---\n"), data...)
				require.NoError(t, os.WriteFile(path, data, 0600)) // #nosec G703 -- path comes from the temporary test fixture.
			}
			session.ManifestDigests = cautils.ManifestDigests{path: sha256.Sum256(data)}

			var output bytes.Buffer
			require.NoError(t, NewSARIFPrinter(false).writeConfigurationSARIF(context.Background(), &output, session))
			var report sarif.Report
			require.NoError(t, json.Unmarshal(output.Bytes(), &report))
			require.Len(t, report.Runs, 1)
			require.Len(t, report.Runs[0].Results, 1)
			result := report.Runs[0].Results[0]
			require.Equal(t, tc.line, *result.Locations[0].PhysicalLocation.Region.StartLine)
			assert.NotEmpty(t, result.PartialFingerprints["kubescapeLogicalFindingFingerprint"])
			_, precise := result.PartialFingerprints["kubescapeFindingFingerprint"]
			assert.Equal(t, tc.precise, precise)
			if tc.name == "unmatched workload" {
				assert.Empty(t, result.Fixes)
			}
		})
	}
}

func TestSARIFSnapshotFollowsResourceProvenance(t *testing.T) {
	const id = "apps/v1/Deployment/default/demo"
	session := gitLabSessionFixture(t, "C-0057", 8.0)
	plainSource := session.ResourceSource[id]
	path := filepath.Join(plainSource.Path, plainSource.RelativePath)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	session.ManifestDigests = cautils.ManifestDigests{path: sha256.Sum256(data)}
	require.NoError(t, os.WriteFile(path, append([]byte("# comment\n"), data...), 0600)) // #nosec G703 -- path comes from the temporary test fixture.

	// The rendered object shares an origin with an independently scanned plain
	// resource. Its field can still be located by matching the origin's value.
	plain, ok := session.GetResource(id)
	require.True(t, ok)
	rendered := localworkload.NewLocalWorkload(maps.Clone(plain.GetObject()))
	rendered.SetPath(path)
	renderedID := "rendered/deployment"
	session.AllResources[renderedID] = rendered
	renderedSource := plainSource
	renderedSource.FileType = reporthandling.SourceTypeKustomizeDirectory
	session.ResourceSource[renderedID] = renderedSource
	result := session.ResourcesResult[id]
	result.AssociatedControls[0].ResourceAssociatedRules[0].Paths[0].FixPath = armotypes.FixPath{Path: "metadata.name", Value: "demo"}
	result.ResourceID = renderedID
	session.ResourcesResult[renderedID] = result

	var output bytes.Buffer
	require.NoError(t, NewSARIFPrinter(false).writeConfigurationSARIF(context.Background(), &output, session))
	var report sarif.Report
	require.NoError(t, json.Unmarshal(output.Bytes(), &report))
	require.Len(t, report.Runs, 1)
	require.Len(t, report.Runs[0].Results, 2)
	lines := make(map[bool]int)
	for _, result := range report.Runs[0].Results {
		_, snapshot := result.PartialFingerprints["kubescapeLogicalFindingFingerprint"]
		lines[snapshot] = *result.Locations[0].PhysicalLocation.Region.StartLine
	}
	assert.Equal(t, map[bool]int{true: 1, false: 4}, lines)
}

func TestSARIFLogicalIdentityRelatedResourcesAndRepositories(t *testing.T) {
	makeSession := func(index int) (*cautils.OPASessionObj, string, string) {
		session := cautils.NewOPASessionObjMock()
		session.ResourceSource = map[string]reporthandling.Source{}
		resources := map[string]workloadinterface.IMetadata{}
		var ids []string
		for _, repo := range []string{"github.com/owner/one@main", "github.com/owner/two@main"} {
			obj := map[string]interface{}{"apiVersion": "v1", "kind": "Service", "metadata": map[string]interface{}{"name": "web", "namespace": "default"}}
			lw := localworkload.NewLocalWorkload(obj)
			lw.SetPath(fmt.Sprintf("%s/pod.yaml:%d", repo, index))
			id := lw.GetID()
			ids = append(ids, id)
			resources[id] = lw
			session.ResourceSource[id] = reporthandling.Source{Path: filepath.Join(t.TempDir(), repo), RelativePath: "pod.yaml", FileType: reporthandling.SourceTypeYaml}
		}
		session.SetCatalog(cautils.NewMapResourceCatalog(resources))
		return session, ids[0], ids[1]
	}
	before, oldID, otherID := makeSession(0)
	after, newID, _ := makeSession(1)
	oldIDs, newIDs := sarifLogicalResourceIDs(before, ""), sarifLogicalResourceIDs(after, "")
	require.NotEmpty(t, oldIDs[oldID])
	require.Equal(t, oldIDs[oldID], newIDs[newID])
	require.NotEqual(t, oldIDs[oldID], oldIDs[otherID])
	association := func(id string) *resourcesresults.ResourceAssociatedControl {
		return &resourcesresults.ResourceAssociatedControl{ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{Name: "exposure", Status: apis.StatusFailed, RelatedResourcesIDs: []string{id}}}}
	}
	first := sarifFindingFingerprint("control", "pod", "pod.yaml", locationresolver.Location{}, association(oldID), oldIDs)
	moved := sarifFindingFingerprint("control", "pod", "pod.yaml", locationresolver.Location{}, association(newID), newIDs)
	other := sarifFindingFingerprint("control", "pod", "pod.yaml", locationresolver.Location{}, association(otherID), oldIDs)
	require.Equal(t, first, moved)
	require.NotEqual(t, first, other)
}

func TestSARIFLogicalIdentityPreservesIndexedCloneIDs(t *testing.T) {
	const remote = "github.com/owner/one@main"
	session := cautils.NewOPASessionObjMock()
	root := t.TempDir()
	session.CloneIdentities = map[string]string{root: remote}
	session.CloneRoots = map[string]string{}
	session.ResourceSource = map[string]reporthandling.Source{}
	resources := map[string]workloadinterface.IMetadata{}
	want := map[string]string{}
	for i, name := range []string{"web", "web", ""} {
		obj := map[string]interface{}{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]interface{}{"name": name}}
		lw := localworkload.NewLocalWorkload(obj)
		path := fmt.Sprintf("pods.yaml:%d", i)
		lw.SetPath(filepath.Join(remote, path))
		anchoredID := lw.GetID()
		lw.SetPath(path)
		id := lw.GetID()
		resources[id] = lw
		session.CloneRoots[id] = root
		session.ResourceSource[id] = reporthandling.Source{RelativePath: "pods.yaml", FileType: reporthandling.SourceTypeYaml}
		want[id] = anchoredID
	}
	session.SetCatalog(cautils.NewMapResourceCatalog(resources))
	require.Equal(t, want, sarifLogicalResourceIDs(session, ""))
	for id, resource := range resources {
		require.Equal(t, id, resource.GetID(), "printing must leave catalog IDs intact")
	}
}
