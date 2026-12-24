package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func writeTempReport(t *testing.T, r scanReport) string {
	t.Helper()
	if r.Results == nil {
		r.Results = []resultEntry{}
	}
	if r.SummaryDetails.Controls == nil {
		r.SummaryDetails.Controls = map[string]controlSummary{}
	}
	data, err := json.Marshal(r)
	require.NoError(t, err)
	f, err := os.CreateTemp(t.TempDir(), "report-*.json")
	require.NoError(t, err)
	_, err = f.Write(data)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return f.Name()
}

func makeReport(entries ...resultEntry) scanReport {
	return scanReport{
		Results: entries,
		SummaryDetails: summaryDetails{
			Controls: map[string]controlSummary{},
		},
	}
}

func makeResult(resourceID string, controls ...controlEntry) resultEntry {
	return resultEntry{ResourceID: resourceID, AssociatedControls: controls}
}

func makeControl(id, name, status string) controlEntry {
	return controlEntry{ControlID: id, Name: name, Status: statusInfo{InnerStatus: status}}
}

func TestCompute_NewFailure(t *testing.T) {
	sum := summaryDetails{Controls: map[string]controlSummary{"C-001": {ScoreFactor: 7.0}}}
	base := scanReport{
		Results:        []resultEntry{makeResult("res1", makeControl("C-001", "Control 1", "passed"))},
		SummaryDetails: sum,
	}
	head := scanReport{
		Results:        []resultEntry{makeResult("res1", makeControl("C-001", "Control 1", "failed"))},
		SummaryDetails: sum,
	}

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	assert.Len(t, cs.New, 1)
	assert.Empty(t, cs.Resolved)
	assert.Empty(t, cs.Unchanged)
	assert.Equal(t, "C-001", cs.New[0].ControlID)
	assert.Equal(t, "High", cs.New[0].Severity)
}

func TestCompute_Resolved(t *testing.T) {
	base := makeReport(makeResult("res1", makeControl("C-001", "Control 1", "failed")))
	head := makeReport(makeResult("res1", makeControl("C-001", "Control 1", "passed")))

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	assert.Empty(t, cs.New)
	assert.Len(t, cs.Resolved, 1)
	assert.Empty(t, cs.Unchanged)
}

func TestCompute_Unchanged(t *testing.T) {
	base := makeReport(makeResult("res1", makeControl("C-001", "Control 1", "failed")))
	head := makeReport(makeResult("res1", makeControl("C-001", "Control 1", "failed")))

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	assert.Empty(t, cs.New)
	assert.Empty(t, cs.Resolved)
	assert.Len(t, cs.Unchanged, 1)
}

func TestCompute_ManifestDocumentShift(t *testing.T) {
	const baseID = "path=2282957127/api=/v1/staging/Pod/demo.v2"
	const headID = "path=2266179508/api=/v1/staging/Pod/demo.v2"
	for _, granularity := range []Granularity{GranularityEvidence, GranularityControl} {
		t.Run(string(granularity), func(t *testing.T) {
			makeScan := func(id, status string) scanReport {
				control := makeControl("C-0017", "Immutable container filesystem", status)
				control.Rules = []ruleEntry{{
					Name: "immutable-container-filesystem", Status: status,
					Paths: []evidencePath{{
						ResourceID: id,
						FixPath:    fixPath{Path: "spec.containers[0].securityContext.readOnlyRootFilesystem"},
					}},
				}}
				report := makeReport(makeResult(id, control))
				report.Resources = []resourceEntry{{ResourceID: id, Source: &resourceSourceInfo{RelativePath: "manifests/pod.yaml"}}}
				return report
			}
			options := Options{Granularity: granularity}
			base := writeTempReport(t, makeScan(baseID, "failed"))
			head := writeTempReport(t, makeScan(headID, "failed"))
			changes, err := ComputeWithOptions(base, head, options)
			require.NoError(t, err)
			require.Empty(t, changes.New)
			require.Empty(t, changes.Resolved)
			require.Empty(t, changes.Incomparable)
			require.Len(t, changes.Unchanged, 1)
			assert.Equal(t, headID, changes.Unchanged[0].ResourceID)
			assert.Equal(t, "manifests/pod.yaml", changes.Unchanged[0].SourcePath)
			if granularity == GranularityEvidence {
				assert.Equal(t, headID, changes.Unchanged[0].EvidenceResourceID)
			}

			passing := writeTempReport(t, makeScan(headID, "passed"))
			changes, err = ComputeWithOptions(base, passing, options)
			require.NoError(t, err)
			require.Len(t, changes.Resolved, 1)
			assert.Equal(t, baseID, changes.Resolved[0].ResourceID)
			assert.Equal(t, "passed", changes.Resolved[0].HeadStatus)
			assert.Empty(t, changes.New)
			assert.Empty(t, changes.Incomparable)
			if granularity == GranularityEvidence {
				assert.Equal(t, baseID, changes.Resolved[0].EvidenceResourceID)
			}
		})
	}
}

func TestCompute_ManifestDocumentShiftRejectsAmbiguousMatches(t *testing.T) {
	const baseID = "path=1/api=/v1/staging/Pod/demo"
	const headID = "path=2/api=/v1/staging/Pod/demo"
	baseResource := resourceEntry{ResourceID: baseID, Source: &resourceSourceInfo{RelativePath: "pod.yaml"}}
	headResource := resourceEntry{ResourceID: headID, Source: &resourceSourceInfo{RelativePath: "pod.yaml"}}
	for _, tc := range []struct {
		name string
		base []resourceEntry
		head []resourceEntry
	}{
		{"missing resource metadata", nil, []resourceEntry{headResource}},
		{"different files", []resourceEntry{baseResource}, []resourceEntry{
			{ResourceID: headID, Source: &resourceSourceInfo{RelativePath: "other.yaml"}},
		}},
		{"head ID used for another file", []resourceEntry{baseResource}, []resourceEntry{headResource,
			{ResourceID: headID, Source: &resourceSourceInfo{RelativePath: "other.yaml"}},
		}},
		{"exact ID in head", []resourceEntry{baseResource}, []resourceEntry{headResource,
			{ResourceID: baseID, Source: &resourceSourceInfo{RelativePath: "other.yaml"}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := makeControl("C-0017", "Immutable container filesystem", "failed")
			base, head := makeReport(makeResult(baseID, control)), makeReport(makeResult(headID, control))
			base.Resources, head.Resources = tc.base, tc.head
			changes, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
			require.NoError(t, err)
			require.Len(t, changes.New, 1)
			assert.Equal(t, headID, changes.New[0].ResourceID)
			require.Len(t, changes.Resolved, 1)
			assert.Equal(t, baseID, changes.Resolved[0].ResourceID)
			assert.Empty(t, changes.Unchanged)
		})
	}
}

func TestCompute_ManifestIdentitySplit(t *testing.T) {
	const old = "path=1/api=/v1/staging/Pod/demo"
	const a = "path=2/api=/v1/staging/Pod/demo"
	const b = "path=3/api=/v1/staging/Pod/demo"
	report := func(ids ...string) scanReport {
		r := makeReport()
		for _, id := range ids {
			r.Resources = append(r.Resources, resourceEntry{ResourceID: id, Source: &resourceSourceInfo{RelativePath: "pod.yaml"}})
			r.Results = append(r.Results, makeResult(id, makeControl("C-0017", "Immutable container filesystem", "failed")))
		}
		return r
	}
	subject := func(id string) resourceEntry {
		return resourceEntry{ResourceID: id, Source: &resourceSourceInfo{RelativePath: "rbac.yaml"}, Object: subjectObject("everything-to-alice")}
	}
	legacyID := "path=4/api=/v1/staging/Pod/demo"
	c, d := "path=5/api=/v1/staging/Pod/demo", "path=6/api=/v1/staging/Pod/demo"
	subjectAlt := strings.Replace(subjectHeadID, "3330142926", "3346920545", 1)
	resultsOnly := func(r scanReport) scanReport {
		r.Resources = nil
		return r
	}
	for _, tc := range []struct {
		name              string
		legacy, qualified scanReport
		aliases           map[string]string
	}{
		{"split", report(old), report(a, b), map[string]string{a: old, b: old}},
		{"results only", resultsOnly(report(old)), resultsOnly(report(a, b)), map[string]string{a: old, b: old}},
		{"two simultaneous splits", report(old, legacyID), report(a, b, c, d), map[string]string{a: old, b: old, c: legacyID, d: legacyID}},
		{"subject split", subjectScan(subject(subjectBaseID)), subjectScan(subject(subjectHeadID), subject(subjectAlt)),
			map[string]string{subjectHeadID: subjectBaseID, subjectAlt: subjectBaseID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy := writeTempReport(t, tc.legacy)
			raw, err := json.Marshal(tc.qualified)
			require.NoError(t, err)
			var qualifiedReport map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &qualifiedReport))
			qualifiedReport["legacyAzureResourceIDs"], err = json.Marshal(tc.aliases)
			require.NoError(t, err)
			raw, err = json.Marshal(qualifiedReport)
			require.NoError(t, err)
			qualified := writeRawReport(t, string(raw))
			for _, pair := range [][2]string{{legacy, qualified}, {qualified, legacy}} {
				for _, granularity := range []Granularity{GranularityControl, GranularityEvidence} {
					cs, err := ComputeWithOptions(pair[0], pair[1], Options{Granularity: granularity})
					require.NoError(t, err)
					assert.Empty(t, cs.New)
					assert.Empty(t, cs.Resolved)
					assert.Empty(t, cs.Unchanged)
					seen := make(map[string]bool)
					for _, change := range cs.Incomparable {
						seen[change.ResourceID] = true
						assert.Contains(t, change.Reason, "multiple resources")
					}
					require.Len(t, seen, len(tc.legacy.Results)+len(tc.qualified.Results))
				}
			}
		})
	}

	// An exact match leaves no ambiguity about the additional Pod.
	cs, err := Compute(writeTempReport(t, report(a)), writeTempReport(t, report(a, b)))
	require.NoError(t, err)
	require.Len(t, cs.New, 1)
	assert.Equal(t, b, cs.New[0].ResourceID)
	assert.Len(t, cs.Unchanged, 1)
	assert.Empty(t, cs.Incomparable)
	t.Run("removed failure with surviving exact ID", func(t *testing.T) {
		base := report(old, a)
		head := report(a, b)
		head.Results[1] = makeResult(b, makeControl("C-0017", "Immutable container filesystem", "passed"))
		cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
		require.NoError(t, err)
		require.Len(t, cs.Resolved, 1)
		assert.Equal(t, old, cs.Resolved[0].ResourceID)
		assert.Len(t, cs.Unchanged, 1)
		assert.Empty(t, cs.New)
		assert.Empty(t, cs.Incomparable)
	})
	t.Run("passing replacements without migration", func(t *testing.T) {
		base, head := report(old), report(a, b)
		for i, id := range []string{a, b} {
			head.Results[i] = makeResult(id, makeControl("C-0017", "Immutable container filesystem", "passed"))
		}
		for _, granularity := range []Granularity{GranularityControl, GranularityEvidence} {
			cs, err := ComputeWithOptions(writeTempReport(t, base), writeTempReport(t, head), Options{Granularity: granularity})
			require.NoError(t, err)
			require.Len(t, cs.Resolved, 1)
			assert.Equal(t, old, cs.Resolved[0].ResourceID)
			assert.Empty(t, cs.Incomparable)
			assert.Empty(t, cs.New)
		}
	})
}

func TestCompute_NewResourceInHead(t *testing.T) {
	// resource not in base at all but failing in head
	base := makeReport()
	head := makeReport(makeResult("res-new", makeControl("C-002", "Control 2", "failed")))

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	assert.Len(t, cs.New, 1)
	assert.Equal(t, "res-new", cs.New[0].ResourceID)
	// new-to-head failures have no base counterpart: BaseStatus is "absent", symmetric with HeadStatus
	assert.Equal(t, "absent", cs.New[0].BaseStatus)
}

func TestCompute_RemovedResourceFromBase(t *testing.T) {
	// resource was failing in base but absent in head
	base := makeReport(makeResult("res-old", makeControl("C-001", "Control 1", "failed")))
	head := makeReport()

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	assert.Empty(t, cs.New)
	assert.Len(t, cs.Resolved, 1)
	assert.Equal(t, "absent", cs.Resolved[0].HeadStatus)
}

func TestCompute_MissingFile(t *testing.T) {
	_, err := Compute(filepath.Join(t.TempDir(), "missing.json"), filepath.Join(t.TempDir(), "also-missing.json"))
	assert.Error(t, err)
}

func writeRawReport(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

func TestComputeRejectsInvalidReportShapes(t *testing.T) {
	valid := writeTempReport(t, makeReport())
	tests := []struct {
		name    string
		report  string
		wantErr string
	}{
		{
			name:    "empty object",
			report:  `{}`,
			wantErr: "missing required results field",
		},
		{
			name:    "JSON array",
			report:  `[]`,
			wantErr: "expected a JSON object",
		},
		{
			name:    "SARIF document",
			report:  `{"version":"2.1.0","runs":[]}`,
			wantErr: "missing required results field",
		},
		{
			name:    "results are null",
			report:  `{"results":null,"summaryDetails":{"controls":{}}}`,
			wantErr: "results must be an array",
		},
		{
			name:    "results have wrong type",
			report:  `{"results":{},"summaryDetails":{"controls":{}}}`,
			wantErr: "invalid report results",
		},
		{
			name:    "missing summary",
			report:  `{"results":[]}`,
			wantErr: "missing required summaryDetails field",
		},
		{
			name:    "summary is null",
			report:  `{"results":[],"summaryDetails":null}`,
			wantErr: "summaryDetails must be an object",
		},
		{
			name:    "summary controls are missing",
			report:  `{"results":[],"summaryDetails":{}}`,
			wantErr: "missing required controls field",
		},
		{
			name:    "summary controls have wrong type",
			report:  `{"results":[],"summaryDetails":{"controls":[]}}`,
			wantErr: "invalid report summaryDetails.controls",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Compute(writeRawReport(t, test.report), valid)
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

func TestComputeRejectsAmbiguousResultEntries(t *testing.T) {
	valid := writeTempReport(t, makeReport())
	tests := []struct {
		name    string
		report  scanReport
		wantErr string
	}{
		{
			name:    "empty resource ID",
			report:  makeReport(makeResult("", makeControl("C-001", "Control", "failed"))),
			wantErr: "resourceID is empty",
		},
		{
			name:    "empty control ID",
			report:  makeReport(makeResult("resource", makeControl("", "Control", "failed"))),
			wantErr: "controlID is empty",
		},
		{
			name:    "empty status",
			report:  makeReport(makeResult("resource", makeControl("C-001", "Control", ""))),
			wantErr: "status.status is empty",
		},
		{
			name: "duplicate resource control pair",
			report: makeReport(
				makeResult("resource", makeControl("C-001", "Control", "passed")),
				makeResult("resource", makeControl("C-001", "Control", "failed")),
			),
			wantErr: "duplicate resource and control pair",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Compute(writeTempReport(t, test.report), valid)
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

func TestComputeAcceptsEmptyKubescapeReports(t *testing.T) {
	base := writeTempReport(t, makeReport())
	head := writeTempReport(t, makeReport())

	changes, err := Compute(base, head)
	require.NoError(t, err)
	assert.Empty(t, changes.New)
	assert.Empty(t, changes.Resolved)
	assert.Empty(t, changes.Unchanged)
}

func TestFilterBySeverity(t *testing.T) {
	changes := []ControlChange{
		{ControlID: "C-001", Severity: "Critical"},
		{ControlID: "C-002", Severity: "High"},
		{ControlID: "C-003", Severity: "Medium"},
		{ControlID: "C-004", Severity: "Low"},
	}

	result := FilterBySeverity(changes, "High")
	assert.Len(t, result, 2)
	assert.Equal(t, "Critical", result[0].Severity)
	assert.Equal(t, "High", result[1].Severity)

	result = FilterBySeverity(changes, "")
	assert.Len(t, result, 4)

	result = FilterBySeverity(changes, "Critical")
	assert.Len(t, result, 1)
}

func TestCompute_SeverityFromSummaryDetails(t *testing.T) {
	tests := []struct {
		name        string
		scoreFactor float32
		wantSev     string
	}{
		{"critical", 9.5, "Critical"},
		{"high", 7.0, "High"},
		{"medium", 5.0, "Medium"},
		{"low", 2.0, "Low"},
		{"unknown_zero", 0, "Unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sum := summaryDetails{Controls: map[string]controlSummary{
				"C-001": {ScoreFactor: tt.scoreFactor},
			}}
			head := scanReport{
				Results:        []resultEntry{makeResult("res1", makeControl("C-001", "Control 1", "failed"))},
				SummaryDetails: sum,
			}
			base := scanReport{}

			cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
			require.NoError(t, err)
			require.Len(t, cs.New, 1)
			assert.Equal(t, tt.wantSev, cs.New[0].Severity)
		})
	}
}

func TestCompute_SeverityStringFromCurrentReport(t *testing.T) {
	sum := summaryDetails{Controls: map[string]controlSummary{
		"C-001": {ScoreFactor: 9.5, Severity: "Critical"},
	}}
	head := scanReport{
		Results:        []resultEntry{makeResult("res1", makeControl("C-001", "Control 1", "failed"))},
		SummaryDetails: sum,
	}
	base := scanReport{}

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	require.Len(t, cs.New, 1)
	assert.Equal(t, "Critical", cs.New[0].Severity)
}

func TestFilterBySeverity_BelowThresholdReturnsEmpty(t *testing.T) {
	changes := []ControlChange{
		{ControlID: "C-001", Severity: "Low"},
		{ControlID: "C-002", Severity: "Medium"},
	}

	result := FilterBySeverity(changes, "High")
	assert.Empty(t, result)
}

// Regression for issue-4239: shared.ValidateSeverity accepts thresholds with
// surrounding whitespace, so they must filter exactly like the trimmed value
// rather than ranking 0 and keeping every change.
func TestFilterBySeverity_PaddedThreshold(t *testing.T) {
	changes := []ControlChange{
		{ControlID: "C-001", Severity: "Critical"},
		{ControlID: "C-002", Severity: "High"},
		{ControlID: "C-003", Severity: "Medium"},
		{ControlID: "C-004", Severity: "Low"},
	}

	for _, threshold := range []string{"High", "high", " high", "high ", "high\r", "\tHIGH\n"} {
		t.Run(fmt.Sprintf("%q", threshold), func(t *testing.T) {
			var ids []string
			for _, change := range FilterBySeverity(changes, threshold) {
				ids = append(ids, change.ControlID)
			}
			assert.Equal(t, []string{"C-001", "C-002"}, ids)
		})
	}
}

// Regression for issue-3405: a change whose severity could not be resolved
// (empty, or "Unknown" - what apis.ControlSeverityToString returns for a
// control with a zero/missing baseScore, see buildSeverityMap) must not be
// silently dropped by a severity threshold. Dropping it would be the exact
// "false-green output" ChangeSet's own doc comment says Incomparable findings
// exist to prevent, and contradicts the fail-closed policy
// countFailedResourcesWithUnbucketedSeverity already applies to the plain
// scan gate for the identical case.
func TestFilterBySeverity_UnresolvableSeverityFailsClosed(t *testing.T) {
	changes := []ControlChange{
		{ControlID: "C-KNOWN-LOW", Severity: "Low"},
		{ControlID: "C-UNKNOWN", Severity: "Unknown"},
		{ControlID: "C-EMPTY", Severity: ""},
	}

	result := FilterBySeverity(changes, "critical")

	var gotIDs []string
	for _, c := range result {
		gotIDs = append(gotIDs, c.ControlID)
	}
	assert.ElementsMatch(t, []string{"C-UNKNOWN", "C-EMPTY"}, gotIDs,
		"unresolvable-severity findings must fail closed (kept) even under the highest threshold, while a known Low finding is correctly filtered out")
}

// End-to-end regression for issue-3405: an Incomparable finding with
// unresolvable severity must still count toward Regressions' output - and
// therefore toward the real kubescape diff --fail-on-new exit code, which
// core/core/diff.go computes from exactly this filtered set - instead of
// disappearing once --severity-threshold is set.
func TestRegressions_IncomparableUnknownSeverityNotDroppedByThreshold(t *testing.T) {
	cs := &ChangeSet{
		Incomparable: []ControlChange{
			{ResourceID: "res-1", ControlID: "C-9999", Severity: "Unknown", BaseStatus: "failed", HeadStatus: "failed", Reason: "scan coverage changed"},
		},
	}

	assert.Len(t, Regressions(cs, "").Incomparable, 1)
	assert.Len(t, Regressions(cs, "medium").Incomparable, 1, "an Incomparable finding with unresolvable severity must still gate the build under a threshold")
}

func TestFilterBySeverity_CIGate(t *testing.T) {
	sum := summaryDetails{Controls: map[string]controlSummary{
		"C-HIGH":     {ScoreFactor: 7.0},
		"C-CRITICAL": {ScoreFactor: 9.5},
		"C-MEDIUM":   {ScoreFactor: 5.0},
		"C-LOW":      {ScoreFactor: 2.0},
	}}
	head := scanReport{
		Results: []resultEntry{
			makeResult("res1",
				makeControl("C-HIGH", "High Control", "failed"),
				makeControl("C-CRITICAL", "Critical Control", "failed"),
				makeControl("C-MEDIUM", "Medium Control", "failed"),
				makeControl("C-LOW", "Low Control", "failed"),
			),
		},
		SummaryDetails: sum,
	}
	base := scanReport{}

	cs, err := Compute(writeTempReport(t, base), writeTempReport(t, head))
	require.NoError(t, err)
	require.Len(t, cs.New, 4)

	gate := FilterBySeverity(cs.New, "high")
	assert.Len(t, gate, 2)

	controlIDs := make([]string, len(gate))
	for i, c := range gate {
		controlIDs[i] = c.ControlID
	}
	assert.ElementsMatch(t, []string{"C-HIGH", "C-CRITICAL"}, controlIDs)
}

func TestPrintYAML(t *testing.T) {
	cs := &ChangeSet{
		New: []ControlChange{
			{
				ResourceID:  "path-123/api/v1/Pod/demo",
				ControlID:   "C-0057",
				ControlName: "Privileged container",
				BaseStatus:  "",
				HeadStatus:  "failed",
			},
		},
	}
	var buf bytes.Buffer
	require.NoError(t, PrintYAML(&buf, cs))
	yamlStr := buf.String()

	assert.Contains(t, yamlStr, "resourceID: path-123/api/v1/Pod/demo")
	assert.Contains(t, yamlStr, "controlID: C-0057")
	assert.Contains(t, yamlStr, "controlName: Privileged container")
}

func TestPrintPretty_ReturnsWriteError(t *testing.T) {
	wantErr := errors.New("write failed")
	err := PrintPretty(failingWriter{err: wantErr}, &ChangeSet{
		New: []ControlChange{{ControlID: "C-001"}},
	})
	require.ErrorIs(t, err, wantErr)
}

func TestPrintPretty_WritesExpectedOutput(t *testing.T) {
	cs := &ChangeSet{
		New: []ControlChange{{
			ResourceID:  "resource",
			ControlID:   "C-001",
			ControlName: "Control",
			Severity:    "High",
		}},
	}

	var buf bytes.Buffer
	require.NoError(t, PrintPretty(&buf, cs))
	assert.Contains(t, buf.String(), "New failures")
	assert.Contains(t, buf.String(), "Summary: 1 new, 0 resolved, 0 unchanged")
}

func TestCompute_OutputOrderIsDeterministic(t *testing.T) {
	const controlsPerResource = 13
	resourceIDs := []string{"path-1/api/v1/Pod/alpha", "path-2/api/v1/Pod/bravo"}
	scoreFactors := []float32{9.5, 7.0, 5.0, 2.0}

	controlSummaries := make(map[string]controlSummary, controlsPerResource)
	baseResults := make([]resultEntry, 0, len(resourceIDs))
	headResults := make([]resultEntry, 0, len(resourceIDs))

	for _, resourceID := range resourceIDs {
		baseControls := make([]controlEntry, 0, controlsPerResource)
		headControls := make([]controlEntry, 0, controlsPerResource)

		for i := 0; i < controlsPerResource; i++ {
			controlID := fmt.Sprintf("C-%03d", i)
			controlName := "Control " + controlID
			controlSummaries[controlID] = controlSummary{ScoreFactor: scoreFactors[i%len(scoreFactors)]}

			baseStatus, headStatus := "failed", "failed"
			switch i % 3 {
			case 1:
				baseStatus, headStatus = "passed", "failed"
			case 2:
				baseStatus, headStatus = "failed", "passed"
			}

			baseControls = append(baseControls, makeControl(controlID, controlName, baseStatus))
			headControls = append(headControls, makeControl(controlID, controlName, headStatus))
		}

		baseResults = append(baseResults, makeResult(resourceID, baseControls...))
		headResults = append(headResults, makeResult(resourceID, headControls...))
	}

	summary := summaryDetails{Controls: controlSummaries}
	baseFile := writeTempReport(t, scanReport{Results: baseResults, SummaryDetails: summary})
	headFile := writeTempReport(t, scanReport{Results: headResults, SummaryDetails: summary})

	first, err := Compute(baseFile, headFile)
	require.NoError(t, err)

	buckets := []struct {
		name    string
		changes []ControlChange
		want    [][3]string
	}{
		{"New", first.New, [][3]string{
			{"Critical", "path-1/api/v1/Pod/alpha", "C-004"},
			{"Critical", "path-2/api/v1/Pod/bravo", "C-004"},
			{"High", "path-1/api/v1/Pod/alpha", "C-001"},
			{"High", "path-2/api/v1/Pod/bravo", "C-001"},
			{"Medium", "path-1/api/v1/Pod/alpha", "C-010"},
			{"Medium", "path-2/api/v1/Pod/bravo", "C-010"},
			{"Low", "path-1/api/v1/Pod/alpha", "C-007"},
			{"Low", "path-2/api/v1/Pod/bravo", "C-007"},
		}},
		{"Resolved", first.Resolved, [][3]string{
			{"Critical", "path-1/api/v1/Pod/alpha", "C-008"},
			{"Critical", "path-2/api/v1/Pod/bravo", "C-008"},
			{"High", "path-1/api/v1/Pod/alpha", "C-005"},
			{"High", "path-2/api/v1/Pod/bravo", "C-005"},
			{"Medium", "path-1/api/v1/Pod/alpha", "C-002"},
			{"Medium", "path-2/api/v1/Pod/bravo", "C-002"},
			{"Low", "path-1/api/v1/Pod/alpha", "C-011"},
			{"Low", "path-2/api/v1/Pod/bravo", "C-011"},
		}},
		{"Unchanged", first.Unchanged, [][3]string{
			{"Critical", "path-1/api/v1/Pod/alpha", "C-000"},
			{"Critical", "path-1/api/v1/Pod/alpha", "C-012"},
			{"Critical", "path-2/api/v1/Pod/bravo", "C-000"},
			{"Critical", "path-2/api/v1/Pod/bravo", "C-012"},
			{"High", "path-1/api/v1/Pod/alpha", "C-009"},
			{"High", "path-2/api/v1/Pod/bravo", "C-009"},
			{"Medium", "path-1/api/v1/Pod/alpha", "C-006"},
			{"Medium", "path-2/api/v1/Pod/bravo", "C-006"},
			{"Low", "path-1/api/v1/Pod/alpha", "C-003"},
			{"Low", "path-2/api/v1/Pod/bravo", "C-003"},
		}},
	}
	for _, bucket := range buckets {
		require.Len(t, bucket.changes, len(bucket.want), bucket.name)
		for i, want := range bucket.want {
			require.Equal(t, want, [3]string{bucket.changes[i].Severity, bucket.changes[i].ResourceID, bucket.changes[i].ControlID}, "%s[%d]", bucket.name, i)
		}
	}

	for run := 2; run <= 5; run++ {
		got, err := Compute(baseFile, headFile)
		require.NoError(t, err)
		require.Equal(t, first.New, got.New, "New ordered differently on run %d for identical inputs", run)
		require.Equal(t, first.Resolved, got.Resolved, "Resolved ordered differently on run %d for identical inputs", run)
		require.Equal(t, first.Unchanged, got.Unchanged, "Unchanged ordered differently on run %d for identical inputs", run)
	}
}

func TestCompute_RejectsEncryptedReports(t *testing.T) {
	valid := writeTempReport(t, makeReport())

	tests := []struct {
		name   string
		report string
	}{
		{
			name: "encrypted metadata value",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"metadata": {
					"targetMetadata": {"gitRepoContextMetadata": {"repo": "ENC[AES256_GCM,nonce,ciphertext]"}},
					"encryptionMetadata": {
						"version": "v1",
						"dekAlgorithm": "AES256_GCM",
						"kekAlgorithm": "ARGON2ID_AES256_GCM",
						"encryptedDEK": "ENC[ARGON2ID_AES256_GCM,salt,nonce,ciphertext]"
					}
				}
			}`,
		},
		{
			name: "encrypted evidence beside top-level encryptionMetadata",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}, "evidence": [{"value": "ENC[AES256_GCM,nonce,ciphertext]"}]}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"encryptionMetadata": {
					"encryptedDEK": "ENC[ARGON2ID_AES256_GCM,salt,nonce,ciphertext]"
				}
			}`,
		},
		{
			name: "encrypted value spelled with JSON escapes",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}, "evidence": [{"value": "\u0045NC[AES256_GCM,nonce,ciphertext]"}]}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"metadata": {"encryptionMetadata": {"encryptedDEK": "ENC[ARGON2ID_AES256_GCM,salt,nonce,ciphertext]"}}
			}`,
		},
		{
			name: "encrypted value spelled with JSON escapes, no wrapped key",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"futureField": {"\u0045NC[AES256_GCM,nonce,ciphertext]": "\u003ckey\u003e"}
			}`,
		},
		{
			name: "encrypted value spelled with JSON escapes after an out-of-range number",
			report: `{
				"futureNumber": 1e1000,
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"futureField": "\u0045NC[AES256_GCM,nonce,ciphertext]"
			}`,
		},
		{
			name: "encrypted evidence beside a legacy wrapped key",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}, "evidence": [{"value": "ENC[AES256_GCM,nonce,ciphertext]"}]}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"metadata": {"encryptionMetadata": {"encryptedDEK": "ENC[AES256_GCM,legacy-nonce,legacy-ciphertext]"}}
			}`,
		},
		{
			name: "encrypted value beside the wrapped key in encryptionMetadata",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"metadata": {"encryptionMetadata": {"encryptedDEK": "ENC[AES256_GCM,legacy-nonce,legacy-ciphertext]", "futureField": "ENC[AES256_GCM,nonce,ciphertext]"}}
			}`,
		},
		{
			name: "encryptedDEK field outside metadata.encryptionMetadata",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"futureField": {"metadata": {"encryptionMetadata": {"encryptedDEK": "ENC[AES256_GCM,nonce,ciphertext]"}}}
			}`,
		},
		{
			name: "encrypted values in a list at the wrapped key's path",
			report: `{
				"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
				"metadata": {"encryptionMetadata": {"encryptedDEK": ["ENC[AES256_GCM,nonce,ciphertext]"]}}
			}`,
		},
		{
			name: "encrypted resource ID",
			report: `{
				"results": [{"resourceID": "path=pod.yaml/api=v1/default/Pod/ENC[AES256_GCM,nonce,cipher]", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}}]}],
				"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}}
			}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name+" base", func(t *testing.T) {
			path := writeRawReport(t, tt.report)
			_, err := Compute(path, valid)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrEncryptedReport)
			assert.Contains(t, err.Error(), "cannot diff encrypted report")
			assert.Contains(t, err.Error(), "decrypt first with 'kubescape decrypt'")

			// ComputeFromJSON
			_, err = ComputeFromJSON([]byte(tt.report), marshalReport(t, makeReport()), Options{})
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrEncryptedReport)
			assert.Contains(t, err.Error(), "cannot diff encrypted base report")
			assert.Contains(t, err.Error(), "decrypt first with 'kubescape decrypt'")
		})

		t.Run(tt.name+" head", func(t *testing.T) {
			path := writeRawReport(t, tt.report)
			_, err := Compute(valid, path)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrEncryptedReport)
			assert.Contains(t, err.Error(), "cannot diff encrypted report")
			assert.Contains(t, err.Error(), "decrypt first with 'kubescape decrypt'")

			// ComputeFromJSON
			_, err = ComputeFromJSON(marshalReport(t, makeReport()), []byte(tt.report), Options{})
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrEncryptedReport)
			assert.Contains(t, err.Error(), "cannot diff encrypted head report")
			assert.Contains(t, err.Error(), "decrypt first with 'kubescape decrypt'")
		})
	}
}

// An RBAC subject's resource ID joins the IDs of its related objects, so a
// local manifest's path hashes, which include the document index, are part of
// it. These IDs come from scanning a ClusterRole and a ClusterRoleBinding to
// User alice, then the same file with a ConfigMap prepended.
const (
	subjectBaseID = "path=3296587688/api=rbac.authorization.k8s.io/v1//ClusterRole/everything/path=3313365307/api=rbac.authorization.k8s.io/v1//ClusterRoleBinding/everything-to-alice/rbac.authorization.k8s.io//User/alice"
	subjectHeadID = "path=3313365307/api=rbac.authorization.k8s.io/v1//ClusterRole/everything/path=3330142926/api=rbac.authorization.k8s.io/v1//ClusterRoleBinding/everything-to-alice/rbac.authorization.k8s.io//User/alice"
)

func subjectObject(binding string) *relatedObjectsRef {
	return &relatedObjectsRef{
		Ref: objectRef{APIVersion: "rbac.authorization.k8s.io", Kind: "User", Name: "alice"},
		RelatedObjects: []objectRef{
			{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding", Name: binding},
			{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "everything"},
		},
	}
}

func subjectScan(resources ...resourceEntry) scanReport {
	var results []resultEntry
	for _, resource := range resources {
		control := makeControl("C-0035", "Administrative Roles", "failed")
		control.Rules = []ruleEntry{{Name: "rule-list-all-cluster-admins-v1", Status: "failed", Paths: []evidencePath{
			{ResourceID: resource.ResourceID, ReviewPath: "relatedObjects[1].rules[0].verbs[0]"},
			{ResourceID: resource.ResourceID, ReviewPath: "relatedObjects[0].subjects[0]"},
		}}}
		results = append(results, makeResult(resource.ResourceID, control))
	}
	report := makeReport(results...)
	report.Resources = resources
	return report
}

func TestCompute_SubjectManifestDocumentShift(t *testing.T) {
	source := &resourceSourceInfo{RelativePath: "manifests/rbac.yaml"}
	for _, granularity := range []Granularity{GranularityEvidence, GranularityControl} {
		t.Run(string(granularity), func(t *testing.T) {
			base := writeTempReport(t, subjectScan(resourceEntry{ResourceID: subjectBaseID, Source: source, Object: subjectObject("everything-to-alice")}))
			head := writeTempReport(t, subjectScan(resourceEntry{ResourceID: subjectHeadID, Source: source, Object: subjectObject("everything-to-alice")}))
			changes, err := ComputeWithOptions(base, head, Options{Granularity: granularity})
			require.NoError(t, err)
			assert.Empty(t, changes.New, "new")
			assert.Empty(t, changes.Resolved, "resolved")
			assert.Empty(t, changes.Incomparable, "incomparable")
			require.NotEmpty(t, changes.Unchanged, "unchanged")
			for _, change := range changes.Unchanged {
				assert.Equal(t, subjectHeadID, change.ResourceID)
				assert.Equal(t, "manifests/rbac.yaml", change.SourcePath)
			}
		})
	}
}

func TestCompute_SubjectManifestDocumentShiftNeedsTheSameObjects(t *testing.T) {
	source := &resourceSourceInfo{RelativePath: "manifests/rbac.yaml"}
	other := strings.Replace(subjectHeadID, "everything-to-alice", "everything-to-alice-2", 1)
	for _, tc := range []struct {
		name string
		base []resourceEntry
		head []resourceEntry
	}{
		{"another binding", []resourceEntry{{ResourceID: subjectBaseID, Source: source, Object: subjectObject("everything-to-alice")}},
			[]resourceEntry{{ResourceID: other, Source: source, Object: subjectObject("everything-to-alice-2")}}},
		{"another file", []resourceEntry{{ResourceID: subjectBaseID, Source: source, Object: subjectObject("everything-to-alice")}},
			[]resourceEntry{{ResourceID: subjectHeadID, Source: &resourceSourceInfo{RelativePath: "manifests/other.yaml"}, Object: subjectObject("everything-to-alice")}}},
		{"no object", []resourceEntry{{ResourceID: subjectBaseID, Source: source}},
			[]resourceEntry{{ResourceID: subjectHeadID, Source: source}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changes, err := ComputeWithOptions(writeTempReport(t, subjectScan(tc.base...)), writeTempReport(t, subjectScan(tc.head...)), Options{Granularity: GranularityControl})
			require.NoError(t, err)
			assert.Empty(t, changes.Unchanged, "unchanged")
			assert.NotEmpty(t, changes.New, "new")
			assert.NotEmpty(t, changes.Resolved, "resolved")
		})
	}
}

func TestLoadReport_UnreadableObjectDoesNotFail(t *testing.T) {
	report := `{"results":[],"summaryDetails":{"controls":{}},"resources":[` +
		`{"resourceID":"a","object":{"relatedObjects":"not a list"}},` +
		`{"resourceID":"b","object":{"kind":"Pod","metadata":{"name":7}}},` +
		`{"resourceID":"c","object":[1,2]}]}`
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))
	loaded, err := loadReport(path)
	require.NoError(t, err)
	require.Len(t, loaded.Resources, 3)
	for _, resource := range loaded.Resources {
		require.NotNil(t, resource.Object)
		assert.Empty(t, resource.Object.RelatedObjects)
	}
}

func TestCompute_ManifestDocumentShiftOfResourcesWithOneLocalID(t *testing.T) {
	source := &resourceSourceInfo{RelativePath: "manifests/app.yaml"}
	widget := []objectRef{{APIVersion: "v1", Kind: "ConfigMap", Name: "settings"}}
	for _, tc := range []struct {
		name           string
		baseID, headID string
		object         *relatedObjectsRef
	}{
		{
			// A custom resource with its own top-level relatedObjects field and
			// its name in metadata, as the report writes it.
			name:   "custom resource with relatedObjects",
			baseID: "path=1/api=example.com/v1/default/Widget/w", headID: "path=2/api=example.com/v1/default/Widget/w",
			object: &relatedObjectsRef{Ref: objectRef{APIVersion: "example.com/v1", Kind: "Widget"}, RelatedObjects: widget},
		},
		{
			name:   "custom resource with relatedObjects and a top-level name",
			baseID: "path=1/api=example.com/v1/default/Widget/w", headID: "path=2/api=example.com/v1/default/Widget/w",
			object: &relatedObjectsRef{Ref: objectRef{APIVersion: "example.com/v1", Kind: "Widget", Name: "w"}, RelatedObjects: widget},
		},
		{
			// A binding whose role is not in the scan: one local ID, already
			// matched by the identity after its hash.
			name:   "subject with one related object",
			baseID: "path=1/api=rbac.authorization.k8s.io/v1//ClusterRoleBinding/b/rbac.authorization.k8s.io//User/alice",
			headID: "path=2/api=rbac.authorization.k8s.io/v1//ClusterRoleBinding/b/rbac.authorization.k8s.io//User/alice",
			object: &relatedObjectsRef{
				Ref:            objectRef{APIVersion: "rbac.authorization.k8s.io", Kind: "User", Name: "alice"},
				RelatedObjects: []objectRef{{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding", Name: "b"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := writeTempReport(t, subjectScan(resourceEntry{ResourceID: tc.baseID, Source: source, Object: tc.object}))
			head := writeTempReport(t, subjectScan(resourceEntry{ResourceID: tc.headID, Source: source, Object: tc.object}))
			changes, err := ComputeWithOptions(base, head, Options{Granularity: GranularityControl})
			require.NoError(t, err)
			assert.Empty(t, changes.New, "new")
			assert.Empty(t, changes.Resolved, "resolved")
			require.Len(t, changes.Unchanged, 1)
			assert.Equal(t, tc.headID, changes.Unchanged[0].ResourceID)
		})
	}
}

func TestLoadReport_CustomResourceRelatedObjectsLeaveNameEmpty(t *testing.T) {
	report := `{"results":[],"summaryDetails":{"controls":{}},"resources":[` +
		`{"resourceID":"path=1/api=example.com/v1/default/Widget/w","object":{"apiVersion":"example.com/v1","kind":"Widget",` +
		`"metadata":{"name":"w","namespace":"default"},"relatedObjects":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"settings"}}]}}]}`
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))
	loaded, err := loadReport(path)
	require.NoError(t, err)
	require.Len(t, loaded.Resources, 1)
	identity, ok := localManifestIdentity(loaded.Resources[0])
	require.True(t, ok)
	assert.Equal(t, "example.com/v1/default/Widget/w", identity)
}

// A resource Kustomize could not trace to a file is reported under the directory
// it was rendered from, which is not a manifest anyone can open.
func TestCompute_KustomizeDirectoryIsNotASourcePath(t *testing.T) {
	const kustomize = "Kustomize Directory"
	tests := []struct {
		name   string
		source resourceSourceInfo
		want   string
	}{
		{"directory", resourceSourceInfo{Path: "/repo", RelativePath: "apps/overlay", FileType: kustomize, KustomizeDirectoryName: "/repo/apps/overlay"}, ""},
		{"directory on Windows", resourceSourceInfo{Path: `C:\repo`, RelativePath: `apps\overlay`, FileType: kustomize, KustomizeDirectoryName: `C:\repo\apps\overlay`}, ""},
		{"directory named like a file", resourceSourceInfo{Path: "/repo", RelativePath: "overlay.yaml", FileType: kustomize, KustomizeDirectoryName: "/repo/overlay.yaml"}, ""},
		{"older report through a symlink, cannot tell the directory from a file", resourceSourceInfo{Path: "/private/tmp/repo", RelativePath: "overlay", FileType: kustomize, KustomizeDirectoryName: "/tmp/repo/overlay"}, "overlay"},
		{"directory at the file system root", resourceSourceInfo{Path: "/", RelativePath: "overlay", FileType: kustomize, KustomizeDirectoryName: "/overlay"}, ""},
		{"file in the directory", resourceSourceInfo{Path: "/repo", RelativePath: "overlay/pod.yaml", FileType: kustomize, KustomizeDirectoryName: "/repo/overlay"}, "overlay/pod.yaml"},
		{"file in a base", resourceSourceInfo{Path: "/repo", RelativePath: "base/pod.yaml", FileType: kustomize, KustomizeDirectoryName: "/repo/overlay"}, "base/pod.yaml"},
		{"file named like the directory", resourceSourceInfo{Path: "/repo", RelativePath: "overlay", FileType: kustomize, KustomizeDirectoryName: "/repo/apps/overlay"}, "overlay"},
		{"file whose path is how the directory ends", resourceSourceInfo{Path: "/real/repo", RelativePath: "base/pod.yaml", FileType: kustomize, KustomizeDirectoryName: "/real/repo/apps/base/pod.yaml"}, "base/pod.yaml"},
		{"file whose path is how a directory reached through a symlink ends", resourceSourceInfo{Path: "/real/repo", RelativePath: "base/pod.yaml", FileType: kustomize, KustomizeDirectoryName: "/alias/repo/apps/base/pod.yaml"}, "base/pod.yaml"},
		{"file with the directory nested in one named like the repository", resourceSourceInfo{Path: "/real/repo", RelativePath: "base/pod.yaml", FileType: kustomize, KustomizeDirectoryName: "/alias/repo/repo/base/pod.yaml"}, "base/pod.yaml"},
		{"file with no directory recorded", resourceSourceInfo{Path: "/repo", RelativePath: "base/pod.yaml", FileType: kustomize}, "base/pod.yaml"},
		{"plain manifest", resourceSourceInfo{Path: "/repo", RelativePath: "pod.yaml", FileType: "YAML"}, "pod.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := func(status string) []byte {
				source, err := json.Marshal(tt.source)
				require.NoError(t, err)
				return fmt.Appendf(nil, `{"summaryDetails":{"controls":{"C-0012":{"controlID":"C-0012","scoreFactor":8}}},`+
					`"resources":[{"resourceID":"/v1//ConfigMap/app","source":%s}],`+
					`"results":[{"resourceID":"/v1//ConfigMap/app","controls":[{"controlID":"C-0012","status":{"status":%q}}]}]}`, source, status)
			}

			changes, err := ComputeFromJSON(report("passed"), report("failed"), Options{Granularity: GranularityControl})

			require.NoError(t, err)
			require.Len(t, changes.New, 1)
			assert.Equal(t, tt.want, changes.New[0].SourcePath)
		})
	}
}

func TestPopulateSourcePaths_KustomizeDirectoryDoesNotTakeTheOtherReportsFile(t *testing.T) {
	const id = "path=1/api=/v1//Pod/web"
	tests := []struct {
		name, root, directory, relative string
	}{
		{"directory under the scan root", "/repo", "/repo/overlay", "overlay"},
		{"directory is the scan root", "/repo", "/repo", "."},
		{"directory is the scan root on Windows", `C:\repo`, `C:\repo`, "."},
		{"directory is the scan root reached through a symlink", "/private/tmp/repo", "/tmp/repo", "."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := func(relativePath string) *scanReport {
				return &scanReport{Resources: []resourceEntry{{ResourceID: id, Source: &resourceSourceInfo{
					Path: tt.root, RelativePath: relativePath, FileType: "Kustomize Directory", KustomizeDirectoryName: tt.directory,
				}}}}
			}
			directory, file := report(tt.relative), report("base/pod.yaml")

			changes := &ChangeSet{New: []ControlChange{{ResourceID: id}}, Resolved: []ControlChange{{ResourceID: id}}}
			populateSourcePaths(changes, file, directory)
			assert.Empty(t, changes.New[0].SourcePath, "a new finding is about the head, which does not know the file")
			assert.Equal(t, "base/pod.yaml", changes.Resolved[0].SourcePath)

			changes = &ChangeSet{New: []ControlChange{{ResourceID: id}}, Resolved: []ControlChange{{ResourceID: id}}}
			populateSourcePaths(changes, directory, file)
			assert.Equal(t, "base/pod.yaml", changes.New[0].SourcePath)
			assert.Empty(t, changes.Resolved[0].SourcePath, "a resolved finding is about the base, which does not know the file")
		})
	}
}
