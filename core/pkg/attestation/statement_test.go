package attestation

import (
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const postureReport = `{"results":[],"summaryDetails":{"controls":{}}}`

func TestNewStatementRecordsTheReportDigest(t *testing.T) {
	fixed := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	st, err := NewStatement("report.json", []byte(postureReport), StatementOptions{
		ScannerVersion: "v4.0.0",
		PolicyVersion:  "v2.0.301",
		Cluster:        "prod",
		Now:            func() time.Time { return fixed },
	})
	require.NoError(t, err)

	assert.Equal(t, StatementType, st.Type)
	assert.Equal(t, PredicateType, st.PredicateType)
	require.Len(t, st.Subject, 1)
	assert.Equal(t, "report.json", st.Subject[0].Name)
	assert.Equal(t, HashReport([]byte(postureReport))[len("sha256:"):], st.Subject[0].Digest["sha256"])
	assert.Equal(t, "posture", st.Predicate.ReportKind)
	assert.Equal(t, int64(len(postureReport)), st.Predicate.ReportSize)
	assert.Equal(t, "v4.0.0", st.Predicate.Scanner.Version)
	assert.Equal(t, "v2.0.301", st.Predicate.PolicyVersion)
	assert.Equal(t, "prod", st.Predicate.Cluster)
	assert.Equal(t, "2026-12-13T10:00:00Z", st.Predicate.AttestedAt)
	require.NoError(t, st.VerifyReport([]byte(postureReport)))
}

func TestNewStatementRejectsReportThatIsNotAScan(t *testing.T) {
	_, err := NewStatement("notes.json", []byte(`{"hello":"world"}`), StatementOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a Kubescape posture or vulnerability report")

	_, err = NewStatement("empty.json", nil, StatementOptions{})
	require.Error(t, err)
}

func TestReportKindOf(t *testing.T) {
	assert.Equal(t, "posture", ReportKindOf([]byte(postureReport)))
	assert.Equal(t, "vulnerability", ReportKindOf([]byte(`{"matches":[{"vulnerability":{"id":"CVE-2026-1"}}]}`)))
	assert.Equal(t, "vulnerability", ReportKindOf([]byte(`{"matches":[],"descriptor":{"name":"grype","version":"0.104.1"}}`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`{"matches":[]}`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`{"summary":{"details":{}}}`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`{"summary":{}}`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`{"summaryDetails":{}}`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`[]`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`not json`)))
}

func TestReportKindOfRejectsAttackScenarioReports(t *testing.T) {
	// Real scenario reports carry this format and an object-valued summary;
	// they must not be signed as vulnerability reports.
	report := []byte(`{"format":"` + attackscenario.Format + `","results":[],"summary":{"true":1,"false":0,"unknown":0,"truncated":0}}`)
	assert.Equal(t, "unknown", ReportKindOf(report))
	_, err := NewStatement("scenario.json", report, StatementOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a Kubescape posture or vulnerability report")
}

func TestReportKindOfRejectsMixedOrPartiallyInvalidArrays(t *testing.T) {
	valid := `{"matches":[{"vulnerability":{"id":"CVE-2026-1"}}]}`
	assert.Equal(t, "unknown", ReportKindOf([]byte(`[{},{"matches":[{"vulnerability":{"id":"CVE-2026-1"}}]}]`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`[`+valid+`,`+postureReport+`]`)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`[]`)))
}

func TestVerifyReportDetectsAChangedReport(t *testing.T) {
	st, err := NewStatement("report.json", []byte(postureReport), StatementOptions{})
	require.NoError(t, err)

	err = st.VerifyReport([]byte(`{"results":[{"resourceID":"x"}],"summaryDetails":{"controls":{}}}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "digest does not match")
}

func TestParseStatementRejectsForeignPredicate(t *testing.T) {
	st, err := NewStatement("report.json", []byte(postureReport), StatementOptions{})
	require.NoError(t, err)
	payload, err := st.Marshal()
	require.NoError(t, err)

	_, err = ParseStatement(payload)
	require.NoError(t, err)

	_, err = ParseStatement([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"abc"}}],"predicateType":"https://example.com/other","predicate":{}}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected predicate type")

	_, err = ParseStatement([]byte(`{"_type":"https://slsa.dev/provenance/v1","subject":[{"name":"x","digest":{"sha256":"abc"}}],"predicateType":"https://kubescape.io/attestation/posture/v1","predicate":{}}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected statement type")
}

func TestReportKindOfMultiImageArray(t *testing.T) {
	report := `[{"matches":[{"vulnerability":{"id":"CVE-2026-1"}}]},{"matches":[{"vulnerability":{"id":"CVE-2026-2"}}]}]`
	assert.Equal(t, "vulnerability", ReportKindOf([]byte(report)))

	st, err := NewStatement("report.json", []byte(report), StatementOptions{ScannerVersion: "v4.0.0"})
	require.NoError(t, err)
	assert.Equal(t, "vulnerability", st.Predicate.ReportKind)
	require.NoError(t, st.VerifyReport([]byte(report)))
}

func TestReportKindOfEmptyPostureReport(t *testing.T) {
	report := `{"summaryDetails":{"controls":{}},"generationTime":"2026-12-13T10:00:00Z"}`
	assert.Equal(t, "posture", ReportKindOf([]byte(report)))

	st, err := NewStatement("report.json", []byte(report), StatementOptions{})
	require.NoError(t, err)
	assert.Equal(t, "posture", st.Predicate.ReportKind)
}

func TestReportKindOfRejectsWrongFieldShapes(t *testing.T) {
	for _, report := range []string{
		`{"summary":"release notes"}`,
		`{"matches":null}`,
		`{"summaryDetails":null}`,
		`{"controlReports":{}}`,
	} {
		assert.Equal(t, "unknown", ReportKindOf([]byte(report)), report)
	}
}

func TestReportKindOfDoesNotFollowNestedArrays(t *testing.T) {
	nested := "[[[" + postureReport + "]]]"
	assert.Equal(t, "unknown", ReportKindOf([]byte(nested)))
}

func TestParseStatementRejectsTrailingData(t *testing.T) {
	st, err := NewStatement("report.json", []byte(postureReport), StatementOptions{})
	require.NoError(t, err)
	payload, err := st.Marshal()
	require.NoError(t, err)

	_, err = ParseStatement(append(append([]byte{}, payload...), []byte(`{"second":true}`)...))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "followed by more data")
}
