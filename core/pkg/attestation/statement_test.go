package attestation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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

func TestNewStatementCarriesScanCoverage(t *testing.T) {
	report := `{"results":[],"summaryDetails":{"controls":{}},"scanCoverage":{"resources":42,"namespaces":["prod"]}}`
	st, err := NewStatement("report.json", []byte(report), StatementOptions{})
	require.NoError(t, err)
	require.NotNil(t, st.Predicate.ScanCoverage)
	assert.JSONEq(t, `{"resources":42,"namespaces":["prod"]}`, string(st.Predicate.ScanCoverage))

	encoded, err := st.Marshal()
	require.NoError(t, err)
	assert.Contains(t, string(encoded), `"scan_coverage"`)

	parsed, err := ParseStatement(encoded)
	require.NoError(t, err)
	assert.JSONEq(t, `{"resources":42,"namespaces":["prod"]}`, string(parsed.Predicate.ScanCoverage))
}

func TestNewStatementStatesMissingScanCoverage(t *testing.T) {
	st, err := NewStatement("report.json", []byte(postureReport), StatementOptions{})
	require.NoError(t, err)
	assert.Nil(t, st.Predicate.ScanCoverage)
	encoded, err := st.Marshal()
	require.NoError(t, err)
	assert.Contains(t, string(encoded), `"scan_coverage":null`, "the predicate must still say that coverage is unknown")

	_, err = ParseStatement(encoded)
	require.NoError(t, err)
}

func TestParseStatementAcceptsExplicitNullScanCoverage(t *testing.T) {
	escaped := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"report.json","digest":{"sha256":"abc"}}],` +
		`"predicateType":"https://kubescape.io/attestation/posture/v1","predicate":{"report_digest":"sha256:abc","report_size":1,` +
		`"report_kind":"posture","scan\u005fcoverage":null,"scanner":{"name":"kubescape","version":"v4.0.0"},"attested_at":"2026-12-14T10:00:00Z"}}`
	st, err := ParseStatement([]byte(escaped))
	require.NoError(t, err)
	assert.Equal(t, "null", string(st.Predicate.ScanCoverage))
}

// Statements written by the merged v1 implementation (master before
// scan_coverage was added) omit the field. Verification must keep accepting
// them and treat the missing coverage as unknown.
func TestParseStatementAcceptsAttestationWithoutScanCoverage(t *testing.T) {
	type v1Predicate struct {
		ReportDigest  string  `json:"report_digest"`
		ReportSize    int64   `json:"report_size"`
		ReportKind    string  `json:"report_kind"`
		Scanner       Scanner `json:"scanner"`
		PolicyVersion string  `json:"policy_version,omitempty"`
		Cluster       string  `json:"cluster,omitempty"`
		AttestedAt    string  `json:"attested_at"`
	}
	type v1Statement struct {
		Type          string      `json:"_type"`
		Subject       []Subject   `json:"subject"`
		PredicateType string      `json:"predicateType"`
		Predicate     v1Predicate `json:"predicate"`
	}

	report := []byte(postureReport)
	fixed := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	st, err := NewStatement("report.json", report, StatementOptions{
		ScannerVersion: "v4.0.0",
		PolicyVersion:  "v2.0.301",
		Cluster:        "prod",
		Now:            func() time.Time { return fixed },
	})
	require.NoError(t, err)
	legacyPayload, err := json.Marshal(v1Statement{
		Type:          StatementType,
		Subject:       st.Subject,
		PredicateType: PredicateType,
		Predicate: v1Predicate{
			ReportDigest:  st.Predicate.ReportDigest,
			ReportSize:    st.Predicate.ReportSize,
			ReportKind:    st.Predicate.ReportKind,
			Scanner:       st.Predicate.Scanner,
			PolicyVersion: st.Predicate.PolicyVersion,
			Cluster:       st.Predicate.Cluster,
			AttestedAt:    st.Predicate.AttestedAt,
		},
	})
	require.NoError(t, err)
	assert.NotContains(t, string(legacyPayload), "scan_coverage")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privPEM, pubPEM := pemKeyPair(t, priv)
	signer, err := NewSignerFromPEM(privPEM)
	require.NoError(t, err)
	verifier, err := NewVerifierFromPEM(pubPEM)
	require.NoError(t, err)
	envelope, err := signer.Sign(legacyPayload)
	require.NoError(t, err)

	verified, err := verifier.Verify(envelope)
	require.NoError(t, err)
	parsed, err := ParseStatement(verified)
	require.NoError(t, err)
	assert.Nil(t, parsed.Predicate.ScanCoverage)
	require.NoError(t, parsed.VerifyReport(report))
}

func TestReportKindOfAttackScenarioReport(t *testing.T) {
	// The real scenario report format is not "attack-scenario": it carries an
	// object-valued summary, so the format must be matched before any summary
	// fallback could misclassify it as a vulnerability report. It is rejected
	// rather than signed with a guessed kind.
	scenario := `{"format":"` + attackscenario.Format + `","results":[],"summary":{"true":0,"false":0,"unknown":0,"truncated":0,"total":0}}`
	assert.Equal(t, "unknown", ReportKindOf([]byte(scenario)))
	_, err := NewStatement("scenario.json", []byte(scenario), StatementOptions{})
	require.Error(t, err)

	// An arbitrary object with a summary but no report shape is not one either.
	notReport := `{"matches":[],"summary":{"critical":0,"high":0}}`
	assert.Equal(t, "unknown", ReportKindOf([]byte(notReport)))
	assert.Equal(t, "unknown", ReportKindOf([]byte(`{"format":"attack-scenario/v1","results":[],"summary":{"true":0}}`)))
}

func TestReportKindOfV1FrameworkReports(t *testing.T) {
	one := `{"name":"NSA","controlReports":[{"controlID":"C-0001"}]}`
	assert.Equal(t, "posture", ReportKindOf([]byte(one)))

	many := "[" + one + "," + one + "]"
	assert.Equal(t, "posture", ReportKindOf([]byte(many)))
	st, err := NewStatement("report.json", []byte(many), StatementOptions{})
	require.NoError(t, err)
	require.NoError(t, st.VerifyReport([]byte(many)))
}
