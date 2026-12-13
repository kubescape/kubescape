package attestation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/kubescape/kubescape/v4/internal/textencoding"
)

const (
	// StatementType is the in-toto statement version this package writes.
	StatementType = "https://in-toto.io/Statement/v1"

	// PredicateType names the Kubescape posture predicate, so a verifier can
	// tell a scan attestation from any other in-toto statement.
	PredicateType = "https://kubescape.io/attestation/posture/v1"

	// DefaultMaxReportSize bounds the report a caller reads into memory.
	DefaultMaxReportSize int64 = 100 * 1024 * 1024

	// DefaultMaxAttestationSize bounds the sidecar a verifier reads. An
	// envelope holds a statement, not the report, so it is far smaller than
	// the report limit and must not be limited by it.
	DefaultMaxAttestationSize int64 = 16 * 1024 * 1024
)

// Subject names a report and pins its digest. The digest is what binds the
// attestation to the exact bytes that were signed.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Scanner records what produced the report.
type Scanner struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Predicate is the claim a Kubescape attestation makes about a report. Fields
// that the CLI cannot know from the report alone are optional and recorded
// only when the caller supplies them.
type Predicate struct {
	ReportDigest  string  `json:"report_digest"`
	ReportSize    int64   `json:"report_size"`
	ReportKind    string  `json:"report_kind"`
	Scanner       Scanner `json:"scanner"`
	PolicyVersion string  `json:"policy_version,omitempty"`
	Cluster       string  `json:"cluster,omitempty"`
	AttestedAt    string  `json:"attested_at"`
	// ScanCoverage is the report's own scanCoverage block, recorded verbatim so
	// the statement states what the scan covered, and null when the report has
	// none. The report digest still covers the original bytes.
	ScanCoverage json.RawMessage `json:"scan_coverage"`
}

// Statement is an in-toto statement carrying a Kubescape posture predicate.
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// StatementOptions carries what the caller knows about the scan besides the
// report bytes.
type StatementOptions struct {
	ScannerVersion string
	PolicyVersion  string
	Cluster        string
	// Now lets a caller pin the attestation time; nil uses time.Now.
	Now func() time.Time
}

// HashReport returns the report digest in the "sha256:<hex>" form in-toto uses.
func HashReport(report []byte) string {
	sum := sha256.Sum256(report)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ReportKindOf names the kind of a Kubescape report by the fields it carries.
// It reports "unknown" rather than guessing when no shape matches, so a file
// that is not a scan report cannot be signed as one.
//
// The report is read as the other report commands read it: a UTF-8 byte order
// mark is skipped and UTF-16 with a mark is decoded. Windows PowerShell writes
// "kubescape scan --format json > report.json" as UTF-16 and Out-File
// -Encoding utf8 with a UTF-8 mark. The digest is still taken over the file's
// bytes as written, so the attestation binds the file itself.
func ReportKindOf(report []byte) string {
	text, err := textencoding.DecodeBOM(report)
	if err != nil {
		return "unknown"
	}
	trimmed := bytes.TrimSpace(text)
	if len(trimmed) == 0 {
		return "unknown"
	}
	// The JSON printer writes several image reports as a top-level array, so a
	// multi-image scan lands here as a list of documents, not one object. Only
	// one level is unwrapped: no printer nests arrays, and following nesting
	// would let a small file cost time and memory proportional to its depth.
	// Every document in the array must classify as the same known report kind;
	// a mixed or partly unrelated array is rejected rather than accepted on
	// the strength of one element.
	if trimmed[0] == '[' {
		var documents []json.RawMessage
		if err := json.Unmarshal(trimmed, &documents); err != nil || len(documents) == 0 {
			return "unknown"
		}
		kind := ""
		for _, document := range documents {
			documentKind := reportKindOfDocument(document)
			if documentKind == "unknown" {
				return "unknown"
			}
			if kind != "" && documentKind != kind {
				return "unknown"
			}
			kind = documentKind
		}
		return kind
	}
	return reportKindOfDocument(trimmed)
}

// attackScenarioReportFormat matches attackscenario.Format. Scenario reports
// carry an object-valued summary, so the vulnerability probe alone would
// classify them as vulnerability reports; they are neither posture nor
// vulnerability reports and must not be signed as one.
const attackScenarioReportFormat = "kubescape.attackscenario-report.v1alpha1"

// reportKindOfDocument classifies one report object.
func reportKindOfDocument(report []byte) string {
	var probe struct {
		Format          string          `json:"format"`
		Name            *string         `json:"name"`
		SummaryDetails  json.RawMessage `json:"summaryDetails"`
		Matches         json.RawMessage `json:"matches"`
		Summary         json.RawMessage `json:"summary"`
		SummaryV2       json.RawMessage `json:"summaryV2"`
		PostureReportV2 json.RawMessage `json:"summaryDetailsV2"`
		ControlReports  json.RawMessage `json:"controlReports"`
		Descriptor      json.RawMessage `json:"descriptor"`
		Distro          json.RawMessage `json:"distro"`
		Source          json.RawMessage `json:"source"`
	}
	if err := json.Unmarshal(report, &probe); err != nil {
		return "unknown"
	}
	if probe.Format == attackScenarioReportFormat || strings.HasPrefix(probe.Format, "kubescape.attackscenario-report.") || strings.HasPrefix(probe.Format, "attack-scenario") {
		return "unknown"
	}
	switch {
	// A posture report with no resource results still carries summaryDetails:
	// the printer leaves "results" out rather than writing an empty list. The
	// summary must carry at least one field a summaryDetails really has, so
	// `{"summaryDetails":{}}` from unrelated JSON is not accepted.
	case isPostureSummaryDetails(probe.SummaryDetails), isPostureSummaryDetails(probe.PostureReportV2):
		return "posture"
	// The deprecated --format-version v1 printer writes one framework report,
	// or an array of them, with a name and the control results under
	// controlReports.
	case startsWith(probe.ControlReports, '[') && probe.Name != nil && strings.TrimSpace(*probe.Name) != "":
		return "posture"
	// Image vulnerability reports are grype documents: a matches array whose
	// entries carry a vulnerability object. An empty scan still carries the
	// descriptor, distro or source object, which distinguishes it from
	// arbitrary JSON that happens to have an empty matches array.
	case isVulnerabilityMatches(probe.Matches, probe.Descriptor, probe.Distro, probe.Source):
		return "vulnerability"
	default:
		return "unknown"
	}
}

func isPostureSummaryDetails(raw json.RawMessage) bool {
	if !startsWith(raw, '{') {
		return false
	}
	var summary struct {
		Controls       json.RawMessage `json:"controls"`
		Frameworks     json.RawMessage `json:"frameworks"`
		StatusCounters json.RawMessage `json:"ResourceCounters"`
		Status         json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(raw, &summary); err != nil {
		return false
	}
	return startsWith(summary.Controls, '{') || startsWith(summary.Frameworks, '[') ||
		startsWith(summary.StatusCounters, '{') || len(bytes.TrimSpace(summary.Status)) > 0
}

func isVulnerabilityMatches(matches, descriptor, distro, source json.RawMessage) bool {
	if !startsWith(matches, '[') {
		return false
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(matches, &entries); err != nil {
		return false
	}
	if len(entries) > 0 {
		for _, entry := range entries {
			if !startsWith(entry, '{') {
				return false
			}
			var match struct {
				Vulnerability struct {
					ID json.RawMessage `json:"id"`
				} `json:"vulnerability"`
			}
			if err := json.Unmarshal(entry, &match); err != nil || !startsWith(match.Vulnerability.ID, '"') {
				return false
			}
		}
		return true
	}
	return hasObjectFields(descriptor) || hasObjectFields(distro) || hasObjectFields(source)
}

func hasObjectFields(raw json.RawMessage) bool {
	if !startsWith(raw, '{') {
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false
	}
	return len(fields) > 0
}

// startsWith reports whether raw is a non-null JSON value of the given kind,
// so `{"summary": "release notes"}` is not mistaken for a scan report.
func startsWith(raw json.RawMessage, want byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == want
}

// NewStatement builds the statement that attests reportName holds exactly
// report. An unknown report kind is rejected: signing a file that is not a
// scan report proves nothing and hides a wrong path.
func NewStatement(reportName string, report []byte, opts StatementOptions) (*Statement, error) {
	if reportName == "" {
		return nil, errors.New("report name is empty")
	}
	if len(report) == 0 {
		return nil, errors.New("report is empty")
	}
	kind := ReportKindOf(report)
	if kind == "unknown" {
		return nil, errors.New("report is not a Kubescape posture or vulnerability report: expected JSON with results/summaryDetails or matches")
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	return &Statement{
		Type:          StatementType,
		Subject:       []Subject{{Name: reportName, Digest: map[string]string{"sha256": HashReport(report)[len("sha256:"):]}}},
		PredicateType: PredicateType,
		Predicate: Predicate{
			ReportDigest:  HashReport(report),
			ReportSize:    int64(len(report)),
			ReportKind:    kind,
			Scanner:       Scanner{Name: "kubescape", Version: opts.ScannerVersion},
			PolicyVersion: opts.PolicyVersion,
			Cluster:       opts.Cluster,
			AttestedAt:    now().UTC().Format(time.RFC3339),
			ScanCoverage:  scanCoverageOf(report),
		},
	}, nil
}

// scanCoverageOf returns the report's scanCoverage block, or nil when the
// report carries none. A report without coverage is still attestable; the
// predicate then simply has no coverage to state.
func scanCoverageOf(report []byte) json.RawMessage {
	var probe struct {
		ScanCoverage json.RawMessage `json:"scanCoverage"`
	}
	if err := json.Unmarshal(report, &probe); err != nil {
		return nil
	}
	if len(probe.ScanCoverage) == 0 || string(probe.ScanCoverage) == "null" {
		return nil
	}
	return probe.ScanCoverage
}

// Marshal encodes the statement as the JSON a DSSE payload carries.
func (s *Statement) Marshal() ([]byte, error) {
	if s == nil {
		return nil, errors.New("statement is nil")
	}
	return json.Marshal(s)
}

// ParseStatement decodes a DSSE payload and checks it is a Kubescape posture
// statement, so a valid signature over some other document is not accepted.
func ParseStatement(payload []byte) (*Statement, error) {
	var st Statement
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("decode attestation statement: %w", err)
	}
	// A signed payload that carries more than the statement is not the
	// statement a reader thinks it verified.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, errors.New("attestation statement is followed by more data")
	}
	if st.Type != StatementType {
		return nil, fmt.Errorf("unexpected statement type %q, expected %q", st.Type, StatementType)
	}
	if st.PredicateType != PredicateType {
		return nil, fmt.Errorf("unexpected predicate type %q, expected %q", st.PredicateType, PredicateType)
	}
	if len(st.Subject) == 0 {
		return nil, errors.New("attestation statement has no subject")
	}
	// The predicate must state what the scan covered, even when it has no
	// coverage to report: an absent field would let a statement say nothing
	// about coverage while looking complete. Check the decoded predicate, so a
	// field name that only appears elsewhere, or an escaped spelling of it that
	// a text search misses, is judged by what the document actually says.
	var probe struct {
		Predicate map[string]json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return nil, fmt.Errorf("decode attestation statement: %w", err)
	}
	if _, ok := probe.Predicate["scan_coverage"]; !ok {
		return nil, errors.New("attestation statement has no scan_coverage field")
	}
	return &st, nil
}

// SignReport signs report and returns the DSSE envelope bytes, so a caller
// that just wrote the report (a scan) can attest it without re-reading the
// file it wrote. The envelope is indented JSON with a trailing newline, the
// same form the attest command writes.
func SignReport(reportName string, report []byte, signer *Signer, opts StatementOptions) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("signer is nil")
	}
	statement, err := NewStatement(reportName, report, opts)
	if err != nil {
		return nil, err
	}
	payload, err := statement.Marshal()
	if err != nil {
		return nil, fmt.Errorf("failed to encode attestation statement: %w", err)
	}
	envelope, err := signer.Sign(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to sign attestation: %w", err)
	}
	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to encode attestation envelope: %w", err)
	}
	return append(encoded, '\n'), nil
}

// VerifyReport checks that report is the file this statement was made for. A
// signature proves the statement was not changed; this proves the report it
// describes was not changed either.
func (s *Statement) VerifyReport(report []byte) error {
	if len(s.Subject) != 1 {
		return fmt.Errorf("attestation statement has %d subjects, expected exactly 1", len(s.Subject))
	}
	want := s.Subject[0].Digest["sha256"]
	got := HashReport(report)
	if want == "" {
		return errors.New("attestation statement subject has no sha256 digest")
	}
	if want != got[len("sha256:"):] {
		return errors.New("report digest does not match the attestation: the report was changed after it was signed")
	}
	return nil
}
