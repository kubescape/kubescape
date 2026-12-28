package attestation

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withByteOrderMark returns text as Windows writes it: UTF-8 with a mark, or
// UTF-16 with the mark of its byte order.
func withByteOrderMark(text, encoding string) []byte {
	if encoding == "UTF-8" {
		return append([]byte("\xef\xbb\xbf"), text...)
	}
	var order binary.ByteOrder = binary.LittleEndian
	if encoding == "UTF-16BE" {
		order = binary.BigEndian
	}
	units := utf16.Encode(append([]rune{0xfeff}, []rune(text)...))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		order.PutUint16(out[2*i:], u)
	}
	return out
}

// A report saved with a byte order mark is the same report: the other report
// commands (diff, decrypt, fix) read it, so attest must classify it too.
func TestReportKindOfReadsAReportWithAByteOrderMark(t *testing.T) {
	reports := map[string]string{
		"posture":       postureReport,
		"vulnerability": `{"matches":[{"vulnerability":{"id":"CVE-2026-1"}}]}`,
	}
	for want, report := range reports {
		for _, encoding := range []string{"UTF-8", "UTF-16LE", "UTF-16BE"} {
			t.Run(want+" in "+encoding, func(t *testing.T) {
				assert.Equal(t, want, ReportKindOf(withByteOrderMark(report, encoding)))
			})
		}
	}
	assert.Equal(t, "posture", ReportKindOf(withByteOrderMark("["+postureReport+","+postureReport+"]", "UTF-16LE")),
		"a multi-document report is unwrapped after decoding")
}

// The digest binds the file as written, mark included: stripping the mark
// changes the file, so the attestation no longer matches it.
func TestNewStatementDigestsAReportWithAByteOrderMarkAsWritten(t *testing.T) {
	report := withByteOrderMark(postureReport, "UTF-16LE")

	st, err := NewStatement("report.json", report, StatementOptions{})

	require.NoError(t, err)
	assert.Equal(t, "posture", st.Predicate.ReportKind)
	assert.Equal(t, HashReport(report), st.Predicate.ReportDigest)
	assert.Equal(t, int64(len(report)), st.Predicate.ReportSize)
	require.NoError(t, st.VerifyReport(report))
	assert.Error(t, st.VerifyReport([]byte(postureReport)))
}

// A mark followed by text that is not valid UTF-16 is still not a report.
func TestReportKindOfRejectsMalformedUTF16(t *testing.T) {
	report := append(withByteOrderMark(postureReport, "UTF-16LE"), 0x7b)

	assert.Equal(t, "unknown", ReportKindOf(report))
}
