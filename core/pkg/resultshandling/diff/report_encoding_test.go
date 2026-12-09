package diff

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reportEncoding re-encodes a UTF-8 report the way Windows tools save it:
// PowerShell 5.1 ">" and Out-File write UTF-16LE with a byte order mark, and
// Out-File -Encoding utf8 writes UTF-8 with one.
type reportEncoding struct {
	name   string
	encode func([]byte) []byte
}

func encodeUTF16(data []byte, order binary.AppendByteOrder, bom []byte) []byte {
	units := utf16.Encode([]rune(string(data)))
	out := append([]byte{}, bom...)
	for _, unit := range units {
		out = order.AppendUint16(out, unit)
	}
	return out
}

var reportEncodings = []reportEncoding{
	{"plain UTF-8", func(data []byte) []byte { return data }},
	{"UTF-8 BOM", func(data []byte) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, data...) }},
	{"UTF-16LE BOM", func(data []byte) []byte { return encodeUTF16(data, binary.LittleEndian, []byte{0xFF, 0xFE}) }},
	{"UTF-16BE BOM", func(data []byte) []byte { return encodeUTF16(data, binary.BigEndian, []byte{0xFE, 0xFF}) }},
}

func writeEncodedReport(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func encodingPostureReports(t *testing.T) (base, head []byte) {
	t.Helper()
	summary := summaryDetails{Controls: map[string]controlSummary{"C-001": {ScoreFactor: 7.0}, "C-002": {ScoreFactor: 3.0}}}
	// A non-ASCII name checks the text survives decoding, not just the syntax.
	base = marshalReport(t, scanReport{
		Results: []resultEntry{
			makeResult("déploiement", makeControl("C-001", "Contrôle 1", "failed"), makeControl("C-002", "Control 2", "passed")),
		},
		SummaryDetails: summary,
	})
	head = marshalReport(t, scanReport{
		Results: []resultEntry{
			makeResult("déploiement", makeControl("C-001", "Contrôle 1", "passed"), makeControl("C-002", "Control 2", "failed")),
		},
		SummaryDetails: summary,
	})
	return base, head
}

func encodingImageReports(t *testing.T) (base, head []byte) {
	t.Helper()
	base, err := json.Marshal(imageDocument("app:1", testMatch{"CVE-1", "High", "openssl", "3.0", "apk", nil}))
	require.NoError(t, err)
	head, err = json.Marshal(imageDocument("app:2", testMatch{"CVE-2", "Low", "curl", "8.0", "apk", nil}))
	require.NoError(t, err)
	return base, head
}

func TestPostureReportsWithByteOrderMarks(t *testing.T) {
	plainBase, plainHead := encodingPostureReports(t)
	want, err := ComputeFromJSON(plainBase, plainHead, Options{})
	require.NoError(t, err)
	require.Len(t, want.Resolved, 1)
	require.Len(t, want.New, 1)
	require.Equal(t, "déploiement", want.New[0].ResourceID)

	for _, enc := range reportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			base, head := enc.encode(plainBase), enc.encode(plainHead)
			basePath, headPath := writeEncodedReport(t, base), writeEncodedReport(t, head)

			assert.Equal(t, PostureReport, ReportKindOfJSON(base))
			assert.Equal(t, PostureReport, ReportKindOf(basePath))

			// File path used by "kubescape diff" and "scan --baseline".
			got, err := ComputeWithOptions(basePath, headPath, Options{})
			require.NoError(t, err)
			assert.Equal(t, want, got)

			kind, got, vulnerabilities, err := CompareReports(basePath, headPath, Options{})
			require.NoError(t, err)
			assert.Equal(t, PostureReport, kind)
			assert.Nil(t, vulnerabilities)
			assert.Equal(t, want, got)

			// In-memory entry points used by the MCP server and watch mode.
			got, err = ComputeFromJSON(base, head, Options{})
			require.NoError(t, err)
			assert.Equal(t, want, got)

			kind, got, _, err = CompareReportsFromJSON(base, head, Options{})
			require.NoError(t, err)
			assert.Equal(t, PostureReport, kind)
			assert.Equal(t, want, got)
		})
	}

	t.Run("base and head in different encodings", func(t *testing.T) {
		base := reportEncodings[2].encode(plainBase) // UTF-16LE
		head := reportEncodings[1].encode(plainHead) // UTF-8 BOM
		got, err := ComputeWithOptions(writeEncodedReport(t, base), writeEncodedReport(t, head), Options{})
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
}

func TestImageReportsWithByteOrderMarks(t *testing.T) {
	plainBase, plainHead := encodingImageReports(t)
	want, err := ComputeVulnerabilitiesFromJSON(plainBase, plainHead)
	require.NoError(t, err)
	require.Len(t, want.New, 1)
	require.Len(t, want.Resolved, 1)

	for _, enc := range reportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			base, head := enc.encode(plainBase), enc.encode(plainHead)
			basePath, headPath := writeEncodedReport(t, base), writeEncodedReport(t, head)

			assert.Equal(t, VulnerabilityReport, ReportKindOfJSON(base))
			assert.Equal(t, VulnerabilityReport, ReportKindOf(basePath))

			kind, posture, got, err := CompareReports(basePath, headPath, Options{})
			require.NoError(t, err)
			assert.Equal(t, VulnerabilityReport, kind)
			assert.Nil(t, posture)
			assert.Equal(t, want, got)

			got, err = ComputeVulnerabilitiesFromJSON(base, head)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			kind, _, got, err = CompareReportsFromJSON(base, head, Options{})
			require.NoError(t, err)
			assert.Equal(t, VulnerabilityReport, kind)
			assert.Equal(t, want, got)
		})
	}
}

func TestMalformedReportsRejectedInEveryEncoding(t *testing.T) {
	valid, _ := encodingPostureReports(t)
	image, _ := encodingImageReports(t)
	for _, broken := range []struct {
		name string
		data []byte
	}{
		{"malformed", []byte(`{"results": [}`)},
		{"truncated", valid[:len(valid)/2]},
		{"truncated image report", image[:len(image)/2]},
		{"not JSON", []byte("results: []\n")},
	} {
		for _, enc := range reportEncodings {
			t.Run(broken.name+"/"+enc.name, func(t *testing.T) {
				data := enc.encode(broken.data)
				path := writeEncodedReport(t, data)

				assert.Equal(t, UnreadableReport, ReportKindOfJSON(data))
				assert.Equal(t, UnreadableReport, ReportKindOf(path))

				_, err := ComputeWithOptions(path, path, Options{})
				assert.Error(t, err)
				_, _, _, err = CompareReports(path, path, Options{})
				assert.Error(t, err)
				_, err = ComputeFromJSON(data, data, Options{})
				assert.Error(t, err)
				_, err = ComputeVulnerabilitiesFromJSON(data, data)
				assert.Error(t, err)
				_, _, _, err = CompareReportsFromJSON(data, data, Options{})
				assert.Error(t, err)
			})
		}
	}
}

func TestInvalidUTF16ReportRejected(t *testing.T) {
	valid, _ := encodingPostureReports(t)
	for name, data := range map[string][]byte{
		// Half a code unit: a UTF-16 file cut at an odd byte.
		"odd length": reportEncodings[2].encode(valid)[:101],
		// Binary that only happens to start with a UTF-16 byte order mark.
		"unpaired surrogate": {0xFF, 0xFE, '{', 0, 0x00, 0xD8, '}', 0},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeEncodedReport(t, data)
			assert.Equal(t, UnreadableReport, ReportKindOfJSON(data))
			_, err := ComputeWithOptions(path, path, Options{})
			assert.Error(t, err)
			_, err = ComputeFromJSON(data, data, Options{})
			assert.Error(t, err)
			_, err = ComputeVulnerabilitiesFromJSON(data, data)
			assert.Error(t, err)
		})
	}
}

// Before decoding, a report with a byte order mark was UnreadableReport, which
// skipped the mixed-kind check. Now that both sides are classified, a posture
// report and an image report must still be refused as a pair.
func TestMixedReportKindsWithByteOrderMarks(t *testing.T) {
	plainPosture, _ := encodingPostureReports(t)
	plainImage, _ := encodingImageReports(t)
	posture := reportEncodings[1].encode(plainPosture) // UTF-8 BOM
	image := reportEncodings[2].encode(plainImage)     // UTF-16LE BOM
	posturePath, imagePath := writeEncodedReport(t, posture), writeEncodedReport(t, image)

	require.Equal(t, PostureReport, ReportKindOfJSON(posture))
	require.Equal(t, VulnerabilityReport, ReportKindOfJSON(image))

	for name, pair := range map[string][2]int{"posture base": {0, 1}, "image base": {1, 0}} {
		t.Run(name, func(t *testing.T) {
			paths := [2]string{posturePath, imagePath}
			data := [2][]byte{posture, image}

			kind, changes, vulnerabilities, err := CompareReports(paths[pair[0]], paths[pair[1]], Options{})
			require.ErrorIs(t, err, ErrMixedReportKinds)
			assert.Equal(t, UnreadableReport, kind)
			assert.Nil(t, changes)
			assert.Nil(t, vulnerabilities)

			kind, changes, vulnerabilities, err = CompareReportsFromJSON(data[pair[0]], data[pair[1]], Options{})
			require.ErrorIs(t, err, ErrMixedReportKinds)
			assert.Equal(t, UnreadableReport, kind)
			assert.Nil(t, changes)
			assert.Nil(t, vulnerabilities)
		})
	}
}

// Decoding happens before the encryption check, so an encrypted report with a
// byte order mark must still be identified as encrypted rather than surfacing
// as a JSON or shape error.
func TestEncryptedReportsWithByteOrderMarks(t *testing.T) {
	valid := marshalReport(t, makeReport())
	validPath := writeEncodedReport(t, valid)
	for name, report := range map[string]string{
		"metadata.encryptionMetadata":  `{"metadata":{"targetMetadata":{"gitRepoContextMetadata":{"repo":"ENC[AES256_GCM,nonce,ciphertext]"}},"encryptionMetadata":{"encryptedDEK":"ENC[ARGON2ID_AES256_GCM,salt,nonce,ciphertext]"}},"results":[],"summaryDetails":{"controls":{}}}`,
		"top-level encryptionMetadata": `{"encryptionMetadata":{"encryptedDEK":"ENC[ARGON2ID_AES256_GCM,salt,nonce,ciphertext]"},"clusterName":"ENC[AES256_GCM,nonce,ciphertext]","results":[],"summaryDetails":{"controls":{}}}`,
	} {
		for _, enc := range reportEncodings {
			t.Run(name+"/"+enc.name, func(t *testing.T) {
				data := enc.encode([]byte(report))
				path := writeEncodedReport(t, data)
				assertEncrypted := func(t *testing.T, err error) {
					t.Helper()
					require.ErrorIs(t, err, ErrEncryptedReport)
					assert.NotContains(t, err.Error(), "invalid JSON")
					assert.NotContains(t, err.Error(), "expected a JSON object")
				}

				_, err := ComputeWithOptions(path, validPath, Options{})
				assertEncrypted(t, err)
				_, err = ComputeWithOptions(validPath, path, Options{})
				assertEncrypted(t, err)
				_, _, _, err = CompareReports(path, validPath, Options{})
				assertEncrypted(t, err)

				_, err = ComputeFromJSON(data, valid, Options{})
				assertEncrypted(t, err)
				_, err = ComputeFromJSON(valid, data, Options{})
				assertEncrypted(t, err)
				_, _, _, err = CompareReportsFromJSON(data, valid, Options{})
				assertEncrypted(t, err)
			})
		}
	}
}
