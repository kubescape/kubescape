package cel

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encodeUTF16(text string, order binary.AppendByteOrder, bom []byte) []byte {
	out := append([]byte{}, bom...)
	for _, unit := range utf16.Encode([]rune(text)) {
		out = order.AppendUint16(out, unit)
	}
	return out
}

const twoPolicyBundle = `# @baseScore 9
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: test-policy-1
spec:
  validations:
    - expression: "true"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: test-policy-2
spec:
  validations:
    - expression: "false"
`

// A custom rule bundle saved from Windows PowerShell 5.1 (">" and Out-File
// write UTF-16LE with a byte order mark, Out-File -Encoding utf8 writes UTF-8
// with one) keeps every policy, and each document comes back as UTF-8 text
// that the scan re-parses on its own.
func TestParseVAPDocuments_ByteOrderMarks(t *testing.T) {
	for _, enc := range []struct {
		name string
		data []byte
	}{
		{"plain UTF-8", []byte(twoPolicyBundle)},
		{"UTF-8 BOM", append([]byte{0xEF, 0xBB, 0xBF}, twoPolicyBundle...)},
		{"UTF-16LE BOM", encodeUTF16(twoPolicyBundle, binary.LittleEndian, []byte{0xFF, 0xFE})},
		{"UTF-16BE BOM", encodeUTF16(twoPolicyBundle, binary.BigEndian, []byte{0xFE, 0xFF})},
	} {
		t.Run(enc.name, func(t *testing.T) {
			documents, err := ParseVAPDocuments(enc.data)
			require.NoError(t, err)
			require.Len(t, documents, 2)
			assert.Equal(t, "test-policy-1", documents[0].VAP.PolicyName)
			assert.Equal(t, "test-policy-2", documents[1].VAP.PolicyName)
			assert.Contains(t, string(documents[0].Raw), "# @baseScore 9\n")
			assert.Contains(t, string(documents[1].Raw), "name: test-policy-2\n")

			_, err = ParseVAP(enc.data)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "found multiple documents")
		})
	}
}

func TestParseVAPDocuments_RejectsInvalidUTF16(t *testing.T) {
	data := encodeUTF16(twoPolicyBundle, binary.LittleEndian, []byte{0xFF, 0xFE})
	_, err := ParseVAPDocuments(data[:len(data)-1])
	require.ErrorIs(t, err, textencoding.ErrInvalidUTF16)
}
