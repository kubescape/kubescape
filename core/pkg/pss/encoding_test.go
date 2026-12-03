package pss

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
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

// manifestEncodings mirror what Windows PowerShell 5.1 writes: ">" and
// Out-File produce UTF-16LE with a byte order mark, Out-File -Encoding utf8
// produces UTF-8 with one.
var manifestEncodings = []struct {
	name   string
	encode func(string) []byte
}{
	{"plain UTF-8", func(text string) []byte { return []byte(text) }},
	{"UTF-8 BOM", func(text string) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, text...) }},
	{"UTF-16LE BOM", func(text string) []byte { return encodeUTF16(text, binary.LittleEndian, []byte{0xFF, 0xFE}) }},
	{"UTF-16BE BOM", func(text string) []byte { return encodeUTF16(text, binary.BigEndian, []byte{0xFE, 0xFF}) }},
}

// Every document of a multi-document file is read whatever its encoding: the
// one dropped could be the privileged workload.
func TestParseLocalWorkloadSources_ByteOrderMarks(t *testing.T) {
	content := sourcePod("a") + "---\n" + sourcePod("b")
	for _, enc := range manifestEncodings {
		t.Run(enc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pods.yaml")
			require.NoError(t, os.WriteFile(path, enc.encode(content), 0600))

			workloads, err := ParseLocalWorkloadSources([]string{path})
			require.NoError(t, err)
			require.Len(t, workloads, 2)
			assert.Equal(t, "a", workloads[0].GetName())
			assert.Equal(t, "b", workloads[1].GetName())
			assert.Equal(t, &Source{File: path, Line: 1, Column: 1}, workloads[0].Source)
			assert.Equal(t, &Source{File: path, Line: 10, Column: 1}, workloads[1].Source)

			fromReader, err := ParseLocalWorkloadSourcesFromReader(bytes.NewReader(enc.encode(content)), "stdin")
			require.NoError(t, err)
			require.Len(t, fromReader, 2)
			assert.Equal(t, "a", fromReader[0].GetName())
			assert.Equal(t, "b", fromReader[1].GetName())
		})
	}
}

func TestParseLocalWorkloadSources_RejectsInvalidUTF16(t *testing.T) {
	data := encodeUTF16(sourcePod("a"), binary.LittleEndian, []byte{0xFF, 0xFE})
	path := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(path, data[:len(data)-1], 0600))

	_, err := ParseLocalWorkloadSources([]string{path})
	require.ErrorIs(t, err, textencoding.ErrInvalidUTF16)
}
