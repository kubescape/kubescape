package core

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encodeExceptionsUTF16(data []byte, order binary.AppendByteOrder, bom []byte) []byte {
	out := append([]byte{}, bom...)
	for _, unit := range utf16.Encode([]rune(string(data))) {
		out = order.AppendUint16(out, unit)
	}
	return out
}

// An image exceptions file saved with a byte order mark must load like the
// same file without the mark. Windows editors and PowerShell's Out-File
// -Encoding utf8 write a UTF-8 one; Windows PowerShell 5.1's ">" and Out-File
// write UTF-16LE with one.
func TestGetImageExceptionsFromFile_ByteOrderMark(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "exceptions.json"))
	require.NoError(t, err)

	want, err := GetImageExceptionsFromFile(filepath.Join("testdata", "exceptions.json"))
	require.NoError(t, err)
	require.NotEmpty(t, want)
	assert.Equal(t, "medium-severity-vulnerabilites-exceptions", want[0].Metadata.Name)
	assert.Equal(t, []string{"medium"}, want[0].Severities)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"UTF-8 BOM", append([]byte("\xef\xbb\xbf"), body...)},
		{"UTF-16LE BOM", encodeExceptionsUTF16(body, binary.LittleEndian, []byte{0xFF, 0xFE})},
		{"UTF-16BE BOM", encodeExceptionsUTF16(body, binary.BigEndian, []byte{0xFE, 0xFF})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "exceptions.json")
			require.NoError(t, os.WriteFile(path, tc.data, 0o600))

			got, err := GetImageExceptionsFromFile(path)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}
