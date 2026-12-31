package webhook

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	firstPodJSON  = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"}}`
	secondPodJSON = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"second"}}`
	thirdPodJSON  = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"third"}}`
)

func encodeUTF16(t *testing.T, text string, order binary.ByteOrder) []byte {
	t.Helper()
	var encoded bytes.Buffer
	require.NoError(t, binary.Write(&encoded, order, utf16.Encode([]rune("\ufeff"+text))))
	return encoded.Bytes()
}

// TestParseBytes_ReadsEveryUTF16Document checks that every document of a file
// written by Windows PowerShell's ">" is read, not only the first one.
func TestParseBytes_ReadsEveryUTF16Document(t *testing.T) {
	manifest := "kind: Pod\napiVersion: v1\nmetadata: {name: first}\n---\nkind: Pod\napiVersion: v1\nmetadata: {name: second}\n"
	for name, order := range map[string]binary.ByteOrder{"little endian": binary.LittleEndian, "big endian": binary.BigEndian} {
		t.Run(name, func(t *testing.T) {
			p := newLocalParsedInputs()
			require.NoError(t, p.parseBytes("pods.yaml", encodeUTF16(t, manifest, order), true))
			require.Len(t, p.subjects, 2)
			assert.Equal(t, "second", p.subjects[1].Name)
			assert.Equal(t, 5, p.sources[1].Line)
		})
	}

	t.Run("invalid text", func(t *testing.T) {
		data := encodeUTF16(t, manifest, binary.LittleEndian)
		err := newLocalParsedInputs().parseBytes("pods.yaml", data[:len(data)-1], true)
		require.ErrorContains(t, err, `failed to parse "pods.yaml"`)
	})
}

// TestParseBytes_RejectsUnreadContent checks that a file fails when the decoder
// leaves out a part of it. Without the error, a --fail-on-* gate would pass
// without having checked those workloads.
func TestParseBytes_RejectsUnreadContent(t *testing.T) {
	tests := []struct {
		name, manifest, want string
	}{
		{
			name:     "comment inside a JSON stream",
			manifest: firstPodJSON + "\n# more pods\n" + secondPodJSON + "\n" + thirdPodJSON + "\n",
			want:     `failed to parse "pods.yaml" (document on line 3)`,
		},
		{
			name:     "comment above a JSON stream",
			manifest: "# pods\n" + firstPodJSON + "\n" + secondPodJSON + "\n",
			want:     `failed to parse "pods.yaml" (document on line 2)`,
		},
		{
			name:     "JSON stream in a later document",
			manifest: "kind: Pod\n---\n" + firstPodJSON + "\n" + secondPodJSON + "\n",
			want:     `failed to parse "pods.yaml" (document on line 3)`,
		},
		{
			name:     "document after an end marker",
			manifest: "kind: Pod\n...\nkind: Pod\n",
			want:     `failed to parse "pods.yaml" (document on line 1)`,
		},
		{
			// The tab is invalid, but the decoder stops before it.
			name:     "invalid content after an end marker",
			manifest: "kind: Pod\nmetadata: {name: first}\n...\n\tkind: Pod\nmetadata: {name: second}\n",
			want:     `failed to parse "pods.yaml" (document on line 1)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := newLocalParsedInputs().parseBytes("pods.yaml", []byte(tt.manifest), true)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

// TestParseBytes_AcceptsFilesReadInFull checks inputs close to the rejected
// ones in which nothing is left out.
func TestParseBytes_AcceptsFilesReadInFull(t *testing.T) {
	tests := []struct {
		name, manifest string
		want           int
	}{
		{"JSON stream", firstPodJSON + "\n" + secondPodJSON + "\n" + thirdPodJSON + "\n", 3},
		{"JSON object, comment, JSON object", firstPodJSON + "\n# second\n" + secondPodJSON + "\n", 2},
		{"separated JSON objects with comments", "# one\n" + firstPodJSON + "\n---\n# two\n" + secondPodJSON + "\n# end\n", 2},
		{"end marker", "kind: Pod\n...\n---\nkind: Pod\n...\n# end\n", 2},
		{"empty documents", "---\n---\nkind: Pod\n---\n# nothing\n---\n", 1},
		{"byte order mark", "\ufeffkind: Pod\n---\nkind: Pod\n", 2},
		{"CRLF", "kind: Pod\r\n---\r\nkind: Pod\r\n", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newLocalParsedInputs()
			require.NoError(t, p.parseBytes("pods.yaml", []byte(tt.manifest), true))
			assert.Len(t, p.subjects, tt.want)
		})
	}
}
