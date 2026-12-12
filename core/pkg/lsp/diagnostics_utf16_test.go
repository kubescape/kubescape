package lsp

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

// encodeUTF16 writes s as UTF-16 with a byte order mark, the way Windows
// PowerShell 5.1 writes redirected output. CRLF line endings are kept as they are.
func encodeUTF16(s string, order binary.ByteOrder) []byte {
	out := []byte{0xFF, 0xFE}
	if order == binary.BigEndian {
		out = []byte{0xFE, 0xFF}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		order.PutUint16(b[:], u)
		out = append(out, b[:]...)
	}
	return out
}

// diagnosticsForManifest scans a single manifest file and returns the diagnostics
// the scan puts on it.
func diagnosticsForManifest(t *testing.T, name string, content []byte) []protocol.Diagnostic {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	findings := scanForTest(t, dir)
	require.NotEmpty(t, findings.byFile[path], "the scan must report a finding on %s", name)
	return findings.byFile[path]
}

// The same pod, written as UTF-8 and as UTF-16 with a byte order mark, gets the
// same diagnostic at the same place. The UTF-16 version is written with CRLF line
// endings, which Windows tools use.
func TestDiagnosticPositionIsTheSameForUTF16Manifests(t *testing.T) {
	text := strings.ReplaceAll(podManifest("web", false), "\n", "\r\n")
	want := diagnosticsForManifest(t, "pod.yaml", []byte(text))

	for _, tt := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"little endian", binary.LittleEndian},
		{"big endian", binary.BigEndian},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := diagnosticsForManifest(t, "pod.yaml", encodeUTF16(text, tt.order))
			assert.Equal(t, rangesOf(want), rangesOf(got))
		})
	}
}

// Non-ASCII text before a finding in the same file must not move it: the
// position is counted in UTF-16 code units of the decoded text.
func TestDiagnosticPositionCountsNonASCIIInUTF16Units(t *testing.T) {
	text := strings.ReplaceAll("apiVersion: v1\nkind: Pod\nmetadata:\n  name: café-\U0001F600\n  namespace: default\nspec:\n  containers:\n  - name: c\n    image: nginx\n", "\n", "\r\n")
	want := diagnosticsForManifest(t, "pod.yaml", []byte(text))

	got := diagnosticsForManifest(t, "pod.yaml", encodeUTF16(text, binary.LittleEndian))
	assert.Equal(t, rangesOf(want), rangesOf(got))
}

// A finding after an emoji on the same line. The whole pod is one line of JSON,
// so the finding on the container comes after the emoji in the annotation. 129
// characters come before the container, and the emoji counts as two UTF-16
// units, so the column must be 130 whatever the file's encoding.
func TestDiagnosticColumnAfterEmojiOnTheSameLine(t *testing.T) {
	text := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","namespace":"default","annotations":{"note":"🚀"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}` + "\n"
	want := protocol.Position{Line: 0, Character: 130}

	utf8Ranges := rangesOf(diagnosticsForManifest(t, "pod.json", []byte(text)))
	for _, r := range utf8Ranges {
		assert.Equal(t, want, r.Start)
	}

	for _, tt := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"little endian", binary.LittleEndian},
		{"big endian", binary.BigEndian},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := rangesOf(diagnosticsForManifest(t, "pod.json", encodeUTF16(text, tt.order)))
			assert.Equal(t, utf8Ranges, got)
		})
	}
}

func rangesOf(ds []protocol.Diagnostic) []protocol.Range {
	out := make([]protocol.Range, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Range)
	}
	return out
}
