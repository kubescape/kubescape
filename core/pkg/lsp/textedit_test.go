package lsp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

func applyTextEdits(t *testing.T, orig string, edits []protocol.TextEdit) string {
	t.Helper()
	// Apply in reverse order so earlier offsets stay valid.
	lines := splitLinesWithOffsets(orig)
	posToOffset := func(p protocol.Position) int {
		lineIdx := int(p.Line)
		if lineIdx >= len(lines) {
			return len(orig)
		}
		offset := 0
		for i := 0; i < lineIdx; i++ {
			offset += len(lines[i].raw)
		}
		// Advance by UTF-16 code units within lines[lineIdx].content.
		content := lines[lineIdx].content
		units := uint32(0)
		byteIdx := 0
		for byteIdx < len(content) && units < p.Character {
			r := rune(content[byteIdx])
			if r >= 0x80 {
				// Decode full UTF-8 rune.
				for _, rn := range content[byteIdx:] {
					r = rn
					break
				}
			}
			if r > 0xFFFF {
				units += 2
			} else {
				units++
			}
			_, size := utf8Decode(content[byteIdx:])
			byteIdx += size
		}
		return offset + byteIdx
	}

	out := orig
	for i := len(edits) - 1; i >= 0; i-- {
		start := posToOffset(edits[i].Range.Start)
		end := posToOffset(edits[i].Range.End)
		require.LessOrEqual(t, start, end)
		out = out[:start] + edits[i].NewText + out[end:]
	}
	return out
}

func utf8Decode(s string) (rune, int) {
	for i, r := range s {
		if i == 0 {
			for j := range s[1:] {
				return r, j + 1
			}
			return r, len(s)
		}
	}
	return 0, 0
}

func TestComputeTextEdits(t *testing.T) {
	t.Run("identical text returns nil", func(t *testing.T) {
		assert.Nil(t, computeTextEdits("kind: Pod\n", "kind: Pod\n"))
	})

	t.Run("single hunk insertion in YAML", func(t *testing.T) {
		orig := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: app\n    image: nginx:1.25\n"
		patched := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: app\n    image: nginx:1.25\n    securityContext:\n      readOnlyRootFilesystem: true\n"
		edits := computeTextEdits(orig, patched)
		require.Len(t, edits, 1)
		assert.Equal(t, uint32(8), edits[0].Range.Start.Line)
		assert.Equal(t, patched, applyTextEdits(t, orig, edits))
	})

	t.Run("multiple separate hunks preserve untouched lines", func(t *testing.T) {
		orig := "a\nb\nc\nd\ne\nf\n"
		patched := "a\nB\nc\nd\nE\nf\n"
		edits := computeTextEdits(orig, patched)
		require.Len(t, edits, 2)
		assert.Equal(t, patched, applyTextEdits(t, orig, edits))
	})

	t.Run("preserves CRLF line endings", func(t *testing.T) {
		orig := "kind: Pod\r\nmetadata:\r\n  name: web\r\n"
		patched := "kind: Pod\r\nmetadata:\r\n  name: api\r\n"
		edits := computeTextEdits(orig, patched)
		require.Len(t, edits, 1)
		assert.Equal(t, patched, applyTextEdits(t, orig, edits))
	})

	t.Run("appending without trailing newline", func(t *testing.T) {
		orig := "kind: Pod\nmetadata:\n  name: web"
		patched := "kind: Pod\nmetadata:\n  name: web\n  namespace: default"
		edits := computeTextEdits(orig, patched)
		require.NotEmpty(t, edits)
		assert.Equal(t, patched, applyTextEdits(t, orig, edits))
	})

	t.Run("large diff falls back to single bounded edit", func(t *testing.T) {
		var sb1, sb2 strings.Builder
		for i := 0; i < 700; i++ {
			sb1.WriteString("lineA\n")
			sb2.WriteString("lineB\n")
		}
		edits := computeTextEdits(sb1.String(), sb2.String())
		require.Len(t, edits, 1)
		assert.Equal(t, sb2.String(), applyTextEdits(t, sb1.String(), edits))
	})
}

func TestHasFixPlaceholder(t *testing.T) {
	assert.True(t, hasFixPlaceholder("limits:\n  memory: YOUR_VALUE\n"))
	assert.True(t, hasFixPlaceholder("image: YOUR_IMAGE_1"))
	assert.False(t, hasFixPlaceholder("readOnlyRootFilesystem: true\n"))
	assert.False(t, hasFixPlaceholder("YOUR_CUSTOM_NOTE_LOWERCASE_not_matched_your_val"))
}
