package lsp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

func TestDidSaveExceptionsPreservesUnknownEncodingOnUTF32LEDiskFile(t *testing.T) {
	origLimit := maxExceptionsFileBytes
	t.Cleanup(func() { maxExceptionsFileBytes = origLimit })

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte("kind: Pod\n"), 0o600))
	exceptionsPath := filepath.Join(dir, "exceptions.json")
	// Readable disk file beginning with the 4-byte UTF-32LE BOM (FF FE 00 00).
	utf32Disk := []byte{0xFF, 0xFE, 0x00, 0x00, '[', 0, 0, 0, ']', 0, 0, 0}
	require.NoError(t, os.WriteFile(exceptionsPath, utf32Disk, 0o600))

	diag := protocol.Diagnostic{
		Range: protocol.Range{
			Start: protocol.Position{Line: 0, Character: 0},
			End:   protocol.Position{Line: 0, Character: 0},
		},
		Code:    protocol.String("C-0017"),
		Message: protocol.String("Immutable container filesystem (Pod/redis)"),
	}
	finding := fileFinding{
		Diagnostic:        diag,
		ControlID:         "C-0017",
		ControlName:       "Immutable container filesystem",
		ResourceKind:      "Pod",
		ResourceName:      "redis",
		ResourceNamespace: "default",
	}

	// 3-byte UTF-8 rune '界' is larger in UTF-8 (3 bytes) than in UTF-16 (2 bytes).
	cjkBuf := fmt.Sprintf(`[{"name":"cjk","policyType":"postureExceptionPolicy","actions":["disable"],"resources":[],"posturePolicies":[],"reason":"%s"}]`, strings.Repeat("界", 600))
	updatedCJK, added, err := appendExceptionEntry([]byte(cjkBuf), finding)
	require.NoError(t, err)
	require.True(t, added)
	utf8WithBOM := int64(3 + len(updatedCJK))
	utf16WithBOM := int64(len(encodeUTF16LEWithBOM(updatedCJK)))
	require.Greater(t, utf8WithBOM, utf16WithBOM, "3-byte CJK runes must make UTF-8 size strictly larger than UTF-16 size")

	// Also verify probeExceptionsEncoding does not classify UTF-32LE BOM as UTF-16.
	enc, utf8BOM, probeErr := probeExceptionsEncoding(exceptionsPath)
	require.NoError(t, probeErr)
	assert.Equal(t, encodingUnknown, enc, "UTF-32LE BOM must not be classified as UTF-16")
	assert.False(t, utf8BOM)

	s := startSessionWithFixerAndOptions(t, func(_ context.Context, _ []string) (scanFindings, error) {
		return scanFindings{
			complete: true,
			byFile:   map[string][]protocol.Diagnostic{manifestPath: {diag}},
			findings: map[string][]fileFinding{manifestPath: {finding}},
		}, nil
	}, nil, Options{ExceptionsPath: exceptionsPath})
	s.dir = dir
	initRes := s.call("initialize", map[string]any{
		"processId": nil,
		"rootUri":   uriFromPath(dir),
		"capabilities": map[string]any{
			"workspace": map[string]any{
				"workspaceEdit": map[string]any{
					"documentChanges": true,
				},
			},
		},
	})
	require.Nil(t, initRes["error"])
	s.notify("initialized", map[string]any{})

	manifestURI := uriFromPath(manifestPath)
	openDocText(s, manifestURI, 1, "kind: Pod\n")
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": manifestURI}})
	_ = s.diagnostics()

	// Open a mismatching UTF-8 exceptions buffer while disk holds UTF-32LE bytes.
	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":        uriFromPath(exceptionsPath),
			"languageId": "json",
			"version":    1,
			"text":       cjkBuf,
		},
	})

	// Limit allows UTF-16 size, but rejects UTF-8 size.
	maxExceptionsFileBytes = utf8WithBOM - 1
	beforeSaveResp := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": manifestURI},
		"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}},
	})
	require.Nil(t, beforeSaveResp["error"])
	assert.Empty(t, beforeSaveResp["result"], "dirty mismatching buffer must withhold Exclude when UTF-8 save exceeds limit")

	// Textless didSave while disk still holds undecodable UTF-32LE bytes must keep
	// the buffer dirty and preserve its unknown encoding rather than switching to UTF-16.
	s.notify("textDocument/didSave", map[string]any{
		"textDocument": map[string]any{"uri": uriFromPath(exceptionsPath)},
	})
	afterSaveResp := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": manifestURI},
		"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}},
	})
	require.Nil(t, afterSaveResp["error"])
	assert.Empty(t, afterSaveResp["result"], "textless didSave against undecodable UTF-32LE disk file must keep conservative encoding bound")

	// Also verify textless didSave preserves unknown encoding when disk holds
	// invalid UTF-16LE (where the BOM prefix itself is UTF-16LE, not UTF-32LE).
	require.NoError(t, os.WriteFile(exceptionsPath, []byte{0xFF, 0xFE, 0x00, 0xD8}, 0o600))
	s.notify("textDocument/didSave", map[string]any{
		"textDocument": map[string]any{"uri": uriFromPath(exceptionsPath)},
	})
	afterInvalidUTF16Resp := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": manifestURI},
		"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}},
	})
	require.Nil(t, afterInvalidUTF16Resp["error"])
	assert.Empty(t, afterInvalidUTF16Resp["result"], "textless didSave against malformed UTF-16LE disk file must keep conservative encoding bound")
}
