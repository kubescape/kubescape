package lsp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

func TestScanOnChange_DirtyOverlayScansUnsavedEditsWithoutTouchingDisk(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pod.yaml")
	cleanYAML := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"
	require.NoError(t, os.WriteFile(manifestPath, []byte(cleanYAML), 0o600))

	var s *session
	s = startSessionWithOptions(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		// Inspect the staged file content to verify the unsaved buffer was used.
		target := filepath.Join(paths[0], "pod.yaml")
		data, err := os.ReadFile(target)
		if err != nil {
			return scanFindings{}, err
		}
		if !strings.Contains(string(data), "privileged: true") {
			return scanFindings{complete: true}, nil
		}
		diag := protocol.Diagnostic{
			Range:   protocol.Range{Start: protocol.Position{Line: 4, Character: 0}, End: protocol.Position{Line: 4, Character: 0}},
			Code:    protocol.String("C-0057"),
			Message: protocol.String("Privileged container"),
		}
		return scanFindings{
			complete: true,
			byFile:   map[string][]protocol.Diagnostic{target: {diag}},
			findings: map[string][]fileFinding{
				target: {{Diagnostic: diag, ControlID: "C-0057", ControlName: "Privileged container", Severity: "High"}},
			},
		}, nil
	}, Options{Debounce: 10 * time.Millisecond, ScanOnChange: true}, func(made *session) { s = made })
	s.dir = dir
	s.start()

	docURI := string(uri.File(manifestPath))
	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{"uri": docURI, "languageId": "yaml", "version": 1, "text": cleanYAML},
	})

	editedYAML := cleanYAML + "spec:\n  containers:\n  - name: app\n    securityContext:\n      privileged: true\n"
	s.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": docURI, "version": 2},
		"contentChanges": []any{map[string]any{"text": editedYAML}},
	})

	p := s.diagnostics()
	assert.Equal(t, docURI, p["uri"])
	assert.EqualValues(t, 2, p["version"])
	ds := p["diagnostics"].([]any)
	require.Len(t, ds, 1)
	assert.Equal(t, "C-0057", ds[0].(map[string]any)["code"])
	<-s.scanned

	// Hover works on the unsaved version.
	hoverRes := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"position":     map[string]any{"line": 4, "character": 0},
	})
	require.Nil(t, hoverRes["error"])
	require.NotNil(t, hoverRes["result"])

	// Disk file must remain untouched.
	onDisk, err := os.ReadFile(manifestPath)
	require.NoError(t, err)
	assert.Equal(t, cleanYAML, string(onDisk))
}
