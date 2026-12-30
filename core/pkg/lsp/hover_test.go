package lsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

func startRichSession(t *testing.T, answer func(dir string) scanFindings) *session {
	t.Helper()
	var s *session
	return startSessionWith(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		if answer == nil {
			return scanFindings{complete: true}, nil
		}
		return answer(s.dir), nil
	}, func(made *session) { s = made })
}

func TestHover_ReturnsMarkdownForFinding(t *testing.T) {
	var filePath string
	s := startRichSession(t, func(string) scanFindings {
		diag := protocol.Diagnostic{
			Range:    protocol.Range{Start: protocol.Position{Line: 6, Character: 4}, End: protocol.Position{Line: 6, Character: 4}},
			Severity: protocol.DiagnosticSeverityError,
			Code:     protocol.String("C-0017"),
			Source:   protocol.NewOptional("kubescape"),
			Message:  protocol.String("Immutable container filesystem (Pod/web)"),
		}
		return scanFindings{
			complete: true,
			byFile:   map[string][]protocol.Diagnostic{filePath: {diag}},
			findings: map[string][]fileFinding{
				filePath: {{
					Diagnostic:   diag,
					ControlID:    "C-0017",
					ControlName:  "Immutable container filesystem",
					Severity:     "High",
					Remediation:  "Set securityContext.readOnlyRootFilesystem to true.",
					DocsURL:      "https://kubescape.io/docs/controls/c-0017/",
					ResourceKind: "Pod",
					ResourceName: "web",
					FailedPaths:  []string{"spec.containers[0].securityContext.readOnlyRootFilesystem"},
					FixPaths:     []string{"spec.containers[0].securityContext.readOnlyRootFilesystem"},
				}},
			},
		}
	})
	s.start()

	var docURI string
	filePath, docURI = s.manifest("pod.yaml")
	s.open(docURI, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	_ = s.diagnostics()
	<-s.scanned

	// Hover anywhere on the diagnostic line (zero-width diagnostic range).
	res := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"position":     map[string]any{"line": 6, "character": 12},
	})
	require.Nil(t, res["error"])
	hover, ok := res["result"].(map[string]any)
	require.True(t, ok, "expected hover object, got %T", res["result"])
	contents := hover["contents"].(map[string]any)
	assert.Equal(t, "markdown", contents["kind"])
	val := contents["value"].(string)
	assert.Contains(t, val, "[C-0017](https://kubescape.io/docs/controls/c-0017/)")
	assert.Contains(t, val, "Immutable container filesystem")
	assert.Contains(t, val, "**Severity:** High")
	assert.Contains(t, val, "`Pod/web`")
	assert.Contains(t, val, "spec.containers[0].securityContext.readOnlyRootFilesystem")
	assert.Contains(t, val, "Set securityContext.readOnlyRootFilesystem to true.")

	// Hovering on another line returns null.
	miss := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"position":     map[string]any{"line": 0, "character": 0},
	})
	require.Nil(t, miss["error"])
	assert.Nil(t, miss["result"])

	// Editing the document invalidates stale hover until re-scanned.
	s.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": docURI, "version": 2},
		"contentChanges": []any{map[string]any{"text": "kind: Pod\n"}},
	})
	stale := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"position":     map[string]any{"line": 6, "character": 4},
	})
	require.Nil(t, stale["error"])
	assert.Nil(t, stale["result"])
}

func TestHover_MultipleFindingsOnSameLine(t *testing.T) {
	var filePath string
	s := startRichSession(t, func(string) scanFindings {
		d1 := protocol.Diagnostic{
			Range: protocol.Range{Start: protocol.Position{Line: 4, Character: 2}, End: protocol.Position{Line: 4, Character: 2}},
			Code:  protocol.String("C-0013"),
		}
		d2 := protocol.Diagnostic{
			Range: protocol.Range{Start: protocol.Position{Line: 4, Character: 2}, End: protocol.Position{Line: 4, Character: 2}},
			Code:  protocol.String("C-0017"),
		}
		return scanFindings{
			complete: true,
			byFile:   map[string][]protocol.Diagnostic{filePath: {d1, d2}},
			findings: map[string][]fileFinding{
				filePath: {
					{Diagnostic: d1, ControlID: "C-0013", ControlName: "Non-root containers", Severity: "Medium"},
					{Diagnostic: d2, ControlID: "C-0017", ControlName: "Immutable container filesystem", Severity: "High"},
				},
			},
		}
	})
	s.start()

	var docURI string
	filePath, docURI = s.manifest("pod.yaml")
	s.open(docURI, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	_ = s.diagnostics()
	<-s.scanned

	res := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"position":     map[string]any{"line": 4, "character": 0},
	})
	require.Nil(t, res["error"])
	val := res["result"].(map[string]any)["contents"].(map[string]any)["value"].(string)
	assert.Contains(t, val, "C-0013: Non-root containers")
	assert.Contains(t, val, "---")
	assert.Contains(t, val, "C-0017: Immutable container filesystem")
}

// A Markdown code span cannot contain a backtick, so the namespace must not be
// wrapped inside the workload's code span: nesting it would end the span at the
// namespace's opening backtick and render the rest of the line wrongly.
func TestFormatHoverMarkdown_WorkloadLine(t *testing.T) {
	tests := []struct {
		name      string
		namespace string
		want      string
	}{
		{name: "namespaced workload", namespace: "prod", want: "**Workload:** `Deployment/web` (namespace `prod`)"},
		{name: "cluster-scoped resource", want: "**Workload:** `Deployment/web`"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := formatHoverMarkdown([]fileFinding{{
				ControlID:         "C-0057",
				ControlName:       "Privileged container",
				Severity:          "High",
				ResourceKind:      "Deployment",
				ResourceName:      "web",
				ResourceNamespace: tt.namespace,
			}})
			assert.Contains(t, got, tt.want)
			if tt.namespace == "" {
				assert.NotContains(t, got, "namespace")
			}
		})
	}
}
