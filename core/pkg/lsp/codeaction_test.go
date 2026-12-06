package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

func startSessionWithFixer(t *testing.T, scan func(context.Context, []string) (scanFindings, error), planner fixPlanner) *session {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	srv := newServer(scan, 10*time.Millisecond)
	srv.fix = planner
	s := &session{
		t:       t,
		toSrv:   inW,
		frames:  make(chan json.RawMessage, 64),
		ended:   make(chan result, 1),
		cancel:  cancel,
		dir:     t.TempDir(),
		scanned: make(chan []string, 16),
	}

	go func() {
		defer close(s.ended)
		code, err := serveWithServer(ctx, inR, outW, srv)
		_ = outW.Close()
		s.ended <- result{code: code, err: err}
	}()
	go func() {
		r := bufio.NewReader(outR)
		for {
			frame, err := readFrame(r)
			if err != nil {
				close(s.frames)
				return
			}
			s.frames <- frame
		}
	}()

	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		<-s.ended
	})
	return s
}

func TestCodeAction_RealFixHandler_QuickFixAndFixAll(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	manifestPath := filepath.Join(dir, "pod.yaml")
	originalYAML := `apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: nginx:1.25
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(originalYAML), 0o600))

	lw := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web"},
		"spec":       map[string]any{},
	})
	lw.SetPath("pod.yaml:0")
	resObj := &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir},
	}

	// Build a real PostureReport fixture so planFixesWithFixHandler runs
	// fixhandler.NewFixHandlerWithRoot + ApplyFixesInPlace end-to-end.
	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Directory,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
					BasePath: dir,
				},
			},
		},
		Results: []resourcesresults.Result{
			{
				ResourceID:  resObj.GetID(),
				RawResource: resObj,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0017",
						Name:      "Immutable container filesystem",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "immutable-container-filesystem",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{
										FixPath: armotypes.FixPath{
											Path:  "spec.containers[0].securityContext.readOnlyRootFilesystem",
											Value: "true",
										},
									},
								},
							},
						},
					},
					{
						ControlID: "C-0013",
						Name:      "Non-root containers",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "non-root-containers",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{
										FixPath: armotypes.FixPath{
											Path:  "spec.containers[0].securityContext.allowPrivilegeEscalation",
											Value: "false",
										},
									},
								},
							},
						},
					},
				},
			},
		},
		Resources: []reporthandling.Resource{*resObj},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	d1 := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 6, Character: 4}, End: protocol.Position{Line: 6, Character: 4}},
		Code:  protocol.String("C-0017"),
	}
	d2 := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 6, Character: 4}, End: protocol.Position{Line: 6, Character: 4}},
		Code:  protocol.String("C-0013"),
	}

	var s *session
	s = startSessionWithFixer(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		return scanFindings{
			complete:    true,
			reportBytes: reportBytes,
			byFile:      map[string][]protocol.Diagnostic{manifestPath: {d1, d2}},
			findings: map[string][]fileFinding{
				manifestPath: {
					{Diagnostic: d1, ControlID: "C-0017", ControlName: "Immutable container filesystem"},
					{Diagnostic: d2, ControlID: "C-0013", ControlName: "Non-root containers"},
				},
			},
		}, nil
	}, nil)
	s.dir = dir
	s.start()

	docURI := string(uri.File(manifestPath))
	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{"uri": docURI, "languageId": "yaml", "version": 1, "text": originalYAML},
	})
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	_ = s.diagnostics()
	<-s.scanned

	res := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range": map[string]any{
			"start": map[string]any{"line": 6, "character": 0},
			"end":   map[string]any{"line": 6, "character": 10},
		},
		"context": map[string]any{
			"diagnostics": []any{d1, d2},
		},
	})
	require.Nil(t, res["error"])
	actions, ok := res["result"].([]any)
	require.True(t, ok, "expected codeAction array, got %T", res["result"])
	require.Len(t, actions, 3, "two quick fixes plus source.fixAll")

	// Verify QuickFix titles, IsPreferred, version-pinned DocumentChanges, and
	// that applying SourceFixAll fixes both controls without touching disk.
	var fixAll map[string]any
	for _, raw := range actions {
		a := raw.(map[string]any)
		if a["kind"] == string(protocol.CodeActionKindSourceFixAll) {
			fixAll = a
			continue
		}
		assert.Equal(t, string(protocol.CodeActionKindQuickFix), a["kind"])
		assert.Equal(t, true, a["isPreferred"])
		edit := a["edit"].(map[string]any)
		docChanges := edit["documentChanges"].([]any)
		require.Len(t, docChanges, 1)
		td := docChanges[0].(map[string]any)["textDocument"].(map[string]any)
		assert.Equal(t, docURI, td["uri"])
		assert.EqualValues(t, 1, td["version"])
	}
	require.NotNil(t, fixAll)

	fixAllEditsRaw := fixAll["edit"].(map[string]any)["documentChanges"].([]any)[0].(map[string]any)["edits"].([]any)
	var edits []protocol.TextEdit
	b, err := json.Marshal(fixAllEditsRaw)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &edits))
	patched := applyTextEdits(t, originalYAML, edits)
	assert.Contains(t, patched, "readOnlyRootFilesystem: true")
	assert.Contains(t, patched, "allowPrivilegeEscalation: false")

	// Disk file must remain untouched.
	onDisk, err := os.ReadFile(manifestPath)
	require.NoError(t, err)
	assert.Equal(t, originalYAML, string(onDisk))
}

func TestCodeAction_PlaceholderAndOnlyFilterAndStaleGuard(t *testing.T) {
	var filePath string
	diag := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 2, Character: 0}, End: protocol.Position{Line: 2, Character: 0}},
		Code:  protocol.String("C-0009"),
	}
	var s *session
	s = startSessionWithFixer(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		return scanFindings{
			complete:    true,
			reportBytes: []byte(`{}`),
			byFile:      map[string][]protocol.Diagnostic{filePath: {diag}},
			findings: map[string][]fileFinding{
				filePath: {{Diagnostic: diag, ControlID: "C-0009", ControlName: "Resource limits"}},
			},
		}, nil
	}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
		return fixPlan{patchedText: req.documentText + "  resources:\n    limits:\n      memory: YOUR_VALUE\n"}, nil
	})
	s.start()

	var docURI string
	filePath, docURI = s.manifest("pod.yaml")
	s.open(docURI, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	_ = s.diagnostics()
	<-s.scanned

	// Filtering by refactor returns empty.
	refactorRes := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range":        map[string]any{"start": map[string]any{"line": 2, "character": 0}, "end": map[string]any{"line": 2, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{}, "only": []string{"refactor"}},
	})
	require.Nil(t, refactorRes["error"])
	assert.Empty(t, refactorRes["result"])

	// Placeholder fix is marked non-preferred and labeled "(requires value)".
	res := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range":        map[string]any{"start": map[string]any{"line": 2, "character": 0}, "end": map[string]any{"line": 2, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}, "only": []string{"quickfix"}},
	})
	require.Nil(t, res["error"])
	actions := res["result"].([]any)
	require.Len(t, actions, 1)
	a := actions[0].(map[string]any)
	assert.Equal(t, "Kubescape: Fix C-0009 (Resource limits) (requires value)", a["title"])
	assert.Equal(t, false, a["isPreferred"])

	// Unscanned dirty edit suppresses stale code actions.
	s.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": docURI, "version": 2},
		"contentChanges": []any{map[string]any{"text": "kind: Pod\n"}},
	})
	stale := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range":        map[string]any{"start": map[string]any{"line": 2, "character": 0}, "end": map[string]any{"line": 2, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}},
	})
	require.Nil(t, stale["error"])
	assert.Empty(t, stale["result"])
}
