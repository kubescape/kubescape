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
		if a["kind"] == "source.fixAll.kubescape" {
			fixAll = a
			continue
		}
		assert.Equal(t, "quickfix.kubescape", a["kind"])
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

func TestDidSave_WithoutTextPreservesBufferWhenDiskDiffers(t *testing.T) {
	diag := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 2}, End: protocol.Position{Line: 2, Character: 4}},
		Code:  protocol.String("C-0017"),
	}
	var s *session
	s = startSessionWithFixer(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		target := filepath.Join(paths[0], "pod.yaml")
		return scanFindings{
			complete: true,
			byFile:   map[string][]protocol.Diagnostic{target: {diag}},
			findings: map[string][]fileFinding{
				target: {{Diagnostic: diag, ControlID: "C-0017", ControlName: "Immutable container filesystem"}},
			},
			reportBytes: []byte(`{"stub":true}`),
		}, nil
	}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
		return fixPlan{patchedText: req.documentText + "  fixed: true\n"}, nil
	})
	s.start()
	filePath, docURI := s.manifest("pod.yaml")
	editorText := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"
	require.NoError(t, os.WriteFile(filePath, []byte(editorText), 0o600))

	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":        docURI,
			"languageId": "yaml",
			"version":    1,
			"text":       editorText,
		},
	})
	s.notify("textDocument/didSave", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"text":         editorText,
	})
	_ = s.diagnostics()
	<-s.scanned

	// Simulate an external formatter prepending a line on disk before didSave
	// (without text) is processed.
	formattedText := "# formatted\n" + editorText
	require.NoError(t, os.WriteFile(filePath, []byte(formattedText), 0o600))

	s.notify("textDocument/didSave", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
	})

	// Disk-based hover and code actions must be withheld because disk text
	// differs from the synchronized editor buffer.
	require.Eventually(t, func() bool {
		ca := s.call("textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": docURI},
			"range":        map[string]any{"start": map[string]any{"line": 2, "character": 0}, "end": map[string]any{"line": 2, "character": 0}},
			"context":      map[string]any{"diagnostics": []any{}},
		})
		res, ok := ca["result"].([]any)
		return ca["error"] == nil && (!ok || len(res) == 0)
	}, 2*time.Second, 10*time.Millisecond)

	hoverRes := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"position":     map[string]any{"line": 2, "character": 0},
	})
	require.Nil(t, hoverRes["error"])
	assert.Nil(t, hoverRes["result"])
}

func TestCodeAction_MultiRootReportResolvesSecondRoot(t *testing.T) {
	rootA := t.TempDir()
	rootB := t.TempDir()
	podPath := filepath.Join(rootB, "pod.yaml")
	podYAML := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: web\n    image: nginx:1.14.2\n"
	require.NoError(t, os.WriteFile(podPath, []byte(podYAML), 0o600))

	lw := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web"},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "web", "image": "nginx:1.14.2"}},
		},
	})
	lw.SetPath("pod.yaml:0")
	resObj := &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: rootB},
	}

	// Build a real report whose report-wide base points to rootA while the
	// resource's Source.Path points to rootB (the second workspace folder).
	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Directory,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
					BasePath: rootA,
				},
			},
		},
		Resources: []reporthandling.Resource{*resObj},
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
				},
			},
		},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	plan, err := planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      podPath,
		documentText:  podYAML,
		reportBytes:   reportBytes,
		workspaceRoot: rootB,
		controlIDs:    []string{"C-0017"},
	})
	require.NoError(t, err)
	assert.Contains(t, plan.patchedText, "readOnlyRootFilesystem: true")

	// A file outside rootB must still be rejected by containment.
	outsidePath := filepath.Join(rootA, "outside.yaml")
	_, err = planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      outsidePath,
		documentText:  podYAML,
		reportBytes:   reportBytes,
		workspaceRoot: rootB,
		controlIDs:    []string{"C-0017"},
	})
	require.ErrorContains(t, err, "outside workspace root")
}

func TestCodeAction_SourceKindReturnsFixAll(t *testing.T) {
	findings := []fileFinding{
		{
			ControlID:   "C-0017",
			ControlName: "Immutable container filesystem",
			Diagnostic: protocol.Diagnostic{
				Range:   protocol.Range{Start: protocol.Position{Line: 6}, End: protocol.Position{Line: 6, Character: 10}},
				Code:    protocol.String("C-0017"),
				Message: protocol.String("msg"),
			},
		},
	}
	var s *session
	s = startSessionWithFixer(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		target := filepath.Join(paths[0], "pod.yaml")
		return scanFindings{
			complete:    true,
			findings:    map[string][]fileFinding{target: findings},
			byFile:      map[string][]protocol.Diagnostic{target: {findings[0].Diagnostic}},
			reportBytes: []byte(`{"stub":true}`),
		}, nil
	}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
		return fixPlan{patchedText: req.documentText + "  fixed: true\n"}, nil
	})
	s.start()

	_, docURI := s.manifest("pod.yaml")
	s.open(docURI, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	_ = s.diagnostics()
	<-s.scanned

	res := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range":        map[string]any{"start": map[string]any{"line": 6, "character": 0}, "end": map[string]any{"line": 6, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{}, "only": []string{"source"}},
	})
	require.Nil(t, res["error"])
	actions := res["result"].([]any)
	require.Len(t, actions, 1)
	a := actions[0].(map[string]any)
	assert.Equal(t, "source.fixAll.kubescape", a["kind"])
	assert.Equal(t, "Kubescape: Fix all auto-fixable issues", a["title"])
}

func TestDidSave_WithoutTextAcceptsBOMAndCRLF(t *testing.T) {
	diag := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 2}, End: protocol.Position{Line: 2, Character: 4}},
		Code:  protocol.String("C-0017"),
	}
	var s *session
	s = startSessionWithFixer(t, func(ctx context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		target := filepath.Join(paths[0], "pod.yaml")
		return scanFindings{
			complete: true,
			byFile:   map[string][]protocol.Diagnostic{target: {diag}},
			findings: map[string][]fileFinding{
				target: {{Diagnostic: diag, ControlID: "C-0017", ControlName: "Immutable container filesystem"}},
			},
			reportBytes: []byte(`{"stub":true}`),
		}, nil
	}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
		return fixPlan{patchedText: req.documentText + "  fixed: true\n"}, nil
	})
	s.start()

	filePath, docURI := s.manifest("pod.yaml")
	editorLF := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"
	diskBOMCRLF := "\ufeffapiVersion: v1\r\nkind: Pod\r\nmetadata:\r\n  name: web\r\n"
	require.NoError(t, os.WriteFile(filePath, []byte(diskBOMCRLF), 0o600))

	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":        docURI,
			"languageId": "yaml",
			"version":    1,
			"text":       editorLF,
		},
	})
	s.notify("textDocument/didSave", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
	})
	_ = s.diagnostics()
	<-s.scanned

	ca := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range":        map[string]any{"start": map[string]any{"line": 2, "character": 0}, "end": map[string]any{"line": 2, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}, "only": []string{"quickfix"}},
	})
	require.Nil(t, ca["error"])
	actions, ok := ca["result"].([]any)
	require.True(t, ok)
	require.Len(t, actions, 1)
}

func TestCodeAction_MultiRootLoaderAncestorSource(t *testing.T) {
	parent := t.TempDir()
	devRoot := filepath.Join(parent, "dev")
	prodRoot := filepath.Join(parent, "prod")
	require.NoError(t, os.MkdirAll(devRoot, 0o755))
	require.NoError(t, os.MkdirAll(prodRoot, 0o755))

	podPath := filepath.Join(prodRoot, "pod.yaml")
	podYAML := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: web\n    image: nginx:1.14.2\n"
	require.NoError(t, os.WriteFile(podPath, []byte(podYAML), 0o600))

	// Real multi-root loader representation: Source.Path is the common ancestor
	// (/w) and resource path includes the workspace folder segment (prod/pod.yaml:0).
	lw := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web"},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "web", "image": "nginx:1.14.2"}},
		},
	})
	lw.SetPath("prod/pod.yaml:0")
	resObj := &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: parent, RelativePath: "prod/pod.yaml"},
	}

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Directory,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
					BasePath: devRoot,
				},
			},
		},
		Resources: []reporthandling.Resource{*resObj},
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
				},
			},
		},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	plan, err := planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      podPath,
		documentText:  podYAML,
		reportBytes:   reportBytes,
		workspaceRoot: prodRoot,
		controlIDs:    []string{"C-0017"},
	})
	require.NoError(t, err)
	assert.Contains(t, plan.patchedText, "readOnlyRootFilesystem: true")
}

func TestCodeAction_TwoFilesSameNameDoNotMergeOnRebase(t *testing.T) {
	parent := t.TempDir()
	prodRoot := filepath.Join(parent, "prod")
	require.NoError(t, os.MkdirAll(prodRoot, 0o755))

	rootPodPath := filepath.Join(parent, "pod.yaml")
	prodPodPath := filepath.Join(prodRoot, "pod.yaml")
	podYAML := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: web\n    image: nginx:1.14.2\n"
	require.NoError(t, os.WriteFile(rootPodPath, []byte(podYAML), 0o600))
	require.NoError(t, os.WriteFile(prodPodPath, []byte(podYAML), 0o600))

	lwRoot := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web"},
		"spec":       map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.14.2"}}},
	})
	lwRoot.SetPath("pod.yaml:0")
	resRoot := reporthandling.Resource{
		ResourceID: lwRoot.GetID(),
		Object:     lwRoot.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: parent, RelativePath: "pod.yaml"},
	}

	lwProd := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web"},
		"spec":       map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.14.2"}}},
	})
	lwProd.SetPath("prod/pod.yaml:0")
	resProd := reporthandling.Resource{
		ResourceID: lwProd.GetID(),
		Object:     lwProd.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: parent, RelativePath: "prod/pod.yaml"},
	}

	report := &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: parent},
			},
		},
		Resources: []reporthandling.Resource{resRoot, resProd},
		Results: []resourcesresults.Result{
			{
				ResourceID:  resRoot.GetID(),
				RawResource: &resRoot,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0013",
						Name:      "Non-root containers",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{
								Name:   "non-root-containers",
								Status: apis.StatusFailed,
								Paths: []armotypes.PosturePaths{
									{FixPath: armotypes.FixPath{Path: "spec.containers[0].securityContext.allowPrivilegeEscalation", Value: "false"}},
								},
							},
						},
					},
				},
			},
			{
				ResourceID:  resProd.GetID(),
				RawResource: &resProd,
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
									{FixPath: armotypes.FixPath{Path: "spec.containers[0].securityContext.readOnlyRootFilesystem", Value: "true"}},
								},
							},
						},
					},
				},
			},
		},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	plan, err := planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      prodPodPath,
		documentText:  podYAML,
		reportBytes:   reportBytes,
		workspaceRoot: prodRoot,
		controlIDs:    []string{"C-0013", "C-0017"},
	})
	require.NoError(t, err)
	assert.Contains(t, plan.patchedText, "readOnlyRootFilesystem: true")
	assert.NotContains(t, plan.patchedText, "allowPrivilegeEscalation", "findings from /w/pod.yaml must not merge into /w/prod/pod.yaml")
}

func TestCodeAction_RealFixHandler_UnsavedNonexistentBuffer(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	// Do not create "sub" or "new-pod.yaml" on disk — simulate a brand-new
	// unsaved buffer scanned via --scan-on-change.
	unsavedPath := filepath.Join(dir, "sub", "new-pod.yaml")
	unsavedYAML := `apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: nginx:1.25
`

	lw := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web"},
		"spec":       map[string]any{},
	})
	lw.SetPath("sub/new-pod.yaml:0")
	resObj := &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: dir, RelativePath: "sub/new-pod.yaml"},
	}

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
		Resources: []reporthandling.Resource{*resObj},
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
				},
			},
		},
	}
	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)

	plan, err := planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      unsavedPath,
		documentText:  unsavedYAML,
		reportBytes:   reportBytes,
		workspaceRoot: dir,
		controlIDs:    []string{"C-0017"},
	})
	require.NoError(t, err)
	assert.Contains(t, plan.patchedText, "readOnlyRootFilesystem: true")

	_, statErr := os.Stat(filepath.Join(dir, "sub"))
	assert.ErrorIs(t, statErr, os.ErrNotExist, "quick-fix planning must not create directories or files in the workspace")
}

func TestCodeAction_RealFixHandler_UnsavedBufferSymlinkEscapeRejected(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	outside, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	escapeLink := filepath.Join(dir, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	_, err = planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      filepath.Join(escapeLink, "new-pod.yaml"),
		documentText:  "apiVersion: v1\nkind: Pod\n",
		reportBytes:   []byte(`{}`),
		workspaceRoot: dir,
		controlIDs:    []string{"C-0017"},
	})
	require.ErrorContains(t, err, "outside workspace root")
}
