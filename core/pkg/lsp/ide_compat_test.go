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
)

func awaitScan(t *testing.T, ch <-chan []string) []string {
	t.Helper()
	select {
	case paths := <-ch:
		return paths
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for workspace scan")
		return nil
	}
}

// pathKeys compares scan roots the way the server does. A root decoded from a
// client URI has a lower-case drive letter on Windows.
func pathKeys(paths ...string) []string {
	keys := make([]string, len(paths))
	for i, p := range paths {
		keys[i] = pathKey(p)
	}
	return keys
}

func TestIDECompat_WorkspaceFoldersChangeUpdatesScanRoots(t *testing.T) {
	rootA := t.TempDir()
	rootB := t.TempDir()
	podA := filepath.Join(rootA, "a.yaml")
	podB := filepath.Join(rootB, "b.yaml")
	require.NoError(t, os.WriteFile(podA, []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(podB, []byte("kind: Pod\n"), 0o600))

	var s *session
	s = startSessionWith(t, func(_ context.Context, paths []string) (scanFindings, error) {
		s.scanned <- append([]string(nil), paths...)
		return findingsFor(true, nil), nil
	}, nil)
	s.dir = rootA

	initRes := s.call("initialize", map[string]any{
		"processId": nil,
		"workspaceFolders": []map[string]any{
			{"uri": uriFromPath(rootA), "name": "a"},
		},
		"capabilities": map[string]any{},
	})
	require.Nil(t, initRes["error"])
	caps := initRes["result"].(map[string]any)["capabilities"].(map[string]any)
	ws, ok := caps["workspace"].(map[string]any)
	require.True(t, ok, "expected workspace capability in initialize response")
	wf, ok := ws["workspaceFolders"].(map[string]any)
	require.True(t, ok, "expected workspaceFolders capability in initialize response")
	assert.Equal(t, true, wf["supported"])
	assert.Equal(t, true, wf["changeNotifications"])

	s.notify("initialized", map[string]any{})
	s.open(uriFromPath(podA), 1)
	s.open(uriFromPath(podB), 1)

	// Add rootB dynamically (as in Zed's "Add Folder to Project" or Neovim's
	// vim.lsp.buf.add_workspace_folder).
	s.notify("workspace/didChangeWorkspaceFolders", map[string]any{
		"event": map[string]any{
			"added":   []map[string]any{{"uri": uriFromPath(rootB), "name": "b"}},
			"removed": []map[string]any{},
		},
	})
	got := awaitScan(t, s.scanned)
	assert.ElementsMatch(t, pathKeys(rootA, rootB), pathKeys(got...))

	// Remove rootA dynamically and verify only rootB is scanned.
	s.notify("workspace/didChangeWorkspaceFolders", map[string]any{
		"event": map[string]any{
			"added":   []map[string]any{},
			"removed": []map[string]any{{"uri": uriFromPath(rootA), "name": "a"}},
		},
	})
	got = awaitScan(t, s.scanned)
	assert.Equal(t, pathKeys(rootB), pathKeys(got...))
}

func TestIDECompat_WorkspaceFoldersNestedChildSurvivesParentRemoval(t *testing.T) {
	parentP := t.TempDir()
	childSub := filepath.Join(parentP, "sub")
	otherQ := t.TempDir()
	require.NoError(t, os.MkdirAll(childSub, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(childSub, "pod.yaml"), []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(otherQ, "pod.yaml"), []byte("kind: Pod\n"), 0o600))

	var s *session
	s = startSessionWith(t, func(_ context.Context, paths []string) (scanFindings, error) {
		s.scanned <- append([]string(nil), paths...)
		return findingsFor(true, nil), nil
	}, nil)
	s.dir = parentP

	initRes := s.call("initialize", map[string]any{
		"processId": nil,
		"workspaceFolders": []map[string]any{
			{"uri": uriFromPath(parentP), "name": "p"},
			{"uri": uriFromPath(otherQ), "name": "q"},
		},
		"capabilities": map[string]any{},
	})
	require.Nil(t, initRes["error"])
	s.notify("initialized", map[string]any{})

	// Register child /p/sub while /p is already registered. Because /p covers
	// /p/sub, scan roots stay [/p, /q], but /p/sub must remain registered.
	s.notify("workspace/didChangeWorkspaceFolders", map[string]any{
		"event": map[string]any{
			"added":   []map[string]any{{"uri": uriFromPath(childSub), "name": "sub"}},
			"removed": []map[string]any{},
		},
	})

	// Removing /p must leave both /q and /p/sub in the active scan roots.
	s.notify("workspace/didChangeWorkspaceFolders", map[string]any{
		"event": map[string]any{
			"added":   []map[string]any{},
			"removed": []map[string]any{{"uri": uriFromPath(parentP), "name": "p"}},
		},
	})
	got := awaitScan(t, s.scanned)
	assert.ElementsMatch(t, pathKeys(otherQ, childSub), pathKeys(got...))
}

func TestIDECompat_RemovingWorkspaceFolderClearsOutOfScopeDiagnosticsAndCache(t *testing.T) {
	rootA := t.TempDir()
	rootB := t.TempDir()
	podA := filepath.Join(rootA, "a.yaml")
	podB := filepath.Join(rootB, "b.yaml")
	require.NoError(t, os.WriteFile(podA, []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(podB, []byte("kind: Pod\n"), 0o600))
	uriA := uriFromPath(podA)
	uriB := uriFromPath(podB)

	diag := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 0, Character: 0}, End: protocol.Position{Line: 0, Character: 0}},
		Code:  protocol.String("C-0017"),
	}

	var s *session
	s = startSessionWithFixer(t, func(_ context.Context, paths []string) (scanFindings, error) {
		s.scanned <- append([]string(nil), paths...)
		byFile := make(map[string][]protocol.Diagnostic)
		rich := make(map[string][]fileFinding)
		for _, root := range paths {
			if within(root, podA) {
				byFile[podA] = []protocol.Diagnostic{diag}
				rich[podA] = []fileFinding{{Diagnostic: diag, ControlID: "C-0017", ControlName: "Immutable container filesystem"}}
			}
			if within(root, podB) {
				byFile[podB] = []protocol.Diagnostic{diag}
				rich[podB] = []fileFinding{{Diagnostic: diag, ControlID: "C-0017", ControlName: "Immutable container filesystem"}}
			}
		}
		return scanFindings{
			complete:    true,
			reportBytes: []byte(`{"stub":true}`),
			byFile:      byFile,
			findings:    rich,
		}, nil
	}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
		return fixPlan{patchedText: req.documentText + "  readOnlyRootFilesystem: true\n"}, nil
	})
	s.dir = rootA

	initRes := s.call("initialize", map[string]any{
		"processId": nil,
		"workspaceFolders": []map[string]any{
			{"uri": uriFromPath(rootA), "name": "a"},
			{"uri": uriFromPath(rootB), "name": "b"},
		},
		"capabilities": map[string]any{},
	})
	require.Nil(t, initRes["error"])
	s.notify("initialized", map[string]any{})

	s.open(uriA, 1)
	s.open(uriB, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": uriA}})

	published := make(map[string]int)
	for len(published) < 2 {
		p := s.diagnostics()
		published[p["uri"].(string)] = len(p["diagnostics"].([]any))
	}
	require.Equal(t, 1, published[uriA])
	require.Equal(t, 1, published[uriB])
	<-s.scanned

	// Remove rootA while rootB remains registered.
	s.notify("workspace/didChangeWorkspaceFolders", map[string]any{
		"event": map[string]any{
			"added":   []map[string]any{},
			"removed": []map[string]any{{"uri": uriFromPath(rootA), "name": "a"}},
		},
	})

	// Empty diagnostics must be published for a.yaml upon leaving scope.
	clearedA := false
	for !clearedA {
		p := s.diagnostics()
		if p["uri"] == uriA {
			assert.Empty(t, p["diagnostics"], "diagnostics for document in removed folder must be cleared")
			clearedA = true
		}
	}
	<-s.scanned

	// Stale hover and code actions for a.yaml must also be cleared.
	hoverA := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": uriA},
		"position":     map[string]any{"line": 0, "character": 0},
	})
	require.Nil(t, hoverA["error"])
	assert.Nil(t, hoverA["result"], "hover cache for document in removed folder must be cleared")

	caA := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": uriA},
		"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}},
	})
	require.Nil(t, caA["error"])
	assert.Empty(t, caA["result"], "code actions for document in removed folder must be cleared")

	// Document in remaining rootB must still retain hover and code actions.
	hoverB := s.call("textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": uriB},
		"position":     map[string]any{"line": 0, "character": 0},
	})
	require.Nil(t, hoverB["error"])
	assert.NotNil(t, hoverB["result"], "document in remaining workspace folder must retain hover")

	caB := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": uriB},
		"range":        map[string]any{"start": map[string]any{"line": 0, "character": 0}, "end": map[string]any{"line": 0, "character": 0}},
		"context":      map[string]any{"diagnostics": []any{diag}},
	})
	require.Nil(t, caB["error"])
	assert.NotEmpty(t, caB["result"], "document in remaining workspace folder must retain code actions")
}

func TestIDECompat_ClientNotificationsAcceptedCleanly(t *testing.T) {
	s := startSession(t, func(string) map[string][]protocol.Diagnostic { return nil })
	s.start()

	// Notifications commonly emitted by Neovim and Zed during a session.
	s.notify("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"kubescape": map[string]any{}}})
	s.notify("$/setTrace", map[string]any{"value": "off"})
	s.notify("$/cancelRequest", map[string]any{"id": 999})

	// The session remains responsive and shuts down cleanly with exit code 0.
	res := s.call("shutdown", nil)
	require.Nil(t, res["error"])
	s.notify("exit", nil)
	got := s.result()
	assert.Equal(t, 0, got.code)
	assert.NoError(t, got.err)
}

func TestIDECompat_WorkspaceEditNegotiation(t *testing.T) {
	tests := []struct {
		name               string
		capabilities       map[string]any
		wantDocumentChange bool
	}{
		{
			name:               "omitted defaults to plain changes per LSP 3.17",
			capabilities:       map[string]any{},
			wantDocumentChange: false,
		},
		{
			name: "explicit false uses plain changes",
			capabilities: map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": false,
					},
				},
			},
			wantDocumentChange: false,
		},
		{
			name: "explicit true uses versioned documentChanges",
			capabilities: map[string]any{
				"workspace": map[string]any{
					"workspaceEdit": map[string]any{
						"documentChanges": true,
					},
				},
			},
			wantDocumentChange: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var filePath string
			diag := protocol.Diagnostic{
				Range: protocol.Range{Start: protocol.Position{Line: 0, Character: 0}, End: protocol.Position{Line: 0, Character: 0}},
				Code:  protocol.String("C-0017"),
			}
			var s *session
			s = startSessionWithFixer(t, func(_ context.Context, paths []string) (scanFindings, error) {
				s.scanned <- paths
				return scanFindings{
					complete:    true,
					reportBytes: []byte(`{"stub":true}`),
					byFile:      map[string][]protocol.Diagnostic{filePath: {diag}},
					findings: map[string][]fileFinding{
						filePath: {{Diagnostic: diag, ControlID: "C-0017", ControlName: "Immutable container filesystem"}},
					},
				}, nil
			}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
				return fixPlan{patchedText: req.documentText + "  readOnlyRootFilesystem: true\n"}, nil
			})

			initRes := s.call("initialize", map[string]any{
				"processId":    nil,
				"rootUri":      uriFromPath(s.dir),
				"capabilities": tt.capabilities,
			})
			require.Nil(t, initRes["error"])
			s.notify("initialized", map[string]any{})

			var docURI string
			filePath, docURI = s.manifest("pod.yaml")
			s.open(docURI, 1)
			s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
			_ = s.diagnostics()
			<-s.scanned

			res := s.call("textDocument/codeAction", map[string]any{
				"textDocument": map[string]any{"uri": docURI},
				"range": map[string]any{
					"start": map[string]any{"line": 0, "character": 0},
					"end":   map[string]any{"line": 0, "character": 1},
				},
				"context": map[string]any{
					"diagnostics": []any{diag},
				},
			})
			require.Nil(t, res["error"])
			actions := res["result"].([]any)
			require.Len(t, actions, 1)
			edit := actions[0].(map[string]any)["edit"].(map[string]any)
			if tt.wantDocumentChange {
				assert.Nil(t, edit["changes"], "expected documentChanges instead of changes")
				docChanges, ok := edit["documentChanges"].([]any)
				require.True(t, ok, "expected WorkspaceEdit.documentChanges")
				require.Len(t, docChanges, 1)
				td := docChanges[0].(map[string]any)["textDocument"].(map[string]any)
				assert.Equal(t, docURI, td["uri"])
				assert.EqualValues(t, 1, td["version"])
			} else {
				assert.Nil(t, edit["documentChanges"], "must not emit documentChanges unless client explicitly sets documentChanges: true")
				changes, ok := edit["changes"].(map[string]any)
				require.True(t, ok, "expected WorkspaceEdit.changes map")
				assert.NotEmpty(t, changes[docURI])
			}
		})
	}
}

// clientKeepsActionKind models LSP client-side code-action filtering (such as
// Neovim v0.11's vim.lsp.buf.code_action): an action is kept only if its kind
// equals a requested kind or is a dot-delimited descendant of it.
func clientKeepsActionKind(actionKind string, only []string) bool {
	if len(only) == 0 {
		return true
	}
	for _, req := range only {
		if actionKind == req || strings.HasPrefix(actionKind, req+".") {
			return true
		}
	}
	return false
}

func TestIDECompat_ScopedKubescapeCodeActionKinds(t *testing.T) {
	var filePath string
	diag := protocol.Diagnostic{
		Range: protocol.Range{Start: protocol.Position{Line: 0, Character: 0}, End: protocol.Position{Line: 0, Character: 0}},
		Code:  protocol.String("C-0017"),
	}
	var s *session
	s = startSessionWithFixer(t, func(_ context.Context, paths []string) (scanFindings, error) {
		s.scanned <- paths
		return scanFindings{
			complete:    true,
			reportBytes: []byte(`{"stub":true}`),
			byFile:      map[string][]protocol.Diagnostic{filePath: {diag}},
			findings: map[string][]fileFinding{
				filePath: {{Diagnostic: diag, ControlID: "C-0017", ControlName: "Immutable container filesystem"}},
			},
		}, nil
	}, func(_ context.Context, req fixPlanRequest) (fixPlan, error) {
		return fixPlan{patchedText: req.documentText + "  readOnlyRootFilesystem: true\n"}, nil
	})
	s.start()

	var docURI string
	filePath, docURI = s.manifest("pod.yaml")
	s.open(docURI, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})
	_ = s.diagnostics()
	<-s.scanned

	cases := []struct {
		name     string
		only     []string
		diags    []any
		wantKind string
	}{
		{
			name:     "scoped source.fixAll.kubescape",
			only:     []string{"source.fixAll.kubescape"},
			diags:    []any{},
			wantKind: "source.fixAll.kubescape",
		},
		{
			name:     "generic parent source.fixAll",
			only:     []string{"source.fixAll"},
			diags:    []any{},
			wantKind: "source.fixAll.kubescape",
		},
		{
			name:     "generic parent source",
			only:     []string{"source"},
			diags:    []any{},
			wantKind: "source.fixAll.kubescape",
		},
		{
			name:     "scoped quickfix.kubescape",
			only:     []string{"quickfix.kubescape"},
			diags:    []any{diag},
			wantKind: "quickfix.kubescape",
		},
		{
			name:     "generic parent quickfix",
			only:     []string{"quickfix"},
			diags:    []any{diag},
			wantKind: "quickfix.kubescape",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := s.call("textDocument/codeAction", map[string]any{
				"textDocument": map[string]any{"uri": docURI},
				"range": map[string]any{
					"start": map[string]any{"line": 0, "character": 0},
					"end":   map[string]any{"line": 0, "character": 0},
				},
				"context": map[string]any{
					"diagnostics": tc.diags,
					"only":        tc.only,
				},
			})
			require.Nil(t, res["error"])
			actions := res["result"].([]any)
			require.Len(t, actions, 1)
			gotKind := actions[0].(map[string]any)["kind"].(string)
			assert.Equal(t, tc.wantKind, gotKind)
			assert.True(t, clientKeepsActionKind(gotKind, tc.only),
				"client-side filter for only=%v would discard action kind %q", tc.only, gotKind)
		})
	}
}

func TestIDECompat_RootPathFallback(t *testing.T) {
	var s *session
	s = startSessionWith(t, func(_ context.Context, paths []string) (scanFindings, error) {
		s.scanned <- append([]string(nil), paths...)
		return findingsFor(true, nil), nil
	}, nil)

	initRes := s.call("initialize", map[string]any{
		"processId":    nil,
		"rootPath":     s.dir,
		"capabilities": map[string]any{},
	})
	require.Nil(t, initRes["error"])
	s.notify("initialized", map[string]any{})

	_, docURI := s.manifest("pod.yaml")
	s.open(docURI, 1)
	s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": docURI}})

	got := <-s.scanned
	assert.Equal(t, []string{filepath.Clean(s.dir)}, got)
}
