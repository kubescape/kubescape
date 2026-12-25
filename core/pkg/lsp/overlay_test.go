package lsp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestScanWithDirtyOverlay_StagesUnsavedFileUnderRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "MixedCaseRoot")
	require.NoError(t, os.Mkdir(root, 0o700))
	unsavedPath := filepath.Join(root, "Nested", "New-Pod.yaml")
	unsavedText := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: unsaved\n"

	var scannedContent string
	findings, err := scanWithDirtyOverlay(
		context.Background(),
		func(_ context.Context, paths []string) (scanFindings, error) {
			require.Len(t, paths, 1)
			staged := filepath.Join(paths[0], "Nested", "New-Pod.yaml")
			data, readErr := os.ReadFile(staged)
			if readErr != nil {
				return scanFindings{}, readErr
			}
			scannedContent = string(data)
			return scanFindings{
				complete:   true,
				unreliable: map[string]struct{}{pathKey(staged): {}},
				refused:    map[string]struct{}{pathKey(staged): {}},
				byFile: map[string][]protocol.Diagnostic{
					staged: {{Message: protocol.String("unsaved finding")}},
				},
			}, nil
		},
		[]string{root},
		[]document{{
			uri:     string(uri.File(unsavedPath)),
			path:    unsavedPath,
			text:    unsavedText,
			version: 1,
			dirty:   true,
			openID:  1,
		}},
	)
	require.NoError(t, err)
	assert.Equal(t, unsavedText, scannedContent)
	assert.Len(t, findings.byFile[canonical(unsavedPath)], 1)
	assert.Contains(t, findings.unreliable, canonicalKey(unsavedPath))
	assert.Contains(t, findings.refused, canonicalKey(unsavedPath))
	_, statErr := os.Stat(unsavedPath)
	assert.True(t, os.IsNotExist(statErr), "real workspace tree must not be modified")
}

func TestScanWithDirtyOverlay_NoRootSameBasenameDistinct(t *testing.T) {
	dirA := filepath.Join(t.TempDir(), "a")
	dirB := filepath.Join(t.TempDir(), "b")
	pathA := filepath.Join(dirA, "deploy.yaml")
	pathB := filepath.Join(dirB, "deploy.yaml")

	findings, err := scanWithDirtyOverlay(
		context.Background(),
		func(_ context.Context, paths []string) (scanFindings, error) {
			require.Len(t, paths, 2)
			byFile := make(map[string][]protocol.Diagnostic, 2)
			for _, p := range paths {
				data, readErr := os.ReadFile(p)
				require.NoError(t, readErr)
				byFile[p] = []protocol.Diagnostic{{Message: protocol.String(string(data))}}
			}
			return scanFindings{complete: true, byFile: byFile}, nil
		},
		nil,
		[]document{
			{uri: string(uri.File(pathA)), path: pathA, text: "doc-a", version: 1, dirty: true, openID: 1},
			{uri: string(uri.File(pathB)), path: pathB, text: "doc-b", version: 1, dirty: true, openID: 2},
		},
	)
	require.NoError(t, err)
	require.Len(t, findings.byFile[canonical(pathA)], 1)
	assert.Equal(t, protocol.String("doc-a"), findings.byFile[canonical(pathA)][0].Message)
	require.Len(t, findings.byFile[canonical(pathB)], 1)
	assert.Equal(t, protocol.String("doc-b"), findings.byFile[canonical(pathB)][0].Message)
}

func TestCoordinator_NoRootUnsavedDirtyAndUnscannedNotClean(t *testing.T) {
	// 1) No roots + scanOnChange + only an unsaved dirty file (absent on disk):
	// scanOnce must still run scanWithDirtyOverlay and publish diagnostics.
	dir := t.TempDir()
	unsavedPath := filepath.Join(dir, "unsaved.yaml")
	unsavedURI := string(uri.File(unsavedPath))

	docs := newDocumentStore()
	docs.openWithText(unsavedURI, unsavedPath, "kind: Pod\n", 1, true)

	publishedCh := make(chan *protocol.PublishDiagnosticsParams, 4)
	coord := newCoordinator(docs, nil,
		func(_ context.Context, paths []string) (scanFindings, error) {
			require.Len(t, paths, 1)
			return scanFindings{
				complete: true,
				byFile: map[string][]protocol.Diagnostic{
					paths[0]: {{Message: protocol.String("dirty unsaved finding")}},
				},
			}, nil
		},
		func(_ context.Context, params *protocol.PublishDiagnosticsParams) error {
			publishedCh <- params
			return nil
		},
	)
	coord.scanOnChange = true
	coord.debounce = time.Millisecond
	defer coord.stop()

	coord.scanOnce(context.Background())
	select {
	case p := <-publishedCh:
		assert.Equal(t, unsavedURI, string(p.URI))
		require.Len(t, p.Diagnostics, 1)
		assert.Equal(t, protocol.String("dirty unsaved finding"), p.Diagnostics[0].Message)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for diagnostics on unsaved no-root document")
	}

	// 2) Clean document that does not exist on disk must NOT be treated as clean
	// (its previously published diagnostics must not be cleared).
	missingPath := filepath.Join(dir, "missing.yaml")
	missingURI := string(uri.File(missingPath))
	docs.openWithText(missingURI, missingPath, "kind: Pod\n", 1, false)
	coord.pubMu.Lock()
	coord.published[pathKey(missingPath)] = struct{}{}
	coord.pubMu.Unlock()

	coord.scanOnce(context.Background())
	coord.pubMu.Lock()
	_, stillPublished := coord.published[pathKey(missingPath)]
	coord.pubMu.Unlock()
	assert.True(t, stillPublished, "unscanned file must not be cleared as clean")
}

func TestDiskMismatch_ReschedulesUnrelatedSave(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.yaml")
	pathB := filepath.Join(dir, "b.yaml")
	uriA := string(uri.File(pathA))
	uriB := string(uri.File(pathB))
	require.NoError(t, os.WriteFile(pathA, []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(pathB, []byte("kind: Pod\n"), 0o600))

	docs := newDocumentStore()
	docs.openWithText(uriA, pathA, "kind: Pod\n", 1, false)
	docs.openWithText(uriB, pathB, "kind: Pod\n", 1, false)
	docA, _ := docs.get(pathA)
	docB, _ := docs.get(pathB)

	firstStarted := make(chan struct{})
	publishedB := make(chan *protocol.PublishDiagnosticsParams, 4)
	scanCalls := 0
	coord := newCoordinator(docs, []string{dir},
		func(ctx context.Context, _ []string) (scanFindings, error) {
			scanCalls++
			if scanCalls == 1 {
				close(firstStarted)
				<-ctx.Done()
				return scanFindings{}, ctx.Err()
			}
			return scanFindings{
				complete: true,
				byFile: map[string][]protocol.Diagnostic{
					pathB: {{Message: protocol.String("b finding")}},
				},
			}, nil
		},
		func(_ context.Context, params *protocol.PublishDiagnosticsParams) error {
			if string(params.URI) == uriB {
				publishedB <- params
			}
			return nil
		},
	)
	coord.debounce = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		coord.stop()
	}()
	coord.start(ctx)

	// B saves, starting scan #1.
	coord.saved(docB)
	<-firstStarted

	// While scan #1 is running for B, A has a disk mismatch (scanOnChange=false).
	// Scan #1 is cancelled, and B must be requeued so scan #2 publishes B's findings.
	coord.diskMismatch(docA)

	select {
	case p := <-publishedB:
		require.Len(t, p.Diagnostics, 1)
		assert.Equal(t, protocol.String("b finding"), p.Diagnostics[0].Message)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for requeued scan of unrelated document B")
	}
}

func TestDiskMismatch_TwoMismatchesDuringScanDoNotRequeueEachOther(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.yaml")
	pathB := filepath.Join(dir, "b.yaml")
	pathC := filepath.Join(dir, "c.yaml")
	uriA := string(uri.File(pathA))
	uriB := string(uri.File(pathB))
	uriC := string(uri.File(pathC))
	require.NoError(t, os.WriteFile(pathA, []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(pathB, []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(pathC, []byte("kind: Pod\n"), 0o600))

	docs := newDocumentStore()
	docs.openWithText(uriA, pathA, "kind: Pod\n", 1, false)
	docs.openWithText(uriB, pathB, "kind: Pod\n", 1, false)
	docs.openWithText(uriC, pathC, "kind: Pod\n", 1, false)
	docA, _ := docs.get(pathA)
	docB, _ := docs.get(pathB)
	docC, _ := docs.get(pathC)

	firstStarted := make(chan struct{})
	publishedURIs := make(chan string, 8)
	scanCalls := 0
	coord := newCoordinator(docs, []string{dir},
		func(ctx context.Context, _ []string) (scanFindings, error) {
			scanCalls++
			if scanCalls == 1 {
				close(firstStarted)
				<-ctx.Done()
				return scanFindings{}, ctx.Err()
			}
			return scanFindings{
				complete: true,
				byFile: map[string][]protocol.Diagnostic{
					pathA: {{Message: protocol.String("a finding")}},
					pathB: {{Message: protocol.String("b finding")}},
					pathC: {{Message: protocol.String("c finding")}},
				},
			}, nil
		},
		func(_ context.Context, params *protocol.PublishDiagnosticsParams) error {
			publishedURIs <- string(params.URI)
			return nil
		},
	)
	coord.debounce = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		coord.stop()
	}()
	coord.start(ctx)

	// Schedule A, B, and C together in scan #1.
	coord.saved(docA)
	coord.saved(docB)
	coord.saved(docC)
	<-firstStarted

	// Both A and B mismatch while scan #1 is in flight (and A/B are marked dirty
	// in docs as DidSave does). Neither A nor B may requeue the other; only C
	// may be requeued and published.
	docs.savedWithDiskCheck(pathA, "# formatted\n", true)
	coord.diskMismatch(docA)
	docs.savedWithDiskCheck(pathB, "# formatted\n", true)
	coord.diskMismatch(docB)

	coord.mu.Lock()
	_, hasA := coord.saves[pathKey(pathA)]
	_, hasB := coord.saves[pathKey(pathB)]
	_, hasC := coord.saves[pathKey(pathC)]
	coord.mu.Unlock()
	assert.False(t, hasA, "first mismatched doc A must not be requeued by B's mismatch")
	assert.False(t, hasB, "second mismatched doc B must not remain queued")
	assert.True(t, hasC, "unrelated doc C must be requeued")

	select {
	case gotURI := <-publishedURIs:
		assert.Equal(t, uriC, gotURI)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for requeued scan of unrelated document C")
	}
	select {
	case extra := <-publishedURIs:
		t.Fatalf("unexpected diagnostics published for mismatched document: %s", extra)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestDiskMismatch_NoDataRaceDuringExpectedConstruction(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.yaml")
	pathB := filepath.Join(dir, "b.yaml")
	uriA := string(uri.File(pathA))
	uriB := string(uri.File(pathB))
	require.NoError(t, os.WriteFile(pathA, []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.WriteFile(pathB, []byte("kind: Pod\n"), 0o600))

	docs := newDocumentStore()
	docs.openWithText(uriA, pathA, "kind: Pod\n", 1, false)
	docs.openWithText(uriB, pathB, "kind: Pod\n", 1, false)
	docA, _ := docs.get(pathA)
	docB, _ := docs.get(pathB)

	enteredExpected := make(chan struct{})
	var once sync.Once

	coord := newCoordinator(docs, []string{dir},
		func(_ context.Context, _ []string) (scanFindings, error) {
			return scanFindings{complete: true}, nil
		},
		func(_ context.Context, _ *protocol.PublishDiagnosticsParams) error {
			return nil
		},
	)
	coord.beforeExpectedHook = func() {
		once.Do(func() {
			close(enteredExpected)
		})
	}
	coord.debounce = time.Millisecond

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-enteredExpected
		// Mutate c.activeSaves via diskMismatch concurrently while scanOnce
		// proceeds into building expected from its local saves map.
		coord.diskMismatch(docA)
	}()

	coord.saved(docA)
	coord.saved(docB)
	coord.scanOnce(context.Background())
	<-done
}

// TestScanOnChange_UnsavedNewFileOverlayToCodeAction exercises the full
// end-to-end --scan-on-change path for a brand-new unsaved manifest that does
// not exist on disk yet: didOpen -> didChange -> dirty overlay scan with the
// real scanner -> publishDiagnostics -> textDocument/codeAction with the real
// fixhandler -> patched text verified without creating any workspace files.
func TestScanOnChange_UnsavedNewFileOverlayToCodeAction(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	unsavedPath := filepath.Join(dir, "sub", "new-pod.yaml")
	unsavedYAML := podManifest("web", false)

	s := startSessionWithOptions(t, scanWith(realScanner(t)), Options{
		Debounce:     10 * time.Millisecond,
		ScanOnChange: true,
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

	docURI := string(uri.File(unsavedPath))
	s.notify("textDocument/didOpen", map[string]any{
		"textDocument": map[string]any{
			"uri":        docURI,
			"languageId": "yaml",
			"version":    1,
			"text":       "",
		},
	})
	s.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": docURI, "version": 2},
		"contentChanges": []any{map[string]any{"text": unsavedYAML}},
	})

	diagParams := s.diagnostics()
	assert.Equal(t, docURI, diagParams["uri"])
	assert.EqualValues(t, 2, diagParams["version"])
	ds := diagParams["diagnostics"].([]any)
	require.NotEmpty(t, ds)

	firstDiag := ds[0].(map[string]any)
	assert.Equal(t, "C-0017", firstDiag["code"])
	diagRange := firstDiag["range"].(map[string]any)

	res := s.call("textDocument/codeAction", map[string]any{
		"textDocument": map[string]any{"uri": docURI},
		"range":        diagRange,
		"context": map[string]any{
			"diagnostics": []any{firstDiag},
		},
	})
	require.Nil(t, res["error"])
	actions, ok := res["result"].([]any)
	require.True(t, ok, "expected codeAction array, got %T", res["result"])
	require.NotEmpty(t, actions, "expected at least one quick-fix code action for unsaved buffer")

	firstAction := actions[0].(map[string]any)
	assert.Equal(t, "quickfix.kubescape", firstAction["kind"])
	assert.Contains(t, firstAction["title"], "C-0017")

	docChanges := firstAction["edit"].(map[string]any)["documentChanges"].([]any)
	require.Len(t, docChanges, 1)
	tdEdit := docChanges[0].(map[string]any)
	td := tdEdit["textDocument"].(map[string]any)
	assert.Equal(t, docURI, td["uri"])
	assert.EqualValues(t, 2, td["version"])

	var edits []protocol.TextEdit
	rawEdits, err := json.Marshal(tdEdit["edits"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(rawEdits, &edits))
	patched := applyTextEdits(t, unsavedYAML, edits)
	assert.Contains(t, patched, "readOnlyRootFilesystem: true")

	_, statErr := os.Stat(filepath.Join(dir, "sub"))
	assert.ErrorIs(t, statErr, os.ErrNotExist, "overlay scan and quick-fix planning must not create workspace files")
}
