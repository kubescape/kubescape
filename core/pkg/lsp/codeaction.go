package lsp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

// fixPlanRequest describes an in-memory remediation request for one open file.
type fixPlanRequest struct {
	filePath      string
	documentText  string
	reportBytes   []byte
	workspaceRoot string
	controlIDs    []string
}

// fixPlan is the patched file text produced by a fixPlanner.
type fixPlan struct {
	patchedText string
}

// fixPlanner computes patched file contents in memory without mutating disk.
type fixPlanner func(ctx context.Context, req fixPlanRequest) (fixPlan, error)

func planFixesWithFixHandler(ctx context.Context, req fixPlanRequest) (fixPlan, error) {
	if len(req.reportBytes) == 0 {
		return fixPlan{}, nil
	}
	tmpFile, err := os.CreateTemp("", "kubescape-lsp-report-*.json")
	if err != nil {
		return fixPlan{}, fmt.Errorf("create temp report: %w", err)
	}
	tmpName := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmpFile.Write(req.reportBytes); err != nil {
		_ = tmpFile.Close()
		return fixPlan{}, fmt.Errorf("write temp report: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fixPlan{}, fmt.Errorf("close temp report: %w", err)
	}

	root := req.workspaceRoot
	if root == "" {
		root = filepath.Dir(req.filePath)
	}
	osRoot, err := os.OpenRoot(root)
	if err != nil {
		return fixPlan{}, fmt.Errorf("open workspace root: %w", err)
	}
	defer func() {
		_ = osRoot.Close()
	}()
	fixInfo := &ksmetav1.FixInfo{
		ReportFile:      tmpName,
		DryRun:          true,
		NoConfirm:       true,
		IncludeControls: req.controlIDs,
	}
	handler, err := fixhandler.NewFixHandlerWithRoot(fixInfo, osRoot)
	if err != nil {
		return fixPlan{}, fmt.Errorf("init fix handler: %w", err)
	}

	targetKey := canonicalKey(req.filePath)
	var matched []fixhandler.ResourceFixInfo
	for _, rfi := range handler.PrepareResourcesToFix(ctx) {
		if canonicalKey(rfi.FilePath) == targetKey {
			matched = append(matched, rfi)
		}
	}
	if len(matched) == 0 {
		return fixPlan{}, nil
	}

	patched, _, err := fixhandler.ApplyFixesInPlace(ctx, req.filePath, req.documentText, matched)
	if err != nil {
		return fixPlan{}, fmt.Errorf("apply fixes in place: %w", err)
	}
	return fixPlan{patchedText: patched}, nil
}

// CodeAction returns QuickFix actions for diagnostics at the requested range
// and a file-wide SourceFixAll action when multiple fixable findings exist.
func (s *server) CodeAction(ctx context.Context, params *protocol.CodeActionParams) ([]protocol.CommandOrCodeAction, error) {
	coord := s.ready()
	if coord == nil || params == nil {
		return nil, nil
	}
	path, err := pathFromURI(string(params.TextDocument.URI))
	if err != nil {
		return nil, nil
	}
	doc, open := s.docs.get(path)
	if !open {
		return nil, nil
	}
	findings, reportBytes, ok := coord.codeActionContext(path, doc.openID, doc.version)
	if !ok || len(findings) == 0 || len(reportBytes) == 0 {
		return nil, nil
	}

	wantQuickFix, wantFixAll := requestedCodeActionKinds(params.Context.Only)
	if !wantQuickFix && !wantFixAll {
		return nil, nil
	}

	planner := s.fix
	if planner == nil {
		planner = planFixesWithFixHandler
	}
	workspaceRoot := coord.rootFor(path)

	var actions []protocol.CommandOrCodeAction
	if wantQuickFix {
		targetFindings := selectCodeActionFindings(findings, params)
		seenControls := make(map[string]struct{})
		for _, f := range targetFindings {
			if f.ControlID == "" {
				continue
			}
			if _, dup := seenControls[f.ControlID]; dup {
				continue
			}
			seenControls[f.ControlID] = struct{}{}

			plan, err := planner(ctx, fixPlanRequest{
				filePath:      doc.path,
				documentText:  doc.text,
				reportBytes:   reportBytes,
				workspaceRoot: workspaceRoot,
				controlIDs:    []string{f.ControlID},
			})
			if err != nil || plan.patchedText == "" || plan.patchedText == doc.text {
				continue
			}
			edits := computeTextEdits(doc.text, plan.patchedText)
			if len(edits) == 0 {
				continue
			}
			// Re-verify the document did not change while planning fixes.
			if now, stillOpen := s.docs.get(path); !stillOpen || now.openID != doc.openID || now.version != doc.version {
				return nil, nil
			}
			placeholder := hasFixPlaceholder(plan.patchedText)
			title := fmt.Sprintf("Kubescape: Fix %s (%s)", f.ControlID, f.ControlName)
			if placeholder {
				title += " (requires value)"
			}
			kind := protocol.CodeActionKindQuickFix
			preferred := !placeholder
			actions = append(actions, &protocol.CodeAction{
				Title:       title,
				Kind:        &kind,
				Diagnostics: matchingDiagnosticsForControl(findings, f.ControlID, params),
				IsPreferred: &preferred,
				Edit:        versionedWorkspaceEdit(doc.uri, doc.version, edits),
			})
		}
	}

	if wantFixAll {
		allControlIDs := uniqueControlIDs(findings)
		if len(allControlIDs) > 0 && (len(actions) > 1 || slices.Contains(params.Context.Only, protocol.CodeActionKindSourceFixAll)) {
			plan, err := planner(ctx, fixPlanRequest{
				filePath:      doc.path,
				documentText:  doc.text,
				reportBytes:   reportBytes,
				workspaceRoot: workspaceRoot,
				controlIDs:    allControlIDs,
			})
			if err == nil && plan.patchedText != "" && plan.patchedText != doc.text {
				if edits := computeTextEdits(doc.text, plan.patchedText); len(edits) > 0 {
					if now, stillOpen := s.docs.get(path); !stillOpen || now.openID != doc.openID || now.version != doc.version {
						return nil, nil
					}
					kind := protocol.CodeActionKindSourceFixAll
					actions = append(actions, &protocol.CodeAction{
						Title: "Kubescape: Fix all auto-fixable issues",
						Kind:  &kind,
						Edit:  versionedWorkspaceEdit(doc.uri, doc.version, edits),
					})
				}
			}
		}
	}

	return actions, nil
}

func versionedWorkspaceEdit(docURI string, version int32, edits []protocol.TextEdit) *protocol.WorkspaceEdit {
	docEdits := make([]protocol.TextDocumentEditElement, len(edits))
	for i := range edits {
		e := edits[i]
		docEdits[i] = &e
	}
	v := version
	return &protocol.WorkspaceEdit{
		DocumentChanges: []protocol.DocumentChange{
			&protocol.TextDocumentEdit{
				TextDocument: protocol.OptionalVersionedTextDocumentIdentifier{
					TextDocumentIdentifier: protocol.TextDocumentIdentifier{URI: uri.URI(docURI)},
					Version:                &v,
				},
				Edits: docEdits,
			},
		},
	}
}

func requestedCodeActionKinds(only []protocol.CodeActionKind) (quickFix, fixAll bool) {
	if len(only) == 0 {
		return true, true
	}
	for _, k := range only {
		ks := string(k)
		if ks == "" || ks == string(protocol.CodeActionKindQuickFix) || strings.HasPrefix(string(protocol.CodeActionKindQuickFix), ks+".") {
			quickFix = true
		}
		if ks == string(protocol.CodeActionKindSource) || ks == string(protocol.CodeActionKindSourceFixAll) || strings.HasPrefix(string(protocol.CodeActionKindSourceFixAll), ks+".") {
			fixAll = true
		}
	}
	return quickFix, fixAll
}

func selectCodeActionFindings(findings []fileFinding, params *protocol.CodeActionParams) []fileFinding {
	var selected []fileFinding
	for _, f := range findings {
		if diagnosticRequested(f.Diagnostic, params.Context.Diagnostics) || rangesOverlap(f.Diagnostic.Range, params.Range) {
			selected = append(selected, f)
		}
	}
	return selected
}

func matchingDiagnosticsForControl(findings []fileFinding, controlID string, params *protocol.CodeActionParams) []protocol.Diagnostic {
	var out []protocol.Diagnostic
	for _, f := range findings {
		if f.ControlID != controlID {
			continue
		}
		if diagnosticRequested(f.Diagnostic, params.Context.Diagnostics) || rangesOverlap(f.Diagnostic.Range, params.Range) {
			out = append(out, f.Diagnostic)
		}
	}
	if len(out) == 0 {
		for _, f := range findings {
			if f.ControlID == controlID {
				out = append(out, f.Diagnostic)
			}
		}
	}
	return out
}

func diagnosticRequested(d protocol.Diagnostic, req []protocol.Diagnostic) bool {
	for _, r := range req {
		if r.Range == d.Range && codeString(r) == codeString(d) && messageString(r) == messageString(d) {
			return true
		}
	}
	return false
}

func rangesOverlap(a, b protocol.Range) bool {
	if a.End.Line < b.Start.Line || b.End.Line < a.Start.Line {
		return false
	}
	if a.Start == a.End || b.Start == b.End {
		// Zero-width diagnostic range matches if the line overlaps.
		return true
	}
	if a.End.Line == b.Start.Line && a.End.Character < b.Start.Character {
		return false
	}
	if b.End.Line == a.Start.Line && b.End.Character < a.Start.Character {
		return false
	}
	return true
}

func uniqueControlIDs(findings []fileFinding) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, f := range findings {
		if f.ControlID == "" {
			continue
		}
		if _, dup := seen[f.ControlID]; !dup {
			seen[f.ControlID] = struct{}{}
			out = append(out, f.ControlID)
		}
	}
	return out
}
