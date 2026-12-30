package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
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
	root := req.workspaceRoot
	if root == "" {
		root = filepath.Dir(req.filePath)
	}
	canonRoot := canonical(root)
	canonFile := canonical(req.filePath)
	if !below(pathKey(canonRoot), pathKey(canonFile)) {
		return fixPlan{}, fmt.Errorf("file %q is outside workspace root %q", req.filePath, root)
	}
	scopedReport := scopeReportBaseToRoot(req.reportBytes, root, req.filePath)

	effectiveRoot := root
	targetPath := req.filePath
	if _, statErr := os.Lstat(req.filePath); errors.Is(statErr, os.ErrNotExist) {
		rel, relErr := filepath.Rel(canonRoot, canonFile)
		if relErr != nil || rel == "." || !filepath.IsLocal(rel) {
			return fixPlan{}, fmt.Errorf("file %q is outside workspace root %q", req.filePath, root)
		}
		stageRoot, err := os.MkdirTemp("", "kubescape-lsp-fix-stage-*")
		if err != nil {
			return fixPlan{}, fmt.Errorf("create stage dir: %w", err)
		}
		defer func() {
			_ = os.RemoveAll(stageRoot)
		}()
		stageRoot = canonical(stageRoot)
		stagedFile := filepath.Join(stageRoot, rel)
		if err := os.MkdirAll(filepath.Dir(stagedFile), 0o750); err != nil {
			return fixPlan{}, fmt.Errorf("create stage parent dir: %w", err)
		}
		if err := os.WriteFile(stagedFile, []byte(req.documentText), 0o600); err != nil {
			return fixPlan{}, fmt.Errorf("write staged buffer: %w", err)
		}
		scopedReport = rebaseReportRoot(scopedReport, stageRoot, stagedFile)
		effectiveRoot = stageRoot
		targetPath = stagedFile
	}

	tmpFile, err := os.CreateTemp("", "kubescape-lsp-report-*.json")
	if err != nil {
		return fixPlan{}, fmt.Errorf("create temp report: %w", err)
	}
	tmpName := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmpFile.Write(scopedReport); err != nil {
		_ = tmpFile.Close()
		return fixPlan{}, fmt.Errorf("write temp report: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fixPlan{}, fmt.Errorf("close temp report: %w", err)
	}

	osRoot, err := os.OpenRoot(effectiveRoot)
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
		BasePath:        effectiveRoot,
		IncludeControls: req.controlIDs,
	}
	handler, err := fixhandler.NewFixHandlerWithRoot(fixInfo, osRoot)
	if err != nil {
		return fixPlan{}, fmt.Errorf("init fix handler: %w", err)
	}

	targetKey := canonicalKey(targetPath)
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
	if !ok || len(findings) == 0 {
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
	excludeCaps := excludeCapabilities{
		useDocChanges:   s.useDocumentChanges(),
		supportsCreate:  s.canCreateFiles(),
		supportsResolve: s.canResolveCodeActionEdit(),
		onRejected: func(err error) {
			s.rejectedMu.Lock()
			defer s.rejectedMu.Unlock()
			coord.notifyOnce(ctx, &s.lastRejected, err, "Kubescape cannot add an exclusion until the exceptions file is fixed: ", "could not show the exceptions file warning")
		},
	}
	useDocChanges := excludeCaps.useDocChanges

	var actions []protocol.CommandOrCodeAction
	fixActionCount := 0
	if wantQuickFix {
		targetFindings := selectCodeActionFindings(findings, params)
		if len(reportBytes) > 0 {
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
				kind := codeActionKindQuickFixKubescape
				preferred := !placeholder
				actions = append(actions, &protocol.CodeAction{
					Title:       title,
					Kind:        &kind,
					Diagnostics: matchingDiagnosticsForControl(findings, f.ControlID, params),
					IsPreferred: &preferred,
					Edit:        workspaceEditForClient(doc.uri, doc.version, edits, useDocChanges),
				})
				fixActionCount++
			}
		}

		if s.exceptionsPath != "" {
			excludeActions := buildExcludeCodeActions(
				targetFindings,
				findings,
				params,
				s.exceptionsPath,
				s.docs.getByCanonical,
				excludeCaps,
			)
			if len(excludeActions) > 0 {
				if now, stillOpen := s.docs.get(path); !stillOpen || now.openID != doc.openID || now.version != doc.version {
					return nil, nil
				}
				actions = append(actions, excludeActions...)
			}
		}
	}

	if wantFixAll && len(reportBytes) > 0 {
		allControlIDs := uniqueControlIDs(findings)
		explicitFixAll := len(params.Context.Only) > 0 && actionKindMatchesOnly(codeActionKindSourceFixAllKubescape, params.Context.Only)
		if len(allControlIDs) > 0 && (fixActionCount > 1 || explicitFixAll) {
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
					kind := codeActionKindSourceFixAllKubescape
					actions = append(actions, &protocol.CodeAction{
						Title: "Kubescape: Fix all auto-fixable issues",
						Kind:  &kind,
						Edit:  workspaceEditForClient(doc.uri, doc.version, edits, useDocChanges),
					})
				}
			}
		}
	}

	return actions, nil
}

const (
	codeActionKindQuickFixKubescape     protocol.CodeActionKind = protocol.CodeActionKindQuickFix + ".kubescape"
	codeActionKindSourceFixAllKubescape protocol.CodeActionKind = protocol.CodeActionKindSourceFixAll + ".kubescape"
)

func workspaceEditForClient(docURI string, version int32, edits []protocol.TextEdit, useDocumentChanges bool) *protocol.WorkspaceEdit {
	if useDocumentChanges {
		return versionedWorkspaceEdit(docURI, version, edits)
	}
	return &protocol.WorkspaceEdit{
		Changes: map[uri.URI][]protocol.TextEdit{
			uri.URI(docURI): edits,
		},
	}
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
	return actionKindMatchesOnly(codeActionKindQuickFixKubescape, only),
		actionKindMatchesOnly(codeActionKindSourceFixAllKubescape, only)
}

// actionKindMatchesOnly reports whether actionKind satisfies any requested LSP
// hierarchical kind filter in only (exact match, empty filter, or descendant of
// a requested parent kind such as "quickfix", "source", or "source.fixAll").
func actionKindMatchesOnly(actionKind protocol.CodeActionKind, only []protocol.CodeActionKind) bool {
	ks := string(actionKind)
	for _, k := range only {
		rs := string(k)
		if rs == "" || ks == rs || strings.HasPrefix(ks, rs+".") {
			return true
		}
	}
	return false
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

// scopeReportBaseToRoot ensures a multi-root report's report-wide scan base
// does not reject a file located in another workspace folder, and rebases any
// resource whose Source.Path is an ancestor of root (e.g. "/w" with
// "prod/pod.yaml:0" when root is "/w/prod") so resource resolution and
// containment both apply to the resolved file.
func scopeReportBaseToRoot(reportBytes []byte, root, filePath string) []byte {
	var report reporthandlingv2.PostureReport
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		return reportBytes
	}
	canonRoot := canonical(root)
	rootKey := pathKey(canonRoot)
	changed := false
	ctxMeta := &report.Metadata.ContextMetadata
	if ctxMeta.DirectoryContextMetadata != nil {
		base := ctxMeta.DirectoryContextMetadata.BasePath
		if base != "" && !below(rootKey, pathKey(canonical(base))) {
			ctxMeta.DirectoryContextMetadata.BasePath = root
			changed = true
		}
	}
	if ctxMeta.RepoContextMetadata != nil {
		localRoot := ctxMeta.RepoContextMetadata.LocalRootPath
		if localRoot != "" && !below(rootKey, pathKey(canonical(localRoot))) {
			ctxMeta.RepoContextMetadata.LocalRootPath = root
			changed = true
		}
	}
	if ctxMeta.FileContextMetadata != nil {
		fp := ctxMeta.FileContextMetadata.FilePath
		if fp != "" && !below(rootKey, pathKey(canonical(fp))) {
			ctxMeta.FileContextMetadata.FilePath = filePath
			changed = true
		}
	}

	rebasedIDs := make(map[string]string)
	targetKey := canonicalKey(filePath)
	reportBase := ""
	if ctxMeta.DirectoryContextMetadata != nil && ctxMeta.DirectoryContextMetadata.BasePath != "" {
		reportBase = ctxMeta.DirectoryContextMetadata.BasePath
	} else if ctxMeta.RepoContextMetadata != nil && ctxMeta.RepoContextMetadata.LocalRootPath != "" {
		reportBase = ctxMeta.RepoContextMetadata.LocalRootPath
	} else if ctxMeta.FileContextMetadata != nil && ctxMeta.FileContextMetadata.FilePath != "" {
		reportBase = filepath.Dir(ctxMeta.FileContextMetadata.FilePath)
	}

	resourceMatchesTarget := func(res *reporthandling.Resource) bool {
		if res == nil {
			return false
		}
		objMap, ok := res.Object.(map[string]any)
		if !ok {
			return false
		}
		lw := localworkload.NewLocalWorkload(objMap)
		if lw == nil {
			return false
		}
		relPath := lw.GetPath()
		if idx := strings.LastIndex(relPath, ":"); idx > 0 {
			relPath = relPath[:idx]
		}
		if relPath == "" {
			return false
		}
		base := reportBase
		if res.Source != nil && filepath.IsAbs(res.Source.Path) {
			base = res.Source.Path
		}
		if base == "" {
			return false
		}
		return canonicalKey(filepath.Join(base, filepath.FromSlash(relPath))) == targetKey
	}

	rebaseResource := func(res *reporthandling.Resource) {
		if res == nil || res.Source == nil || res.Source.Path == "" {
			return
		}
		canonSrc := canonical(res.Source.Path)
		relAnchor, err := filepath.Rel(canonSrc, canonRoot)
		if err != nil || relAnchor == "." || !filepath.IsLocal(relAnchor) {
			return
		}
		oldID := res.GetID()
		anchorPrefix := filepath.ToSlash(relAnchor) + "/"
		objMap, ok := res.Object.(map[string]any)
		if !ok {
			return
		}
		lw := localworkload.NewLocalWorkload(objMap)
		if lw != nil {
			p := filepath.ToSlash(lw.GetPath())
			if !strings.HasPrefix(p, anchorPrefix) {
				return
			}
			lw.SetPath(strings.TrimPrefix(p, anchorPrefix))
			res.Object = lw.GetObject()
		}
		if res.Source.RelativePath != "" {
			relPath := filepath.ToSlash(res.Source.RelativePath)
			if strings.HasPrefix(relPath, anchorPrefix) {
				res.Source.RelativePath = strings.TrimPrefix(relPath, anchorPrefix)
			}
		}
		res.Source.Path = root
		if newID := res.GetID(); newID != "" && newID != oldID {
			res.ResourceID = newID
			if oldID != "" {
				rebasedIDs[oldID] = newID
			}
		}
		changed = true
	}

	keptIDs := make(map[string]bool)
	filteredResources := make([]reporthandling.Resource, 0, len(report.Resources))
	for i := range report.Resources {
		res := report.Resources[i]
		if !resourceMatchesTarget(&res) {
			changed = true
			continue
		}
		if id := res.GetID(); id != "" {
			keptIDs[id] = true
		}
		rebaseResource(&res)
		filteredResources = append(filteredResources, res)
	}
	report.Resources = filteredResources

	filteredResults := make([]resourcesresults.Result, 0, len(report.Results))
	for i := range report.Results {
		r := report.Results[i]
		matches := keptIDs[r.ResourceID] || resourceMatchesTarget(r.RawResource)
		if !matches {
			changed = true
			continue
		}
		rebaseResource(r.RawResource)
		if newID, ok := rebasedIDs[r.ResourceID]; ok {
			r.ResourceID = newID
		}
		filteredResults = append(filteredResults, r)
	}
	report.Results = filteredResults

	if !changed {
		return reportBytes
	}
	marshaled, err := json.Marshal(&report)
	if err != nil {
		return reportBytes
	}
	return marshaled
}

// rebaseReportRoot rewrites a scoped report's base and resource source paths to
// point at a temporary staging root for an unsaved buffer that does not yet
// exist on disk.
func rebaseReportRoot(reportBytes []byte, toRoot, toFile string) []byte {
	var report reporthandlingv2.PostureReport
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		return reportBytes
	}
	ctxMeta := &report.Metadata.ContextMetadata
	if ctxMeta.DirectoryContextMetadata != nil && ctxMeta.DirectoryContextMetadata.BasePath != "" {
		ctxMeta.DirectoryContextMetadata.BasePath = toRoot
	}
	if ctxMeta.RepoContextMetadata != nil && ctxMeta.RepoContextMetadata.LocalRootPath != "" {
		ctxMeta.RepoContextMetadata.LocalRootPath = toRoot
	}
	if ctxMeta.FileContextMetadata != nil && ctxMeta.FileContextMetadata.FilePath != "" {
		ctxMeta.FileContextMetadata.FilePath = toFile
	}
	for i := range report.Resources {
		if report.Resources[i].Source != nil && report.Resources[i].Source.Path != "" {
			report.Resources[i].Source.Path = toRoot
		}
	}
	for i := range report.Results {
		if report.Results[i].RawResource != nil && report.Results[i].RawResource.Source != nil && report.Results[i].RawResource.Source.Path != "" {
			report.Results[i].RawResource.Source.Path = toRoot
		}
	}
	marshaled, err := json.Marshal(&report)
	if err != nil {
		return reportBytes
	}
	return marshaled
}
