package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/kubescape/v4/core/pkg/remediationverify"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/mark3labs/mcp-go/mcp"
)

// explainFailingResource represents one failing resource and its specific failed paths.
type explainFailingResource struct {
	ResourceID  string   `json:"resource_id,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Name        string   `json:"name,omitempty"`
	Namespace   string   `json:"namespace,omitempty"`
	FilePath    string   `json:"file_path,omitempty"`
	FailedPaths []string `json:"failed_paths"`
}

// explainControlResponse is the output structure for the explain_control tool.
type explainControlResponse struct {
	ControlID          string                    `json:"control_id"`
	Name               string                    `json:"name"`
	Severity           string                    `json:"severity"`
	Description        string                    `json:"description"`
	Remediation        string                    `json:"remediation"`
	AutoFixAvailable   bool                      `json:"auto_fix_available"`
	FailingResources   *[]explainFailingResource `json:"failing_resources,omitempty"`
	Degraded           bool                      `json:"degraded,omitempty"`
	NotEvaluated       bool                      `json:"not_evaluated,omitempty"`
	NotEvaluatedReason string                    `json:"not_evaluated_reason,omitempty"`
	ExcludedResources  int                       `json:"excluded_resources,omitempty"`
	Warning            string                    `json:"warning,omitempty"`
}

func createExplainControlTools(ksServer *KubescapeMcpserver) {
	explainControlTool := mcp.NewTool(
		"explain_control",
		mcp.WithDescription("Explain a Kubescape security control by ID, returning its metadata (name, description, severity, remediation guidance, and whether it has an auto-fix available through kubescape fix) and optionally including failing resources and specific failed paths from a local manifest (path) or an existing posture report JSON (report_path)."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("control_id",
			mcp.Required(),
			mcp.Description("The control ID to explain (e.g. \"C-0017\")."),
		),
		mcp.WithString("path",
			mcp.Description("Optional path to a local YAML manifest file or directory to scan for control failures."),
		),
		mcp.WithString("report_path",
			mcp.Description("Optional path to an existing Kubescape posture report JSON file to extract control failures from."),
		),
		mcp.WithString("base_path",
			mcp.Description("Optional base directory that files referenced in report_path must stay inside."),
		),
	)
	ksServer.s.AddTool(explainControlTool, ksServer.toolHandler(explainControlTool.Name))
}

// ExplainControl handles the explain_control MCP tool invocation.
func (ksServer *KubescapeMcpserver) ExplainControl(ctx context.Context, arguments map[string]any) (*mcp.CallToolResult, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}

	controlID, toolErr := mcpRequiredStringArg(arguments, "control_id")
	if toolErr != nil {
		return toolErr, nil
	}

	path, toolErr := mcpStringArg(arguments, "path")
	if toolErr != nil {
		return toolErr, nil
	}

	reportPath, toolErr := mcpStringArg(arguments, "report_path")
	if toolErr != nil {
		return toolErr, nil
	}

	basePath, toolErr := mcpStringArg(arguments, "base_path")
	if toolErr != nil {
		return toolErr, nil
	}

	if path != "" && reportPath != "" {
		return mcpToolError(ErrCodeInvalidArgument, "path and report_path are mutually exclusive; supply at most one", map[string]any{"argument": "report_path"}), nil
	}
	if path != "" && basePath != "" {
		return mcpToolError(ErrCodeInvalidArgument, "base_path applies only with report_path", map[string]any{"argument": "base_path"}), nil
	}
	if reportPath == "" && basePath != "" {
		return mcpToolError(ErrCodeInvalidArgument, "base_path applies only with report_path", map[string]any{"argument": "base_path"}), nil
	}

	if reportPath != "" {
		if reportPath, toolErr = ksServer.containToWorkspace("report_path", reportPath); toolErr != nil {
			return toolErr, nil
		}
	}
	if basePath != "" {
		if basePath, toolErr = ksServer.containToWorkspace("base_path", basePath); toolErr != nil {
			return toolErr, nil
		}
		resolvedBase, err := resolveRemediationBasePath(basePath)
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument, err.Error(), map[string]any{"argument": "base_path"}), nil
		}
		basePath = resolvedBase
	}
	if path != "" {
		if path, toolErr = ksServer.containToWorkspace("path", path); toolErr != nil {
			return toolErr, nil
		}
	}

	workspaceRoot, closeWorkspaceRoot, err := ksServer.openWorkspaceRoot()
	if err != nil {
		return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("cannot open workspace root: %v", err), nil), nil
	}
	defer closeWorkspaceRoot()

	pg, err := ksServer.readyPolicyGetter(ctx)
	if err != nil {
		return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to get policy getter: %v", err), nil), nil
	}

	control, err := getter.ResolveControl(pg, controlID)
	var ambiguous *getter.AmbiguousControlError
	switch {
	case errors.Is(err, getter.ErrControlNotFound):
		return mcpToolError(classifyScanError(err), fmt.Sprintf("control '%s' not found", strings.TrimSpace(controlID)), map[string]any{"control_id": controlID}), nil
	case errors.As(err, &ambiguous):
		return mcpToolError(ErrCodeInvalidArgument, ambiguous.Error(), map[string]any{"argument": "control_id", "matches": ambiguous.Matches}), nil
	case err != nil:
		return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to resolve control %q: %v", controlID, err), nil), nil
	}

	canonicalID := control.ControlID
	if canonicalID == "" {
		canonicalID = strings.TrimSpace(controlID)
	}

	name := control.GetName()
	if name == "" {
		name = control.Name
	}

	severity := apis.ControlSeverityToString(control.BaseScore)
	if severity == apis.SeverityUnknownString && control.Attributes != nil {
		if s, ok := control.Attributes["severity"].(string); ok && s != "" {
			severity = s
		}
	}

	description := control.Description
	if description == "" && len(control.Rules) > 0 {
		description = control.Rules[0].Description
	}

	remediation := control.Remediation
	if remediation == "" && len(control.Rules) > 0 {
		remediation = control.Rules[0].Remediation
	}

	exactPadding := hasAmbiguousCatalogPadding(pg, canonicalID)
	matchID := normalizeControlID
	if exactPadding {
		matchID = remediationverify.NormalizeControlID
	}

	var failingResources *[]explainFailingResource
	scanFixable := false
	degraded := false
	notEvaluated := false
	notEvaluatedReason := ""
	excludedResources := 0

	if reportPath != "" {
		raw, err := readRemediationReportWithRoot(reportPath, workspaceRoot)
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument, err.Error(), map[string]any{"argument": "report_path"}), nil
		}
		var report reporthandlingv2.PostureReport
		if err := json.Unmarshal(raw, &report); err != nil {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("report_path %q is not a Kubescape posture report JSON: %v", reportPath, err), map[string]any{"argument": "report_path"}), nil
		}
		if !isPostureReport(raw, &report) {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("report_path %q is not a Kubescape posture report JSON", reportPath), map[string]any{"argument": "report_path"}), nil
		}
		_, cov, err := parseRemediationReport(raw, &report)
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("report_path %q has invalid scan coverage: %v", reportPath, err), map[string]any{"argument": "report_path"}), nil
		}
		if cov != nil {
			if cov.Degraded || len(cov.FailedGVRPulls) > 0 || len(cov.PartialGVRPulls) > 0 ||
				len(cov.PolicyDegradations) > 0 || len(cov.SkippedManifests) > 0 {
				degraded = true
			}
			for _, ne := range cov.NotEvaluatedControls {
				if matchID(ne.ControlID) == matchID(canonicalID) {
					notEvaluated = true
					notEvaluatedReason = ne.ReasonString()
					degraded = true
					break
				}
			}
		}
		if !controlInReportScopeWithMatcher(&report, canonicalID, matchID) {
			notEvaluated = true
			if notEvaluatedReason == "" {
				notEvaluatedReason = fmt.Sprintf("control '%s' is outside report scope", canonicalID)
			}
		}
		rsrcs, fixable, excluded := extractFailingResourcesWithMatcher(&report, canonicalID, basePath, matchID)
		failingResources = &rsrcs
		scanFixable = fixable
		excludedResources = excluded
	} else if path != "" {
		var scanKey string
		if rev := pathRevision(path); rev != "" {
			scanKey = explainScanKey(path, canonicalID, rev)
		} else {
			scanKey = explainScanKey(path, canonicalID, fmt.Sprintf("fresh_%d", atomic.AddUint64(&explainFreshScanSeq, 1)))
		}
		v, err := ksServer.doScanChan(ctx, scanKey, func(scanCtx context.Context) (interface{}, error) {
			return iacScanReportFn(ksServer, scanCtx, path, []string{canonicalID})
		})
		if err != nil {
			return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to scan path %q: %v", path, err), nil), nil
		}
		outcome := v.(*iacScanOutcome)
		var report reporthandlingv2.PostureReport
		if err := json.Unmarshal(outcome.ReportJSON, &report); err != nil {
			return mcpToolError(ErrCodeScanFailed, fmt.Sprintf("failed to parse scan report: %v", err), nil), nil
		}
		if outcome.Degraded {
			degraded = true
		}
		for _, ne := range outcome.NotEvaluatedControls {
			if matchID(ne.ControlID) == matchID(canonicalID) {
				notEvaluated = true
				notEvaluatedReason = ne.ReasonString()
				degraded = true
				break
			}
		}
		rsrcs, fixable, excluded := extractFailingResourcesWithMatcher(&report, canonicalID, basePath, matchID)
		failingResources = &rsrcs
		scanFixable = fixable
		excludedResources = excluded
	}

	autoFixAvailable := controlHasAutoFix(control, failingResources != nil, scanFixable)

	var warning string
	if excludedResources > 0 {
		warning = fmt.Sprintf("%d failing resource(s) excluded because file references fall outside base_path", excludedResources)
	}

	response := explainControlResponse{
		ControlID:          canonicalID,
		Name:               name,
		Severity:           severity,
		Description:        description,
		Remediation:        remediation,
		AutoFixAvailable:   autoFixAvailable,
		FailingResources:   failingResources,
		Degraded:           degraded,
		NotEvaluated:       notEvaluated,
		NotEvaluatedReason: notEvaluatedReason,
		ExcludedResources:  excludedResources,
		Warning:            warning,
	}

	responseJSON, err := json.MarshalIndent(response, "", "  ")
	if err != nil {
		return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal explain_control response: %v", err), nil), nil
	}
	return mcp.NewToolResultStructured(response, string(responseJSON)), nil
}

var explainFreshScanSeq uint64

// explainScanKey is the in-flight coalescing key of the scan behind one explain_control call.
func explainScanKey(path, controlID string, revision ...string) string {
	if len(revision) > 0 && revision[0] != "" {
		return fmt.Sprintf("explain_control:%s:%s:%s", url.QueryEscape(path), url.QueryEscape(controlID), url.QueryEscape(revision[0]))
	}
	return fmt.Sprintf("explain_control:%s:%s", url.QueryEscape(path), url.QueryEscape(controlID))
}

// pathRevision computes a reliable revision identifier for regular files based on file
// modification times and sizes. For directories (where scanner inputs may include Terraform,
// Helm, and various manifests whose traversal would be unbounded and uncancellable) or when
// stat fails, it returns an empty revision so a fresh scan key is used under doScanChan.
func pathRevision(target string) string {
	fi, err := os.Stat(target)
	if err != nil || fi.IsDir() {
		return ""
	}
	return fmt.Sprintf("%d_%d", fi.ModTime().UnixNano(), fi.Size())
}

// hasAmbiguousCatalogPadding reports whether pg lists more than one distinct
// control ID sharing the same canonical numeric ID as targetID (for example,
// both C-013 and C-0013). When true, report matching must preserve exact
// padding so those controls never cross-match.
func hasAmbiguousCatalogPadding(pg getter.IPolicyGetter, targetID string) bool {
	if pg == nil {
		return false
	}
	canon := fixhandler.NormalizeControlID(targetID)
	if canon == "" {
		return false
	}
	entries, err := pg.ListControls()
	if err != nil {
		return false
	}
	seen := make(map[string]struct{}, 2)
	for _, entry := range entries {
		id := remediationverify.NormalizeControlID(strings.SplitN(entry, "|", 2)[0])
		if id == "" || fixhandler.NormalizeControlID(id) != canon {
			continue
		}
		seen[id] = struct{}{}
		if len(seen) > 1 {
			return true
		}
	}
	return false
}

// controlInReportScope reports whether targetControlID was evaluated in report,
// checking both SummaryDetails and Results.
func controlInReportScope(report *reporthandlingv2.PostureReport, targetControlID string) bool {
	return controlInReportScopeWithMatcher(report, targetControlID, normalizeControlID)
}

func controlInReportScopeWithMatcher(report *reporthandlingv2.PostureReport, targetControlID string, matchID func(string) string) bool {
	norm := matchID(targetControlID)
	for id := range report.SummaryDetails.Controls {
		if matchID(id) == norm {
			return true
		}
	}
	for i := range report.SummaryDetails.Frameworks {
		for id := range report.SummaryDetails.Frameworks[i].Controls {
			if matchID(id) == norm {
				return true
			}
		}
	}
	for i := range report.Results {
		for _, ctrl := range report.Results[i].AssociatedControls {
			if matchID(ctrl.ControlID) == norm || matchID(ctrl.GetID()) == norm {
				return true
			}
		}
	}
	return false
}

// canonicalControlIDFromSummary resolves the canonical control ID from report summary
// (Controls or Frameworks), matching normalized IDs. If not found in summary,
// it returns controlID as fallback.
func canonicalControlIDFromSummary(summary *reportsummary.SummaryDetails, controlID string) string {
	return canonicalControlIDFromSummaryWithMatcher(summary, controlID, normalizeControlID)
}

func canonicalControlIDFromSummaryWithMatcher(summary *reportsummary.SummaryDetails, controlID string, matchID func(string) string) string {
	if summary == nil {
		return controlID
	}
	norm := matchID(controlID)
	if norm == "" {
		return controlID
	}
	for id, ctrl := range summary.Controls {
		if matchID(id) == norm || matchID(ctrl.GetID()) == norm {
			if id != "" {
				return id
			}
			return ctrl.GetID()
		}
	}
	for i := range summary.Frameworks {
		for id, ctrl := range summary.Frameworks[i].Controls {
			if matchID(id) == norm || matchID(ctrl.GetID()) == norm {
				if id != "" {
					return id
				}
				return ctrl.GetID()
			}
		}
	}
	return controlID
}

// isPostureReport checks whether raw JSON bytes or the decoded report match the structure of a Kubescape posture report.
func isPostureReport(raw []byte, report *reporthandlingv2.PostureReport) bool {
	if diff.ReportKindOfJSON(raw) == diff.PostureReport {
		return true
	}
	if report != nil {
		if len(report.Results) > 0 || len(report.Resources) > 0 || report.ReportID != "" || report.ClusterName != "" || !report.ReportGenerationTime.IsZero() {
			return true
		}
	}
	return false
}

// extractFailingResources searches a PostureReport for resources that failed the given control,
// collecting the unique failed paths for each resource and checking if any rule provides a FixPath.
// If basePath is non-empty, file references that escape basePath are rejected.
func extractFailingResources(report *reporthandlingv2.PostureReport, targetControlID, basePath string) ([]explainFailingResource, bool, int) {
	return extractFailingResourcesWithMatcher(report, targetControlID, basePath, normalizeControlID)
}

func extractFailingResourcesWithMatcher(report *reporthandlingv2.PostureReport, targetControlID, basePath string, matchID func(string) string) ([]explainFailingResource, bool, int) {
	resourcesMap := make(map[string]*reporthandling.Resource)
	for i := range report.Resources {
		resourcesMap[report.Resources[i].GetID()] = &report.Resources[i]
	}
	for i := range report.Results {
		if report.Results[i].RawResource != nil {
			resourcesMap[report.Results[i].RawResource.GetID()] = report.Results[i].RawResource
		}
	}

	byResourceID := make(map[string]*explainFailingResource)
	rejectedResourceIDs := make(map[string]bool)
	hasFixPath := false
	normTargetID := matchID(targetControlID)
	canonicalTargetID := canonicalControlIDFromSummaryWithMatcher(&report.SummaryDetails, targetControlID, matchID)
	if canonicalTargetID == "" {
		canonicalTargetID = targetControlID
	}

	for i := range report.Results {
		resResult := &report.Results[i]
		if rejectedResourceIDs[resResult.ResourceID] {
			continue
		}

		rawRes := resResult.RawResource
		if rawRes == nil {
			rawRes = resourcesMap[resResult.ResourceID]
		}

		for j := range resResult.AssociatedControls {
			ctrl := &resResult.AssociatedControls[j]
			if matchID(ctrl.ControlID) != normTargetID && matchID(ctrl.GetID()) != normTargetID {
				continue
			}

			canonicalID := canonicalTargetID
			if canonicalID == "" || canonicalID == targetControlID {
				if id := canonicalControlIDFromSummaryWithMatcher(&report.SummaryDetails, ctrl.GetID(), matchID); id != "" {
					canonicalID = id
				}
			}

			canonicalCtrl := *ctrl
			canonicalCtrl.SetID(canonicalID)
			canonicalCtrl.ControlID = canonicalID

			if !cautils.ControlStatus(&report.SummaryDetails, &canonicalCtrl).IsFailed() {
				continue
			}

			failedCtrl := cautils.FailedRules(&report.SummaryDetails, canonicalCtrl)

			entry, exists := byResourceID[resResult.ResourceID]
			if !exists {
				entry = &explainFailingResource{
					ResourceID:  resResult.ResourceID,
					FailedPaths: make([]string, 0),
				}
				if rawRes != nil {
					entry.Kind = rawRes.GetKind()
					entry.Name = rawRes.GetName()
					entry.Namespace = rawRes.GetNamespace()
					var sourcePathFile string
					if obj := rawRes.GetObject(); obj != nil {
						if sp, ok := obj["sourcePath"].(string); ok && sp != "" {
							if filePath, _, err := getFilePathAndIndex(sp); err == nil {
								sp = filePath
							}
							sourcePathFile = sp
						}
					}

					src := rawRes.GetSource()
					if src != nil && src.RelativePath != "" {
						entry.FilePath = src.RelativePath
					} else if sourcePathFile != "" {
						entry.FilePath = sourcePathFile
					} else if src != nil && src.Path != "" {
						entry.FilePath = src.Path
					}

					if entry.FilePath != "" {
						var rejected bool
						entry.FilePath, rejected = selectExtractedFilePath(entry.FilePath, src, report, basePath)
						if rejected {
							rejectedResourceIDs[resResult.ResourceID] = true
							break
						}
					}
				}

				// Scans store relative paths with the OS separator, so answer with '/'
				// on every OS, with or without base_path.
				if !filepath.IsAbs(entry.FilePath) {
					entry.FilePath = filepath.ToSlash(entry.FilePath)
				}

				byResourceID[resResult.ResourceID] = entry
			}

			seenPaths := make(map[string]bool)
			for _, p := range entry.FailedPaths {
				seenPaths[p] = true
			}

			for _, rule := range failedCtrl.ResourceAssociatedRules {
				for _, p := range rule.Paths {
					// PosturePaths.ResourceID names the resource the remediation applies to;
					// skip paths that remediate another resource.
					if p.ResourceID != "" && p.ResourceID != resResult.ResourceID {
						continue
					}
					if isFixableResource(report, rawRes) && p.FixPath.Path != "" && fixhandler.FixPathToValidYamlExpression(p.FixPath.Path, p.FixPath.Value, 0) != "" {
						hasFixPath = true
					}
					if !fixhandler.IsClusterPostureReport(report) && isFixableResource(report, rawRes) && fixhandler.CanRemoveField(rawRes, p.DeletePath) {
						hasFixPath = true
					}
					for _, candidate := range []string{p.FailedPath, p.FixPath.Path, p.DeletePath, p.ReviewPath} {
						candidate = normalizeFailedPath(candidate)
						if candidate != "" && !seenPaths[candidate] {
							seenPaths[candidate] = true
							entry.FailedPaths = append(entry.FailedPaths, candidate)
						}
					}
				}
			}
		}
	}

	result := make([]explainFailingResource, 0, len(byResourceID))
	for _, entry := range byResourceID {
		sort.Strings(entry.FailedPaths)
		result = append(result, *entry)
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].ResourceID != result[j].ResourceID {
			return result[i].ResourceID < result[j].ResourceID
		}
		return result[i].Name < result[j].Name
	})

	return result, hasFixPath, len(rejectedResourceIDs)
}

// controlHasAutoFix checks if auto-fix is available for the control. When local scan context
// is supplied, resource eligibility determines the result. When no scan context is supplied,
// it falls back to checking whether control metadata declares auto-fix capability.
func controlHasAutoFix(ctrl *reporthandling.Control, hasScanContext bool, scanFixable bool) bool {
	if hasScanContext {
		return scanFixable
	}
	if ctrl == nil {
		return false
	}
	if ctrl.Attributes != nil {
		for k, v := range ctrl.Attributes {
			if strings.EqualFold(k, "controlTypeTags") && isSmartRemediationTag(v) {
				return true
			}
			if strings.EqualFold(k, "smartRemediation") {
				if b, ok := v.(bool); ok && b {
					return true
				}
				if s, ok := v.(string); ok && strings.EqualFold(s, "true") {
					return true
				}
			}
		}
	}
	for _, rule := range ctrl.Rules {
		if rule.Attributes != nil {
			for k, v := range rule.Attributes {
				if strings.EqualFold(k, "controlTypeTags") && isSmartRemediationTag(v) {
					return true
				}
				if strings.EqualFold(k, "smartRemediation") {
					if b, ok := v.(bool); ok && b {
						return true
					}
					if s, ok := v.(string); ok && strings.EqualFold(s, "true") {
						return true
					}
				}
			}
		}
	}
	return false
}

func isSmartRemediationTag(val any) bool {
	switch v := val.(type) {
	case string:
		return strings.EqualFold(v, "smartRemediation")
	case []string:
		for _, s := range v {
			if strings.EqualFold(s, "smartRemediation") {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.EqualFold(s, "smartRemediation") {
				return true
			}
		}
	}
	return false
}

// reportScanRoot extracts the root directory of a posture report, where available.
func reportScanRoot(report *reporthandlingv2.PostureReport) string {
	if report == nil {
		return ""
	}
	switch report.Metadata.ScanMetadata.ScanningTarget {
	case reporthandlingv2.GitLocal:
		if repo := report.Metadata.ContextMetadata.RepoContextMetadata; repo != nil {
			return repo.LocalRootPath
		}
	case reporthandlingv2.Directory:
		if dir := report.Metadata.ContextMetadata.DirectoryContextMetadata; dir != nil {
			return dir.BasePath
		}
	case reporthandlingv2.File:
		if file := report.Metadata.ContextMetadata.FileContextMetadata; file != nil {
			return cautils.FileScanRootPath(file.FilePath)
		}
	}
	return ""
}

// joinPathNoClean joins a base directory and a relative path without lexical cleaning,
// preserving component-by-component symlink traversal for ResolveContainedPath.
func joinPathNoClean(base, rel string) string {
	if base == "" {
		return rel
	}
	if rel == "" {
		return base
	}
	return strings.TrimSuffix(base, string(filepath.Separator)) + string(filepath.Separator) + strings.TrimPrefix(rel, string(filepath.Separator))
}

func normalizeReportPath(p string) string {
	return filepath.ToSlash(strings.ReplaceAll(p, `\`, "/"))
}

func reportPathRoot(src *reporthandling.Source, report *reporthandlingv2.PostureReport, entryPath string) string {
	if src != nil && src.Path != "" && normalizeReportPath(src.Path) != normalizeReportPath(entryPath) {
		return src.Path
	}
	return reportScanRoot(report)
}

func reportPathCandidate(entryPath, root string) string {
	if entryPath == "" {
		return ""
	}
	if filepath.IsAbs(entryPath) || root == "" {
		return entryPath
	}
	return joinPathNoClean(root, entryPath)
}

func extractedPathExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func reportRootAvailable(root string) bool {
	if root == "" {
		return false
	}
	info, err := os.Stat(root)
	return err == nil && info.IsDir()
}

func resolveExtractedPathCandidate(basePath, entryPath, root string) (string, string, bool) {
	checkPath := reportPathCandidate(entryPath, root)
	if checkPath == "" {
		return "", "", false
	}
	resolved, err := pathcontainment.ResolveContainedPath(basePath, checkPath)
	if err != nil {
		return "", "", false
	}
	rel, err := filepath.Rel(basePath, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return resolved, "", true
	}
	return resolved, rel, true
}

// selectExtractedFilePath keeps a path as written when it exists under the
// recorded root (for example a POSIX file name containing a literal backslash),
// and uses the slash-normalized form only when the raw path does not exist and
// the normalized path does.
func selectExtractedFilePath(entryPath string, src *reporthandling.Source, report *reporthandlingv2.PostureReport, basePath string) (string, bool) {
	root := reportPathRoot(src, report, entryPath)
	if basePath == "" {
		return selectExtractedFilePathWithoutBase(entryPath, root), false
	}

	resolved, rel, ok := resolveExtractedPathCandidate(basePath, entryPath, root)
	if !ok {
		return "", true
	}
	if extractedPathExists(resolved) {
		if rel != "" {
			return rel, false
		}
		return entryPath, false
	}

	normalizedPath := normalizeReportPath(entryPath)
	normalizedRoot := normalizeReportPath(root)
	if normalizedPath != entryPath || normalizedRoot != root {
		normResolved, normRel, normOK := resolveExtractedPathCandidate(basePath, normalizedPath, normalizedRoot)
		if normOK && extractedPathExists(normResolved) {
			if normRel != "" {
				return normRel, false
			}
			return normalizedPath, false
		}
	}

	if rel != "" {
		return rel, false
	}
	return entryPath, false
}

func selectExtractedFilePathWithoutBase(entryPath, root string) string {
	if extractedPathExists(reportPathCandidate(entryPath, root)) {
		return entryPath
	}
	normalizedPath := normalizeReportPath(entryPath)
	normalizedRoot := normalizeReportPath(root)
	if normalizedPath != entryPath || normalizedRoot != root {
		if extractedPathExists(reportPathCandidate(normalizedPath, normalizedRoot)) {
			return normalizedPath
		}
	}
	if reportRootAvailable(root) {
		return entryPath
	}
	return normalizedPath
}

// normalizeFailedPath strips an "=<expected>" suffix that some FailedPath
// values carry (e.g. "spec.securityContext.runAsNonRoot=true") outside of
// quoted path components, so YAML locations are returned cleanly and deduplicated
// against unsuffixed paths without truncating quoted keys like spec.options."a=b".
func normalizeFailedPath(p string) string {
	inQuotes := false
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			if inQuotes && i+1 < len(p) {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		case '=':
			if !inQuotes {
				return p[:i]
			}
		}
	}
	return p
}

func getPathFromRawResource(obj map[string]any) string {
	if obj == nil {
		return ""
	}
	if localworkload.IsTypeLocalWorkload(obj) {
		localwork := localworkload.NewLocalWorkload(obj)
		return localwork.GetPath()
	} else if objectsenvelopes.IsTypeRegoResponseVector(obj) {
		regoResponseVectorObject := objectsenvelopes.NewRegoResponseVectorObject(obj)
		for _, relatedObject := range regoResponseVectorObject.GetRelatedObjects() {
			if localworkload.IsTypeLocalWorkload(relatedObject.GetObject()) {
				return relatedObject.(*localworkload.LocalWorkload).GetPath()
			}
		}
	}
	if sp, ok := obj["sourcePath"].(string); ok && sp != "" {
		return sp
	}
	return ""
}

func getFilePathAndIndex(filePathWithIndex string) (string, int, error) {
	volume := filepath.VolumeName(filePathWithIndex)
	pathWithoutVolume := filePathWithIndex[len(volume):]

	lastColon := strings.LastIndex(pathWithoutVolume, ":")
	if lastColon == -1 {
		return "", 0, fmt.Errorf("expected to find ':' in file path")
	}
	lastColon += len(volume)

	filePath := filePathWithIndex[:lastColon]
	indexStr := filePathWithIndex[lastColon+1:]
	if indexStr == "" {
		return "", 0, fmt.Errorf("empty document index in %q", filePathWithIndex)
	}
	for i := 0; i < len(indexStr); i++ {
		if indexStr[i] < '0' || indexStr[i] > '9' {
			return "", 0, fmt.Errorf("invalid document index %q", indexStr)
		}
	}

	documentIndex, err := strconv.Atoi(indexStr)
	if err != nil {
		return "", 0, err
	}

	return filePath, documentIndex, nil
}

// isFixableResource reports whether kubescape fix can remediate this resource.
// For cluster scans, kubescape fix plans and renders manifest changes directly from
// the scanned cluster object without requiring a local file source. For local scans,
// it requires an eligible YAML or JSON manifest file and a usable manifest reference
// (sourcePath with document index) that the fix engine can mutate.
func isFixableResource(report *reporthandlingv2.PostureReport, rawRes *reporthandling.Resource) bool {
	if rawRes == nil {
		return false
	}
	if fixhandler.IsClusterPostureReport(report) {
		return true
	}
	src := rawRes.GetSource()
	if src == nil {
		return false
	}
	ft := strings.ToUpper(strings.TrimSpace(src.FileType))
	isYamlOrJson := false
	if ft == reporthandling.SourceTypeYaml || ft == reporthandling.SourceTypeJson || ft == "YML" {
		isYamlOrJson = true
	} else if ft == "" {
		ext := strings.ToLower(filepath.Ext(src.RelativePath))
		if ext == "" {
			ext = strings.ToLower(filepath.Ext(src.Path))
		}
		isYamlOrJson = ext == ".yaml" || ext == ".yml" || ext == ".json"
	}
	if !isYamlOrJson {
		return false
	}

	// For local reports, kubescape fix requires a usable manifest reference
	// on the resource before it can plan and apply fixes.
	reportedPath := getPathFromRawResource(rawRes.GetObject())
	if reportedPath == "" {
		return false
	}
	if _, _, err := getFilePathAndIndex(reportedPath); err != nil {
		return false
	}
	return true
}
