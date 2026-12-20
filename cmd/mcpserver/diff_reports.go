package mcpserver

import (
	"context"
	"errors"
	"fmt"

	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/mark3labs/mcp-go/mcp"
)

// Change buckets are paged like every other list-style MCP tool, so a diff
// with thousands of changes does not return them all at once.
const (
	defaultDiffChangesLimit = 100
	maxDiffChangesLimit     = 500
)

// diffReportsResult is the structured payload returned by diff_reports. Only
// one of Posture or Vulnerability is set, matching Kind, so each report kind
// keeps its own existing shape instead of being forced into a shared schema.
type diffReportsResult struct {
	Kind          string             `json:"kind"`
	BaseReport    string             `json:"base_report"`
	HeadReport    string             `json:"head_report"`
	Counts        diffReportsCounts  `json:"counts"`
	Paging        diffReportsPaging  `json:"paging"`
	Posture       *postureDiff       `json:"posture,omitempty"`
	Vulnerability *vulnerabilityDiff `json:"vulnerability,omitempty"`
}

// diffReportsCounts gives the size of every bucket, so the caller knows how
// many unchanged findings there are even when the list itself is left out.
type diffReportsCounts struct {
	New          int `json:"new"`
	Resolved     int `json:"resolved"`
	Unchanged    int `json:"unchanged"`
	Incomparable int `json:"incomparable"`
}

// diffReportsPaging reports how a change bucket was cut. Counts always holds
// the full size of every bucket, so a caller can tell how many entries a page
// left out without asking for the next page.
type diffReportsPaging struct {
	Limit      int  `json:"limit"`
	Offset     int  `json:"offset"`
	Truncated  bool `json:"truncated"`
	NextOffset *int `json:"next_offset,omitempty"`
}

// postureDiff and vulnerabilityDiff are the change sets as returned by the
// tool. The outer Unchanged field hides the embedded one when marshalled, and
// is nil (so left out) unless the caller asked for it: findings that failed
// in both reports usually outnumber the changes by far, and are rarely what
// the caller wants to read.
type postureDiff struct {
	*diff.ChangeSet
	Unchanged *[]diff.ControlChange `json:"unchanged,omitempty"`
}

type vulnerabilityDiff struct {
	*diff.VulnerabilityChangeSet
	Unchanged *[]diff.VulnerabilityChange `json:"unchanged,omitempty"`
}

// reportKindLabel renders a diff.ReportKind as the lowercase string used in
// tool output and error details.
func reportKindLabel(kind diff.ReportKind) string {
	switch kind {
	case diff.PostureReport:
		return "posture"
	case diff.VulnerabilityReport:
		return "vulnerability"
	default:
		return "unreadable"
	}
}

// createDiffReportsTools registers diff_reports, which compares two
// already-produced Kubescape scan reports the same way "kubescape diff"
// does: it reuses diff.CompareReports to detect each report's kind and
// dispatch to the matching comparison routine, rather than hardcoding the
// posture path or reimplementing the CLI's dispatch logic.
func createDiffReportsTools(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool(
		"diff_reports",
		mcp.WithDescription("Compare two already-produced Kubescape scan report files (JSON) and return what changed, reusing the same comparison engine as \"kubescape diff\"/--baseline. Works for posture reports (kubescape scan --format json), reporting new, resolved, unchanged, and incomparable control failures, and for image vulnerability reports (kubescape scan image --format json), reporting new, resolved, and unchanged CVEs. Unchanged findings are only counted unless include_unchanged is true. Both reports must be the same kind; comparing a posture report against a vulnerability report is rejected rather than silently treated as comparable."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("base_report", mcp.Required(), mcp.Description("Path to the baseline/base Kubescape scan report JSON file")),
		mcp.WithString("head_report", mcp.Required(), mcp.Description("Path to the current/head Kubescape scan report JSON file")),
		mcp.WithBoolean("include_unchanged", mcp.Description("Also list the findings that are the same in both reports (default false; counts.unchanged always gives their number)")),
		mcp.WithString("min_severity", mcp.Description("Minimum finding severity to include: Critical, High, Medium, Low (optional)")),
		mcp.WithNumber("limit", mcp.Description("Maximum changes returned per bucket (new, resolved, incomparable, and unchanged when included); optional, default 100, max 500. counts always reports the full size of every bucket")),
		mcp.WithNumber("offset", mcp.Description("Number of changes to skip in every bucket; pass the previous response's paging.next_offset to get the next page (optional, default 0)")),
	)

	ksServer.s.AddTool(tool, func(_ context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok || args == nil {
			args = map[string]any{}
		}

		baseReport, toolErr := mcpRequiredStringArg(args, "base_report")
		if toolErr != nil {
			return toolErr, nil
		}
		headReport, toolErr := mcpRequiredStringArg(args, "head_report")
		if toolErr != nil {
			return toolErr, nil
		}

		includeUnchanged, toolErr := mcpBoolArg(args, "include_unchanged")
		if toolErr != nil {
			return toolErr, nil
		}
		minSeverity, toolErr := parseSeverityValue(args, "min_severity")
		if toolErr != nil {
			return toolErr, nil
		}
		limit := defaultDiffChangesLimit
		if requestedLimit, set, argErr := mcpIntArg(args, "limit"); argErr != nil {
			return argErr, nil
		} else if set {
			if requestedLimit < 1 || requestedLimit > maxDiffChangesLimit {
				return mcpToolError(ErrCodeInvalidArgument,
					fmt.Sprintf("limit must be between 1 and %d", maxDiffChangesLimit),
					map[string]any{"argument": "limit"}), nil
			}
			limit = requestedLimit
		}
		offset, _, toolErr := mcpIntArg(args, "offset")
		if toolErr != nil {
			return toolErr, nil
		}
		if offset < 0 {
			return mcpToolError(ErrCodeInvalidArgument, "offset must not be negative", map[string]any{"argument": "offset"}), nil
		}
		workspaceRoot, closeWorkspaceRoot, err := ksServer.openWorkspaceRoot()
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("cannot open workspace root: %v", err), nil), nil
		}
		defer closeWorkspaceRoot()

		// Both reports are read from disk, so they are confined to the
		// workspace like every other path a tool reads.
		baseReportPath, toolErr := ksServer.containToWorkspace("base_report", baseReport)
		if toolErr != nil {
			return toolErr, nil
		}
		headReportPath, toolErr := ksServer.containToWorkspace("head_report", headReport)
		if toolErr != nil {
			return toolErr, nil
		}

		var kind diff.ReportKind
		var postureChangeSet *diff.ChangeSet
		var vulnerabilityChangeSet *diff.VulnerabilityChangeSet
		var baseKind, headKind diff.ReportKind
		if workspaceRoot != nil {
			baseJSON, readErr := readFileUnderRoot(workspaceRoot, baseReportPath, diff.MaxReportSize)
			if readErr != nil {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("failed to read base_report: %v", readErr), map[string]any{"argument": "base_report"}), nil
			}
			headJSON, readErr := readFileUnderRoot(workspaceRoot, headReportPath, diff.MaxReportSize)
			if readErr != nil {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("failed to read head_report: %v", readErr), map[string]any{"argument": "head_report"}), nil
			}
			baseKind, headKind = diff.ReportKindOfJSON(baseJSON), diff.ReportKindOfJSON(headJSON)
			kind, postureChangeSet, vulnerabilityChangeSet, err = diff.CompareReportsFromJSON(baseJSON, headJSON, diff.Options{})
		} else {
			kind, postureChangeSet, vulnerabilityChangeSet, err = diff.CompareReports(baseReportPath, headReportPath, diff.Options{})
			baseKind, headKind = diff.ReportKindOf(baseReportPath), diff.ReportKindOf(headReportPath)
		}
		if err != nil {
			if errors.Is(err, diff.ErrMixedReportKinds) {
				return mcpToolError(ErrCodeInvalidArgument, err.Error(), map[string]any{
					"base_report_kind": reportKindLabel(baseKind),
					"head_report_kind": reportKindLabel(headKind),
				}), nil
			}
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("failed to compare reports: %v", err), nil), nil
		}

		result := diffReportsResult{
			Kind:       reportKindLabel(kind),
			BaseReport: baseReport,
			HeadReport: headReport,
		}
		if postureChangeSet != nil {
			if minSeverity != "" {
				postureChangeSet.New = diff.FilterBySeverity(postureChangeSet.New, minSeverity)
				postureChangeSet.Resolved = diff.FilterBySeverity(postureChangeSet.Resolved, minSeverity)
				postureChangeSet.Unchanged = diff.FilterBySeverity(postureChangeSet.Unchanged, minSeverity)
				postureChangeSet.Incomparable = diff.FilterBySeverity(postureChangeSet.Incomparable, minSeverity)
			}
			result.Counts = diffReportsCounts{
				New:          len(postureChangeSet.New),
				Resolved:     len(postureChangeSet.Resolved),
				Unchanged:    len(postureChangeSet.Unchanged),
				Incomparable: len(postureChangeSet.Incomparable),
			}
			result.Posture = &postureDiff{ChangeSet: postureChangeSet}
			if includeUnchanged {
				unchanged := append([]diff.ControlChange{}, postureChangeSet.Unchanged...)
				result.Posture.Unchanged = &unchanged
			}
		}
		if vulnerabilityChangeSet != nil {
			if minSeverity != "" {
				vulnerabilityChangeSet.New = diff.FilterVulnerabilitiesBySeverity(vulnerabilityChangeSet.New, minSeverity)
				vulnerabilityChangeSet.Resolved = diff.FilterVulnerabilitiesBySeverity(vulnerabilityChangeSet.Resolved, minSeverity)
				vulnerabilityChangeSet.Unchanged = diff.FilterVulnerabilitiesBySeverity(vulnerabilityChangeSet.Unchanged, minSeverity)
			}
			result.Counts = diffReportsCounts{
				New:       len(vulnerabilityChangeSet.New),
				Resolved:  len(vulnerabilityChangeSet.Resolved),
				Unchanged: len(vulnerabilityChangeSet.Unchanged),
			}
			result.Vulnerability = &vulnerabilityDiff{VulnerabilityChangeSet: vulnerabilityChangeSet}
			if includeUnchanged {
				unchanged := append([]diff.VulnerabilityChange{}, vulnerabilityChangeSet.Unchanged...)
				result.Vulnerability.Unchanged = &unchanged
			}
		}

		result.Paging = pageDiffReports(&result, limit, offset)

		resBytes, err := jsonMarshal(result)
		if err != nil {
			return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil), nil
		}
		return mcp.NewToolResultStructured(result, string(resBytes)), nil
	})
}

// pageDiffReports cuts every returned bucket to the same window and reports
// whether any bucket still has entries past it. Buckets are independent, so
// the window is applied to each of them rather than to one merged sequence:
// the shape of the response stays the same for every page. Unchanged is only
// present when the caller asked for it, and is paged with the others.
func pageDiffReports(result *diffReportsResult, limit, offset int) diffReportsPaging {
	paging := diffReportsPaging{Limit: limit, Offset: offset}
	if result.Posture != nil {
		cs := result.Posture.ChangeSet
		cs.New = pageDiffBucket(cs.New, limit, offset, &paging)
		cs.Resolved = pageDiffBucket(cs.Resolved, limit, offset, &paging)
		cs.Incomparable = pageDiffBucket(cs.Incomparable, limit, offset, &paging)
		if result.Posture.Unchanged != nil {
			unchanged := pageDiffBucket(*result.Posture.Unchanged, limit, offset, &paging)
			result.Posture.Unchanged = &unchanged
		}
	}
	if result.Vulnerability != nil {
		vs := result.Vulnerability.VulnerabilityChangeSet
		vs.New = pageDiffBucket(vs.New, limit, offset, &paging)
		vs.Resolved = pageDiffBucket(vs.Resolved, limit, offset, &paging)
		if result.Vulnerability.Unchanged != nil {
			unchanged := pageDiffBucket(*result.Vulnerability.Unchanged, limit, offset, &paging)
			result.Vulnerability.Unchanged = &unchanged
		}
	}
	if paging.Truncated {
		next := offset + limit
		paging.NextOffset = &next
	}
	return paging
}

// pageDiffBucket returns items[offset:offset+limit] and records in paging
// whether the bucket has entries past that window.
func pageDiffBucket[T any](items []T, limit, offset int, paging *diffReportsPaging) []T {
	if offset >= len(items) {
		return items[len(items):]
	}
	end := min(offset+limit, len(items))
	if end < len(items) {
		paging.Truncated = true
	}
	return items[offset:end]
}
