package resultshandling

import (
	"strings"

	"github.com/anchore/grype/grype/match"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// ApplySeverityFilters removes controls from the OPASessionObj that fall outside the
// [minSeverity, maxSeverity] range. Both bounds are inclusive. An empty string
// disables that bound. Controls removed here are also removed from every
// per-resource associated-control list so the report stays consistent, and the
// per-namespace rollup is rebuilt from the retained controls so the namespace
// view agrees with the recomputed cluster and framework scores.
func ApplySeverityFilters(sessionObj *cautils.OPASessionObj, minSeverity, maxSeverity string) {
	if sessionObj == nil || sessionObj.Report == nil {
		return
	}
	if minSeverity == "" && maxSeverity == "" {
		return
	}

	minRank := severityRankFromString(minSeverity)
	maxRank := apis.SeverityCritical
	if maxSeverity != "" {
		maxRank = severityRankFromString(maxSeverity)
	}

	retained := make(map[string]struct{}, len(sessionObj.Report.SummaryDetails.Controls))
	for id, control := range sessionObj.Report.SummaryDetails.Controls {
		rank := apis.ControlSeverityToInt(control.GetScoreFactor())
		if rank == apis.SeverityUnknown || rank < minRank || rank > maxRank {
			delete(sessionObj.Report.SummaryDetails.Controls, id)
		} else {
			retained[id] = struct{}{}
		}
	}

	for i := range sessionObj.Report.SummaryDetails.Frameworks {
		controls := sessionObj.Report.SummaryDetails.Frameworks[i].Controls
		if len(controls) == 0 {
			continue
		}
		filtered := make(reportsummary.ControlSummaries, len(controls))
		for id, ctrl := range controls {
			if _, ok := retained[id]; ok {
				filtered[id] = ctrl
			}
		}
		sessionObj.Report.SummaryDetails.Frameworks[i].Controls = filtered
	}

	for id, result := range sessionObj.ResourcesResult {
		ac := make([]resourcesresults.ResourceAssociatedControl, 0, len(result.AssociatedControls))
		for _, ctrl := range result.AssociatedControls {
			if _, ok := retained[ctrl.GetID()]; ok {
				ac = append(ac, ctrl)
			}
		}
		result.AssociatedControls = ac
		sessionObj.ResourcesResult[id] = result
	}

	recomputeSummaryDetails(sessionObj)

	// NamespaceSummaries was built during policy processing over the full
	// control set; rebuild it from the retained controls so the namespace
	// table no longer counts controls the filtered report no longer contains.
	// The rebuild inherits each control's final cluster-computed score as-is,
	// keeping the timed-out-control semantics agreed in #2424 unchanged.
	sessionObj.NamespaceSummaries = cautils.BuildNamespaceSummariesFromCatalog(sessionObj.Report.SummaryDetails.Controls, sessionObj.GetCatalog())
}

// recomputeSummaryDetails refreshes every derived summary field that was
// computed against the full control set before severity filtering. After
// ApplySeverityFilters removes lower-severity controls, the compliance score,
// framework compliance scores and severity counters would otherwise describe
// controls that are no longer present in the report. The risk score
// (SummaryDetails.Score) is deliberately left unrecomputed: it is a
// WCS-weighted aggregate whose weights are not available at filter time, so a
// plain average would not reproduce it.
func recomputeSummaryDetails(sessionObj *cautils.OPASessionObj) {
	if sessionObj == nil || sessionObj.Report == nil {
		return
	}
	summary := &sessionObj.Report.SummaryDetails

	// A control that timed out or failed counts as 0, as the processor's
	// reweighting counted it, whatever partial score it carries: the filtered
	// report must not score higher than the full one for the same controls.
	scored := func(id string, ctrl reportsummary.IControlSummary) float32 {
		if _, zero := sessionObj.ZeroScoredControls[id]; zero {
			return 0
		}
		if score := ctrl.GetComplianceScore(); score > 0 {
			return score
		}
		return 0
	}

	ids := make([]string, 0, len(summary.Controls))
	for id := range summary.Controls {
		ids = append(ids, id)
	}
	summary.ComplianceScore = cautils.MeanScore(ids, func(id string) float32 {
		ctrl := summary.Controls[id]
		return scored(id, &ctrl)
	})

	for i := range summary.Frameworks {
		controls := summary.Frameworks[i].Controls
		fIDs := make([]string, 0, len(controls))
		for id := range controls {
			if _, ok := summary.Controls[id]; ok {
				fIDs = append(fIDs, id)
			}
		}
		summary.Frameworks[i].ComplianceScore = cautils.MeanScore(fIDs, func(id string) float32 {
			ctrl := controls[id]
			return scored(id, &ctrl)
		})
	}

	summary.ControlsSeverityCounters = reportsummary.SeverityCounters{}
	for _, ctrl := range summary.Controls {
		if ctrl.GetStatus().IsFailed() {
			summary.ControlsSeverityCounters.Increase(apis.ControlSeverityToString(ctrl.GetScoreFactor()), 1)
		}
	}

	recomputeStatusCounters(summary)

	summary.ResourcesSeverityCounters = reportsummary.SeverityCounters{}
	for _, result := range sessionObj.ResourcesResult {
		if !cautils.ResourceStatus(summary, &result).IsFailed() {
			continue
		}
		for _, ac := range result.AssociatedControls {
			if !cautils.ControlStatus(summary, &ac).IsFailed() {
				continue
			}
			if ctrl, ok := summary.Controls[ac.GetID()]; ok {
				summary.ResourcesSeverityCounters.Increase(apis.ControlSeverityToString(ctrl.GetScoreFactor()), 1)
			}
		}
	}
}

func recomputeStatusCounters(summary *reportsummary.SummaryDetails) {
	l := helpersv1.GetAllListsFromPool()
	defer helpersv1.PutAllListsToPool(l)

	summary.StatusCounters = reportsummary.StatusCounters{}
	summary.StatusCounters.Set(summary.ListResourcesIDs(l))
	summary.CalculateStatus()

	for i := range summary.Frameworks {
		fl := helpersv1.GetAllListsFromPool()
		summary.Frameworks[i].StatusCounters = reportsummary.StatusCounters{}
		summary.Frameworks[i].StatusCounters.Set(summary.Frameworks[i].ListResourcesIDs(fl))
		summary.Frameworks[i].CalculateStatus()
		helpersv1.PutAllListsToPool(fl)
	}
}

// severityRankFromString maps a user-supplied severity string to the same
// integer ordinal that apis.ControlSeverityToInt uses for score-based conversion,
// so the two can be compared directly. Unknown or empty values map to
// apis.SeverityUnknown (0), which is intentionally excluded when any lower
// bound filter is active.
func severityRankFromString(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case strings.ToLower(apis.SeverityCriticalString):
		return apis.SeverityCritical
	case strings.ToLower(apis.SeverityHighString):
		return apis.SeverityHigh
	case strings.ToLower(apis.SeverityMediumString):
		return apis.SeverityMedium
	case strings.ToLower(apis.SeverityLowString):
		return apis.SeverityLow
	default:
		return apis.SeverityUnknown
	}
}

// filterImageScanDataBySeverity creates a shallow copy of ImageScanData with its
// matches filtered to the [minSeverity, maxSeverity] range, preserving the original
// rh.ImageScanData slice and matches intact for exit-threshold checks.
func filterImageScanDataBySeverity(data []cautils.ImageScanData, minSeverity, maxSeverity string) []cautils.ImageScanData {
	if len(data) == 0 || (minSeverity == "" && maxSeverity == "") {
		return data
	}

	minRank := 0
	if minSeverity != "" {
		minRank = severityRankFromString(minSeverity)
	}
	maxRank := apis.SeverityCritical
	if maxSeverity != "" {
		maxRank = severityRankFromString(maxSeverity)
	}

	filtered := make([]cautils.ImageScanData, len(data))
	for i, item := range data {
		filtered[i] = item
		filteredMatches := match.NewMatches()
		for _, m := range item.Matches.Sorted() {
			severity, unknown := imagescan.MatchSeverity(m, item.VulnerabilityProvider)
			if unknown {
				continue
			}
			rank := severityRankFromString(severity.String())
			if rank >= minRank && rank <= maxRank {
				filteredMatches.Add(m)
			}
		}
		filtered[i].Matches = filteredMatches
	}
	return filtered
}
