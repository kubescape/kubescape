package printer

import (
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	v5 "github.com/anchore/grype/grype/db/v5"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/utils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
)

const indicator = "†"

// ControlSummaryWithSeverity wraps ControlSummary to add severity field for JSON output
type ControlSummaryWithSeverity struct {
	reportsummary.ControlSummary
	Severity string `json:"severity"`
}

// ResourceAssociatedControlWithSeverity wraps ResourceAssociatedControl to add severity field
type ResourceAssociatedControlWithSeverity struct {
	resourcesresults.ResourceAssociatedControl
	Severity string      `json:"severity"`
	Evidence []PathValue `json:"evidence,omitempty"`
}

// PathValue pairs a failed path with the current value read from the
// resource object at that path. It's additive alongside the existing
// FailedPath/ReviewPath/FixPath strings already present on
// ResourceAssociatedControl - those are unchanged, so any existing
// consumer parsing them sees no difference; Evidence is a new, separate
// field a consumer opts into reading.
type PathValue struct {
	Path string `json:"path"`
	// Value is not omitempty: anyToString never returns a Go empty string on
	// a successful resolution (an empty JSON string field renders as the
	// literal "" two-character value), but omitempty would silently drop a
	// genuinely empty resolved value if that ever changes, serializing an
	// evidence item with only path and no indication a value exists.
	Value string `json:"value"`
}

// failedPathValues resolves each path that caused control to fail (its
// DeletePaths and ReviewPaths, plus any legacy FailedPath) against
// resource's captured object, skipping paths whose value is sensitive (see
// isSensitivePath) or that can't be resolved. A path that selects an object
// or list has its credential-shaped descendants redacted before it is
// serialized (see extractRedactedValueAtPath). The OPA processor no longer
// records FailedPath, so reading only that field would leave Evidence empty.
// An unresolved path is not treated as an error: a rule's path can
// legitimately not match this particular resource variant (e.g. a field
// that's absent rather than present-and-wrong), so it's silently omitted from
// Evidence rather than reported as a value. The object is normalized first,
// as the table printer does, so container fields that earlier stages stored as
// typed structs can still be resolved.
func failedPathValues(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata) []PathValue {
	out, _ := failedPathValuesWithNormalized(control, resource, nil)
	return out
}

func failedPathValuesWithNormalized(control *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, obj map[string]any) ([]PathValue, map[string]any) {
	if control == nil || resource == nil {
		return nil, obj
	}
	kind := resource.GetKind()
	var out []PathValue
	seen := map[string]struct{}{}
	for j := range control.ResourceAssociatedRules {
		for k := range control.ResourceAssociatedRules[j].Paths {
			entry := control.ResourceAssociatedRules[j].Paths[k]
			for _, p := range []string{entry.FailedPath, entry.DeletePath, entry.ReviewPath} {
				if p == "" {
					continue
				}
				if _, dup := seen[p]; dup {
					continue
				}
				if obj == nil {
					obj = normalizeForPathExtraction(resource.GetObject())
				}
				if val, ok := extractRedactedValueAtPath(kind, obj, p); ok {
					seen[p] = struct{}{}
					out = append(out, PathValue{Path: p, Value: val})
				}
			}
		}
	}
	return out, obj
}

// ResultWithSeverity wraps Result to include severity in associated controls
type ResultWithSeverity struct {
	ResourceID          string                                  `json:"resourceID"`
	AssociatedControls  []ResourceAssociatedControlWithSeverity `json:"controls,omitempty"`
	PrioritizedResource *prioritization.PrioritizedResource     `json:"prioritizedResource,omitempty"`
}

// SummaryDetailsWithSeverity wraps SummaryDetails to include enriched controls
type SummaryDetailsWithSeverity struct {
	Controls                  map[string]ControlSummaryWithSeverity `json:"controls,omitempty"`
	Status                    apis.ScanningStatus                   `json:"status"`
	Frameworks                []reportsummary.FrameworkSummary      `json:"frameworks"`
	ResourcesSeverityCounters reportsummary.SeverityCounters        `json:"resourcesSeverityCounters"`
	ControlsSeverityCounters  reportsummary.SeverityCounters        `json:"controlsSeverityCounters"`
	StatusCounters            reportsummary.StatusCounters          `json:"ResourceCounters"`
	Vulnerabilities           reportsummary.VulnerabilitySummary    `json:"vulnerabilities"`
	Score                     float32                               `json:"score"`
	ComplianceScore           float32                               `json:"complianceScore"`
}

// PostureReportWithSeverity wraps PostureReport to include severity in controls
type PostureReportWithSeverity struct {
	ReportGenerationTime string                            `json:"generationTime"`
	ClusterAPIServerInfo any                               `json:"clusterAPIServerInfo"`
	ClusterCloudProvider string                            `json:"clusterCloudProvider"`
	CustomerGUID         string                            `json:"customerGUID"`
	ClusterName          string                            `json:"clusterName"`
	ReportID             string                            `json:"reportGUID"`
	SummaryDetails       SummaryDetailsWithSeverity        `json:"summaryDetails"`
	Resources            []reporthandling.Resource         `json:"resources,omitempty"`
	Attributes           []reportsummary.PostureAttributes `json:"attributes"`
	Results              []ResultWithSeverity              `json:"results,omitempty"`
	Metadata             reporthandlingv2.Metadata         `json:"metadata"`
	ResourceLabels       map[string]map[string]string      `json:"resourceLabels,omitempty"` // map[resourceID]map[labelKey]labelValue - extracted labels from workloads
	ScanCoverage         *cautils.ScanCoverage             `json:"scanCoverage,omitempty"`
	ExceptionAudit       *cautils.ExceptionAudit           `json:"exceptionAudit,omitempty"`
	NamespaceSummaries   cautils.NamespaceSummaries        `json:"namespaceSummaries,omitempty"`
}

// enrichControlsWithSeverity adds severity field to controls based on scoreFactor
func enrichControlsWithSeverity(controls reportsummary.ControlSummaries) map[string]ControlSummaryWithSeverity {
	enrichedControls := make(map[string]ControlSummaryWithSeverity)
	for controlID, control := range controls {
		enrichedControl := ControlSummaryWithSeverity{
			ControlSummary: control,
			Severity:       apis.ControlSeverityToString(control.GetScoreFactor()),
		}
		enrichedControls[controlID] = enrichedControl
	}
	return enrichedControls
}

// enrichResultsWithSeverity adds severity field to controls in results, and
// - when allResources has an entry for the result's ResourceID - resolved
// evidence values for each control's failed paths.
func enrichResultsWithSeverity(results []resourcesresults.Result, summary *reportsummary.SummaryDetails, allResources map[string]workloadinterface.IMetadata) []ResultWithSeverity {
	return enrichResultsWithSeverityFromCatalog(results, summary, cautils.NewMapResourceCatalog(allResources))
}

func enrichResultsWithSeverityFromCatalog(results []resourcesresults.Result, summary *reportsummary.SummaryDetails, catalog cautils.ResourceCatalog) []ResultWithSeverity {
	enrichedResults := make([]ResultWithSeverity, len(results))
	for i, result := range results {
		var resource workloadinterface.IMetadata
		if catalog != nil {
			resource, _ = catalog.Get(result.ResourceID)
		}
		enrichedResults[i] = enrichResultWithSeverity(result, summary, resource)
	}
	return enrichedResults
}

// enrichResultWithSeverity enriches one result. A control excepted in the
// frameworks that contain it carries that status in the enriched copy (see
// cautils.SettleControlStatus), the way the summary reports it; the result
// passed in is not modified.
func enrichResultWithSeverity(result resourcesresults.Result, summary *reportsummary.SummaryDetails, resource workloadinterface.IMetadata) ResultWithSeverity {
	var controlSummaries reportsummary.ControlSummaries
	if summary != nil {
		controlSummaries = summary.Controls
	}
	var normalizedObj map[string]any
	enrichedControls := make([]ResourceAssociatedControlWithSeverity, len(result.AssociatedControls))
	for j, control := range result.AssociatedControls {
		// Get the severity from the control summary
		severity := "Unknown"
		if controlSummaries != nil {
			if controlSummary, exists := controlSummaries[control.GetID()]; exists {
				severity = apis.ControlSeverityToString(controlSummary.GetScoreFactor())
			}
		}
		displayed := cautils.EvidenceControl(summary, control)
		var evidence []PathValue
		evidence, normalizedObj = failedPathValuesWithNormalized(&displayed, resource, normalizedObj)
		cautils.SettleControlStatus(summary, &control)
		enrichedControls[j] = ResourceAssociatedControlWithSeverity{
			ResourceAssociatedControl: control,
			Severity:                  severity,
			Evidence:                  evidence,
		}
	}
	return ResultWithSeverity{
		ResourceID:          result.ResourceID,
		AssociatedControls:  enrichedControls,
		PrioritizedResource: result.PrioritizedResource,
	}
}

// severityRank returns a comparable rank for a severity string; unknown values rank lowest.
func severityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// FilterBySeverity drops controls (and matching associated controls in results)
// that are below minSeverity. Pass an empty minSeverity to disable filtering.
func FilterBySeverity(report *PostureReportWithSeverity, minSeverity string) {
	if minSeverity == "" || report == nil {
		return
	}
	threshold := severityRank(minSeverity)

	for id, control := range report.SummaryDetails.Controls {
		if severityRank(control.Severity) < threshold {
			delete(report.SummaryDetails.Controls, id)
		}
	}

	for i, result := range report.Results {
		filtered := result.AssociatedControls[:0]
		for _, control := range result.AssociatedControls {
			if severityRank(control.Severity) >= threshold {
				filtered = append(filtered, control)
			}
		}
		report.Results[i].AssociatedControls = filtered
	}
}

// ConvertToPostureReportWithSeverity converts PostureReport to PostureReportWithSeverity
func ConvertToPostureReportWithSeverity(report *reporthandlingv2.PostureReport) *PostureReportWithSeverity {
	return ConvertToPostureReportWithSeverityAndLabels(report, nil, nil)
}

// ConvertToPostureReportWithSeverityAndLabels converts PostureReport to PostureReportWithSeverity
// and extracts specified labels from workloads
func ConvertToPostureReportWithSeverityAndLabels(report *reporthandlingv2.PostureReport, labelsToCopy []string, allResources map[string]workloadinterface.IMetadata) *PostureReportWithSeverity {
	return ConvertToPostureReportWithSeverityLabelsAndCoverage(report, labelsToCopy, allResources, nil)
}

// ConvertToPostureReportWithSeverityAndLabelsFromCatalog converts PostureReport to PostureReportWithSeverity
// and extracts specified labels from workloads via ResourceCatalog.
func ConvertToPostureReportWithSeverityAndLabelsFromCatalog(report *reporthandlingv2.PostureReport, labelsToCopy []string, catalog cautils.ResourceCatalog) *PostureReportWithSeverity {
	return ConvertToPostureReportWithSeverityLabelsAndCoverageFromCatalog(report, labelsToCopy, catalog, nil)
}

// ConvertToPostureReportWithSeverityLabelsAndCoverage converts PostureReport to PostureReportWithSeverity,
// extracts specified labels from workloads, and attaches scan coverage gaps.
func ConvertToPostureReportWithSeverityLabelsAndCoverage(report *reporthandlingv2.PostureReport, labelsToCopy []string, allResources map[string]workloadinterface.IMetadata, coverage *cautils.ScanCoverage) *PostureReportWithSeverity {
	return ConvertToPostureReportWithSeverityLabelsAndCoverageFromCatalog(report, labelsToCopy, cautils.NewMapResourceCatalog(allResources), coverage)
}

// ConvertToPostureReportWithSeverityLabelsAndCoverageFromCatalog converts PostureReport to PostureReportWithSeverity,
// extracts specified labels from workloads via ResourceCatalog, and attaches scan coverage gaps.
func ConvertToPostureReportWithSeverityLabelsAndCoverageFromCatalog(report *reporthandlingv2.PostureReport, labelsToCopy []string, catalog cautils.ResourceCatalog, coverage *cautils.ScanCoverage) *PostureReportWithSeverity {
	if report == nil {
		return nil
	}
	enrichedControls := enrichControlsWithSeverity(report.SummaryDetails.Controls)
	enrichedResults := enrichResultsWithSeverityFromCatalog(report.Results, &report.SummaryDetails, catalog)

	// Extract labels from resources if labelsToCopy is specified
	var resourceLabels map[string]map[string]string
	if len(labelsToCopy) > 0 && catalog != nil {
		resourceLabels = extractResourceLabelsFromCatalog(catalog, labelsToCopy)
	}

	// only attach coverage when there is something to show
	var scanCoverage *cautils.ScanCoverage
	if coverage != nil && (len(coverage.FailedGVRPulls) > 0 || len(coverage.NotEvaluatedControls) > 0 || len(coverage.PartialGVRPulls) > 0 || len(coverage.PolicyDegradations) > 0 || len(coverage.VacuousFrameworks) > 0 || len(coverage.SkippedManifests) > 0 || len(coverage.MissingNamespaceControls) > 0) {
		scanCoverage = coverage
	}

	return &PostureReportWithSeverity{
		ReportGenerationTime: report.ReportGenerationTime.Format("2006-01-02T15:04:05Z07:00"),
		ClusterAPIServerInfo: report.ClusterAPIServerInfo,
		ClusterCloudProvider: report.ClusterCloudProvider,
		CustomerGUID:         report.CustomerGUID,
		ClusterName:          report.ClusterName,
		ReportID:             report.ReportID,
		SummaryDetails: SummaryDetailsWithSeverity{
			Controls:                  enrichedControls,
			Status:                    report.SummaryDetails.Status,
			Frameworks:                report.SummaryDetails.Frameworks,
			ResourcesSeverityCounters: report.SummaryDetails.ResourcesSeverityCounters,
			ControlsSeverityCounters:  report.SummaryDetails.ControlsSeverityCounters,
			StatusCounters:            report.SummaryDetails.StatusCounters,
			Vulnerabilities:           report.SummaryDetails.Vulnerabilities,
			Score:                     report.SummaryDetails.Score,
			ComplianceScore:           report.SummaryDetails.ComplianceScore,
		},
		Resources:      report.Resources,
		Attributes:     report.Attributes,
		Results:        enrichedResults,
		Metadata:       report.Metadata,
		ResourceLabels: resourceLabels,
		ScanCoverage:   scanCoverage,
	}
}

// extractResourceLabels extracts specified labels from all resources
func extractResourceLabels(allResources map[string]workloadinterface.IMetadata, labelsToCopy []string) map[string]map[string]string {
	return extractResourceLabelsFromCatalog(cautils.NewMapResourceCatalog(allResources), labelsToCopy)
}

// extractResourceLabelsFromCatalog extracts specified labels from all resources in the catalog
func extractResourceLabelsFromCatalog(catalog cautils.ResourceCatalog, labelsToCopy []string) map[string]map[string]string {
	resourceLabels := make(map[string]map[string]string)
	if catalog == nil || len(labelsToCopy) == 0 {
		return resourceLabels
	}

	catalog.ForEach(func(resourceID string, resource workloadinterface.IMetadata) bool {
		extractedLabels := extractResourceLabelsForResource(resource, labelsToCopy)
		if len(extractedLabels) > 0 {
			resourceLabels[resourceID] = extractedLabels
		}
		return true
	})

	return resourceLabels
}

func extractResourceLabelsForResource(resource workloadinterface.IMetadata, labelsToCopy []string) map[string]string {
	var labels map[string]string
	// IMetadata doesn't have GetLabels. Cluster resources implement
	// IBasicWorkload, but resources loaded from files, Helm charts and Kustomize
	// directories are LocalWorkloads, which do not, so read them from the object.
	if basicWorkload, ok := resource.(workloadinterface.IBasicWorkload); ok {
		labels = basicWorkload.GetLabels()
	} else if resource != nil {
		if object := resource.GetObject(); object != nil {
			labels = workloadinterface.NewWorkloadObj(object).GetLabels()
		}
	}
	if labels == nil {
		return nil
	}

	extractedLabels := make(map[string]string)
	for _, labelKey := range labelsToCopy {
		if value, exists := labels[labelKey]; exists {
			extractedLabels[labelKey] = value
		}
	}
	return extractedLabels
}

// scanContextName returns the kube context this scan actually ran against.
//
// ScanInfo.GetClusterContextName() resolves the context from the kubeconfig the
// scan selected, and that value is recorded on the session metadata. Reading the
// process-global k8sinterface.GetContextName() instead would label the report
// with the ambient context, which differs whenever --kubeconfig or
// --kube-context points somewhere else. The global remains the fallback for
// cluster scans that carry no cluster context metadata.
//
// File, directory and repository scans never talk to a cluster, so they have
// no context to report. Falling back to the ambient context there would label
// the report with whatever cluster the user's kubeconfig happens to select,
// and that name bypasses --hide and --encrypt, which only transform the
// cluster metadata a scan recorded.
func scanContextName(data *cautils.OPASessionObj) string {
	if data.Metadata != nil {
		if cluster := data.Metadata.ContextMetadata.ClusterContextMetadata; cluster != nil && cluster.ContextName != "" {
			return cluster.ContextName
		}
		if data.Metadata.ScanMetadata.ScanningTarget != reporthandlingv2.Cluster {
			return ""
		}
	}
	return k8sinterface.GetContextName()
}

// FinalizeResults finalize the results objects by copying data from map to lists
func FinalizeResults(data *cautils.OPASessionObj) *reporthandlingv2.PostureReport {
	if data == nil || data.Report == nil {
		return nil
	}
	if data.Report.ReportGenerationTime.IsZero() {
		data.Report.ReportGenerationTime = time.Now().UTC()
	}
	if data.Report.ClusterName == "" {
		name := scanContextName(data)
		if !strings.HasPrefix(name, "ENC[AES256_GCM,") {
			name = cautils.AdoptClusterName(name)
		}
		data.Report.ClusterName = name
	}
	if data.Report.ReportID == "" {
		data.Report.ReportID = data.SessionID
	}
	report := reporthandlingv2.PostureReport{
		SummaryDetails:       data.Report.SummaryDetails,
		ClusterAPIServerInfo: data.Report.ClusterAPIServerInfo,
		ReportGenerationTime: data.Report.ReportGenerationTime,
		Attributes:           data.Report.Attributes,
		ClusterName:          data.Report.ClusterName,
		CustomerGUID:         data.Report.CustomerGUID,
		ReportID:             data.Report.ReportID,
		ClusterCloudProvider: data.Report.ClusterCloudProvider,
	}
	if data.Metadata != nil {
		report.Metadata = *data.Metadata
	}

	report.Results = make([]resourcesresults.Result, len(data.ResourcesResult))
	finalizeResults(report.Results, data.ResourcesResult, data.ResourcesPrioritized)

	if !data.OmitRawResources {
		report.Resources = finalizeResourcesFromCatalog(report.Results, data.GetCatalog(), data.ResourceSource)
	}

	return &report
}
func finalizeResults(results []resourcesresults.Result, resourcesResult map[string]resourcesresults.Result, prioritizedResources map[string]prioritization.PrioritizedResource) {
	resourceIDs := make([]string, 0, len(resourcesResult))
	for resourceID := range resourcesResult {
		resourceIDs = append(resourceIDs, resourceID)
	}
	sort.Strings(resourceIDs)

	for index, resourceID := range resourceIDs {
		results[index] = resourcesResult[resourceID]

		// Sort a copy so output is deterministic and the session keeps its
		// original control order.
		results[index].AssociatedControls = slices.Clone(results[index].AssociatedControls)
		slices.SortFunc(results[index].AssociatedControls, func(a, b resourcesresults.ResourceAssociatedControl) int {
			return strings.Compare(a.ControlID, b.ControlID)
		})

		// Add prioritization information to the result
		if v, exist := prioritizedResources[resourceID]; exist {
			results[index].PrioritizedResource = &v
		}
	}
}

type infoStars struct {
	stars string
	info  string
}

// mapInfoToPrintInfo assigns a footnote marker to every distinct skip reason.
// Controls are walked in ID order: marker assignment follows iteration order, so
// ranging over the map directly gives a different marker per run and lets two
// calls over the same controls disagree.
func mapInfoToPrintInfo(controls reportsummary.ControlSummaries) []infoStars {
	controlIDs := make([]string, 0, len(controls))
	for controlID := range controls {
		controlIDs = append(controlIDs, controlID)
	}
	sort.Strings(controlIDs)

	infoToPrintInfo := []infoStars{}
	infoToPrintInfoMap := map[string]any{}
	starCount := indicator
	for _, controlID := range controlIDs {
		control := controls[controlID]
		status := control.GetStatus()
		if status != nil && status.IsSkipped() && status.Info() != "" {
			if _, ok := infoToPrintInfoMap[status.Info()]; !ok {
				infoToPrintInfo = append(infoToPrintInfo, infoStars{
					info:  status.Info(),
					stars: starCount,
				})
				starCount += indicator
				infoToPrintInfoMap[status.Info()] = nil
			}
		}
	}
	return infoToPrintInfo
}

func finalizeResourcesFromCatalog(results []resourcesresults.Result, catalog cautils.ResourceCatalog, resourcesSource map[string]reporthandling.Source) []reporthandling.Resource {
	resources := make([]reporthandling.Resource, 0)
	if catalog == nil {
		return resources
	}
	for i := range results {
		if obj, ok := catalog.Get(results[i].ResourceID); ok && obj != nil {
			resource := *reporthandling.NewResourceIMetadata(obj)
			if r, ok := resourcesSource[results[i].ResourceID]; ok {
				r = reportSource(r)
				resource.SetSource(&r)
			}
			resources = append(resources, resource)
		}
	}
	return resources
}

func canonicalSeverity(severity string) string {
	trimmed := strings.TrimSpace(severity)
	for _, canonical := range []string{"Critical", "High", "Medium", "Low", "Negligible", "Unknown"} {
		if strings.EqualFold(trimmed, canonical) {
			return canonical
		}
	}
	if trimmed == "" {
		return "Unknown"
	}
	return trimmed
}

func setSeverityToSummaryMap(cves []imageprinter.CVE, mapSeverityToSummary map[string]*imageprinter.SeveritySummary) {
	for _, cve := range cves {
		sev := canonicalSeverity(cve.Severity)
		if _, ok := mapSeverityToSummary[sev]; !ok {
			mapSeverityToSummary[sev] = &imageprinter.SeveritySummary{}
		}

		mapSeverityToSummary[sev].NumberOfCVEs += 1

		if strings.EqualFold(strings.TrimSpace(cve.FixedState), string(v5.FixedState)) {
			mapSeverityToSummary[sev].NumberOfFixableCVEs = mapSeverityToSummary[sev].NumberOfFixableCVEs + 1
		}
	}
}

// pkgScoreKey builds a collision-free map key from a package name and
// version. A plain "name@version" join is not enough on its own: Name and
// Version are free-form strings from Grype, and real-world values can
// contain "@" (e.g. npm scoped package names like "@angular/core"), so two
// different (name, version) pairs could still join to the same string -
// e.g. name="foo@bar", version="baz" and name="foo", version="bar@baz"
// both become "foo@bar@baz". Escaping "@" (and the escape character
// itself) in each part before joining ensures the delimiter "@" can always
// be told apart from an escaped literal one, so distinct pairs never
// collide.
func pkgScoreKey(name, version string) string {
	escape := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		return strings.ReplaceAll(s, "@", `\@`)
	}
	return escape(name) + "@" + escape(version)
}

func setPkgNameToScoreMap(cves []imageprinter.CVE, pkgScores map[string]*imageprinter.PackageScore) {
	for _, cve := range cves {
		key := pkgScoreKey(cve.Package, cve.Version)

		if _, ok := pkgScores[key]; !ok {
			pkgScores[key] = &imageprinter.PackageScore{
				Version:                 cve.Version,
				Name:                    cve.Package,
				MapSeverityToCVEsNumber: make(map[string]int, 0),
			}
		}

		// Use the same bucket as setSeverityToSummaryMap, so a CVE with an
		// empty or whitespace-only severity is counted under "Unknown".
		severity := canonicalSeverity(cve.Severity)

		pkgScores[key].MapSeverityToCVEsNumber[severity]++

		pkgScores[key].Score += utils.ImageSeverityToInt(severity)
	}
}

func extractCVEs(matches match.Matches, image string, vexStatuses map[string]cautils.VexStatus) []imageprinter.CVE {
	var CVEs []imageprinter.CVE
	if n := matches.Count(); n > 0 {
		CVEs = make([]imageprinter.CVE, 0, n)
	}
	for _, m := range matches.Sorted() {
		cve := imageprinter.CVE{
			ID:          m.Vulnerability.ID,
			Package:     m.Package.Name,
			Version:     m.Package.Version,
			FixVersions: m.Vulnerability.Fix.Versions,
			FixedState:  m.Vulnerability.Fix.State.String(),
			Image:       image,
		}
		if m.Vulnerability.Metadata != nil {
			if m.Vulnerability.Metadata.ID != "" {
				cve.ID = m.Vulnerability.Metadata.ID
			}
			cve.Severity = m.Vulnerability.Metadata.Severity
			cve.KEV = len(m.Vulnerability.Metadata.KnownExploited) > 0
			cve.KEVKnown = true
			cve.EPSS = highestEPSS(m.Vulnerability.Metadata.EPSS)
		}
		if vexStatus, ok := vexStatuses[cve.ID]; ok {
			cve.VexStatus = vexStatus.Status
			cve.VexJustification = vexStatus.Justification
		}
		CVEs = append(CVEs, cve)
	}
	return CVEs
}

// formatImageFixStatus formats a CVE's fix availability for image scan reports.
// It returns the display status, whether concrete fix versions were listed, and
// whether the CVE is considered fixable.
func formatImageFixStatus(cve imageprinter.CVE) (status string, hasVersions bool, fixable bool) {
	var versions []string
	for _, v := range cve.FixVersions {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			versions = append(versions, trimmed)
		}
	}
	if len(versions) > 0 {
		return strings.Join(versions, ", "), true, true
	}

	trimmedState := strings.TrimSpace(cve.FixedState)
	switch strings.ToLower(trimmedState) {
	case strings.ToLower(string(v5.FixedState)):
		return "fixed", false, true
	case strings.ToLower(string(v5.WontFixState)):
		return string(v5.WontFixState), false, false
	default:
		return "no fix available", false, false
	}
}

func normalizeVEXStatus(status string) string {
	return strings.ToLower(strings.TrimSpace(status))
}

// isVEXSuppressed reports whether a VEX status says the image is not exposed
// to the vulnerability, so the finding must not be reported as a failure.
func isVEXSuppressed(status string) bool {
	switch normalizeVEXStatus(status) {
	case "not_affected", "fixed":
		return true
	default:
		return false
	}
}

// highestEPSS returns the highest of a match's EPSS scores, or nil when it has
// none. Grype attaches one score per CVE the vulnerability maps to, so a
// non-CVE ID such as a GHSA can carry several.
func highestEPSS(scores []vulnerability.EPSS) *imageprinter.EPSS {
	if len(scores) == 0 {
		return nil
	}
	highest := scores[0]
	for _, s := range scores[1:] {
		if s.EPSS > highest.EPSS {
			highest = s
		}
	}
	return &imageprinter.EPSS{Score: highest.EPSS, Percentile: highest.Percentile}
}

// BuildImageScanSummary aggregates per-image scan data into the summary every
// output format consumes. The image list is deduplicated with a set so this is
// O(N) in the number of images; the printer-local copies this replaces used
// slices.Contains and were O(N^2) on large image sets.
func BuildImageScanSummary(imageScanData []cautils.ImageScanData) *imageprinter.ImageScanSummary {
	return buildImageScanSummaryWithTarget(imageScanData, true)
}

func buildImageScanSummary(imageScanData []cautils.ImageScanData) *imageprinter.ImageScanSummary {
	return BuildImageScanSummary(imageScanData)
}

// buildMachineImageScanSummary preserves the historical image reference used
// by JSON and YAML reports. Platform metadata must not silently change image
// identifiers that downstream consumers use for joins and deduplication.
func buildMachineImageScanSummary(imageScanData []cautils.ImageScanData) *imageprinter.ImageScanSummary {
	return buildImageScanSummaryWithTarget(imageScanData, false)
}

func buildImageScanSummaryWithTarget(imageScanData []cautils.ImageScanData, includePlatform bool) *imageprinter.ImageScanSummary {
	totalMatches := 0
	for i := range imageScanData {
		totalMatches += imageScanData[i].Matches.Count()
	}
	imageScanSummary := &imageprinter.ImageScanSummary{
		CVEs:                  make([]imageprinter.CVE, 0, totalMatches),
		PackageScores:         map[string]*imageprinter.PackageScore{},
		MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{},
	}

	seenImages := make(map[string]struct{}, len(imageScanData))
	for i := range imageScanData {
		image := imageScanData[i].Image
		if includePlatform {
			image = imageScanData[i].Target()
		}
		if _, seen := seenImages[image]; !seen {
			seenImages[image] = struct{}{}
			imageScanSummary.Images = append(imageScanSummary.Images, image)
		}

		if imageScanSummary.VulnDBBuilt == nil {
			imageScanSummary.VulnDBBuilt = imageScanData[i].VulnDBBuilt
		}

		cves := extractCVEs(imageScanData[i].Matches, image, imageScanData[i].VexStatuses)
		imageScanSummary.CVEs = append(imageScanSummary.CVEs, cves...)

		// Both summaries can use the extracted rows without sorting Grype matches again.
		setPkgNameToScoreMap(cves, imageScanSummary.PackageScores)
		setSeverityToSummaryMap(cves, imageScanSummary.MapsSeverityToSummary)
	}

	return imageScanSummary
}

// BestSourcePath returns the best available source path from a Source entry,
// as a report shows it. RelativePath is preferred because it is repo-relative
// and more portable, and it is written with "/" separators (see
// reportRelativePath); Path is used as a fallback when RelativePath is empty.
func BestSourcePath(src reporthandling.Source) string {
	if src.RelativePath != "" {
		return reportRelativePath(src.RelativePath)
	}
	return src.Path
}

// reportRelativePath returns a scan-root-relative path the way every report
// format writes it: with "/" separators on every OS, as the SARIF, GitHub
// Actions and GitLab printers already do. The scan records the path with the
// OS separator (filepath.Rel), so on Windows "k8s/prod/deploy.yaml" would
// otherwise reach the report as "k8s\prod\deploy.yaml", and the same
// repository would produce different reports on Windows and Linux. Absolute
// paths name a file on the machine that ran the scan and are left as they
// are. This is for output only: manifests are still read from the native path.
func reportRelativePath(p string) string {
	if p == "" || filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
		return p
	}
	return filepath.ToSlash(p)
}

// reportSource returns a copy of src with its relative path in report form
// (see reportRelativePath), for the source a report writes next to a resource.
func reportSource(src reporthandling.Source) reporthandling.Source {
	src.RelativePath = reportRelativePath(src.RelativePath)
	return src
}
