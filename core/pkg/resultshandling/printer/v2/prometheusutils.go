package printer

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

type metricsName string

const (
	ksMetrics        metricsName = "kubescape"
	metricsCluster   metricsName = "cluster"
	metricsScore     metricsName = "complianceScore"
	metricsCoverage  metricsName = "coverage_score"
	metricsCount     metricsName = "count"
	metricsFailed    metricsName = "failed"
	metricsSkipped   metricsName = "skipped"
	metricsPassed    metricsName = "passed"
	metricsControl   metricsName = "control"
	metricsControls  metricsName = "controls"
	metricsResource  metricsName = "resource"
	metricsResources metricsName = "resources"
	metricsFramework metricsName = "framework"
	metricsImage     metricsName = "image"
	metricsCVE       metricsName = "cve"
	metricsFixable   metricsName = "fixable"
	metricsKEV       metricsName = "kev"
)

// ============================================ CLUSTER ============================================================
func (mrs *mComplianceScore) metrics() []string {
	/*
		##### Overall compliance score
		kubescape_cluster_ComplianceScore{} <compliance score>

		###### Overall resources counters
		kubescape_cluster_count_resources_failed{} <counter>
		kubescape_cluster_count_resources_skipped{} <counter>
		kubescape_cluster_count_resources_passed{} <counter>

		###### Overall controls counters
		kubescape_cluster_count_controls_failed{} <counter>
		kubescape_cluster_count_controls_skipped{} <counter>
		kubescape_cluster_count_controls_passed{} <counter>
	*/

	m := []string{}
	// overall
	// ComplianceScore is -1 when cluster compliance score has no calculated score.
	if mrs.complianceScore >= 0 {
		m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s", mrs.prefix(), metricsScore), mrs.labels(), mrs.complianceScore))
	}

	// resources
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrs.prefix(), metricsCount, metricsResources, metricsFailed), mrs.labels(), mrs.resourcesCountFailed))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrs.prefix(), metricsCount, metricsResources, metricsSkipped), mrs.labels(), mrs.resourcesCountSkipped))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrs.prefix(), metricsCount, metricsResources, metricsPassed), mrs.labels(), mrs.resourcesCountPassed))

	// controls
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrs.prefix(), metricsCount, metricsControl, metricsFailed), mrs.labels(), mrs.controlsCountFailed))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrs.prefix(), metricsCount, metricsControl, metricsSkipped), mrs.labels(), mrs.controlsCountSkipped))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrs.prefix(), metricsCount, metricsControl, metricsPassed), mrs.labels(), mrs.controlsCountPassed))

	return m
}
func (mrs *mComplianceScore) labels() string {
	return ""
}

func (mrs *mComplianceScore) prefix() string {
	return fmt.Sprintf("%s_%s", ksMetrics, metricsCluster)
}

// ============================================ COVERAGE ============================================================
func (mcs *mScanCoverage) metrics() []string {
	/*
		##### Scan coverage score (how complete the scan was, 100 = full coverage)
		kubescape_cluster_coverage_score{} <coverage score>
	*/
	return []string{
		toRowInMetrics(fmt.Sprintf("%s_%s", mcs.prefix(), metricsCoverage), mcs.labels(), mcs.coverageScore),
	}
}

func (mcs *mScanCoverage) labels() string {
	return ""
}

func (mcs *mScanCoverage) prefix() string {
	return fmt.Sprintf("%s_%s", ksMetrics, metricsCluster)
}

// ============================================ CONTROL ============================================================

func (mcrs *mControlComplianceScore) metrics() []string {
	/*
		# Compliance score
		kubescape_control_complianceScore{name="<control name>",url="<docs url>",severity="<control severity>"} <compliance score>

		# Resources counters
		kubescape_control_count_resources_failed{name="<control name>",url="<docs url>",severity="<control severity>"} <counter>
		kubescape_control_count_resources_skipped{name="<control name>",url="<docs url>",severity="<control severity>"} <counter>
		kubescape_control_count_resources_passed{name="<control name>",url="<docs url>",severity="<control severity>"} <counter>
	*/

	m := []string{}
	// overall
	// GetComplianceScore returns -1 when a control has no calculated score.
	if mcrs.complianceScore >= 0 {
		m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s", mcrs.prefix(), metricsScore), mcrs.labels(), mcrs.complianceScore))
	}

	// resources
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mcrs.prefix(), metricsCount, metricsResources, metricsFailed), mcrs.labels(), mcrs.resourcesCountFailed))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mcrs.prefix(), metricsCount, metricsResources, metricsSkipped), mcrs.labels(), mcrs.resourcesCountSkipped))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mcrs.prefix(), metricsCount, metricsResources, metricsPassed), mcrs.labels(), mcrs.resourcesCountPassed))

	return m
}
func (mcrs *mControlComplianceScore) labels() string {
	r := fmt.Sprintf("name=\"%s\"", escapePrometheusLabelValue(mcrs.controlName)) + ","
	r += fmt.Sprintf("severity=\"%s\"", escapePrometheusLabelValue(mcrs.severity)) + ","
	r += fmt.Sprintf("link=\"%s\"", escapePrometheusLabelValue(mcrs.link))
	return r
}
func (mcrs *mControlComplianceScore) prefix() string {
	return fmt.Sprintf("%s_%s", ksMetrics, metricsControl)
}

// ============================================ FRAMEWORK ============================================================

func (mfrs *mFrameworkComplianceScore) metrics() []string {
	/*
		#### Frameworks metrics
		kubescape_framework_complianceScore{name="<framework name>"} <compliance score>

		###### Frameworks resources counters
		kubescape_framework_count_resources_failed{} <counter>
		kubescape_framework_count_resources_skipped{} <counter>
		kubescape_framework_count_resources_passed{} <counter>

		###### Frameworks controls counters
		kubescape_framework_count_controls_failed{name="<framework name>"} <counter>
		kubescape_framework_count_controls_skipped{name="<framework name>"} <counter>
		kubescape_framework_count_controls_passed{name="<framework name>"} <counter>

	*/

	m := []string{}
	// overall
	// GetComplianceScore returns -1 when a framework has no calculated score.
	if mfrs.complianceScore >= 0 {
		m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s", mfrs.prefix(), metricsScore), mfrs.labels(), mfrs.complianceScore))
	}

	// resources
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mfrs.prefix(), metricsCount, metricsResources, metricsFailed), mfrs.labels(), mfrs.resourcesCountFailed))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mfrs.prefix(), metricsCount, metricsResources, metricsSkipped), mfrs.labels(), mfrs.resourcesCountSkipped))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mfrs.prefix(), metricsCount, metricsResources, metricsPassed), mfrs.labels(), mfrs.resourcesCountPassed))

	// controls
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mfrs.prefix(), metricsCount, metricsControl, metricsFailed), mfrs.labels(), mfrs.controlsCountFailed))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mfrs.prefix(), metricsCount, metricsControl, metricsSkipped), mfrs.labels(), mfrs.controlsCountSkipped))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mfrs.prefix(), metricsCount, metricsControl, metricsPassed), mfrs.labels(), mfrs.controlsCountPassed))

	return m
}
func (mfrs *mFrameworkComplianceScore) labels() string {
	r := fmt.Sprintf("name=\"%s\"", escapePrometheusLabelValue(mfrs.frameworkName))
	return r
}
func (mfrs *mFrameworkComplianceScore) prefix() string {
	return fmt.Sprintf("%s_%s", ksMetrics, metricsFramework)
}

// ============================================ RESOURCES ============================================================

func (mrc *mResources) metrics() []string {
	/*
		#### Resources metrics
		kubescape_resource_count_controls_failed{apiVersion="<>",kind="<>",namespace="<>",name="<>"} <counter>
		kubescape_resource_count_controls_skipped{apiVersion="<>",kind="<>",namespace="<>",name="<>"} <counter>
		kubescape_resource_count_controls_passed{apiVersion="<>",kind="<>",namespace="<>",name="<>"} <counter>
	*/

	m := []string{}

	// controls
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrc.prefix(), metricsCount, metricsControls, metricsFailed), mrc.labels(), mrc.controlsCountFailed))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrc.prefix(), metricsCount, metricsControls, metricsSkipped), mrc.labels(), mrc.controlsCountSkipped))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", mrc.prefix(), metricsCount, metricsControls, metricsPassed), mrc.labels(), mrc.controlsCountPassed))
	return m
}

func (mrc *mResources) labels() string {
	r := fmt.Sprintf("apiVersion=\"%s\"", escapePrometheusLabelValue(mrc.apiVersion)) + ","
	r += fmt.Sprintf("kind=\"%s\"", escapePrometheusLabelValue(mrc.kind)) + ","
	r += fmt.Sprintf("namespace=\"%s\"", escapePrometheusLabelValue(mrc.namespace)) + ","
	r += fmt.Sprintf("name=\"%s\"", escapePrometheusLabelValue(mrc.name))
	if mrc.withPath {
		r += "," + fmt.Sprintf("path=\"%s\"", escapePrometheusLabelValue(mrc.path))
	}
	return r
}
func (mrc *mResources) prefix() string {
	return fmt.Sprintf("%s_%s", ksMetrics, metricsResource)
}

// ============================================ IMAGE VULNERABILITY =================================================
func (miv *mImageVulnerability) metrics() []string {
	/*
		#### Image vulnerability metrics (image scan only, #2782)
		kubescape_image_count_cve{image="<image>",platform="<optional-platform>",severity="<severity>"} <counter>
		kubescape_image_count_cve_fixable{image="<image>",platform="<optional-platform>",severity="<severity>"} <counter>
		kubescape_image_count_cve_kev{image="<image>",platform="<optional-platform>",severity="<severity>"} <counter>
	*/

	m := []string{}
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s", miv.prefix(), metricsCount, metricsCVE), miv.labels(), miv.cveCount))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", miv.prefix(), metricsCount, metricsCVE, metricsFixable), miv.labels(), miv.fixableCVECount))
	m = append(m, toRowInMetrics(fmt.Sprintf("%s_%s_%s_%s", miv.prefix(), metricsCount, metricsCVE, metricsKEV), miv.labels(), miv.kevCVECount))
	return m
}

func (miv *mImageVulnerability) labels() string {
	r := fmt.Sprintf("image=\"%s\"", escapePrometheusLabelValue(miv.image)) + ","
	if miv.platform != "" {
		r += fmt.Sprintf("platform=\"%s\"", escapePrometheusLabelValue(miv.platform)) + ","
	}
	r += fmt.Sprintf("severity=\"%s\"", escapePrometheusLabelValue(miv.severity))
	return r
}

func (miv *mImageVulnerability) prefix() string {
	return fmt.Sprintf("%s_%s", ksMetrics, metricsImage)
}

// ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

func escapePrometheusLabelValue(value string) string {
	value = strings.ReplaceAll(value, "\x00", "")
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.NewReplacer(
		`\`, `\\`,
		"\n", `\n`,
		`"`, `\"`,
	).Replace(value)
}

func toMetricHeader(name, help string) string {
	return fmt.Sprintf("# HELP %s %s\n# TYPE %s gauge", name, help, name)
}

func toRowInMetrics(name string, row string, value int) string {
	return fmt.Sprintf("%s{%s} %d", name, row, value)

}

// emitMetricFamily renders lines as one group per metric family: the HELP/TYPE
// header followed by every sample of that family. Grouping is required because
// each item contributes one line to several families (a resource emits a failed
// and a skipped counter), so writing the lines in the order they were collected
// interleaves the families once there is more than one item. The text exposition
// format requires a family's samples to be contiguous.
//
// Families keep the order in which they were first seen, so the metric layout
// still follows the order the caller collected the lines in.
func emitMetricFamily(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	// keyed by family, not by sample: a scan emits a fixed handful of families and a
	// line per item within each, so both stay small next to len(lines).
	var order []string
	samples := map[string][]string{}
	for _, line := range lines {
		// extract metric name (everything before '{')
		name := line
		if before, _, ok := strings.Cut(line, "{"); ok {
			name = before
		}
		if _, seen := samples[name]; !seen {
			order = append(order, name)
		}
		samples[name] = append(samples[name], line)
	}

	var r strings.Builder
	for _, name := range order {
		r.WriteString(toMetricHeader(name, name) + "\n")
		for _, line := range samples[name] {
			r.WriteString(line + "\n")
		}
	}
	return r.String()
}

func (m *Metrics) String() string {
	// collect all metric lines first, then emit headers once per family
	var all []string
	// Posture-scan metric families (compliance score, coverage) only apply
	// when this Metrics was built from a posture scan; an image scan never
	// populates m.rs/m.coverage, so emitting them here would push out a
	// misleading all-zero compliance score alongside real CVE metrics (#2782).
	if !m.isImageScan {
		all = append(all, m.rs.metrics()...)
		all = append(all, m.coverage.metrics()...)
	}
	for i := range m.listFrameworks {
		all = append(all, m.listFrameworks[i].metrics()...)
	}
	for i := range m.listControls {
		all = append(all, m.listControls[i].metrics()...)
	}
	for i := range m.listResources {
		all = append(all, m.listResources[i].metrics()...)
	}
	for i := range m.listImages {
		all = append(all, m.listImages[i].metrics()...)
	}
	return emitMetricFamily(all)
}

type mComplianceScore struct {
	resourcesCountPassed  int
	resourcesCountFailed  int
	resourcesCountSkipped int
	controlsCountPassed   int
	controlsCountFailed   int
	controlsCountSkipped  int
	complianceScore       int
}

type mScanCoverage struct {
	coverageScore int
}

type mControlComplianceScore struct {
	controlName           string
	controlID             string
	link                  string
	severity              string
	remediation           string
	resourcesCountPassed  int
	resourcesCountFailed  int
	resourcesCountSkipped int
	complianceScore       int
}

type mFrameworkComplianceScore struct {
	frameworkName         string
	resourcesCountPassed  int
	resourcesCountFailed  int
	resourcesCountSkipped int
	controlsCountPassed   int
	controlsCountFailed   int
	controlsCountSkipped  int
	complianceScore       int
}

type mResources struct {
	name       string
	namespace  string
	apiVersion string
	kind       string
	// path is the manifest file the resource was read from. It tells apart the
	// same object declared in several files (kustomize base and overlays, one
	// copy per environment), which would otherwise share all four labels above.
	path string
	// withPath is set on every resource of a scan that has at least one source
	// path, so all series of a family carry the same label names. A cluster scan
	// has no source paths and keeps its labels unchanged.
	withPath             bool
	controlsCountPassed  int
	controlsCountFailed  int
	controlsCountSkipped int
}
type mImageVulnerability struct {
	image           string
	platform        string
	severity        string
	cveCount        int
	fixableCVECount int
	// kevCVECount counts the CVEs listed in the CISA Known Exploited
	// Vulnerabilities catalog.
	kevCVECount int
}

type Metrics struct {
	isImageScan    bool
	rs             mComplianceScore
	coverage       mScanCoverage
	listFrameworks []mFrameworkComplianceScore
	listControls   []mControlComplianceScore
	listResources  []mResources
	listImages     []mImageVulnerability
}

func (mrs *mComplianceScore) set(resources reportsummary.ICounters, controls reportsummary.ICounters) {
	if resources != nil {
		mrs.resourcesCountSkipped = resources.Skipped()
		mrs.resourcesCountFailed = resources.Failed()
		mrs.resourcesCountPassed = resources.Passed()
	}
	if controls != nil {
		mrs.controlsCountFailed = controls.Failed()
		mrs.controlsCountPassed = controls.Passed()
		mrs.controlsCountSkipped = controls.Skipped()
	}
}

func (mfrs *mFrameworkComplianceScore) set(resources reportsummary.ICounters, controls reportsummary.ICounters) {
	if resources != nil {
		mfrs.resourcesCountSkipped = resources.Skipped()
		mfrs.resourcesCountFailed = resources.Failed()
		mfrs.resourcesCountPassed = resources.Passed()
	}
	if controls != nil {
		mfrs.controlsCountFailed = controls.Failed()
		mfrs.controlsCountPassed = controls.Passed()
		mfrs.controlsCountSkipped = controls.Skipped()
	}
}

func (mcrs *mControlComplianceScore) set(resources reportsummary.ICounters) {
	if resources != nil {
		mcrs.resourcesCountSkipped = resources.Skipped()
		mcrs.resourcesCountFailed = resources.Failed()
		mcrs.resourcesCountPassed = resources.Passed()
	}
}
func (m *Metrics) setComplianceScores(summaryDetails *reportsummary.SummaryDetails) {
	if summaryDetails == nil {
		m.rs.complianceScore = -1
		return
	}
	m.rs.set(summaryDetails.NumberOfResources(), summaryDetails.NumberOfControls())
	// GetScore() returns the risk score; the metric is the compliance score.
	m.rs.complianceScore = cautils.ComplianceScoreToInt(summaryDetails.ComplianceScore)

	seenFrameworks := make(map[string]int, len(summaryDetails.ListFrameworks()))
	for _, fw := range summaryDetails.ListFrameworks() {
		if fw == nil {
			continue
		}
		fwName := strings.TrimSpace(fw.GetName())
		if fwName == "" {
			continue
		}
		escapedName := escapePrometheusLabelValue(fwName)
		if idx, seen := seenFrameworks[escapedName]; seen {
			if cautils.ComplianceScoreToInt(fw.GetComplianceScore()) > m.listFrameworks[idx].complianceScore {
				m.listFrameworks[idx].complianceScore = cautils.ComplianceScoreToInt(fw.GetComplianceScore())
			}
			continue
		}
		mfrs := mFrameworkComplianceScore{
			frameworkName:   fwName,
			complianceScore: cautils.ComplianceScoreToInt(fw.GetComplianceScore()),
		}
		mfrs.set(fw.NumberOfResources(), fw.NumberOfControls())
		seenFrameworks[escapedName] = len(m.listFrameworks)
		m.listFrameworks = append(m.listFrameworks, mfrs)
	}
	// Sort frameworks by name to ensure consistent metric ordering across runs.
	slices.SortFunc(m.listFrameworks, func(a, b mFrameworkComplianceScore) int {
		return strings.Compare(a.frameworkName, b.frameworkName)
	})

	for _, control := range summaryDetails.ListControls() {
		if control == nil {
			continue
		}
		mcrs := mControlComplianceScore{
			controlName:     control.GetName(),
			controlID:       control.GetID(),
			complianceScore: cautils.ComplianceScoreToInt(control.GetComplianceScore()),
			link:            cautils.GetControlLink(control.GetID()),
			severity:        apis.ControlSeverityToString(control.GetScoreFactor()),
			remediation:     control.GetRemediation(),
		}
		mcrs.set(control.NumberOfResources())
		m.listControls = append(m.listControls, mcrs)
	}
	// summaryDetails.ListControls() traverses an internal map, so its iteration
	// order is randomised. Sort m.listControls by controlID so that identical
	// scan inputs always emit control metric families in a deterministic order.
	slices.SortFunc(m.listControls, func(a, b mControlComplianceScore) int {
		if a.controlID != b.controlID {
			return strings.Compare(a.controlID, b.controlID)
		}
		return strings.Compare(a.controlName, b.controlName)
	})
}

func (m *Metrics) setCoverageScore(coverage cautils.ScanCoverage) {
	m.coverage.coverageScore = coverageScoreToInt(coverage.CoverageScore)
}

func (m *Metrics) setResourcesCountersFromCatalog(
	catalog cautils.ResourceCatalog,
	results map[string]resourcesresults.Result,
	summaryDetails *reportsummary.SummaryDetails,
	sources map[string]reporthandling.Source) {

	if catalog == nil {
		return
	}

	// results is a map, so its iteration order is randomised. Walk the resource
	// IDs in sorted order so that identical scan data always produces an
	// identical report file, which matters when outputs are diffed or archived.
	resourceIDs := make([]string, 0, len(results))
	for resourceID := range results {
		resourceIDs = append(resourceIDs, resourceID)
	}
	sort.Strings(resourceIDs)

	// The scan keeps an RBAC subject as one resource per binding and role that
	// reach it, and only the subject shows up in the labels, so those resources
	// would share a series. A series may appear only once, so they are merged
	// into one, in which each control counts once with the most significant of
	// its statuses (apis.Compare: failed, then skipped, then passed).
	type seriesKey struct{ apiVersion, kind, namespace, name, path string }
	seriesIndex := make(map[seriesKey]int, len(resourceIDs))
	controlStatuses := make([]map[string]apis.ScanningStatus, 0, len(resourceIDs))
	first := len(m.listResources)

	for _, resourceID := range resourceIDs {
		result := results[resourceID]
		r, ok := catalog.Get(resourceID)
		if !ok || r == nil {
			continue
		}

		mrc := mResources{}
		mrc.apiVersion = r.GetApiVersion()
		mrc.namespace = r.GetNamespace()
		mrc.kind = r.GetKind()
		// The labels are all that tells series apart, so a resource with only a
		// generateName needs that here, or it is merged with unrelated ones.
		mrc.name = resourceDisplayName(r)
		mrc.path = BestSourcePath(sources[resourceID])

		key := seriesKey{
			escapePrometheusLabelValue(mrc.apiVersion),
			escapePrometheusLabelValue(mrc.kind),
			escapePrometheusLabelValue(mrc.namespace),
			escapePrometheusLabelValue(mrc.name),
			escapePrometheusLabelValue(mrc.path),
		}
		i, seen := seriesIndex[key]
		if !seen {
			i = len(controlStatuses)
			seriesIndex[key] = i
			m.listResources = append(m.listResources, mrc)
			controlStatuses = append(controlStatuses, make(map[string]apis.ScanningStatus, len(result.AssociatedControls)))
		}
		for j := range result.AssociatedControls {
			control := &result.AssociatedControls[j]
			cs := cautils.ControlStatus(summaryDetails, control)
			var status apis.ScanningStatus
			if cs != nil {
				status = cs.Status()
			} else {
				status = apis.StatusUnknown
			}
			if previous, found := controlStatuses[i][control.ControlID]; found {
				status = apis.Compare(previous, status)
			}
			controlStatuses[i][control.ControlID] = status
		}
	}

	for i, statuses := range controlStatuses {
		mrc := &m.listResources[first+i]
		for _, status := range statuses {
			switch status {
			case apis.StatusSkipped:
				mrc.controlsCountSkipped++
			case apis.StatusFailed:
				mrc.controlsCountFailed++
			case apis.StatusPassed:
				mrc.controlsCountPassed++
			}
		}
	}

	// Two files can declare the same object, and each is its own resource in the
	// scan, but apiVersion, kind, namespace and name would be identical. Prometheus
	// rejects a scrape or a push with repeated series, or keeps only one of them,
	// so a file scan labels every resource with its path.
	for i := range m.listResources {
		if m.listResources[i].path != "" {
			for j := range m.listResources {
				m.listResources[j].withPath = true
			}
			break
		}
	}
}

// setImageVulnerabilities builds per-image, per-severity CVE counters for an image scan (#2782)
func (m *Metrics) setImageVulnerabilities(imageScanData []cautils.ImageScanData) {
	type imageSeriesKey struct{ image, platform, severity string }
	seriesIndex := make(map[imageSeriesKey]int, len(m.listImages))
	for idx, entry := range m.listImages {
		key := imageSeriesKey{
			escapePrometheusLabelValue(entry.image),
			escapePrometheusLabelValue(entry.platform),
			escapePrometheusLabelValue(entry.severity),
		}
		seriesIndex[key] = idx
	}

	for i := range imageScanData {
		scanData := &imageScanData[i]
		target := scanData.Target()
		cves := extractCVEs(scanData.Matches, target, scanData.VexStatuses)

		severityToSummary := map[string]*imageprinter.SeveritySummary{}
		setSeverityToSummaryMap(cves, severityToSummary)
		severityToKEV := map[string]int{}
		for _, cve := range cves {
			if cve.KEV {
				severityToKEV[canonicalSeverity(cve.Severity)]++
			}
		}

		// severityToSummary is a map, so its iteration order is randomised.
		// Emit the severities in sorted order so repeated runs and report
		// diffs stay stable.
		severities := make([]string, 0, len(severityToSummary))
		for severity := range severityToSummary {
			severities = append(severities, severity)
		}
		sort.Strings(severities)

		imageName := strings.TrimSpace(scanData.Image)
		platformName := strings.TrimSpace(scanData.Platform)

		for _, severity := range severities {
			summary := severityToSummary[severity]
			if summary == nil {
				continue
			}
			canonSeverity := canonicalSeverity(severity)
			kevCount := severityToKEV[canonSeverity]
			delete(severityToKEV, canonSeverity)

			key := imageSeriesKey{
				escapePrometheusLabelValue(imageName),
				escapePrometheusLabelValue(platformName),
				escapePrometheusLabelValue(canonSeverity),
			}
			if idx, exists := seriesIndex[key]; exists {
				m.listImages[idx].cveCount += summary.NumberOfCVEs
				m.listImages[idx].fixableCVECount += summary.NumberOfFixableCVEs
				m.listImages[idx].kevCVECount += kevCount
				continue
			}
			seriesIndex[key] = len(m.listImages)
			m.listImages = append(m.listImages, mImageVulnerability{
				image:           imageName,
				platform:        platformName,
				severity:        canonSeverity,
				cveCount:        summary.NumberOfCVEs,
				fixableCVECount: summary.NumberOfFixableCVEs,
				kevCVECount:     kevCount,
			})
		}
	}
	// Sort image metrics by image, then platform, then severity so that
	// multi-image and multi-arch scans emit metrics deterministically regardless
	// of discovery or slice ordering.
	slices.SortFunc(m.listImages, func(a, b mImageVulnerability) int {
		if a.image != b.image {
			return strings.Compare(a.image, b.image)
		}
		if a.platform != b.platform {
			return strings.Compare(a.platform, b.platform)
		}
		return strings.Compare(a.severity, b.severity)
	})
}
