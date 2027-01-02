package printer

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/enescakir/emoji"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/jwalton/gchalk"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

const (
	prettyOutputFile = "report"
)

var _ printer.IPrinter = &PrettyPrinter{}

type PrettyPrinter struct {
	mainPrinter     prettyprinter.MainPrinter
	writer          *os.File
	formatVersion   string
	viewType        cautils.ViewTypes
	scanType        cautils.ScanTypes
	clusterName     string
	inputPatterns   []string
	verboseMode     bool
	printAttackTree bool
	showEvidence    bool
	showSecrets     bool
	// anonymized is set when --hide or --encrypt replaced the names in the session,
	// so a name printed from it no longer exists on the cluster.
	anonymized bool
	// kubeconfig is the file the scan was told to read with --kubeconfig, empty
	// when it used the default.
	kubeconfig string
	// severityFilter names the --min-severity and --max-severity flags the
	// report was filtered with, empty when it was not filtered.
	severityFilter string
}

func NewPrettyPrinter(verboseMode bool, formatVersion string, attackTree bool, viewType cautils.ViewTypes, scanType cautils.ScanTypes, inputPatterns []string, clusterName string, showEvidence bool, showSecrets bool) *PrettyPrinter {
	prettyPrinter := &PrettyPrinter{
		verboseMode:     verboseMode,
		formatVersion:   formatVersion,
		viewType:        viewType,
		printAttackTree: attackTree,
		scanType:        scanType,
		inputPatterns:   cautils.DisplayInputs(inputPatterns),
		clusterName:     clusterName,
		showEvidence:    showEvidence,
		showSecrets:     showSecrets,
	}
	prettyPrinter.SetMainPrinter()
	return prettyPrinter
}

// SetKubeconfig records the kubeconfig file the scan was given, so a command
// printed for a live cluster reads the same cluster from the same file.
func (pp *PrettyPrinter) SetKubeconfig(path string) {
	if pp == nil {
		return
	}
	pp.kubeconfig = path
}

// SetSeverityFilter tells the printer which --min-severity and --max-severity
// values the report was filtered with, so a report the filter left without
// controls is not taken for a scan that found no resources.
func (pp *PrettyPrinter) SetSeverityFilter(minSeverity, maxSeverity string) {
	if pp == nil {
		return
	}
	var flags []string
	if minSeverity != "" {
		flags = append(flags, "--min-severity "+minSeverity)
	}
	if maxSeverity != "" {
		flags = append(flags, "--max-severity "+maxSeverity)
	}
	pp.severityFilter = strings.Join(flags, " ")
}

// SetAnonymized tells the printer that the session was anonymized by --hide or
// --encrypt, so resource names, namespaces and the context name in it are
// pseudonyms and cannot be put in a kubectl command.
func (pp *PrettyPrinter) SetAnonymized(anonymized bool) {
	if pp == nil {
		return
	}
	pp.anonymized = anonymized
}

func (pp *PrettyPrinter) SetMainPrinter() {
	if pp == nil {
		return
	}
	switch pp.scanType {
	case cautils.ScanTypeCluster:
		pp.mainPrinter = prettyprinter.NewClusterPrinter(pp.writer, pp.verboseMode)
	case cautils.ScanTypeRepo:
		pp.mainPrinter = prettyprinter.NewRepoPrinter(pp.writer, pp.inputPatterns, pp.verboseMode)
	case cautils.ScanTypeImage:
		pp.mainPrinter = prettyprinter.NewImagePrinter(pp.writer, pp.verboseMode)
	case cautils.ScanTypeWorkload:
		pp.mainPrinter = prettyprinter.NewWorkloadPrinter(pp.writer, pp.verboseMode)
	default:
		pp.mainPrinter = prettyprinter.NewSummaryPrinter(pp.writer, pp.verboseMode)
	}
}

func (pp *PrettyPrinter) PrintNextSteps() {
	if pp == nil {
		return
	}
	if pp.mainPrinter == nil {
		pp.SetMainPrinter()
	}
	if pp.mainPrinter != nil {
		pp.mainPrinter.PrintNextSteps()
	}
}

func (pp *PrettyPrinter) PrintImageScan(imageScanData []cautils.ImageScanData) error {
	if pp == nil {
		return fmt.Errorf("failed to print image scan: printer is nil")
	}
	if pp.mainPrinter == nil {
		pp.SetMainPrinter()
	}
	if pp.mainPrinter != nil {
		pp.mainPrinter.PrintImageScanning(buildImageScanSummary(imageScanData))
	}
	return nil
}

func (pp *PrettyPrinter) ActionPrint(_ context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if pp == nil {
		return fmt.Errorf("failed to write pretty results: printer is nil")
	}
	if err := printer.PrepareOutput(pp.writer); err != nil {
		return err
	}
	if pp.mainPrinter == nil {
		pp.SetMainPrinter()
	}
	hasReport := opaSessionObj != nil && opaSessionObj.Report != nil
	hasImages := len(imageScanData) > 0

	if hasReport {
		if isPrintSeparatorType(pp.scanType) {
			fmt.Fprintf(pp.writer, "\n%s\n\n",
				gchalk.WithAnsi256(238).Bold(strings.Repeat("─", 50)))
		} else {
			fmt.Fprintf(pp.writer, "\n")
		}

		sortedControlIDs := getSortedControlsIDs(opaSessionObj.Report.SummaryDetails.Controls) // ListControls().All())

		switch pp.viewType {
		case cautils.ControlViewType:
			pp.printResults(&opaSessionObj.Report.SummaryDetails, opaSessionObj.GetCatalog(), opaSessionObj.ResourcesResult, sortedControlIDs, opaSessionObj.PreservedEvidenceValues)
		case cautils.ResourceViewType:
			// The resource table is the one place that already reads
			// showEvidence (see generateResourceRows), so gating it on
			// --verbose alone meant `-E --view resource` printed no table at
			// all and the evidence column it builds was unreachable without
			// also passing --verbose.
			if pp.verboseMode || pp.showEvidence {
				pp.resourceTable(opaSessionObj)
			}
		case cautils.NamespaceViewType:
			printNamespaceSummaries(pp.writer, opaSessionObj.NamespaceSummaries)
		}

		pp.printOverview(opaSessionObj, pp.verboseMode)

		if pp.severityFilterLeftNoControls(opaSessionObj) {
			// The summary would read "did not scan any resources" or "All
			// controls passed" for a report that only lost its controls to
			// the filter.
			fmt.Fprintf(pp.writer, "\nKubescape scanned the resources, but no control is in the severity range set by %s, so there are no results to show. Run without the filter to see every control.\n", pp.severityFilter)
		} else {
			pp.mainPrinter.PrintConfigurationsScanning(&opaSessionObj.Report.SummaryDetails, sortedControlIDs, opaSessionObj.TopWorkloadsByScore)
		}

		pp.printScanCoverage(opaSessionObj.ScanCoverage)

		pp.printAttackTracks(opaSessionObj)
	}

	if hasImages {
		if err := pp.PrintImageScan(imageScanData); err != nil {
			return err
		}
	}

	if (hasReport || hasImages) && pp.writer != nil {
		printer.LogOutputFile(pp.writer.Name())
	}

	return nil
}

// severityFilterLeftNoControls reports whether the severity filter removed
// every control from a report that still has scanned resources.
func (pp *PrettyPrinter) severityFilterLeftNoControls(opaSessionObj *cautils.OPASessionObj) bool {
	return pp.severityFilter != "" &&
		len(opaSessionObj.Report.SummaryDetails.Controls) == 0 &&
		len(opaSessionObj.ResourcesResult) > 0
}

func (pp *PrettyPrinter) printOverview(opaSessionObj *cautils.OPASessionObj, printExtraLine bool) {
	if printExtraLine {
		fmt.Fprintf(pp.writer, "\n")
	}

	pp.printHeader(opaSessionObj)
}

func (pp *PrettyPrinter) printHeader(opaSessionObj *cautils.OPASessionObj) {
	switch pp.scanType {
	case cautils.ScanTypeCluster:
		cautils.InfoDisplay(pp.writer, "\nSecurity posture overview for cluster: '%s'\n\n", pp.clusterName)
		cautils.SimpleDisplay(pp.writer, "In this overview, Kubescape shows you a summary of your cluster security posture, including the number of users who can perform administrative actions. For each result greater than 0, you should evaluate its need, and then define an exception to allow it. This baseline can be used to detect drift in future.\n\n")
	case cautils.ScanTypeRepo:
		cautils.InfoDisplay(pp.writer, "\nSecurity posture overview for repo: '%s'\n\n", strings.Join(pp.inputPatterns, ", "))
	case cautils.ScanTypeWorkload:
		cautils.InfoDisplay(pp.writer, "Workload security posture overview for:\n")
		if opaSessionObj == nil || opaSessionObj.SingleResourceScan == nil {
			cautils.SimpleDisplay(pp.writer, "\nIn this overview, Kubescape shows you a summary of the security posture of a workload, including key controls that apply to its configuration, and the vulnerability status of the container image.\n\n\n")
			return
		}
		ns := opaSessionObj.SingleResourceScan.GetNamespace()
		var rows []table.Row
		if ns != "" {
			rows = append(rows, table.Row{"Namespace", gchalk.WithBrightWhite().Bold(opaSessionObj.SingleResourceScan.GetNamespace())})
		}
		rows = append(rows, table.Row{"Kind", gchalk.WithBrightWhite().Bold(opaSessionObj.SingleResourceScan.GetKind())})
		rows = append(rows, table.Row{"Name", gchalk.WithBrightWhite().Bold(opaSessionObj.SingleResourceScan.GetName())})

		tableWriter := table.NewWriter()
		tableWriter.SetOutputMirror(pp.writer)

		tableWriter.SetColumnConfigs([]table.ColumnConfig{{Number: 1, Align: text.AlignRight}, {Number: 2, Align: text.AlignLeft}})
		tableWriter.AppendRows(rows)

		tableWriter.Render()

		cautils.SimpleDisplay(pp.writer, "\nIn this overview, Kubescape shows you a summary of the security posture of a workload, including key controls that apply to its configuration, and the vulnerability status of the container image.\n\n\n")
	}

}

func (pp *PrettyPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if pp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	if outputFile == os.Stdout.Name() {
		pp.writer = printer.GetWriter(ctx, "")
		pp.SetMainPrinter()
		return nil
	}

	if outputFile == os.DevNull {
		pp.writer = printer.GetWriter(ctx, outputFile)
		pp.SetMainPrinter()
		return nil
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.PrettyFormat, outputFile, prettyOutputFile)

	if explicitOutput {
		writer, err := printer.GetPrinterWriterNoFallback(outputFile)
		if err != nil {
			return err
		}
		pp.writer = writer
	} else {
		pp.writer = printer.GetWriter(ctx, outputFile)
	}
	pp.SetMainPrinter()
	return nil
}

func (pp *PrettyPrinter) Score(_ float32) {
}

func (pp *PrettyPrinter) printResults(summary *reportsummary.SummaryDetails, catalog cautils.ResourceCatalog, resourcesResult map[string]resourcesresults.Result, sortedControlIDs [][]string, preservedValues ...map[string]map[string]string) {
	if summary == nil {
		return
	}
	var preserved map[string]map[string]string
	if len(preservedValues) > 0 {
		preserved = preservedValues[0]
	}
	for _, sortedControlID := range slices.Backward(sortedControlIDs) {
		for _, c := range sortedControlID {
			controlSummary := summary.Controls.GetControl(reportsummary.EControlCriteriaID, c)
			if controlSummary == nil {
				continue
			}
			pp.printTitle(controlSummary)
			pp.printResources(summary, controlSummary, catalog, resourcesResult, preserved)
			pp.printSummary(controlSummary)
		}
	}
}

func (prettyPrinter *PrettyPrinter) printSummary(controlSummary reportsummary.IControlSummary) {
	if controlSummary == nil {
		return
	}
	var passed, skipped, failed, all int
	if numRes := controlSummary.NumberOfResources(); numRes != nil {
		passed = numRes.Passed()
		skipped = numRes.Skipped()
		failed = numRes.Failed()
		all = numRes.All()
	}
	cautils.SimpleDisplay(prettyPrinter.writer, "Summary - ")
	cautils.SuccessDisplay(prettyPrinter.writer, "Passed:%v   ", passed)
	cautils.WarningDisplay(prettyPrinter.writer, "Action Required:%v   ", skipped)
	cautils.FailureDisplay(prettyPrinter.writer, "Failed:%v   ", failed)
	cautils.InfoDisplay(prettyPrinter.writer, "Total:%v\n", all)
	if status := controlSummary.GetStatus(); status != nil && status.IsFailed() {
		cautils.DescriptionDisplay(prettyPrinter.writer, "Remediation: %v\n", controlSummary.GetRemediation())
	}
	cautils.DescriptionDisplay(prettyPrinter.writer, "\n")

}

func (prettyPrinter *PrettyPrinter) printTitle(controlSummary reportsummary.IControlSummary) {
	if controlSummary == nil {
		return
	}
	cautils.InfoDisplay(prettyPrinter.writer, "[control: %s - %s] ", controlSummary.GetName(), cautils.GetControlLink(controlSummary.GetID()))
	statusDetails := ""
	if controlSummary.GetSubStatus() != apis.SubStatusUnknown {
		statusDetails = fmt.Sprintf(" (%s)", controlSummary.GetSubStatus())
	}
	var status apis.ScanningStatus
	var statusInfo string
	if s := controlSummary.GetStatus(); s != nil {
		status = s.Status()
		statusInfo = s.Info()
	}
	switch status {
	case apis.StatusSkipped:
		cautils.InfoDisplay(prettyPrinter.writer, "action required%s %v\n", statusDetails, emoji.ConfusedFace)
	case apis.StatusFailed:
		cautils.FailureDisplay(prettyPrinter.writer, "failed%s %v\n", statusDetails, emoji.SadButRelievedFace)
	default:
		cautils.SuccessDisplay(prettyPrinter.writer, "passed%s %v\n", statusDetails, emoji.ThumbsUp)
	}
	cautils.DescriptionDisplay(prettyPrinter.writer, "Description: %s\n", controlSummary.GetDescription())
	if statusInfo != "" {
		cautils.WarningDisplay(prettyPrinter.writer, "Reason: %v\n", statusInfo)
	}
}

func (pp *PrettyPrinter) printResources(summary *reportsummary.SummaryDetails, controlSummary reportsummary.IControlSummary, catalog cautils.ResourceCatalog, resourcesResult map[string]resourcesresults.Result, preservedValues ...map[string]map[string]string) {
	if controlSummary == nil {
		return
	}
	workloadsSummary := listResultSummaryFromCatalog(controlSummary, catalog)
	// --show-evidence asks for the evidence, so it enables the evidence on its
	// own here. Gating this on --verbose alone left the flag unread on the
	// control view: showEvidence was threaded all the way to the printer and
	// then never consulted on this path, so `kubescape scan -E --view control`
	// printed exactly what a bare scan printed.
	if pp.verboseMode || pp.showEvidence {
		attachAssistedRemediation(summary, workloadsSummary, controlSummary.GetID(), resourcesResult, pp.showSecrets, pp.showEvidence, preservedValues...)
	}

	failedWorkloads := groupByNamespaceOrKind(workloadsSummary, workloadSummaryFailed)
	skippedWorkloads := groupByNamespaceOrKind(workloadsSummary, workloadSummarySkipped)

	// Passed resources stay behind --verbose. They are a different request:
	// --verbose widens *which resources* are listed, --show-evidence deepens
	// *what is shown* about a failed one. Widening on -E would change the
	// output of every control that has passing resources, which is not what
	// the flag asks for.
	var passedWorkloads map[string][]WorkloadSummary
	if pp.verboseMode {
		passedWorkloads = groupByNamespaceOrKind(workloadsSummary, workloadSummaryPassed)
	}
	if len(failedWorkloads) > 0 {
		cautils.FailureDisplay(pp.writer, "Failed:\n")
		pp.printGroupedResources(failedWorkloads)
	}
	if len(skippedWorkloads) > 0 {
		cautils.WarningDisplay(pp.writer, "Action required:\n")
		pp.printGroupedResources(skippedWorkloads)
	}
	if len(passedWorkloads) > 0 {
		cautils.SuccessDisplay(pp.writer, "Passed:\n")
		pp.printGroupedResources(passedWorkloads)
	}

}

// attachAssistedRemediation fills each failed workload's evidence text. This
// runs under --verbose as well as --show-evidence, and showEvidence is what
// opts in to the extra detail: delete paths carry their current value only
// then, so a bare --verbose prints what it always has.
func attachAssistedRemediation(summary *reportsummary.SummaryDetails, workloads []WorkloadSummary, controlID string, resourcesResult map[string]resourcesresults.Result, showSecrets, showEvidence bool, preservedValues ...map[string]map[string]string) {
	var preservedByID map[string]map[string]string
	if len(preservedValues) > 0 {
		preservedByID = preservedValues[0]
	}
	for i := range workloads {
		workload := &workloads[i]
		if workload.status != apis.StatusFailed {
			continue
		}
		resID := workload.resource.GetID()
		result, ok := resourcesResult[resID]
		if !ok {
			continue
		}
		var preserved map[string]string
		if preservedByID != nil {
			preserved = preservedByID[resID]
		}
		for j := range result.AssociatedControls {
			if result.AssociatedControls[j].GetID() != controlID {
				continue
			}
			if !cautils.ControlStatus(summary, &result.AssociatedControls[j]).IsFailed() {
				continue
			}
			displayed := cautils.EvidenceControl(summary, result.AssociatedControls[j])
			var paths []string
			if showEvidence {
				paths = evidencePathsWithCurrentValues(&displayed, workload.resource, showSecrets, preserved)
			} else {
				paths = AssistedRemediationPathsWithCurrentValuesFiltered(&displayed, workload.resource, showSecrets, preserved)
			}
			if len(paths) > 0 {
				workload.assistedRemediation = strings.Join(paths, ", ")
			}
			break
		}
	}
}

func (pp *PrettyPrinter) printGroupedResources(workloads map[string][]WorkloadSummary) {
	indent := "  "
	titles := make([]string, 0, len(workloads))
	for title := range workloads {
		titles = append(titles, title)
	}
	sort.Strings(titles)
	for _, title := range titles {
		pp.printGroupedResource(indent, title, workloads[title])
	}
}

func (pp *PrettyPrinter) printGroupedResource(indent string, title string, rsc []WorkloadSummary) {
	if title != "" {
		cautils.SimpleDisplay(pp.writer, "%s%s\n", indent, title)
		indent += indent
	}

	resources := []string{}
	for r := range rsc {
		relatedObjectsStr := generateRelatedObjectsStr(rsc[r])
		// singleLine keeps manifest-controlled text on one line without
		// trimming printable whitespace, which is part of the name.
		line := fmt.Sprintf("%s%s - %s %s", indent, rsc[r].resource.GetKind(), singleLine(resourceDisplayName(rsc[r].resource)), relatedObjectsStr)
		if rsc[r].assistedRemediation != "" {
			line = strings.TrimRight(line, " ") + " " + rsc[r].assistedRemediation
		}
		resources = append(resources, line)
	}

	sort.Strings(resources)
	for i := range resources {
		cautils.SimpleDisplay(pp.writer, "%s\n", resources[i])
	}
}

func generateRelatedObjectsStr(workload WorkloadSummary) string {
	relatedStr := ""
	if workload.resource.GetObjectType() == workloadinterface.TypeWorkloadObject {
		relatedObjects := objectsenvelopes.NewRegoResponseVectorObject(workload.resource.GetObject()).GetRelatedObjects()
		for i, related := range relatedObjects {
			if ns := related.GetNamespace(); i == 0 && ns != "" {
				relatedStr += fmt.Sprintf("Namespace - %s, ", ns)
			}
			relatedStr += fmt.Sprintf("%s - %s, ", related.GetKind(), related.GetName())
		}
	}
	if relatedStr != "" {
		relatedStr = fmt.Sprintf(" [%s]", relatedStr[:len(relatedStr)-2])
	}
	return relatedStr
}

func getSeparator(sep string) string {
	var s strings.Builder
	for range 80 {
		s.WriteString(sep)
	}
	return s.String()
}

func isPrintSeparatorType(scanType cautils.ScanTypes) bool {
	switch scanType {
	case cautils.ScanTypeControl, cautils.ScanTypeFramework:
		return true
	default:
		return false
	}
}

// printScanCoverage prints a "Scan Coverage" warning block when GVR pull
// failures caused controls to be skipped or partial data was collected.
// Nothing is printed on a clean scan.
// policyDegradationFallback states what the scan used in place of an input it
// could not load. The degradation records it at the source, because the same
// component can fall back differently: exceptions may be dropped, or they may
// come from the local cache. The component default covers older reports.
func policyDegradationFallback(d cautils.PolicyDegradation) string {
	if d.Fallback != "" {
		return d.Fallback
	}
	switch d.Component {
	case "exceptions":
		return "no exceptions were applied"
	case "controlInputs":
		return "bundled default configuration"
	default:
		return "the scan ran without this input"
	}
}

func (pp *PrettyPrinter) printScanCoverage(coverage cautils.ScanCoverage) {
	if len(coverage.FailedGVRPulls) == 0 && len(coverage.NotEvaluatedControls) == 0 && len(coverage.PartialGVRPulls) == 0 && len(coverage.PolicyDegradations) == 0 && len(coverage.VacuousFrameworks) == 0 && len(coverage.SkippedManifests) == 0 && len(coverage.MissingNamespaceControls) == 0 {
		return
	}

	fmt.Fprintf(pp.writer, "\n%s\n", getSeparator("─"))
	fmt.Fprintf(pp.writer, "Scan Coverage Warning\n")
	fmt.Fprintf(pp.writer, "%s\n", getSeparator("─"))

	fmt.Fprintf(pp.writer, "\nScan coverage score: %d%% (%d/%d controls evaluated)\n", coverageScoreToInt(coverage.CoverageScore), coverage.EvaluatedControls, coverage.TotalControls)

	if len(coverage.FailedGVRPulls) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following resource types could not be collected:\n")
		for _, f := range coverage.FailedGVRPulls {
			fmt.Fprintf(pp.writer, "  • %s: %s\n", f.GVR, f.Error)
		}
	}

	if len(coverage.NotEvaluatedControls) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following controls were NOT evaluated:\n")
		for _, c := range coverage.NotEvaluatedControls {
			if c.Reason != "" {
				fmt.Fprintf(pp.writer, "  • %s (%s)\n", c.ControlID, c.Reason)
			} else {
				fmt.Fprintf(pp.writer, "  • %s (missing: %s)\n", c.ControlID, strings.Join(c.MissingGVRs, ", "))
			}
		}
	}

	if len(coverage.MissingNamespaceControls) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following controls could not fully evaluate CEL validations because Namespace data was missing:\n")
		for _, id := range coverage.MissingNamespaceControls {
			fmt.Fprintf(pp.writer, "  • %s\n", id)
		}
	}

	if len(coverage.PartialGVRPulls) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following resource types were only partially collected (some namespace/name selectors failed):\n")
		for _, p := range coverage.PartialGVRPulls {
			fmt.Fprintf(pp.writer, "  • %s (selector: %q): %s\n", p.GVR, p.Selector, p.Error)
		}
		fmt.Fprintf(pp.writer, "\nControls depending on these resource types were evaluated against incomplete data.\n")
	}

	if len(coverage.PolicyDegradations) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following policy inputs could not be loaded:\n")
		for _, d := range coverage.PolicyDegradations {
			fmt.Fprintf(pp.writer, "  • %s: %s (%s)\n", d.Component, d.Reason, policyDegradationFallback(d))
		}
		fmt.Fprintf(pp.writer, "\nControls depending on these inputs were evaluated without them, which may not reflect your environment.\n")
	}

	if len(coverage.VacuousFrameworks) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following frameworks scored 100%% because no matching resources were found in this cluster:\n")
		for _, f := range coverage.VacuousFrameworks {
			fmt.Fprintf(pp.writer, "  • %s\n", f)
		}
	}

	if len(coverage.SkippedManifests) > 0 {
		fmt.Fprintf(pp.writer, "\nThe following paths were not scanned:\n")
		for _, s := range coverage.SkippedManifests {
			fmt.Fprintf(pp.writer, "  • %s: %s\n", s.Path, s.Reason)
		}
		fmt.Fprintf(pp.writer, "\nControls were evaluated against incomplete input. See the reason next to each path.\n")
	}

	if len(coverage.FailedGVRPulls) > 0 || len(coverage.PartialGVRPulls) > 0 {
		fmt.Fprintf(pp.writer, "\nTo fix this, ensure the scanning identity has list/get permissions on the missing resource types.\n")
	}
	if len(coverage.PolicyDegradations) > 0 {
		fmt.Fprintf(pp.writer, "\nTo fix this, ensure network access to the policy input source, or use --fail-on-degraded-config to fail the scan instead.\n")
	}
}

// CloseWriter closes the pretty-printer output writer, returning any error from flushing or closing.
func (p *PrettyPrinter) CloseWriter() error {
	if p != nil && p.writer != nil && p.writer != os.Stdout {
		return printer.CloseOutput(p.writer)
	}
	return nil
}
