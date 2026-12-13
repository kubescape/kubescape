package resultshandling

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/notification"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	printerv1 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v1"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/reporter"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry"
	"github.com/kubescape/kubescape/v4/core/pkg/vapreconcile"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"go.opentelemetry.io/otel"
)

type ResultsHandler struct {
	ReporterObj   reporter.IReport
	UiPrinter     printer.IPrinter
	ScanData      *cautils.OPASessionObj
	PrinterObjs   []printer.IPrinter
	ImageScanData []cautils.ImageScanData
	// attackScenarioReport is evaluated once from the complete scan session
	// before anonymization mutates ScanData. HandleResults only distributes
	// this immutable report to renderers.
	attackScenarioReport *attackscenario.Report
	vapPrepared          bool
	scanError            error
	partial              bool
}

type attackScenarioReportReceiver interface {
	SetAttackScenarioReport(attackscenario.Report)
}

func NewResultsHandler(reporterObj reporter.IReport, printerObjs []printer.IPrinter, uiPrinter printer.IPrinter) *ResultsHandler {
	return &ResultsHandler{
		ReporterObj:   reporterObj,
		PrinterObjs:   printerObjs,
		UiPrinter:     uiPrinter,
		ImageScanData: make([]cautils.ImageScanData, 0),
	}
}

// GetRiskScore returns the result’s risk score
func (rh *ResultsHandler) GetRiskScore() float32 {
	if rh == nil || rh.ScanData == nil || rh.ScanData.Report == nil {
		return 0
	}
	return rh.ScanData.Report.SummaryDetails.Score
}

// GetComplianceScore returns the result’s compliance score
func (rh *ResultsHandler) GetComplianceScore() float32 {
	if rh == nil || rh.ScanData == nil || rh.ScanData.Report == nil {
		return 0
	}
	return rh.ScanData.Report.SummaryDetails.ComplianceScore
}

// GetData returns scan/action related data (policies, resources, results, etc.)
//
// Call the ToJson() method if you want the JSON representation of the data
func (rh *ResultsHandler) GetData() *cautils.OPASessionObj {
	if rh == nil {
		return nil
	}
	return rh.ScanData
}

// SetData sets the scan/action related data
func (rh *ResultsHandler) SetData(data *cautils.OPASessionObj) {
	if rh == nil {
		return
	}
	if rh.ScanData != data {
		rh.attackScenarioReport = nil
		rh.vapPrepared = false
	}
	rh.ScanData = data
}

// SetScanError records a scan error that must be returned after any partial
// results have been printed. This lets callers preserve useful scan output
// without reporting a successful exit status for incomplete results.
func (rh *ResultsHandler) SetScanError(err error) {
	if rh == nil {
		return
	}
	rh.scanError = err
}

// MarkPartial records that the handler holds finalized but incomplete results.
// HandleResults does not publish them through printers, notifications or the
// reporter: a rendered artifact has no partial marker, so writing it would
// present incomplete evidence as a complete scan.
func (rh *ResultsHandler) MarkPartial(err error) {
	if rh == nil {
		return
	}
	rh.partial = true
	if err != nil {
		rh.scanError = errors.Join(rh.scanError, err)
	}
}

// IsPartial reports whether the handler holds incomplete scan results.
func (rh *ResultsHandler) IsPartial() bool {
	return rh != nil && rh.partial
}

// GetScanError returns the error recorded by SetScanError, if any. It lets
// outcome classification (for example ScanWithOutcome) see failures that
// are stored on the handler instead of returned, such as image-scan errors.
func (rh *ResultsHandler) GetScanError() error {
	if rh == nil {
		return nil
	}
	return rh.scanError
}

// GetPrinters returns all printers
func (rh *ResultsHandler) GetPrinters() []printer.IPrinter {
	if rh == nil {
		return nil
	}
	return rh.PrinterObjs
}

// GetReporter returns the reporter object
func (rh *ResultsHandler) GetReporter() reporter.IReport {
	if rh == nil {
		return nil
	}
	return rh.ReporterObj
}

// WriteJson streams the results in JSON format directly to the given writer
func (rh *ResultsHandler) WriteJson(w io.Writer) error {
	if rh == nil {
		return fmt.Errorf("results handler is nil")
	}
	if rh.ScanData == nil {
		return fmt.Errorf("no data provided for JSON output")
	}
	finalizedReport := printerv2.FinalizeResults(rh.ScanData)
	if finalizedReport == nil {
		return fmt.Errorf("no data provided for JSON output")
	}
	enrichedReport := printerv2.ConvertToPostureReportWithSeverityLabelsAndCoverageFromCatalog(
		finalizedReport,
		rh.ScanData.LabelsToCopy,
		rh.ScanData.GetCatalog(),
		&rh.ScanData.ScanCoverage,
	)

	// Keep the established programmatic JSON contract and override only the two
	// control collections for which the output printers derive severity.
	// Marshaling PostureReportWithSeverity directly would omit legacy top-level
	// fields, rawResource, and nanoseconds from generationTime.
	type summaryWithEnrichment struct {
		reportsummary.SummaryDetails
		Controls map[string]printerv2.ControlSummaryWithSeverity `json:"controls,omitempty"`
	}
	type resultWithEnrichment struct {
		resourcesresults.Result
		AssociatedControls []printerv2.ResourceAssociatedControlWithSeverity `json:"controls,omitempty"`
	}

	results := make([]resultWithEnrichment, len(finalizedReport.Results))
	for i := range finalizedReport.Results {
		results[i] = resultWithEnrichment{
			Result:             finalizedReport.Results[i],
			AssociatedControls: enrichedReport.Results[i].AssociatedControls,
		}
	}

	output := struct {
		*reporthandlingv2.PostureReport
		SummaryDetails     summaryWithEnrichment        `json:"summaryDetails,omitempty"`
		Results            []resultWithEnrichment       `json:"results,omitempty"`
		ResourceLabels     map[string]map[string]string `json:"resourceLabels,omitempty"`
		ScanCoverage       *cautils.ScanCoverage        `json:"scanCoverage,omitempty"`
		ExceptionAudit     *cautils.ExceptionAudit      `json:"exceptionAudit,omitempty"`
		NamespaceSummaries cautils.NamespaceSummaries   `json:"namespaceSummaries,omitempty"`
	}{
		PostureReport: finalizedReport,
		SummaryDetails: summaryWithEnrichment{
			SummaryDetails: finalizedReport.SummaryDetails,
			Controls:       enrichedReport.SummaryDetails.Controls,
		},
		Results:            results,
		ResourceLabels:     enrichedReport.ResourceLabels,
		ScanCoverage:       enrichedReport.ScanCoverage,
		ExceptionAudit:     rh.ScanData.ExceptionAudit,
		NamespaceSummaries: rh.ScanData.NamespaceSummaries,
	}

	return json.NewEncoder(w).Encode(&output)
}

// ToJson returns the results in the JSON format
func (rh *ResultsHandler) ToJson() ([]byte, error) {
	if rh == nil {
		return nil, fmt.Errorf("results handler is nil")
	}
	var buf bytes.Buffer
	err := rh.WriteJson(&buf)
	res := buf.Bytes()
	if len(res) > 0 && res[len(res)-1] == '\n' {
		res = res[:len(res)-1]
	}
	return res, err
}

// GetResults returns the results
func (rh *ResultsHandler) GetResults() *reporthandlingv2.PostureReport {
	if rh == nil || rh.ScanData == nil {
		return nil
	}
	return printerv2.FinalizeResults(rh.ScanData)
}

// reportSnapshot holds the parts of ScanData that ApplySeverityFilters mutates
// in place, so HandleResults can restore them after printers and submission
// have run.
type reportSnapshot struct {
	controls map[string]reportsummary.ControlSummary
	// Per-resource copies of AssociatedControls, keyed like ScanData.ResourcesResult.
	associatedControls map[string][]resourcesresults.ResourceAssociatedControl
	// Derived summary fields recomputed over the filtered control set. They are
	// restored so the caller (cmd/scan) evaluates exit thresholds against the
	// true unfiltered score while printers and submission saw the filtered one.
	complianceScore            float32
	frameworksComplianceScores []float32
	frameworksControls         []reportsummary.ControlSummaries
	controlsSeverityCounters   reportsummary.SeverityCounters
	resourcesSeverityCounters  reportsummary.SeverityCounters
	statusCounters             reportsummary.StatusCounters
	status                     apis.ScanningStatus
	frameworksStatusCounters   []reportsummary.StatusCounters
	frameworksStatuses         []apis.ScanningStatus
	// The per-namespace rollup is replaced (not mutated) by ApplySeverityFilters,
	// so capturing the slice header is enough to restore the pre-filter rollup.
	namespaceSummaries cautils.NamespaceSummaries
}

func snapshotReport(sessionObj *cautils.OPASessionObj) reportSnapshot {
	if sessionObj == nil || sessionObj.Report == nil {
		return reportSnapshot{}
	}

	src := sessionObj.Report.SummaryDetails.Controls
	controls := make(map[string]reportsummary.ControlSummary, len(src))
	for k, v := range src {
		controls[k] = v
	}

	ac := make(map[string][]resourcesresults.ResourceAssociatedControl, len(sessionObj.ResourcesResult))
	for id, r := range sessionObj.ResourcesResult {
		copy_ := make([]resourcesresults.ResourceAssociatedControl, len(r.AssociatedControls))
		copy(copy_, r.AssociatedControls)
		ac[id] = copy_
	}

	fwScores := make([]float32, len(sessionObj.Report.SummaryDetails.Frameworks))
	fwControls := make([]reportsummary.ControlSummaries, len(sessionObj.Report.SummaryDetails.Frameworks))
	fwStatusCounters := make([]reportsummary.StatusCounters, len(sessionObj.Report.SummaryDetails.Frameworks))
	fwStatuses := make([]apis.ScanningStatus, len(sessionObj.Report.SummaryDetails.Frameworks))
	for i := range sessionObj.Report.SummaryDetails.Frameworks {
		fwScores[i] = sessionObj.Report.SummaryDetails.Frameworks[i].ComplianceScore
		fwControls[i] = sessionObj.Report.SummaryDetails.Frameworks[i].Controls
		fwStatusCounters[i] = sessionObj.Report.SummaryDetails.Frameworks[i].StatusCounters
		fwStatuses[i] = sessionObj.Report.SummaryDetails.Frameworks[i].Status
	}

	return reportSnapshot{
		controls:                   controls,
		associatedControls:         ac,
		complianceScore:            sessionObj.Report.SummaryDetails.ComplianceScore,
		frameworksComplianceScores: fwScores,
		frameworksControls:         fwControls,
		controlsSeverityCounters:   sessionObj.Report.SummaryDetails.ControlsSeverityCounters,
		resourcesSeverityCounters:  sessionObj.Report.SummaryDetails.ResourcesSeverityCounters,
		statusCounters:             sessionObj.Report.SummaryDetails.StatusCounters,
		status:                     sessionObj.Report.SummaryDetails.Status,
		frameworksStatusCounters:   fwStatusCounters,
		frameworksStatuses:         fwStatuses,
		namespaceSummaries:         sessionObj.NamespaceSummaries,
	}
}

func restoreReport(sessionObj *cautils.OPASessionObj, snap reportSnapshot) {
	if sessionObj == nil || sessionObj.Report == nil {
		return
	}
	sessionObj.Report.SummaryDetails.Controls = snap.controls
	sessionObj.Report.SummaryDetails.ComplianceScore = snap.complianceScore
	sessionObj.Report.SummaryDetails.ControlsSeverityCounters = snap.controlsSeverityCounters
	sessionObj.Report.SummaryDetails.ResourcesSeverityCounters = snap.resourcesSeverityCounters
	sessionObj.Report.SummaryDetails.StatusCounters = snap.statusCounters
	sessionObj.Report.SummaryDetails.Status = snap.status
	for i := range sessionObj.Report.SummaryDetails.Frameworks {
		if i < len(snap.frameworksComplianceScores) {
			sessionObj.Report.SummaryDetails.Frameworks[i].ComplianceScore = snap.frameworksComplianceScores[i]
		}
		if i < len(snap.frameworksControls) {
			sessionObj.Report.SummaryDetails.Frameworks[i].Controls = snap.frameworksControls[i]
		}
		if i < len(snap.frameworksStatusCounters) {
			sessionObj.Report.SummaryDetails.Frameworks[i].StatusCounters = snap.frameworksStatusCounters[i]
			sessionObj.Report.SummaryDetails.Frameworks[i].Status = snap.frameworksStatuses[i]
		}
	}
	for id, ac := range snap.associatedControls {
		if result, ok := sessionObj.ResourcesResult[id]; ok {
			result.AssociatedControls = ac
			sessionObj.ResourcesResult[id] = result
		}
	}
	sessionObj.NamespaceSummaries = snap.namespaceSummaries
}

// HandleResults handles all necessary actions for the scan results
func (rh *ResultsHandler) HandleResults(ctx context.Context, scanInfo *cautils.ScanInfo) (err error) {
	if rh == nil {
		return fmt.Errorf("results handler is nil")
	}
	// The reporting span lives here rather than at the call sites so every
	// entry point that produces output — scan, scan control/framework/workload,
	// scan image and the patch flow — contributes the same phase to the trace.
	ctx, span := otel.Tracer(telemetry.TracerName).Start(ctx, "reporting")
	defer func() {
		if err != nil {
			span.RecordError(err)
		}
		span.End()
	}()

	// Registered before the severity-filter snapshot below so it runs after
	// restoreReport: exported metrics describe the full scan, matching how
	// --compliance-threshold and --severity-threshold are evaluated, and stay
	// stable when a user narrows output with --min-severity.
	//
	// Building the outcome walks every resource, control and CVE match, so it
	// stays behind the Active check: with no collector configured this must
	// cost nothing.
	defer func() {
		if !telemetry.Active() {
			return
		}
		telemetry.RecordScan(ctx, buildScanOutcome(rh.ScanData, rh.ImageScanData, scanInfo))
	}()

	rh.PrepareVAPReport()

	if rh.ScanData != nil {
		rh.ScanData.WebhookCoverage = buildWebhookCoverage(rh.ScanData, scanInfo)
	}

	// The report was evaluated from the complete scan session before any
	// anonymizer could mutate ScanData. Every renderer receives that same
	// immutable report, so output selection cannot alter verdicts or duplicate
	// evaluator work.
	if err := rh.attachAttackScenarioReport(scanInfo); err != nil {
		closeErr := rh.closeConfiguredPrinters()
		return errors.Join(err, closeErr)
	}

	// Snapshot Report.SummaryDetails.Controls, every
	// ResourcesResult[id].AssociatedControls, and the derived summary fields
	// (compliance score, framework compliance scores, severity counters) before
	// applying severity filters. ApplySeverityFilters mutates all of these in
	// place; printers and submission see the recomputed set, but the caller
	// (cmd/scan) evaluates exit thresholds and coverage counts after
	// HandleResults returns and must see the full unfiltered report.
	// Other consumers of rh.ScanData (httphandler /v1/results,
	// StorePostureReportResults) also read the report after this call and
	// must not receive an internally inconsistent PostureReport.
	snap := snapshotReport(rh.ScanData)
	defer restoreReport(rh.ScanData, snap)
	if scanInfo.MinSeverity != "" || scanInfo.MaxSeverity != "" {
		// Severity filtering is output-only (see snapshotReport/restoreReport):
		// printers see the filtered report, but --compliance-threshold,
		// --severity-threshold, --fail-coverage-below and --fail-on-degraded-config
		// are evaluated after restoreReport on the full report. Warn once so a
		// user combining e.g. --min-severity high with html+junit does not
		// assume the filter also narrows what fails the build.
		logger.L().Warning("Severity filtering (--min-severity/--max-severity) is output-only and does not affect exit-code thresholds")
	}
	ApplySeverityFilters(rh.ScanData, scanInfo.MinSeverity, scanInfo.MaxSeverity)
	filteredImageData := filterImageScanDataBySeverity(rh.ImageScanData, scanInfo.MinSeverity, scanInfo.MaxSeverity)

	// Partial results have no agreed representation in the output formats.
	// Publishing them through printers would write an ordinary report and
	// scores with no completion marker, so refuse to render any artifact and
	// return the partial error instead.
	if rh.partial {
		closeErr := rh.closeConfiguredPrinters()
		if rh.scanError == nil {
			return errors.Join(fmt.Errorf("scan results are partial; output was not written because incomplete results have no partial representation"), closeErr)
		}
		return errors.Join(fmt.Errorf("scan results are partial; output was not written because incomplete results have no partial representation"), rh.scanError, closeErr)
	}

	// Display scan results in the UI first to give immediate value.
	var printErr error

	if err := rh.UiPrinter.ActionPrint(ctx, rh.ScanData, filteredImageData); err != nil {
		printErr = errors.Join(printErr, fmt.Errorf("ui printer: %w", err))
	}

	rh.UiPrinter.PrintNextSteps()
	if err := ClosePrinter(rh.UiPrinter); err != nil {
		printErr = errors.Join(printErr, fmt.Errorf("ui printer close: %w", err))
	}

	// Then print to output files
	for _, p := range rh.PrinterObjs {
		if err := p.ActionPrint(ctx, rh.ScanData, filteredImageData); err != nil {
			printErr = errors.Join(printErr, fmt.Errorf("output printer %T: %w", p, err))
		}
		if rh.ScanData != nil {
			p.Score(rh.GetComplianceScore())
		}
		if err := ClosePrinter(p); err != nil {
			printErr = errors.Join(printErr, fmt.Errorf("output printer %T close: %w", p, err))
		}
	}

	// Deliver the same summary seen by output printers. Delivery is deliberately
	// best-effort: a notification endpoint must never alter scan results or exit
	// status. Incomplete results are not delivered: a notification carries no
	// partial marker, so it would read as a complete scan.
	if len(scanInfo.NotifyURLs) > 0 && !rh.partial && rh.scanError == nil {
		if rh.ScanData != nil && rh.ScanData.Report != nil {
			client := notification.NewClient(notification.DefaultTimeout)
			for _, endpoint := range scanInfo.NotifyURLs {
				payload, err := notification.MarshalPayload(endpoint, &rh.ScanData.Report.SummaryDetails)
				if err != nil {
					logger.L().Ctx(ctx).Warning("Failed to marshal scan summary for notification", helpers.String("target", notification.SafeTarget(endpoint)), helpers.Error(err))
					continue
				}
				requestCtx, cancel := context.WithTimeout(ctx, notification.DefaultTimeout)
				sendErr := notification.Send(requestCtx, client, endpoint, payload)
				cancel()
				if sendErr != nil {
					logger.L().Ctx(ctx).Warning("Failed to deliver scan notification", helpers.String("target", notification.SafeTarget(endpoint)), helpers.Error(sendErr))
				}
			}
		} else if len(rh.ImageScanData) > 0 {
			imageSummary := printerv2.BuildImageScanSummary(filteredImageData)
			client := notification.NewClient(notification.DefaultTimeout)
			for _, endpoint := range scanInfo.NotifyURLs {
				payload, err := notification.MarshalImagePayload(endpoint, imageSummary)
				if err != nil {
					logger.L().Ctx(ctx).Warning("Failed to marshal image scan summary for notification", helpers.String("target", notification.SafeTarget(endpoint)), helpers.Error(err))
					continue
				}
				requestCtx, cancel := context.WithTimeout(ctx, notification.DefaultTimeout)
				sendErr := notification.Send(requestCtx, client, endpoint, payload)
				cancel()
				if sendErr != nil {
					logger.L().Ctx(ctx).Warning("Failed to deliver image scan notification", helpers.String("target", notification.SafeTarget(endpoint)), helpers.Error(sendErr))
				}
			}
		}
	}

	if err := errors.Join(printErr, rh.scanError); err != nil {
		return err
	}
	if rh.partial {
		return fmt.Errorf("scan results are partial")
	}

	// We should submit only after printing results, so a user can see
	// results at all times, even if submission fails. Partial results are
	// never submitted as a complete report.
	if rh.ReporterObj != nil && scanInfo.Submit.GetBool() {
		if err := rh.ReporterObj.Submit(ctx, rh.ScanData); err != nil {
			return err
		}
		rh.ReporterObj.DisplayMessage()
	}

	return nil
}

// ClosePrinters closes the handler's configured output printers. Callers that
// discard a partial handler returned on error use it to release output files.
func (rh *ResultsHandler) ClosePrinters() error {
	return rh.closeConfiguredPrinters()
}

func (rh *ResultsHandler) closeConfiguredPrinters() error {
	if rh == nil {
		return nil
	}
	var closeErr error
	if rh.UiPrinter != nil {
		if err := ClosePrinter(rh.UiPrinter); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("ui printer close: %w", err))
		}
	}
	for _, configuredPrinter := range rh.PrinterObjs {
		if configuredPrinter == nil {
			continue
		}
		if err := ClosePrinter(configuredPrinter); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("output printer %T close: %w", configuredPrinter, err))
		}
	}
	return closeErr
}

// PrepareVAPReport reconciles collected ValidatingAdmissionPolicies and bindings
// against the report once. Core calls it before anonymization mutates control
// IDs, since policy controlId labels are original identifiers. HandleResults
// reuses the prepared result instead of joining transformed control IDs.
func (rh *ResultsHandler) PrepareVAPReport() {
	if rh == nil || rh.ScanData == nil || len(rh.ScanData.VAPPolicies) == 0 || rh.vapPrepared {
		return
	}
	rh.vapPrepared = true

	var summary *reportsummary.SummaryDetails
	if rh.ScanData.Report != nil {
		summary = &rh.ScanData.Report.SummaryDetails
		index := vapreconcile.BuildIndex(rh.ScanData.VAPPolicies, rh.ScanData.VAPBindings)
		vapreconcile.EnrichSummary(summary.Controls, index)
	}

	// Refine that coarse per-control Bound signal with per-resource
	// binding-scope matching before severity filtering narrows which
	// resources/controls are considered.
	failing := vapreconcile.CollectFailingResourcesByControlFromCatalog(summary, rh.ScanData.ResourcesResult, rh.ScanData.GetCatalog())
	namespaceLabels := vapreconcile.CollectNamespaceLabelsFromCatalog(rh.ScanData.GetCatalog())
	rh.ScanData.VAPCoverage = vapreconcile.BuildCoverage(rh.ScanData.VAPPolicies, rh.ScanData.VAPBindings, failing, namespaceLabels)
}

// PrepareAttackScenarioReport evaluates the Phase 4A report exactly once.
// Core calls it after all posture evidence has been collected and before
// anonymizer.Apply mutates the scan session. PodInventoryComplete remains
// false deliberately: root posture scans do not yet guarantee a complete
// owned-Pod inventory, so network.reaches must fail closed to UNKNOWN.
func (rh *ResultsHandler) PrepareAttackScenarioReport(scanInfo *cautils.ScanInfo) error {
	if scanInfo == nil || scanInfo.View != string(cautils.AttackScenarioViewType) {
		return nil
	}
	if rh == nil {
		return fmt.Errorf("evaluate attack scenarios: results handler is unavailable")
	}
	if rh.attackScenarioReport != nil {
		return nil
	}
	if rh.ScanData == nil {
		return fmt.Errorf("evaluate attack scenarios: posture scan session is unavailable")
	}
	definitions, err := attackscenario.Load()
	if err != nil {
		return fmt.Errorf("load built-in attack scenarios: %w", err)
	}
	var vulnerabilities attackscenario.VulnerabilitySource
	if scanInfo.ScanImages {
		vulnerabilities = newImageScanVulnerabilitySource(rh.ScanData, rh.ImageScanData, scanInfo.RegistryMapping, rh.scanError)
	}
	runtime := attackscenario.NewKubescapeRuntimeWithInputs(rh.ScanData, attackscenario.RuntimeInputs{
		ScanInfo:        scanInfo,
		Vulnerabilities: vulnerabilities,
		// Phase 4B adds vulnerability evidence only; it still does not prove
		// complete owned-Pod retention on the root scan path.
		PodInventoryComplete: false,
	})
	report := attackscenario.Evaluate(definitions, runtime, runtime, attackscenario.Options{}, "", "")
	rh.attackScenarioReport = &report
	return nil
}

func (rh *ResultsHandler) attachAttackScenarioReport(scanInfo *cautils.ScanInfo) error {
	if scanInfo == nil || scanInfo.View != string(cautils.AttackScenarioViewType) {
		return nil
	}
	if rh == nil || rh.attackScenarioReport == nil {
		return fmt.Errorf("evaluate attack scenarios: prepared ScenarioReport is unavailable")
	}
	report := *rh.attackScenarioReport
	receivers := 0
	if receiver, ok := rh.UiPrinter.(attackScenarioReportReceiver); ok {
		receiver.SetAttackScenarioReport(report)
		receivers++
	}
	for _, configuredPrinter := range rh.PrinterObjs {
		if receiver, ok := configuredPrinter.(attackScenarioReportReceiver); ok {
			receiver.SetAttackScenarioReport(report)
			receivers++
		}
	}
	if receivers == 0 {
		return fmt.Errorf("evaluate attack scenarios: no attack-scenario renderer is configured")
	}
	return nil
}

// NewPrinter returns a new printer for a given format and configuration options
func NewPrinter(ctx context.Context, printFormat string, scanInfo *cautils.ScanInfo, clusterName string) printer.IPrinter {
	if scanInfo != nil && scanInfo.View == string(cautils.AttackScenarioViewType) {
		return printerv2.NewAttackScenarioPrinter(printFormat, scanInfo)
	}

	switch printFormat {
	case printer.JsonFormat:
		switch scanInfo.FormatVersion {
		case "v1":
			logger.L().Ctx(ctx).Warning("Deprecated format version", helpers.String("run", "--format-version=v2"))
			return printerv1.NewJsonPrinter()
		default:
			return printerv2.NewJsonPrinter()
		}
	case printer.YamlFormat:
		if scanInfo.FormatVersion == "v1" {
			logger.L().Ctx(ctx).Warning("Deprecated format version", helpers.String("run", "--format-version=v2"))
		}
		return printerv2.NewYamlPrinter()
	case printer.CsvFormat:
		return printerv2.NewCsvPrinter(scanInfo.ShowSecrets)
	case printer.MarkdownFormat:
		return printerv2.NewMarkdownPrinter()
	case printer.JunitResultFormat:
		return printerv2.NewJunitPrinter(scanInfo.VerboseMode)
	case printer.PrometheusFormat:
		return printerv2.NewPrometheusPrinter(scanInfo.VerboseMode)
	case printer.PdfFormat:
		return printerv2.NewPdfPrinter()
	case printer.HtmlFormat:
		return printerv2.NewHtmlPrinter(scanInfo.ShowSecrets)
	case printer.SARIFFormat:
		return printerv2.NewSARIFPrinter(scanInfo.ShowSecrets)
	case printer.GitLabSASTFormat:
		return printerv2.NewGitLabSASTPrinter(scanInfo.ShowSecrets)
	case printer.GitLabCodeQualityFormat:
		return printerv2.NewGitLabCodeQualityPrinter(scanInfo.ShowSecrets)
	case printer.GitLabContainerScanningFormat:
		return printerv2.NewGitLabContainerScanningPrinter()
	case printer.GitHubActionsFormat:
		return printerv2.NewGitHubActionsPrinter()
	case printer.CycloneDXFormat:
		return printerv2.NewCycloneDXPrinter()
	case printer.SPDXFormat:
		return printerv2.NewSPDXPrinter()
	case printer.PolicyReportFormat:
		return printerv2.NewPolicyReportPrinter()
	case printer.ExceptionsFormat:
		return printerv2.NewExceptionsPrinter()
	default:
		if printFormat != printer.PrettyFormat {
			logger.L().Ctx(ctx).Warning(fmt.Sprintf("Invalid format \"%s\", default format \"pretty-printer\" is applied", printFormat))
		}
		prettyPrinter := printerv2.NewPrettyPrinter(scanInfo.VerboseMode, scanInfo.FormatVersion, scanInfo.PrintAttackTree, cautils.ViewTypes(scanInfo.View), scanInfo.ScanType, scanInfo.InputPatterns, clusterName, scanInfo.ShowEvidence, scanInfo.ShowSecrets)
		prettyPrinter.SetAnonymized(scanInfo.Hide || scanInfo.EncryptionEnabled)
		prettyPrinter.SetKubeconfig(scanInfo.GetKubeconfigPath())
		return prettyPrinter
	}
}

func ValidatePrinter(scanType cautils.ScanTypes, scanContext cautils.ScanningContext, printFormat string, scanImages ...bool) (bool, error) {
	if scanType == cautils.ScanTypeImage {
		if printFormat == printer.PrettyFormat {
			return true, nil
		}
		if slices.Contains(printer.ImageFormats, printFormat) {
			return false, nil
		}
		return false, fmt.Errorf("format \"%s\" is not supported for image scanning", printFormat)
	}
	if printFormat == printer.SARIFFormat || printFormat == printer.GitLabSASTFormat || printFormat == printer.GitLabCodeQualityFormat || printFormat == printer.GitHubActionsFormat {
		// These formats anchor findings to file locations. SARIF also covers a
		// live cluster scan, where the printer gives each resource a virtual
		// cluster/<namespace>/<kind>/<name>.yaml location instead of a file.
		switch {
		case scanContext == cautils.ContextDir, scanContext == cautils.ContextFile, scanContext == cautils.ContextGitLocal, scanContext == cautils.ContextGitRemote:
			return false, nil
		case scanContext == cautils.ContextCluster && printFormat == printer.SARIFFormat:
			return false, nil
		default:
			return false, fmt.Errorf("format \"%s\" is only supported when scanning local files", printFormat)
		}
	}
	if (printFormat == printer.CycloneDXFormat || printFormat == printer.SPDXFormat || printFormat == printer.GitLabContainerScanningFormat) && (len(scanImages) == 0 || !scanImages[0]) {
		return false, fmt.Errorf("format \"%s\" is only supported for image scanning", printFormat)
	}
	switch printFormat {
	case printer.JsonFormat, printer.HtmlFormat, printer.JunitResultFormat, printer.PrometheusFormat, printer.PdfFormat, printer.YamlFormat, printer.CsvFormat, printer.MarkdownFormat, printer.PolicyReportFormat, printer.ExceptionsFormat, printer.CycloneDXFormat, printer.SPDXFormat, printer.GitLabContainerScanningFormat:
		return false, nil
	default:
		return true, nil
	}
}

// ClosePrinter closes p's output writer if p implements an optional close
// contract, returning any error so callers can surface incomplete writes.
// Printers migrated to return an error from CloseWriter are preferred; the
// legacy void contract is still supported for backwards compatibility.
func ClosePrinter(p printer.IPrinter) error {
	type errorCloser interface {
		CloseWriter() error
	}
	if c, ok := p.(errorCloser); ok {
		return c.CloseWriter()
	}
	type voidCloser interface {
		CloseWriter()
	}
	if c, ok := p.(voidCloser); ok {
		c.CloseWriter()
	}
	return nil
}
