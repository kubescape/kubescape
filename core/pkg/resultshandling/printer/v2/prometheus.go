package printer

import (
	"context"
	"fmt"
	"os"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

const (
	prometheusOutputFile = "report"
)

var _ printer.IPrinter = &PrometheusPrinter{}

type PrometheusPrinter struct {
	writer      *os.File
	verboseMode bool
	// skipScore is set when ActionPrint returns before PrepareOutput so a
	// follow-up Score call cannot overwrite an un-prepared existing file.
	skipScore bool
}

func NewPrometheusPrinter(verboseMode bool) *PrometheusPrinter {
	return &PrometheusPrinter{
		verboseMode: verboseMode,
	}
}

func (pp *PrometheusPrinter) PrintNextSteps() {

}

func (pp *PrometheusPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if pp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	pp.skipScore = false
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.PrometheusFormat, outputFile, prometheusOutputFile)
	if explicitOutput {
		var err error
		pp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	pp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (pp *PrometheusPrinter) Score(score float32) {
	if pp == nil || pp.writer == nil || pp.skipScore {
		return
	}
	// Handle invalid scores
	if score > 100 {
		score = 100
	} else if score < 0 {
		score = 0
	}

	fmt.Fprintf(pp.writer, "# HELP kubescape_score Overall compliance score (100 Excellent, 0 All failed)\n")
	fmt.Fprintf(pp.writer, "# TYPE kubescape_score gauge\n")
	fmt.Fprintf(pp.writer, "kubescape_score %d\n", cautils.ComplianceScoreToInt(score))
}

func (pp *PrometheusPrinter) generatePrometheusFormat(
	resources map[string]workloadinterface.IMetadata,
	results map[string]resourcesresults.Result,
	summaryDetails *reportsummary.SummaryDetails,
	coverage cautils.ScanCoverage) *Metrics {
	return pp.generatePrometheusFormatFromCatalog(cautils.NewMapResourceCatalog(resources), results, summaryDetails, coverage, nil)
}

func (pp *PrometheusPrinter) generatePrometheusFormatFromCatalog(
	catalog cautils.ResourceCatalog,
	results map[string]resourcesresults.Result,
	summaryDetails *reportsummary.SummaryDetails,
	coverage cautils.ScanCoverage,
	sources map[string]reporthandling.Source) *Metrics {

	m := &Metrics{}
	m.setComplianceScores(summaryDetails)
	m.setResourcesCountersFromCatalog(catalog, results, summaryDetails, sources)
	m.setCoverageScore(coverage)

	return m
}

// generateImagePrometheusFormat builds CVE-count metrics, grouped by image and severity, for an image scan (#2782)
func (pp *PrometheusPrinter) generateImagePrometheusFormat(imageScanData []cautils.ImageScanData) *Metrics {
	m := &Metrics{isImageScan: true}
	m.setImageVulnerabilities(imageScanData)
	return m
}

// ActionPrint writes posture scan results and container image vulnerability metrics in Prometheus format.
func (pp *PrometheusPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if pp == nil {
		return fmt.Errorf("failed to write prometheus results: printer is nil")
	}
	if pp.writer == nil {
		return fmt.Errorf("failed to write prometheus results: output writer is nil")
	}
	pp.skipScore = false
	var metrics *Metrics

	hasPosture := opaSessionObj != nil && (opaSessionObj.Report != nil || len(opaSessionObj.ResourcesResult) > 0)

	if hasPosture {
		var summaryDetails *reportsummary.SummaryDetails
		if opaSessionObj.Report != nil {
			summaryDetails = &opaSessionObj.Report.SummaryDetails
		}
		metrics = pp.generatePrometheusFormatFromCatalog(opaSessionObj.GetCatalog(), opaSessionObj.ResourcesResult, summaryDetails, opaSessionObj.ScanCoverage, opaSessionObj.ResourceSource)
		if len(imageScanData) > 0 {
			metrics.setImageVulnerabilities(imageScanData)
		}
	} else if len(imageScanData) > 0 {
		metrics = pp.generateImagePrometheusFormat(imageScanData)
	} else {
		pp.skipScore = true
		return fmt.Errorf("failed to print results, missing data")
	}

	if err := printer.PrepareOutput(pp.writer); err != nil {
		return err
	}
	if _, err := pp.writer.Write([]byte(metrics.String())); err != nil {
		logger.L().Ctx(ctx).Error("failed to write results", helpers.Error(err))
		return fmt.Errorf("failed to write results: %w", err)
	}
	printer.LogOutputFile(pp.writer.Name())
	return nil
}

// CloseWriter closes the Prometheus output writer, returning any error from flushing or closing.
func (p *PrometheusPrinter) CloseWriter() error {
	if p != nil && p.writer != nil && p.writer != os.Stdout {
		return printer.CloseOutput(p.writer)
	}
	return nil
}
