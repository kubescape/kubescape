package printer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"unicode"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"sigs.k8s.io/yaml"
)

const (
	yamlOutputFile = "report"
)

var _ printer.IPrinter = &YamlPrinter{}

type YamlPrinter struct {
	writer *os.File
}

func NewYamlPrinter() *YamlPrinter {
	return &YamlPrinter{}
}

func (yp *YamlPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if yp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.YamlFormat, outputFile, yamlOutputFile)
	if explicitOutput {
		var err error
		yp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	yp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (yp *YamlPrinter) Score(score float32) {
	// Handle invalid scores
	if score > 100 {
		score = 100
	} else if score < 0 {
		score = 0
	}

	fmt.Fprintf(os.Stderr, "\nOverall compliance-score (100- Excellent, 0- All failed): %d\n", cautils.ComplianceScoreToInt(score))
}

func (yp *YamlPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if yp == nil {
		return fmt.Errorf("failed to write yaml results: printer is nil")
	}
	var err error

	if opaSessionObj != nil && opaSessionObj.Report != nil {
		err = printConfigurationsScanningYaml(opaSessionObj, imageScanData, yp)
	} else if len(imageScanData) > 0 {
		err = printImageScanningYaml(imageScanData, yp)
	} else if opaSessionObj != nil {
		err = printConfigurationsScanningYaml(opaSessionObj, imageScanData, yp)
	} else if err = printer.PrepareOutput(yp.writer); err == nil {
		err = fmt.Errorf("no data provided")
	}

	if err != nil {
		logger.L().Ctx(ctx).Error("failed to write results in yaml format", helpers.Error(err))
		return fmt.Errorf("failed to write results in yaml format: %w", err)
	}

	printer.LogOutputFile(yp.writer.Name())
	return nil
}

func printImageScanningYaml(imageScanData []cautils.ImageScanData, yp *YamlPrinter) error {
	if len(imageScanData) == 1 {
		var buf bytes.Buffer
		if err := presentImageScan(imageScanData[0], &buf); err != nil {
			return fmt.Errorf("failed to create document: %w", err)
		}
		return yp.writeJSONAsYAML(buf.Bytes())
	}

	documents := make([]json.RawMessage, 0, len(imageScanData))
	for i := range imageScanData {
		var buf bytes.Buffer
		if err := presentImageScan(imageScanData[i], &buf); err != nil {
			return err
		}
		documents = append(documents, json.RawMessage(bytes.TrimSpace(buf.Bytes())))
	}

	encoded, err := json.MarshalIndent(documents, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal multi-image json output: %w", err)
	}

	return yp.writeJSONAsYAML(encoded)
}

func printConfigurationsScanningYaml(opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData, yp *YamlPrinter) error {
	// Add combined-scan data to this renderer's finalized report. Mutating the
	// shared session here would also change the posture payload submitted after
	// local output has finished.
	finalizedReport := FinalizeResults(opaSessionObj)
	if finalizedReport == nil {
		return fmt.Errorf("no data provided for YAML output")
	}

	if imageScanData != nil {
		imageScanSummary := buildMachineImageScanSummary(imageScanData)
		finalizedReport.SummaryDetails.Vulnerabilities.MapsSeverityToSummary = convertToReportSummary(imageScanSummary.MapsSeverityToSummary)
		finalizedReport.SummaryDetails.Vulnerabilities.CVESummary = convertToCVESummary(imageScanSummary.CVEs)
		finalizedReport.SummaryDetails.Vulnerabilities.PackageScores = convertToPackageScores(imageScanSummary.PackageScores)
		finalizedReport.SummaryDetails.Vulnerabilities.Images = imageScanSummary.Images
	}

	// Convert to PostureReportWithSeverity to add severity field to controls,
	// extract specified labels from workloads, and attach scan coverage gaps.
	reportWithSeverity := ConvertToPostureReportWithSeverityLabelsAndCoverageFromCatalog(finalizedReport, opaSessionObj.LabelsToCopy, opaSessionObj.GetCatalog(), &opaSessionObj.ScanCoverage)
	// The exception audit and the per-namespace rollup live on the session, not
	// on the posture report, so copy them in as the JSON report does.
	reportWithSeverity.ExceptionAudit = opaSessionObj.ExceptionAudit
	reportWithSeverity.NamespaceSummaries = opaSessionObj.NamespaceSummaries

	encoded, err := json.Marshal(reportWithSeverity)
	if err != nil {
		return err
	}
	return yp.writeJSONAsYAML(encoded)
}

// writeJSONAsYAML converts first and only then empties the output file, so that
// a failed conversion leaves an earlier report in place.
func (yp *YamlPrinter) writeJSONAsYAML(data []byte) error {
	yamlData, err := yaml.JSONToYAML(escapeForYAML(data))
	if err != nil {
		return fmt.Errorf("failed to convert json to yaml: %w", err)
	}
	if err := printer.PrepareOutput(yp.writer); err != nil {
		return err
	}
	_, err = yp.writer.Write(yamlData)
	return err
}

// escapeForYAML writes as \uXXXX the characters that encoding/json leaves raw
// but the YAML parser rejects or folds. In JSON they only occur inside strings.
func escapeForYAML(data []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(data) {
		if (r >= 0x7f && r <= 0x9f) || (r <= 0xffff && unicode.Is(unicode.Noncharacter_Code_Point, r)) {
			fmt.Fprintf(&out, `\u%04x`, r)
			continue
		}
		out.WriteRune(r)
	}
	return out.Bytes()
}

func (yp *YamlPrinter) PrintNextSteps() {

}

// CloseWriter closes the YAML output writer, returning any error from flushing or closing.
func (yp *YamlPrinter) CloseWriter() error {
	if yp != nil && yp.writer != nil && yp.writer != os.Stdout {
		return printer.CloseOutput(yp.writer)
	}
	return nil
}
