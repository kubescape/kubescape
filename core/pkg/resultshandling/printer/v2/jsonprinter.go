package printer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/anchore/clio"
	grypejson "github.com/anchore/grype/grype/presenter/json"
	"github.com/anchore/grype/grype/presenter/models"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
)

const (
	jsonOutputFile = "report"
)

var _ printer.IPrinter = &JsonPrinter{}

type JsonPrinter struct {
	writer *os.File
}

// reportAzureIDs includes the corresponding IDs of RBAC vectors,
// whose IDs are the sorted IDs of their related manifests plus the subject.
func reportAzureIDs(session *cautils.OPASessionObj, ids map[string]string) map[string]string {
	aliases := maps.Clone(ids)
	for _, result := range session.ResourcesResult {
		id := result.ResourceID
		resource, _ := session.GetResource(id)
		subject, ok := resource.(*objectsenvelopes.RegoResponseVectorObject)
		if !ok {
			continue
		}
		parts := []string{fmt.Sprintf("%s/%s/%s/%s", subject.GetApiVersion(), subject.GetNamespace(), subject.GetKind(), subject.GetName())}
		changed := false
		for _, related := range subject.GetRelatedObjects() {
			if related == nil {
				continue
			}
			id := related.GetID()
			if legacy, ok := ids[id]; ok {
				id, changed = legacy, true
			}
			parts = append(parts, id)
		}
		if changed {
			sort.Strings(parts)
			aliases[id] = strings.Join(parts, "/")
		}
	}
	return aliases
}

// Only expose identities of resources present in results or their evidence.
func reportedAzureIDs(session *cautils.OPASessionObj, ids map[string]string) map[string]string {
	all := reportAzureIDs(session, ids)
	selected := make(map[string]string)
	include := func(id string) {
		if value, ok := all[id]; ok {
			selected[id] = value
		}
	}
	for _, result := range session.ResourcesResult {
		include(result.ResourceID)
		for _, control := range result.AssociatedControls {
			for _, rule := range control.ResourceAssociatedRules {
				for _, id := range rule.RelatedResourcesIDs {
					include(id)
				}
				for _, path := range rule.Paths {
					include(path.ResourceID)
				}
			}
		}
	}
	return selected
}

func NewJsonPrinter() *JsonPrinter {
	return &JsonPrinter{}
}

func (jp *JsonPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if jp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.JsonFormat, outputFile, jsonOutputFile)
	if explicitOutput {
		var err error
		jp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	jp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (jp *JsonPrinter) Score(score float32) {
	// Handle invalid scores
	if score > 100 {
		score = 100
	} else if score < 0 {
		score = 0
	}

	fmt.Fprintf(os.Stderr, "\nOverall compliance-score (100- Excellent, 0- All failed): %d\n", cautils.ComplianceScoreToInt(score))

}
func (jp *JsonPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if jp == nil {
		return fmt.Errorf("failed to write json results: printer is nil")
	}
	if err := printer.PrepareOutput(jp.writer); err != nil {
		return err
	}
	hasReport := opaSessionObj != nil && opaSessionObj.Report != nil
	if !hasReport && len(imageScanData) == 0 {
		var err error
		if opaSessionObj != nil {
			err = fmt.Errorf("no data provided for JSON output")
		} else {
			err = fmt.Errorf("no data provided")
		}
		logger.L().Ctx(ctx).Error("failed to write results in json format", helpers.Error(err))
		return fmt.Errorf("failed to write results in json format: %w", err)
	}
	if jp.writer == nil {
		return fmt.Errorf("failed to write json results: output writer is nil")
	}

	var err error

	if hasReport {
		err = printConfigurationsScanning(opaSessionObj, imageScanData, jp)
	} else if len(imageScanData) > 0 {
		err = WriteImageScanJSON(jp.writer, imageScanData)
	}

	if err != nil {
		logger.L().Ctx(ctx).Error("failed to write results in json format", helpers.Error(err))
		return fmt.Errorf("failed to write results in json format: %w", err)
	}

	printer.LogOutputFile(jp.writer.Name())
	return nil
}

// WriteImageScanJSON keeps grype's bare document shape for a single image and
// wraps several in an array, as the CycloneDX and SPDX printers already do.
func WriteImageScanJSON(w io.Writer, imageScanData []cautils.ImageScanData) error {
	if len(imageScanData) == 0 {
		return fmt.Errorf("no data provided for JSON output")
	}
	if w == nil {
		return fmt.Errorf("failed to write json results: output writer is nil")
	}
	if len(imageScanData) == 1 {
		return presentImageScan(imageScanData[0], w)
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
	_, err = w.Write(append(encoded, '\n'))
	return err
}

func presentImageScan(imageScanData cautils.ImageScanData, w io.Writer) error {
	model, err := models.NewDocument(clio.Identification{}, imageScanData.Packages, imageScanData.Context,
		imageScanData.Matches, imageScanData.IgnoredMatches, imageScanData.VulnerabilityProvider, nil, nil, models.DefaultSortStrategy, false)
	if err != nil {
		return fmt.Errorf("failed to create document: %w", err)
	}
	return grypejson.NewPresenter(models.PresenterConfig{Document: model, SBOM: imageScanData.SBOM}).Present(w)
}

func printConfigurationsScanning(opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData, jp *JsonPrinter) error {
	if jp == nil || jp.writer == nil {
		return fmt.Errorf("failed to write json results: output writer is nil")
	}
	return writeConfigurationJSON(jp.writer, opaSessionObj, imageScanData)
}

// writeConfigurationJSON streams one posture report as JSON. A missing session
// or posture report returns an error instead of panicking on the report copy.
// The header is finalized on a local value: FinalizeResults would allocate
// complete result and resource slices and sort shared controls in place.
func writeConfigurationJSON(w io.Writer, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if opaSessionObj == nil || opaSessionObj.Report == nil {
		return fmt.Errorf("no data provided for JSON output")
	}
	if w == nil {
		return fmt.Errorf("failed to write json results: output writer is nil")
	}

	finalizedReport := *opaSessionObj.Report
	finalizedReport.Results = nil
	finalizedReport.Resources = nil
	finalizedReport.Metadata = reporthandlingv2.Metadata{}
	if opaSessionObj.Metadata != nil {
		finalizedReport.Metadata = *opaSessionObj.Metadata
	}
	if finalizedReport.ReportGenerationTime.IsZero() {
		finalizedReport.ReportGenerationTime = time.Now().UTC()
	}
	if finalizedReport.ClusterName == "" {
		name := scanContextName(opaSessionObj)
		if !strings.HasPrefix(name, "ENC[AES256_GCM,") {
			name = cautils.AdoptClusterName(name)
		}
		finalizedReport.ClusterName = name
	}
	if finalizedReport.ReportID == "" {
		finalizedReport.ReportID = opaSessionObj.SessionID
	}

	if imageScanData != nil {
		imageScanSummary := buildMachineImageScanSummary(imageScanData)
		finalizedReport.SummaryDetails.Vulnerabilities.MapsSeverityToSummary = convertToReportSummary(imageScanSummary.MapsSeverityToSummary)
		finalizedReport.SummaryDetails.Vulnerabilities.CVESummary = convertToCVESummary(imageScanSummary.CVEs)
		finalizedReport.SummaryDetails.Vulnerabilities.PackageScores = convertToPackageScores(imageScanSummary.PackageScores)
		finalizedReport.SummaryDetails.Vulnerabilities.Images = imageScanSummary.Images
	}

	// Reuse the established header schema and coverage predicate, without
	// constructing any of the three resource-sized output collections.
	header := ConvertToPostureReportWithSeverityLabelsAndCoverage(&finalizedReport, nil, nil, &opaSessionObj.ScanCoverage)
	s := newJSONStream(w)
	s.raw("{")
	first := true
	s.field(&first, "generationTime", header.ReportGenerationTime)
	s.field(&first, "clusterAPIServerInfo", header.ClusterAPIServerInfo)
	s.field(&first, "clusterCloudProvider", header.ClusterCloudProvider)
	s.field(&first, "customerGUID", header.CustomerGUID)
	s.field(&first, "clusterName", header.ClusterName)
	s.field(&first, "reportGUID", header.ReportID)
	s.field(&first, "summaryDetails", withControlsField(header.SummaryDetails))
	s.field(&first, "attributes", header.Attributes)
	s.field(&first, "metadata", header.Metadata)
	if header.ScanCoverage != nil {
		s.field(&first, "scanCoverage", header.ScanCoverage)
	}
	if sources := opaSessionObj.UnsupportedPolicies.Sources; len(sources) > 0 {
		type sourceCoverage struct {
			State    string `json:"state"`
			Observed int    `json:"observed"`
		}
		counts := make(map[string]int)
		for _, p := range opaSessionObj.UnsupportedPolicies.Policies {
			counts[p.Source.String()]++
		}
		states := make(map[string]sourceCoverage, len(sources))
		for _, status := range sources {
			states[status.Source.String()] = sourceCoverage{State: status.State.String(), Observed: counts[status.Source.String()]}
		}
		s.field(&first, "networkPolicySources", states)
	}
	if opaSessionObj.ExceptionAudit != nil {
		s.field(&first, "exceptionAudit", opaSessionObj.ExceptionAudit)
	}
	if len(opaSessionObj.LegacyAzureResourceIDs) != 0 && !opaSessionObj.SourcePathsAnonymized {
		if ids := reportedAzureIDs(opaSessionObj, opaSessionObj.LegacyAzureResourceIDs); len(ids) > 0 {
			s.field(&first, "legacyAzureResourceIDs", ids)
			counts := make(map[string]int)
			for _, legacy := range opaSessionObj.LegacyAzureResourceIDs {
				counts[legacy]++
			}
			var ambiguous []string
			for id, legacy := range ids {
				if counts[legacy] > 1 {
					ambiguous = append(ambiguous, id)
				}
			}
			if len(ambiguous) > 0 {
				sort.Strings(ambiguous)
				s.field(&first, "azureAmbiguousLegacyIDs", ambiguous)
			}
		}
	}
	showManifestIDs := !opaSessionObj.SourcePathsAnonymized || opaSessionObj.AzureManifestIDsAnonymized
	if opaSessionObj.AzureManifestIDs != nil && showManifestIDs {
		ids := opaSessionObj.AzureManifestIDs
		if len(ids) > 0 {
			ids = reportedAzureIDs(opaSessionObj, ids)
		}
		s.field(&first, "azureManifestIDs", ids)
		counts := make(map[string]int)
		for _, stable := range opaSessionObj.AzureManifestIDs {
			counts[stable]++
		}
		var ambiguous []string
		for id, stable := range ids {
			if counts[stable] > 1 {
				ambiguous = append(ambiguous, id)
			}
		}
		if len(ambiguous) > 0 {
			sort.Strings(ambiguous)
			s.field(&first, "azureAmbiguousManifestIDs", ambiguous)
		}
	}
	if len(opaSessionObj.AzureRefManifestIDs) > 0 && showManifestIDs {
		if ids := reportedAzureIDs(opaSessionObj, opaSessionObj.AzureRefManifestIDs); len(ids) > 0 {
			s.field(&first, "azureRefManifestIDs", ids)
			counts := make(map[string]int)
			for _, ref := range opaSessionObj.AzureRefManifestIDs {
				counts[ref]++
			}
			ambiguous := make([]string, 0)
			for id, ref := range ids {
				if counts[ref] > 1 {
					ambiguous = append(ambiguous, id)
				}
			}
			sort.Strings(ambiguous)
			// An empty array confirms that the full ref inventory was checked.
			s.field(&first, "azureAmbiguousRefManifestIDs", ambiguous)
		}
	}
	if len(opaSessionObj.NamespaceSummaries) > 0 {
		s.field(&first, "namespaceSummaries", opaSessionObj.NamespaceSummaries)
	}
	if s.err != nil {
		return s.err
	}

	resourceIDs := make([]string, 0, len(opaSessionObj.ResourcesResult))
	for id := range opaSessionObj.ResourcesResult {
		resourceIDs = append(resourceIDs, id)
	}
	sort.Strings(resourceIDs)
	if len(resourceIDs) > 0 {
		s.key(&first, "results")
		s.raw("[")
		firstResult := true
		for _, id := range resourceIDs {
			if s.err != nil {
				return s.err
			}
			result := opaSessionObj.ResourcesResult[id]
			if prioritized, ok := opaSessionObj.ResourcesPrioritized[id]; ok {
				result.PrioritizedResource = &prioritized
			}
			res, _ := opaSessionObj.GetResource(result.ResourceID)
			enriched := enrichResultWithSeverity(result, &opaSessionObj.Report.SummaryDetails, res)
			slices.SortFunc(enriched.AssociatedControls, func(a, b ResourceAssociatedControlWithSeverity) int {
				return strings.Compare(a.ControlID, b.ControlID)
			})
			s.separator(&firstResult)
			s.value(enriched)
		}
		s.raw("]")
	}
	if !opaSessionObj.OmitRawResources {
		firstResource := true
		for _, id := range resourceIDs {
			if s.err != nil {
				return s.err
			}
			result := opaSessionObj.ResourcesResult[id]
			obj, ok := opaSessionObj.GetResource(result.ResourceID)
			if !ok || obj == nil {
				continue
			}
			if firstResource {
				s.key(&first, "resources")
				s.raw("[")
			}
			resource := reporthandling.NewResourceIMetadata(obj)
			source := reportedSource(opaSessionObj, result.ResourceID)
			if _, ok := opaSessionObj.ResourceSource[result.ResourceID]; ok || source.RelativePath != "" {
				source = reportSource(source)
				resource.SetSource(&source)
			}
			s.separator(&firstResource)
			s.value(resource)
		}
		if !firstResource {
			s.raw("]")
		}
	}
	if len(opaSessionObj.LabelsToCopy) > 0 && s.err == nil {
		// Labels apply to all resources, including those without a result.
		catalog := opaSessionObj.GetCatalog()
		ids := catalog.ListIDs()
		sort.Strings(ids)
		firstLabels := true
		for _, id := range ids {
			if s.err != nil {
				return s.err
			}
			res, ok := catalog.Get(id)
			if !ok || res == nil {
				continue
			}
			labels := extractResourceLabelsForResource(res, opaSessionObj.LabelsToCopy)
			if len(labels) == 0 {
				continue
			}
			if firstLabels {
				s.key(&first, "resourceLabels")
				s.raw("{")
			}
			s.field(&firstLabels, id, labels)
		}
		if !firstLabels {
			s.raw("}")
		}
	}
	s.raw("}\n")
	return s.err
}

// withControlsField keeps "controls" in the report when a severity filter left
// none: diff and --baseline refuse a report without the field.
func withControlsField(summary reportsummary.SummaryDetails) any {
	if len(summary.Controls) > 0 {
		return summary
	}
	return struct {
		reportsummary.SummaryDetails
		Controls reportsummary.ControlSummaries `json:"controls"`
	}{summary, reportsummary.ControlSummaries{}}
}

func convertToPackageScores(packageScores map[string]*imageprinter.PackageScore) map[string]*reportsummary.PackageSummary {
	convertedPackageScores := make(map[string]*reportsummary.PackageSummary)
	for pkg, score := range packageScores {
		convertedPackageScores[pkg] = &reportsummary.PackageSummary{
			Name:                    score.Name,
			Version:                 score.Version,
			Score:                   score.Score,
			MapSeverityToCVEsNumber: score.MapSeverityToCVEsNumber,
		}
	}
	return convertedPackageScores
}

func convertToCVESummary(cves []imageprinter.CVE) []reportsummary.CVESummary {
	cveSummary := make([]reportsummary.CVESummary, len(cves))
	i := 0
	for _, cve := range cves {
		var a reportsummary.CVESummary
		a.Severity = cve.Severity
		a.ID = cve.ID
		a.Package = cve.Package
		a.Version = cve.Version
		a.FixVersions = cve.FixVersions
		a.FixedState = cve.FixedState
		cveSummary[i] = a
		i++
	}
	return cveSummary
}

func convertToReportSummary(input map[string]*imageprinter.SeveritySummary) map[string]*reportsummary.SeveritySummary {
	output := make(map[string]*reportsummary.SeveritySummary)
	for key, value := range input {
		output[key] = &reportsummary.SeveritySummary{
			NumberOfCVEs:        value.NumberOfCVEs,
			NumberOfFixableCVEs: value.NumberOfFixableCVEs,
		}
	}
	return output
}

func (jp *JsonPrinter) PrintNextSteps() {

}

// CloseWriter closes the JSON output writer, returning any error from flushing or closing.
func (p *JsonPrinter) CloseWriter() error {
	if p != nil && p.writer != nil && p.writer != os.Stdout {
		return printer.CloseOutput(p.writer)
	}
	return nil
}
