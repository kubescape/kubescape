package printer

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	v5 "github.com/anchore/grype/grype/db/v5"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	tableutils "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/utils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
)

const (
	markdownOutputFile  = "report"
	markdownTempPattern = "kubescape-md-*.md"
)

var _ printer.IPrinter = &MarkdownPrinter{}

type MarkdownPrinter struct {
	writer *os.File
}

func NewMarkdownPrinter() *MarkdownPrinter {
	return &MarkdownPrinter{}
}

func (mp *MarkdownPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if mp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.MarkdownFormat, outputFile, markdownOutputFile)
	if !explicitOutput {
		outputFile = printer.ResolveDefaultOutputFile(printer.MarkdownFormat, markdownOutputFile)
		logger.L().Info("no --output specified for markdown format; writing to default file",
			helpers.String("filename", outputFile))
	}
	if explicitOutput {
		var err error
		mp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	mp.writer = printer.GetWriterNoStdoutFallback(ctx, outputFile, markdownTempPattern)
	return nil
}

func (mp *MarkdownPrinter) Score(score float32) {
}

func (mp *MarkdownPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if mp == nil {
		return fmt.Errorf("failed to write markdown results: printer is nil")
	}
	if mp.writer == nil {
		return fmt.Errorf("failed to write markdown results: output writer is nil")
	}
	if err := printer.PrepareOutput(mp.writer); err != nil {
		return err
	}
	hasReport := opaSessionObj != nil && opaSessionObj.Report != nil
	if !hasReport && len(imageScanData) > 0 {
		if err := mdWriteImageScanReport(mp.writer, imageScanData); err != nil {
			return err
		}
		printer.LogOutputFile(mp.writer.Name())
		return nil
	}

	if !hasReport {
		logger.L().Ctx(ctx).Error("no data provided for markdown output")
		return nil
	}

	summaryDetails := &opaSessionObj.Report.SummaryDetails
	w := mp.writer

	ew := &mdErrWriter{w: w}
	ew.printf("# Kubescape Security Report\n\n")
	if summaryDetails.ComplianceScore < 0 {
		ew.printf("**Compliance Score:** N/A\n\n")
	} else {
		ew.printf("**Compliance Score:** %d%%\n\n", cautils.ComplianceScoreToInt(summaryDetails.ComplianceScore))
	}
	if ew.err != nil {
		return ew.err
	}

	sorted := mdSortedControls(summaryDetails.Controls)

	if err := mdWriteSummaryTable(w, sorted); err != nil {
		return err
	}
	if err := mdWriteFailedSection(ctx, w, sorted, opaSessionObj); err != nil {
		return err
	}
	if err := mdWriteCoverageSection(w, opaSessionObj); err != nil {
		return err
	}
	if len(imageScanData) > 0 {
		if err := mdWriteImageScanReport(w, imageScanData); err != nil {
			return err
		}
	}

	printer.LogOutputFile(w.Name())
	return nil
}

func (mp *MarkdownPrinter) PrintNextSteps() {}

// CloseWriter closes the Markdown output writer, returning any error from flushing or closing.
func (mp *MarkdownPrinter) CloseWriter() error {
	if mp != nil && mp.writer != nil && mp.writer != os.Stdout {
		return printer.CloseOutput(mp.writer)
	}
	return nil
}

// mdErrWriter wraps an io.Writer and records the first write error so callers
// can issue multiple printf calls and check once at the end.
type mdErrWriter struct {
	w   io.Writer
	err error
}

func (e *mdErrWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *mdErrWriter) printf(format string, args ...interface{}) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}

func mdSortedControls(controls reportsummary.ControlSummaries) []reportsummary.ControlSummary {
	type controlEntry struct {
		key  string
		ctrl reportsummary.ControlSummary
	}
	entries := make([]controlEntry, 0, len(controls))
	for key, ctrl := range controls {
		entries = append(entries, controlEntry{key: key, ctrl: ctrl})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		si := apis.ControlSeverityToInt(entries[i].ctrl.GetScoreFactor())
		sj := apis.ControlSeverityToInt(entries[j].ctrl.GetScoreFactor())
		if si != sj {
			return si > sj
		}
		if entries[i].ctrl.GetName() != entries[j].ctrl.GetName() {
			return entries[i].ctrl.GetName() < entries[j].ctrl.GetName()
		}
		if entries[i].ctrl.GetID() != entries[j].ctrl.GetID() {
			return entries[i].ctrl.GetID() < entries[j].ctrl.GetID()
		}
		return entries[i].key < entries[j].key
	})

	out := make([]reportsummary.ControlSummary, len(entries))
	for i := range entries {
		out[i] = entries[i].ctrl
	}
	return out
}

func mdWriteSummaryTable(w io.Writer, controls []reportsummary.ControlSummary) error {
	ew := &mdErrWriter{w: w}
	ew.printf("## Summary\n\n")
	ew.printf("| Severity | Control | ID | Status | Failed | Passed |\n")
	ew.printf("|---|---|---|---|---|---|\n")

	for i := range controls {
		ctrl := &controls[i]
		var failed, passed int
		if lists := ctrl.ListResourcesIDs(nil); lists != nil {
			failed = lists.Failed()
			passed = lists.Passed()
		}
		ew.printf("| %s | %s | %s | %s | %d | %d |\n",
			apis.ControlSeverityToString(ctrl.GetScoreFactor()),
			mdEscapeCell(ctrl.GetName()),
			mdEscapeCell(ctrl.GetID()),
			mdStatusLabel(ctrl.GetStatus()),
			failed,
			passed,
		)
	}
	ew.printf("\n")
	return ew.err
}

func mdWriteFailedSection(ctx context.Context, w io.Writer, controls []reportsummary.ControlSummary, session *cautils.OPASessionObj) error {
	hasFailed := false
	for i := range controls {
		if status := controls[i].GetStatus(); status != nil && status.IsFailed() {
			hasFailed = true
			break
		}
	}
	if !hasFailed {
		return nil
	}

	ew := &mdErrWriter{w: w}
	ew.printf("## Failed Controls\n\n")

	for i := range controls {
		ctrl := &controls[i]
		if status := ctrl.GetStatus(); status == nil || !status.IsFailed() {
			continue
		}

		severity := apis.ControlSeverityToString(ctrl.GetScoreFactor())
		ew.printf("### %s — %s (`%s`)\n\n", mdEscapeCell(ctrl.GetName()), severity, mdEscapeInline(ctrl.GetID()))

		if rem := strings.TrimSpace(ctrl.GetRemediation()); rem != "" {
			ew.printf("%s\n\n", mdBlockquote("**Remediation:** "+rem))
		}

		ew.printf("[View documentation](%s)\n\n", cautils.GetControlLink(ctrl.GetID()))

		if ew.err != nil {
			return ew.err
		}

		var failedIDs []string
		if lists := ctrl.ListResourcesIDs(nil); lists != nil {
			failedIDs = lists.GetItems(apis.StatusFailed)
		}
		sort.Strings(failedIDs)

		if len(failedIDs) == 0 {
			continue
		}

		ew.printf("| Resource | Kind | Namespace |\n")
		ew.printf("|---|---|---|\n")

		for _, id := range failedIDs {
			if session == nil {
				logger.L().Ctx(ctx).Debug("resource missing from AllResources", helpers.String("resourceID", id))
				ew.printf("| %s | — | — |\n", mdEscapeCell(id))
				continue
			}
			res, ok := session.GetResource(id)
			if !ok || res == nil {
				logger.L().Ctx(ctx).Debug("resource missing from AllResources", helpers.String("resourceID", id))
				ew.printf("| %s | — | — |\n", mdEscapeCell(id))
				continue
			}
			// A manifest often leaves the namespace of a namespaced resource
			// out. Only a kind known to be cluster-scoped is labeled so; any
			// other resource without a namespace gets an empty cell, as in the
			// CSV and HTML reports.
			namespace := ""
			if ns := res.GetNamespace(); ns != "" {
				namespace = mdEscapeCell(ns)
			} else if namespaced, found := isNamespaceScopedKind(res.GetApiVersion(), res.GetKind()); found && !namespaced {
				namespace = `\<cluster-scoped\>`
			}
			ew.printf("| %s | %s | %s |\n",
				mdEscapeCell(resourceDisplayName(res)),
				mdEscapeCell(res.GetKind()),
				namespace,
			)
		}
		ew.printf("\n")

		if ew.err != nil {
			return ew.err
		}
	}
	return ew.err
}

func mdWriteImageScanReport(w io.Writer, imageScanData []cautils.ImageScanData) error {
	summary := buildImageScanSummary(imageScanData)
	ew := &mdErrWriter{w: w}

	ew.printf("# Kubescape Image Scan Report\n\n")
	if len(summary.Images) == 1 {
		ew.printf("**Image:** `%s`\n\n", mdEscapeInline(summary.Images[0]))
	} else {
		ew.printf("**Images:** %d\n\n", len(summary.Images))
	}
	if summary.VulnDBBuilt != nil {
		ew.printf("**Vulnerability DB Built:** %s\n\n", summary.VulnDBBuilt.UTC().Format(time.RFC3339))
	}
	if ew.err != nil {
		return ew.err
	}

	if err := mdWriteImageTargets(w, summary.Images); err != nil {
		return err
	}
	if err := mdWriteImageSeveritySummary(w, summary.MapsSeverityToSummary); err != nil {
		return err
	}
	if err := mdWriteImagePackageSummary(w, summary.PackageScores); err != nil {
		return err
	}
	return mdWriteImageVulnerabilities(w, summary.CVEs)
}

func mdWriteImageTargets(w io.Writer, images []string) error {
	ew := &mdErrWriter{w: w}
	ew.printf("## Images\n\n")
	if len(images) == 0 {
		ew.printf("No image targets were scanned.\n\n")
		return ew.err
	}

	ew.printf("| Image |\n")
	ew.printf("|---|\n")
	for _, image := range images {
		ew.printf("| `%s` |\n", mdEscapeCodeCell(image))
	}
	ew.printf("\n")
	return ew.err
}

func mdWriteImageSeveritySummary(w io.Writer, severities map[string]*imageprinter.SeveritySummary) error {
	ew := &mdErrWriter{w: w}
	ew.printf("## Vulnerability Summary\n\n")
	ew.printf("| Severity | CVEs | Fixable |\n")
	ew.printf("|---|---:|---:|\n")

	totalCVEs := 0
	totalFixable := 0
	for _, severity := range mdImageSeverityOrder(severities) {
		summary := severities[severity]
		if summary == nil {
			continue
		}
		totalCVEs += summary.NumberOfCVEs
		totalFixable += summary.NumberOfFixableCVEs
		ew.printf("| %s | %d | %d |\n", mdEscapeCell(severity), summary.NumberOfCVEs, summary.NumberOfFixableCVEs)
	}
	ew.printf("| **Total** | **%d** | **%d** |\n\n", totalCVEs, totalFixable)
	return ew.err
}

func mdWriteImagePackageSummary(w io.Writer, packages map[string]*imageprinter.PackageScore) error {
	ew := &mdErrWriter{w: w}
	ew.printf("## Affected Packages\n\n")
	if len(packages) == 0 {
		ew.printf("No affected packages were found.\n\n")
		return ew.err
	}

	ew.printf("| Package | Version | Score | Critical | High | Medium | Low | Negligible | Unknown |\n")
	ew.printf("|---|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, pkg := range mdSortedImagePackages(packages) {
		critical, high, medium, low, negligible, unknown := mdPackageSeverityCounts(pkg.MapSeverityToCVEsNumber)
		ew.printf("| %s | %s | %d | %d | %d | %d | %d | %d | %d |\n",
			mdEscapeCell(pkg.Name),
			mdEscapeCell(pkg.Version),
			pkg.Score,
			critical,
			high,
			medium,
			low,
			negligible,
			unknown,
		)
	}
	ew.printf("\n")
	return ew.err
}

func mdWriteImageVulnerabilities(w io.Writer, cves []imageprinter.CVE) error {
	ew := &mdErrWriter{w: w}
	ew.printf("## Vulnerabilities\n\n")
	if len(cves) == 0 {
		ew.printf("No vulnerabilities were found.\n")
		return ew.err
	}

	ew.printf("| Severity | Vulnerability | KEV | EPSS | Package | Version | Fixed In | Image |\n")
	ew.printf("|---|---|:---:|---:|---|---|---|---|\n")
	for _, cve := range imageprinter.SortedCVEs(cves) {
		ew.printf("| %s | %s | %s | %s | %s | %s | %s | `%s` |\n",
			mdEscapeCell(cve.Severity),
			mdEscapeCell(cve.ID),
			imageprinter.FormatKEV(cve.KEV),
			imageprinter.FormatEPSS(cve.EPSS),
			mdEscapeCell(cve.Package),
			mdEscapeCell(cve.Version),
			mdEscapeCell(mdFixedIn(cve)),
			mdEscapeCodeCell(cve.Image),
		)
	}
	return ew.err
}

func mdImageSeverityOrder(severities map[string]*imageprinter.SeveritySummary) []string {
	out := make([]string, 0, len(severities))
	for severity, summary := range severities {
		if summary == nil {
			continue
		}
		out = append(out, severity)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri := tableutils.ImageSeverityToInt(out[i])
		rj := tableutils.ImageSeverityToInt(out[j])
		if ri != rj {
			return ri > rj
		}
		return out[i] < out[j]
	})
	return out
}

func mdSortedImagePackages(packages map[string]*imageprinter.PackageScore) []*imageprinter.PackageScore {
	out := make([]*imageprinter.PackageScore, 0, len(packages))
	for _, pkg := range packages {
		if pkg == nil {
			continue
		}
		out = append(out, pkg)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func mdPackageSeverityCounts(counts map[string]int) (critical, high, medium, low, negligible, unknown int) {
	for severity, count := range counts {
		switch strings.ToLower(strings.TrimSpace(severity)) {
		case "critical":
			critical += count
		case "high":
			high += count
		case "medium":
			medium += count
		case "low":
			low += count
		case "negligible":
			negligible += count
		default:
			unknown += count
		}
	}
	return critical, high, medium, low, negligible, unknown
}

func mdUnknownSeverityCount(counts map[string]int) int {
	_, _, _, _, _, unknown := mdPackageSeverityCounts(counts)
	return unknown
}

func mdFixedIn(cve imageprinter.CVE) string {
	trimmed := strings.TrimSpace(cve.FixedState)
	switch strings.ToLower(trimmed) {
	case strings.ToLower(string(v5.FixedState)):
		if len(cve.FixVersions) == 0 {
			return "fixed"
		}
		return strings.Join(cve.FixVersions, ", ")
	case strings.ToLower(string(v5.WontFixState)):
		return trimmed
	default:
		return ""
	}
}

func mdStatusLabel(status apis.IStatus) string {
	if status == nil {
		return "Unknown"
	}
	switch {
	case status.IsFailed():
		return "❌ Failed"
	case status.IsPassed():
		return "✅ Passed"
	case status.IsSkipped():
		return "⏭ Skipped"
	default:
		return string(status.Status())
	}
}

// sanitizeText collapses line breaks to spaces, strips C0 (except tab) and C1
// control characters, and trims surrounding whitespace (CWE-150).
func sanitizeText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// mdCellReplacer encodes inline Markdown, HTML and table delimiters in one
// pass. Break bare URL prefixes too: GFM otherwise includes character
// references like &#95; in the link text before decoding them.
var mdCellReplacer = strings.NewReplacer(
	"://", "&#58;//",
	"www.", "www&#46;",
	`\`, "&#92;",
	"`", "&#96;",
	"*", "&#42;",
	"_", "&#95;",
	"[", "&#91;",
	"]", "&#93;",
	"!", "&#33;",
	"~", "&#126;",
	"<", "&lt;",
	">", "&gt;",
	"&", "&amp;",
	"|", "&#124;",
)

// mdEscapeCell neutralizes pipe delimiters, line breaks (\r\n, \n, \r) and
// HTML, and strips control characters (C0 except tab, and C1) so table cell
// contents cannot break out of Markdown table rows or inject control codes or
// markup (CWE-150 / CWE-116).
func mdEscapeCell(s string) string {
	return mdCellReplacer.Replace(sanitizeText(s))
}

// mdEscapeCodeCell neutralizes cell boundaries and replaces backticks with single quotes
// so contents cannot break out of backtick-delimited code spans in table cells (CWE-150 / CWE-116).
// A code span shows "<" and "&" as they are, so they are not encoded here.
func mdEscapeCodeCell(s string) string {
	return strings.ReplaceAll(sanitizeText(strings.ReplaceAll(s, "|", `\|`)), "`", "'")
}

func mdBlockquote(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			lines[i] = ">"
		} else {
			lines[i] = "> " + line
		}
	}
	return strings.Join(lines, "\n")
}

// mdEscapeInline neutralizes backticks and control characters so inline code
// spans cannot be prematurely terminated (CWE-150 / CWE-116).
func mdEscapeInline(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	return sanitizeText(s)
}

func mdWriteCoverageSection(w io.Writer, opaSessionObj *cautils.OPASessionObj) error {
	if opaSessionObj == nil {
		return nil
	}

	skippedControls := collectSkippedControls(opaSessionObj)
	coverage := opaSessionObj.ScanCoverage

	if !coverage.Degraded && len(skippedControls) == 0 && (coverage.CoverageScore >= 100 || coverage.TotalControls == 0) {
		return nil
	}

	ew := &mdErrWriter{w: w}
	ew.printf("## Scan Coverage\n\n")

	score := coverageScoreToInt(coverage.CoverageScore)
	degradedBadge := ""
	if coverage.Degraded {
		degradedBadge = " ⚠️ Degraded"
	}
	ew.printf("**Coverage Score:** %d%%%s\n\n", score, degradedBadge)
	ew.printf("Evaluated %d of %d controls\n\n", coverage.EvaluatedControls, coverage.TotalControls)

	if len(skippedControls) > 0 {
		ew.printf("| Control ID | Name | Reason |\n")
		ew.printf("|---|---|---|\n")
		for _, sc := range skippedControls {
			name := sc.name
			if name == "" {
				name = sc.controlID
			}
			reason := sc.reason
			if reason == "" {
				reason = "not evaluated"
			}
			ew.printf("| %s | %s | %s |\n",
				mdEscapeTableCell(sc.controlID),
				mdEscapeTableCell(name),
				mdEscapeTableCell(reason),
			)
		}
		ew.printf("\n")
	}

	return ew.err
}

func mdEscapeTableCell(s string) string {
	return mdEscapeCell(s)
}
