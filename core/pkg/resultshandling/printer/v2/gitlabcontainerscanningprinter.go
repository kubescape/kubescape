package printer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
)

const (
	gitLabContainerScanningOutputFile = "gl-container-scanning-report"
	gitLabUnknownOperatingSystem      = "Unknown"
	gitLabMaxNameLength               = 255
)

// imageSourceSchemes are the source schemes an image scan input can start with, as
// sourceSelectors in core/core lists them, each mapped to whether what follows is a
// local path (true) or an image reference (false).
var imageSourceSchemes = map[string]bool{
	"docker-archive": true, "oci-archive": true, "oci-dir": true, "dir": true,
	"file": true, "sbom": true, "purl": true, "local-file": true,
	"local-directory": true, "singularity": true, "snap": true,
	"docker": false, "podman": false, "containerd": false, "oci-registry": false,
	"oci-model": false, "registry": false, "daemon": false, "pull": false,
	"image": false,
}

var _ printer.IPrinter = &GitLabContainerScanningPrinter{}

type GitLabContainerScanningPrinter struct {
	writer     *os.File
	anonymized bool
}

type gitLabContainerScanningReport struct {
	Version         string                         `json:"version"`
	Scan            gitLabScan                     `json:"scan"`
	Vulnerabilities []gitLabContainerVulnerability `json:"vulnerabilities"`
}

type gitLabContainerVulnerability struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Severity    string                  `json:"severity"`
	Solution    string                  `json:"solution,omitempty"`
	Identifiers []gitLabIdentifier      `json:"identifiers"`
	Location    gitLabContainerLocation `json:"location"`
	Details     map[string]gitLabDetail `json:"details,omitempty"`
}

type gitLabContainerLocation struct {
	Dependency      gitLabDependency `json:"dependency"`
	OperatingSystem string           `json:"operating_system"`
	Image           string           `json:"image"`
}

func NewGitLabContainerScanningPrinter() *GitLabContainerScanningPrinter {
	return &GitLabContainerScanningPrinter{}
}

// SetAnonymized tells the printer that the session was anonymized by --hide or
// --encrypt, so image OS distribution metadata must be suppressed.
func (cp *GitLabContainerScanningPrinter) SetAnonymized(anonymized bool) {
	if cp == nil {
		return
	}
	cp.anonymized = anonymized
}

func (cp *GitLabContainerScanningPrinter) Score(float32) {}

func (cp *GitLabContainerScanningPrinter) PrintNextSteps() {}

func (cp *GitLabContainerScanningPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if cp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.GitLabContainerScanningFormat, outputFile, gitLabContainerScanningOutputFile)
	if explicitOutput {
		var err error
		cp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	cp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (cp *GitLabContainerScanningPrinter) ActionPrint(ctx context.Context, _ *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if cp == nil {
		return fmt.Errorf("failed to write gitlab-container-scanning results: printer is nil")
	}
	if len(imageScanData) == 0 {
		return fmt.Errorf("gitlab-container-scanning output requires scanned images: run %q or add --scan-images", cautils.ExecName()+" scan image")
	}
	if err := printer.PrepareOutput(cp.writer); err != nil {
		return err
	}
	if cp.writer == nil {
		return fmt.Errorf("failed to write gitlab-container-scanning results: output writer is nil")
	}

	startedAt := time.Now().UTC()
	report := gitLabContainerScanningReport{
		Version:         gitLabSASTReportVersion,
		Vulnerabilities: []gitLabContainerVulnerability{},
	}
	seen := make(map[string]int)
	mergedCVEs := make(map[string]imageprinter.CVE)
	for i := range imageScanData {
		data := &imageScanData[i]
		image := normalizeImageRef(data.Image)
		operatingSystem := imageOperatingSystem(data, cp.anonymized)
		for _, cve := range extractCVEs(data.Matches, data.Image, data.VexStatuses) {
			if isVEXSuppressed(cve.VexStatus) {
				continue
			}
			vulnerability := toGitLabContainerVulnerability(image, data.Platform, operatingSystem, cve)
			if idx, duplicate := seen[vulnerability.ID]; duplicate {
				merged := mergedCVEs[vulnerability.ID]
				mergeGitLabContainerDuplicate(&merged, cve, data.Platform, &report.Vulnerabilities[idx])
				mergedCVEs[vulnerability.ID] = merged
				continue
			}
			seen[vulnerability.ID] = len(report.Vulnerabilities)
			cve.FixVersions = mergeFixVersions(nil, cve.FixVersions)
			mergedCVEs[vulnerability.ID] = cve
			vulnerability.Solution = gitLabSolution(cve.Package, cve.FixVersions)
			report.Vulnerabilities = append(report.Vulnerabilities, vulnerability)
		}
	}

	scanner := gitLabScanner{
		ID:      gitLabScannerID,
		Name:    gitLabScannerName,
		URL:     gitLabScannerURL,
		Version: kubescapeVersion(),
		Vendor:  gitLabVendor{Name: gitLabScannerVendor},
	}
	report.Scan = gitLabScan{
		Analyzer:  scanner,
		Scanner:   scanner,
		Type:      "container_scanning",
		StartTime: startedAt.Format(gitLabTimeFormat),
		EndTime:   time.Now().UTC().Format(gitLabTimeFormat),
		Status:    "success",
	}

	encoded, err := json.MarshalIndent(report, "", "  ")
	if err == nil {
		_, err = cp.writer.Write(encoded)
	}
	if err != nil {
		logger.L().Ctx(ctx).Error("failed to write results in GitLab Container Scanning format", helpers.Error(err))
		return fmt.Errorf("failed to write results in GitLab Container Scanning format: %w", err)
	}
	printer.LogOutputFile(cp.writer.Name())
	return nil
}

func imageOperatingSystem(data *cautils.ImageScanData, anonymized bool) string {
	osName := gitLabUnknownOperatingSystem
	if !anonymized && data.Context.Distro != nil {
		if name := strings.TrimSpace(data.Context.Distro.String()); name != "" {
			osName = name
		}
	}
	if data.Platform != "" {
		return fmt.Sprintf("%s (%s)", osName, data.Platform)
	}
	return osName
}

// normalizeImageRef appends the default ":latest" tag to untagged image references
// (e.g. "nginx" -> "nginx:latest", "localhost:5000/app" -> "localhost:5000/app:latest").
// This ensures GitLab's location parser identifies the image tag component and does
// not generate empty-component fingerprint collisions across untagged images,
// including protected identifiers produced by --hide ("img-<32-hex>") and
// --encrypt ("ENC[AES256_GCM,...]").
//
// A source scheme is not part of the reference: GitLab keeps only what comes before
// the last ":" when what follows isn't a version, so "docker-archive:frontend.tar"
// and "docker-archive:backend.tar" would both be the image "docker-archive". After a
// daemon or registry scheme comes a reference, normalized as one; after a local
// source comes a path, kept whole with the tag added.
func normalizeImageRef(image string) string {
	image = strings.TrimSpace(image)
	if image == "" {
		return image
	}
	if scheme, rest, found := strings.Cut(image, ":"); found {
		if local, known := imageSourceSchemes[strings.ToLower(scheme)]; known {
			if local {
				return image + ":latest"
			}
			return scheme + ":" + withDefaultTag(rest)
		}
	}
	return withDefaultTag(image)
}

// withDefaultTag adds the "latest" tag to an image reference that has none, before
// its digest if it has one. It looks up no source scheme: it is also given what
// follows a daemon or registry scheme, where "dir:latest" and "registry:2" are
// images named like a scheme, not another scheme.
func withDefaultTag(image string) string {
	if image == "" {
		return image
	}
	ref := image
	if at := strings.Index(ref, "@"); at != -1 {
		ref = ref[:at]
	}
	slash := strings.LastIndex(ref, "/")
	if slash != -1 {
		ref = ref[slash+1:]
	}
	if !strings.Contains(ref, ":") {
		if at := strings.Index(image, "@"); at != -1 {
			return image[:at] + ":latest" + image[at:]
		}
		return image + ":latest"
	}
	return image
}

func mergeFixVersions(existing, added []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(added))
	var result []string
	for _, v := range existing {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			result = append(result, v)
		}
	}
	for _, v := range added {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			result = append(result, v)
		}
	}
	return result
}

func gitLabSolution(pkg string, fixVersions []string) string {
	if len(fixVersions) == 0 {
		return ""
	}
	return fmt.Sprintf("Upgrade %s to version %s.", pkg, strings.Join(fixVersions, ", "))
}

func gitLabContainerDescription(pkg, version, cveID, severity, platform string) string {
	description := fmt.Sprintf("Package %s version %s is affected by %s (severity: %s).", pkg, version, cveID, severity)
	if platform != "" {
		description += fmt.Sprintf(" Scanned platform: %s.", platform)
	}
	return description
}

func gitLabSeverityRank(severity string) int {
	switch severity {
	case "Critical":
		return 5
	case "High":
		return 4
	case "Medium":
		return 3
	case "Low":
		return 2
	case "Info":
		return 1
	default:
		return 0
	}
}

// mergeGitLabContainerDuplicate combines metadata from duplicate container vulnerability
// records so higher severity, fix versions, and KEV/EPSS signals are preserved regardless of input order.
func mergeGitLabContainerDuplicate(existing *imageprinter.CVE, incoming imageprinter.CVE, platform string, dst *gitLabContainerVulnerability) {
	if len(incoming.FixVersions) > 0 {
		existing.FixVersions = mergeFixVersions(existing.FixVersions, incoming.FixVersions)
		dst.Solution = gitLabSolution(existing.Package, existing.FixVersions)
	}

	incomingSeverity := mapGitLabSeverity(incoming.Severity)
	existingSeverity := mapGitLabSeverity(existing.Severity)
	if gitLabSeverityRank(incomingSeverity) > gitLabSeverityRank(existingSeverity) {
		existing.Severity = incoming.Severity
		dst.Severity = incomingSeverity
		dst.Description = gitLabContainerDescription(existing.Package, existing.Version, existing.ID, incomingSeverity, platform)
	}

	if incoming.KEVKnown && (!existing.KEVKnown || (incoming.KEV && !existing.KEV)) {
		existing.KEVKnown = true
		existing.KEV = incoming.KEV
	}
	if incoming.EPSS != nil && (existing.EPSS == nil ||
		incoming.EPSS.Score > existing.EPSS.Score ||
		(incoming.EPSS.Score == existing.EPSS.Score && incoming.EPSS.Percentile > existing.EPSS.Percentile)) {
		existing.EPSS = incoming.EPSS
	}
	dst.Details = gitLabExploitDetails(*existing)
}

func toGitLabContainerVulnerability(image, platform, operatingSystem string, cve imageprinter.CVE) gitLabContainerVulnerability {
	severity := mapGitLabSeverity(cve.Severity)
	description := gitLabContainerDescription(cve.Package, cve.Version, cve.ID, severity, platform)

	return gitLabContainerVulnerability{
		ID:          gitLabImageVulnerabilityID(image, cve.Package, cve.Version, cve.ID, platform),
		Name:        truncateRunes(fmt.Sprintf("%s in %s %s", cve.ID, cve.Package, cve.Version), gitLabMaxNameLength),
		Description: description,
		Severity:    severity,
		Solution:    gitLabSolution(cve.Package, cve.FixVersions),
		Identifiers: []gitLabIdentifier{gitLabAdvisoryIdentifier(cve.ID)},
		Location: gitLabContainerLocation{
			Dependency:      gitLabDependency{Package: gitLabPackage{Name: cve.Package}, Version: cve.Version},
			OperatingSystem: operatingSystem,
			Image:           image,
		},
		Details: gitLabExploitDetails(cve),
	}
}

func truncateRunes(value string, limit int) string {
	if utf8.RuneCountInString(value) <= limit {
		return value
	}
	return string([]rune(value)[:limit-1]) + "…"
}

func (cp *GitLabContainerScanningPrinter) CloseWriter() error {
	if cp != nil && cp.writer != nil && cp.writer != os.Stdout {
		return printer.CloseOutput(cp.writer)
	}
	return nil
}
