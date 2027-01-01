package printer

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

const (
	gitLabCodeQualityOutputFile = "gl-code-quality-report"
	gitLabCodeQualityEngine     = "kubescape"
	gitLabCodeQualityCategory   = "Security"
	gitLabCodeQualityIssueType  = "issue"
)

var _ printer.IPrinter = &GitLabCodeQualityPrinter{}

// GitLabCodeQualityPrinter writes failed controls as a GitLab Code Quality
// report, the CodeClimate subset GitLab renders in the merge request widget
// and diff view on every tier.
type GitLabCodeQualityPrinter struct {
	writer      *os.File
	showSecrets bool
}

type codeQualityIssue struct {
	Type        string              `json:"type"`
	CheckName   string              `json:"check_name"`
	Description string              `json:"description"`
	Content     codeQualityContent  `json:"content"`
	Categories  []string            `json:"categories"`
	Severity    string              `json:"severity"`
	Fingerprint string              `json:"fingerprint"`
	EngineName  string              `json:"engine_name"`
	Location    codeQualityLocation `json:"location"`
}

type codeQualityContent struct {
	Body string `json:"body"`
}

type codeQualityLocation struct {
	Path  string           `json:"path"`
	Lines codeQualityLines `json:"lines"`
}

type codeQualityLines struct {
	Begin int `json:"begin"`
}

func NewGitLabCodeQualityPrinter(showSecrets bool) *GitLabCodeQualityPrinter {
	return &GitLabCodeQualityPrinter{showSecrets: showSecrets}
}

func (cp *GitLabCodeQualityPrinter) Score(float32) {}

func (cp *GitLabCodeQualityPrinter) PrintNextSteps() {}

func (cp *GitLabCodeQualityPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if cp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.GitLabCodeQualityFormat, outputFile, gitLabCodeQualityOutputFile)
	if explicitOutput {
		var err error
		cp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	cp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (cp *GitLabCodeQualityPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if cp == nil {
		return fmt.Errorf("failed to write gitlab-codequality results: printer is nil")
	}
	if opaSessionObj == nil || opaSessionObj.Report == nil {
		return fmt.Errorf("gitlab-codequality output is only supported for configuration scanning: image findings have no repository file to anchor to")
	}
	if len(imageScanData) > 0 {
		return fmt.Errorf("gitlab-codequality cannot carry image vulnerabilities; use json or sarif for a combined scan with --scan-images")
	}
	if cp.writer == nil {
		return fmt.Errorf("failed to write gitlab-codequality results: output writer is nil")
	}

	encoded, err := json.MarshalIndent(cp.collectIssues(ctx, opaSessionObj), "", "  ")
	if err != nil {
		logger.L().Ctx(ctx).Error("failed to write results in GitLab Code Quality format", helpers.Error(err))
		return fmt.Errorf("failed to write results in GitLab Code Quality format: %w", err)
	}
	if err := printer.PrepareOutput(cp.writer); err != nil {
		return err
	}
	if _, err := cp.writer.Write(encoded); err != nil {
		logger.L().Ctx(ctx).Error("failed to write results in GitLab Code Quality format", helpers.Error(err))
		return fmt.Errorf("failed to write results in GitLab Code Quality format: %w", err)
	}
	printer.LogOutputFile(cp.writer.Name())
	return nil
}

// generatedOrdinals counts all siblings, including those that pass or have
// no findings. Use document order within each identity, never the absolute
// document index in the fingerprint: unrelated documents can move.
func generatedOrdinals(session *cautils.OPASessionObj) map[string]int {
	type sibling struct {
		id    string
		index int
	}
	groups := make(map[string][]sibling)
	for id, source := range session.ResourceSource {
		res, _ := session.GetResource(id)
		if !isGenerateNameOnly(res) {
			continue
		}
		// The resource's position is the same for every control.
		key := codeQualityFingerprint("", res, id, filepath.ToSlash(source.RelativePath))
		index, _ := getDocIndex(session, id)
		groups[key] = append(groups[key], sibling{id, index})
	}

	ordinals := make(map[string]int)
	for _, group := range groups {
		// Fall back to the resource ID when no distinct source index exists.
		slices.SortFunc(group, func(a, b sibling) int {
			return cmp.Or(cmp.Compare(a.index, b.index), strings.Compare(a.id, b.id))
		})
		for i, resource := range group {
			ordinals[resource.id] = i + 1
		}
	}
	return ordinals
}

func (cp *GitLabCodeQualityPrinter) collectIssues(ctx context.Context, opaSessionObj *cautils.OPASessionObj) []codeQualityIssue {
	issues := []codeQualityIssue{}
	basePath := getBasePathFromMetadata(opaSessionObj)

	var withoutFilePath, outsideRepository int
	failed := make([]scannedResource, 0, len(opaSessionObj.ResourcesResult))
	for resourceID, result := range opaSessionObj.ResourcesResult {
		if !cautils.ResourceStatus(&opaSessionObj.Report.SummaryDetails, &result).IsFailed() {
			continue
		}

		resourceSource := reportedSource(opaSessionObj, resourceID)
		relPath := resourceSource.RelativePath
		if relPath == "" {
			withoutFilePath++
			logger.L().Debug("resource has no file path, skipping", helpers.String("resourceID", resourceID))
			continue
		}
		if !isRepositoryRelative(relPath) {
			outsideRepository++
			logger.L().Debug("resource path is not repository-relative, skipping", helpers.String("path", relPath), helpers.String("resourceID", resourceID))
			continue
		}

		failed = append(failed, scannedResource{
			resourceID:      resourceID,
			relPath:         filepath.ToSlash(relPath),
			absPath:         filepath.Join(manifestRoot(opaSessionObj, resourceID, resourceSource, basePath), relPath),
			privateCheckout: privateManifestRoot(opaSessionObj, resourceID, resourceSource) != "",
		})
	}

	caches := manifestCache{digests: opaSessionObj.ManifestDigests}
	var ordinals map[string]int
	for _, resource := range groupByManifest(failed) {
		res, _ := opaSessionObj.GetResource(resource.resourceID)
		if ordinals == nil && isGenerateNameOnly(res) {
			ordinals = generatedOrdinals(opaSessionObj)
		}

		for _, toPin := range opaSessionObj.ResourcesResult[resource.resourceID].AssociatedControls {
			ac := toPin
			if !cautils.ControlStatus(&opaSessionObj.Report.SummaryDetails, &ac).IsFailed() {
				continue
			}

			ctl := opaSessionObj.Report.SummaryDetails.Controls.GetControl(reportsummary.EControlCriteriaID, ac.GetID())
			if ctl == nil {
				logger.L().Debug("control not found in summary details, skipping", helpers.String("controlID", ac.GetID()))
				continue
			}

			evidence := cautils.EvidenceControl(&opaSessionObj.Report.SummaryDetails, ac)
			line := 1
			if !resource.privateCheckout {
				resolver := caches.forSource(resource.absPath, reportedSource(opaSessionObj, resource.resourceID)).locationResolver(resource.absPath, "GitLab Code Quality")
				line = codeQualityLine(opaSessionObj, resolver, &evidence, resource.resourceID)
			}
			issue := toCodeQualityIssue(ctl, &evidence, res, resource.resourceID, resource.relPath, line, cp.showSecrets, opaSessionObj.PreservedValuesForResource(resource.resourceID))
			if n := ordinals[resource.resourceID]; n > 1 {
				issue.Fingerprint = gitLabVulnerabilityID(ctl.GetID(), fmt.Sprintf("%s#%d", issue.Fingerprint, n), resource.relPath)
			}
			issues = append(issues, issue)
		}
	}

	if outsideRepository > 0 {
		logger.L().Ctx(ctx).Warning("some failed resources were excluded from the GitLab Code Quality report because their paths are outside the repository root; scan a path inside the repository to include them",
			helpers.Int("excludedResources", outsideRepository), helpers.Int("reportedIssues", len(issues)))
	}
	if withoutFilePath > 0 && basePath != "" {
		logger.L().Ctx(ctx).Warning("some failed resources were excluded from the GitLab Code Quality report because they are not associated with a file",
			helpers.Int("excludedResources", withoutFilePath), helpers.Int("reportedIssues", len(issues)))
	}

	return issues
}

func toCodeQualityIssue(ctl reportsummary.IControlSummary, ac *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, resourceID, filePath string, line int, showSecrets bool, preserved ...map[string]string) codeQualityIssue {
	controlID := ctl.GetID()
	description := fmt.Sprintf("%s %s", controlID, ctl.GetName())
	if resource != nil {
		description += fmt.Sprintf(" (%s/%s)", resource.GetKind(), resourceDisplayName(resource))
	}

	return codeQualityIssue{
		Type:        gitLabCodeQualityIssueType,
		CheckName:   controlID,
		Description: description,
		Content:     codeQualityContent{Body: codeQualityBody(ctl, ac, resource, showSecrets, preserved...)},
		Categories:  []string{gitLabCodeQualityCategory},
		Severity:    codeQualitySeverity(ctl.GetScoreFactor()),
		Fingerprint: codeQualityFingerprint(controlID, resource, resourceID, filePath),
		EngineName:  gitLabCodeQualityEngine,
		Location: codeQualityLocation{
			Path:  filePath,
			Lines: codeQualityLines{Begin: line},
		},
	}
}

// codeQualityFingerprint identifies a finding by its control, the resource's API
// group, kind, namespace and name, and its file. The group is part of a resource's
// identity (networking.k8s.io and projectcalico.org both have a NetworkPolicy), and
// its version is not: moving to another version of the API is the same resource.
// GitLab matches a merge request's report with
// the target branch's by fingerprint alone, so it must not change while those stay
// the same. The scan's resource ID is not used for that: it hashes the workload
// path, which holds the document's index in its file for a plain manifest, so a
// document added above the resource changed it, and the absolute path for a Helm
// or Kustomize resource, which follows the runner's build directory. The ID is
// used only when the resource itself is not known.
func codeQualityFingerprint(controlID string, resource workloadinterface.IMetadata, resourceID, filePath string) string {
	identity := resourceID
	if resource != nil {
		// A resource created from generateName has no name in its manifest, so
		// its prefix stands in: without it, every such resource of a kind in a
		// namespace and file shares one fingerprint, and GitLab shows one
		// finding for all of them. A real name cannot contain "*". Two with
		// the same prefix get the same one here; collectIssues tells them apart.
		name := resource.GetName()
		if isGenerateNameOnly(resource) {
			name = generateNameOf(resource) + "*"
		}
		identity = apiGroup(resource.GetApiVersion()) + "/" + resource.GetKind() + "/" + resource.GetNamespace() + "/" + name
		// an RBAC subject can be bound more than once in the same file
		if binding, _, ok := rbacSubjectBinding(resource); ok {
			identity += "/" + binding.GetKind() + "/" + binding.GetNamespace() + "/" + binding.GetName()
		}
	}
	return gitLabVulnerabilityID(controlID, identity, filePath)
}

// apiGroup returns the group of an apiVersion: "apps" for apps/v1, and "" for the
// core group's v1.
func apiGroup(apiVersion string) string {
	if group, _, found := strings.Cut(apiVersion, "/"); found {
		return group
	}
	return ""
}

func codeQualityLine(opaSessionObj *cautils.OPASessionObj, resolver *locationresolver.PathLocationResolver, ac *resourcesresults.ResourceAssociatedControl, resourceID string) int {
	return resolveFixLocation(opaSessionObj, resolver, ac, resourceID).Line
}

func codeQualityBody(ctl reportsummary.IControlSummary, ac *resourcesresults.ResourceAssociatedControl, resource workloadinterface.IMetadata, showSecrets bool, preserved ...map[string]string) string {
	var sections []string
	if d := strings.TrimSpace(ctl.GetDescription()); d != "" {
		sections = append(sections, d)
	}
	if r := strings.TrimSpace(ctl.GetRemediation()); r != "" {
		sections = append(sections, "**Remediation:** "+r)
	}
	if resource != nil {
		if paths := AssistedRemediationPathsWithCurrentValuesFiltered(ac, resource, showSecrets, preserved...); len(paths) > 0 {
			sections = append(sections, "**Failed paths:**\n\n- `"+strings.Join(paths, "`\n- `")+"`")
		}
	}
	sections = append(sections, fmt.Sprintf("[%s documentation](%s)", ctl.GetID(), cautils.GetControlLink(ctl.GetID())))
	return strings.Join(sections, "\n\n")
}

func codeQualitySeverity(scoreFactor float32) string {
	switch apis.ControlSeverityToInt(scoreFactor) {
	case apis.SeverityCritical:
		return "critical"
	case apis.SeverityHigh:
		return "major"
	case apis.SeverityMedium:
		return "minor"
	default:
		return "info"
	}
}

func (cp *GitLabCodeQualityPrinter) CloseWriter() error {
	if cp != nil && cp.writer != nil && cp.writer != os.Stdout {
		return printer.CloseOutput(cp.writer)
	}
	return nil
}
