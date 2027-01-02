package printer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype/presenter/models"
	grypesarif "github.com/anchore/grype/grype/presenter/sarif"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	v2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/owenrumney/go-sarif/v2/sarif"
	"github.com/sergi/go-diff/diffmatchpatch"
)

const (
	sarifOutputFile = "report"

	toolName    = "kubescape"
	toolInfoURI = "https://kubescape.io"

	sarifFingerprintName = "kubescapeFindingFingerprint"
	// SARIF versions the name of a fingerprint. A consumer compares the highest
	// version that both reports have.
	sarifFingerprintNameV2 = sarifFingerprintName + "/v2"
)

// sarifSeverityLevel is a SARIF-specific severity level for Rules and Results
type sarifSeverityLevel string

const (
	sarifSeverityLevelNote    sarifSeverityLevel = "note"
	sarifSeverityLevelWarning sarifSeverityLevel = "warning"
	sarifSeverityLevelError   sarifSeverityLevel = "error"
)

// scoreFactorToSARIFSeverityLevel returns a SARIF severity level that matches
// a given Kubescape severity score
func scoreFactorToSARIFSeverityLevel(score float32) sarifSeverityLevel {
	switch {
	case score >= 9.0:
		return sarifSeverityLevelError
	case score >= 4.0:
		return sarifSeverityLevelWarning
	}

	return sarifSeverityLevelNote
}

var _ printer.IPrinter = &SARIFPrinter{}

// SARIFPrinter is a printer that emits the report in the SARIF format
type SARIFPrinter struct {
	// outputFile is the name of the output file
	writer *os.File
	// showSecrets controls whether sensitive field values (Secret.data,
	// container env[].value, and other secret-shaped fields -- see
	// isSensitivePath) are redacted in the fix-path evidence emitted below.
	// SARIF output is routinely uploaded to CI code-scanning dashboards or
	// committed as a pipeline artifact, so this must default to redacted
	// the same way the pretty-printer and resource table already do.
	showSecrets bool
}

// NewSARIFPrinter returns a new SARIF printer instance
func NewSARIFPrinter(showSecrets bool) *SARIFPrinter {
	return &SARIFPrinter{showSecrets: showSecrets}
}

func (sp *SARIFPrinter) Score(score float32) {
}

func (sp *SARIFPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if sp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.SARIFFormat, outputFile, sarifOutputFile)
	if explicitOutput {
		var err error
		sp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	sp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

// addRule adds a rule description to the scan run based on the given control summary
func (sp *SARIFPrinter) addRule(scanRun *sarif.Run, control reportsummary.IControlSummary) {
	scoreFactor := control.GetScoreFactor()
	controlSARIFSeverity := string(scoreFactorToSARIFSeverityLevel(scoreFactor))

	configuration := sarif.NewReportingConfiguration().WithLevel(controlSARIFSeverity)

	scanRun.AddRule(control.GetID()).
		WithDefaultConfiguration(configuration).
		WithShortDescription(sarif.NewMultiformatMessageString(control.GetName())).
		WithFullDescription(sarif.NewMultiformatMessageString(control.GetDescription())).
		WithHelp(sarif.NewMultiformatMessageString(sp.generateRemediationMessage(control))).
		// security-severity lets GitHub Code Scanning render and filter findings by
		// severity. It mirrors the CVSS-style score band already used to pick the
		// SARIF level above, formatted as grype does it. See #2394.
		WithProperties(sarif.Properties{
			"security-severity": fmt.Sprintf("%.1f", scoreFactor),
		})
}

// createResult builds one finding without retaining it in a run.
// relatedLocations, when non-empty, adds one relatedLocation per resolved path so each field
// that actually caused the failure gets its own location in the manifest, distinct from the single
// primary location (which points at the first fix, not at every failed field).
func (sp *SARIFPrinter) createResult(ctl reportsummary.IControlSummary, relPath, uri string, location locationresolver.Location, ac *resourcesresults.ResourceAssociatedControl, resourceID string, resource workloadinterface.IMetadata, relatedLocations map[string]locationresolver.Location, prioritized *prioritization.PrioritizedResource, preserved ...map[string]string) *sarif.Result {
	msg := ctl.GetDescription()
	if resource != nil {
		if paths := AssistedRemediationPathsWithCurrentValuesFiltered(ac, resource, sp.showSecrets, preserved...); len(paths) > 0 {
			addContainerNameToAssistedRemediation(resource, &paths)
			msg += "\n\nAffected fields:\n" + strings.Join(paths, "\n")
		}
	}
	result := sarif.NewRuleResult(ctl.GetID()).
		WithMessage(sarif.NewTextMessage(msg)).
		WithLocations([]*sarif.Location{
			sarif.NewLocationWithPhysicalLocation(
				sarif.NewPhysicalLocation().
					WithArtifactLocation(
						sarif.NewSimpleArtifactLocation(uri),
					).WithRegion(
					sarif.NewRegion().WithStartLine(location.Line).WithStartColumn(location.Column),
				),
			),
		})
	result.WithPartialFingerPrints(map[string]interface{}{
		sarifFingerprintName: sarifFindingFingerprint(ctl.GetID(), resourceID, relPath, location, ac),
	})

	if prioritized != nil {
		if result.Properties == nil {
			result.Properties = make(sarif.Properties)
		}
		result.Properties["priority-score"] = fmt.Sprintf("%.2f", prioritized.Score)
		result.Properties["priority-severity"] = apis.SeverityNumberToString(prioritized.Severity)
		if len(prioritized.PriorityVector) > 0 {
			result.Properties["priority-vector-count"] = strconv.Itoa(len(prioritized.PriorityVector))
		}
	}

	// Sort for deterministic output - map iteration order is randomized and this feeds
	// directly into the written SARIF file.
	paths := make([]string, 0, len(relatedLocations))
	for p := range relatedLocations {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		loc := relatedLocations[p]
		result.AddRelatedLocation(
			sarif.NewLocation().
				WithMessage(sarif.NewTextMessage(p)).
				WithPhysicalLocation(
					sarif.NewPhysicalLocation().
						WithArtifactLocation(
							sarif.NewSimpleArtifactLocation(uri),
						).WithRegion(
						sarif.NewRegion().WithStartLine(loc.Line).WithStartColumn(loc.Column),
					),
				),
		)
	}

	return result
}

func sarifFindingFingerprint(controlID, resourceID, relPath string, location locationresolver.Location, ac *resourcesresults.ResourceAssociatedControl, logicalIDs ...map[string]string) string {
	return newSARIFFindingIdentity(controlID, resourceID, relPath, location, ac, logicalIDs...).fingerprint()
}

// sarifTerraformIDs are the IDs of the Terraform resources of a scan with where
// they are written in place of the hash of their number in the file, which
// changes when a resource is added before them. The ID is empty when several
// resources have it, such as those of two branches of a repository.
type sarifTerraformIDs map[string]string

func newSARIFTerraformIDs(opaSessionObj *cautils.OPASessionObj) sarifTerraformIDs {
	ids := make(sarifTerraformIDs, len(opaSessionObj.TerraformSourceLocations))
	first := make(map[string]string, len(ids))
	for resourceID, location := range opaSessionObj.TerraformSourceLocations {
		object := resourceID
		if _, id, found := strings.Cut(resourceID, "/api="); found {
			object = id
		}
		folder := path.Dir(filepath.ToSlash(reportedSource(opaSessionObj, resourceID).RelativePath))
		id := fmt.Sprintf("%q/%q/%q/%s", location.Repository, folder, location.Instance, object)
		ids[resourceID] = id
		if other, taken := first[id]; taken {
			ids[resourceID], ids[other] = "", ""
		} else {
			first[id] = resourceID
		}
	}
	return ids
}

// fingerprint returns the second version of the fingerprint of a finding on a
// Terraform resource. It is false for any other resource, and when the finding or
// a resource related to it can't be told from another one: a number for each
// would move to the next one when the first is fixed.
func (ids sarifTerraformIDs) fingerprint(opaSessionObj *cautils.OPASessionObj, controlID, resourceID, relPath string, location locationresolver.Location, ac *resourcesresults.ResourceAssociatedControl) (string, bool) {
	stableID, ok := ids.stableID(opaSessionObj, resourceID)
	if !ok || stableID == "" {
		return "", false
	}
	identity := newSARIFFindingIdentity(controlID, stableID, relPath, location, ac)
	for i := range identity.Evidence {
		related := identity.Evidence[i].RelatedResourcesIDs
		for j, id := range related {
			if related[j], _ = ids.stableID(opaSessionObj, id); related[j] == "" {
				return "", false
			}
		}
		identity.Evidence[i].RelatedResourcesIDs = compactSortedStrings(related)
	}
	sortSARIFIdentityByJSON(identity.Evidence)
	return identity.fingerprint(), true
}

// stableID returns the ID of a Terraform resource in ids. The ID of an RBAC
// subject is made of those of its binding and role, and is empty if one of them
// is. Any other ID is returned as it is, with false.
func (ids sarifTerraformIDs) stableID(opaSessionObj *cautils.OPASessionObj, resourceID string) (string, bool) {
	if id, ok := ids[resourceID]; ok {
		return id, true
	}
	resource, _ := opaSessionObj.GetResource(resourceID)
	if _, _, ok := rbacSubjectBinding(resource); !ok {
		return resourceID, false
	}
	terraform := false
	parts := []string{strings.Join([]string{resource.GetApiVersion(), resource.GetNamespace(), resource.GetKind(), resource.GetName()}, "/")}
	for _, object := range resource.(*objectsenvelopes.RegoResponseVectorObject).GetRelatedObjects() {
		id, ok := ids.stableID(opaSessionObj, object.GetID())
		if id == "" {
			return "", true
		}
		terraform = terraform || ok
		parts = append(parts, id)
	}
	if !terraform {
		return resourceID, false
	}
	sort.Strings(parts)
	return strings.Join(parts, "/"), true
}

func newSARIFFindingIdentity(controlID, resourceID, relPath string, location locationresolver.Location, ac *resourcesresults.ResourceAssociatedControl, logicalIDs ...map[string]string) sarifFindingIdentity {
	identity := sarifFindingIdentity{
		ControlID:  controlID,
		ResourceID: resourceID,
		Path:       normalizeSARIFIdentityPart(relPath),
		Line:       location.Line,
		Column:     location.Column,
	}
	if ac != nil {
		identity.Evidence = sarifEvidenceIdentity(ac, logicalIDs...)
	}
	return identity
}

func (identity sarifFindingIdentity) fingerprint() string {
	encoded, _ := json.Marshal(identity)
	sum := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", sum)
}

type sarifFindingIdentity struct {
	ControlID  string                  `json:"controlID"`
	ResourceID string                  `json:"resourceID"`
	Path       string                  `json:"path"`
	Line       int                     `json:"line"`
	Column     int                     `json:"column"`
	Evidence   []sarifEvidenceFragment `json:"evidence,omitempty"`
}

type sarifEvidenceFragment struct {
	RuleName            string   `json:"ruleName"`
	ReviewPaths         []string `json:"reviewPaths,omitempty"`
	FailedPaths         []string `json:"failedPaths,omitempty"`
	DeletePaths         []string `json:"deletePaths,omitempty"`
	RelatedResourcesIDs []string `json:"relatedResourcesIDs,omitempty"`
}

func sarifEvidenceIdentity(ac *resourcesresults.ResourceAssociatedControl, logicalIDs ...map[string]string) []sarifEvidenceFragment {
	if ac == nil {
		return nil
	}
	fragments := make([]sarifEvidenceFragment, 0, len(ac.ResourceAssociatedRules))
	for _, rule := range ac.ResourceAssociatedRules {
		// The caller has already selected effective evidence for this control.
		// A framework-agnostic recheck can lose correlated failing rules.
		if rule.Status != apis.StatusFailed {
			continue
		}
		fragment := sarifEvidenceFragment{
			RuleName:            normalizeSARIFIdentityPart(rule.Name),
			RelatedResourcesIDs: normalizedSortedStrings(rule.RelatedResourcesIDs),
		}
		if len(logicalIDs) > 0 {
			for i, id := range fragment.RelatedResourcesIDs {
				if logical, ok := logicalIDs[0][id]; ok {
					fragment.RelatedResourcesIDs[i] = logical
				}
			}
		}
		for _, path := range rule.Paths {
			fragment.ReviewPaths = appendNormalizedIdentityPart(fragment.ReviewPaths, path.ReviewPath)
			fragment.FailedPaths = appendNormalizedIdentityPart(fragment.FailedPaths, path.FailedPath)
			fragment.DeletePaths = appendNormalizedIdentityPart(fragment.DeletePaths, path.DeletePath)
		}
		fragment.sortAndCompact()
		fragments = append(fragments, fragment)
	}
	sortSARIFIdentityByJSON(fragments)
	return fragments
}

// Sort by the original JSON keys to preserve existing fingerprint inputs.
func sortSARIFIdentityByJSON[T any](values []T) {
	if len(values) < 2 {
		return
	}
	type keyedIdentity struct {
		value T
		key   []byte
	}
	keyed := make([]keyedIdentity, len(values))
	for i, value := range values {
		key, _ := json.Marshal(value)
		keyed[i] = keyedIdentity{value: value, key: key}
	}
	slices.SortStableFunc(keyed, func(a, b keyedIdentity) int {
		return bytes.Compare(a.key, b.key)
	})
	for i := range keyed {
		values[i] = keyed[i].value
	}
}

func (f *sarifEvidenceFragment) sortAndCompact() {
	f.ReviewPaths = compactSortedStrings(f.ReviewPaths)
	f.FailedPaths = compactSortedStrings(f.FailedPaths)
	f.DeletePaths = compactSortedStrings(f.DeletePaths)
	f.RelatedResourcesIDs = compactSortedStrings(f.RelatedResourcesIDs)
}

func appendNormalizedIdentityPart(values []string, value string) []string {
	value = normalizeSARIFIdentityPart(value)
	if value == "" {
		return values
	}
	return append(values, value)
}

func normalizedSortedStrings(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		normalized = appendNormalizedIdentityPart(normalized, value)
	}
	return compactSortedStrings(normalized)
}

func compactSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	compacted := values[:0]
	for _, value := range values {
		if len(compacted) == 0 || compacted[len(compacted)-1] != value {
			compacted = append(compacted, value)
		}
	}
	return compacted
}

func normalizeSARIFIdentityPart(value string) string {
	value = strings.TrimSpace(value)
	value = strings.ReplaceAll(value, "\\", "/")
	return filepath.ToSlash(value)
}

func addImageSARIFFingerprints(run *sarif.Run) {
	if run == nil {
		return
	}
	for _, result := range run.Results {
		if result == nil || len(result.PartialFingerprints) > 0 {
			continue
		}
		result.WithPartialFingerPrints(map[string]interface{}{
			"kubescapeImageFindingFingerprint": imageSARIFFindingFingerprint(result),
		})
	}
}

func imageSARIFFindingFingerprint(result *sarif.Result) string {
	if result == nil {
		sum := sha256.Sum256([]byte("{}"))
		return fmt.Sprintf("%x", sum)
	}
	identity := imageSARIFFindingIdentity{
		RuleID:         stringPointerValue(result.RuleID),
		Level:          stringPointerValue(result.Level),
		Message:        sarifMessageText(result.Message),
		AnalysisTarget: sarifArtifactURI(result.AnalysisTarget),
		Locations:      sarifLocationIdentities(result.Locations),
	}
	encoded, _ := json.Marshal(identity)
	sum := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", sum)
}

type imageSARIFFindingIdentity struct {
	RuleID         string                  `json:"ruleID"`
	Level          string                  `json:"level,omitempty"`
	Message        string                  `json:"message,omitempty"`
	AnalysisTarget string                  `json:"analysisTarget,omitempty"`
	Locations      []sarifLocationIdentity `json:"locations,omitempty"`
}

type sarifLocationIdentity struct {
	URI         string `json:"uri,omitempty"`
	URIBaseID   string `json:"uriBaseID,omitempty"`
	StartLine   int    `json:"startLine,omitempty"`
	StartColumn int    `json:"startColumn,omitempty"`
	EndLine     int    `json:"endLine,omitempty"`
	EndColumn   int    `json:"endColumn,omitempty"`
}

func sarifLocationIdentities(locations []*sarif.Location) []sarifLocationIdentity {
	if len(locations) == 0 {
		return nil
	}
	identities := make([]sarifLocationIdentity, 0, len(locations))
	for _, location := range locations {
		identity, ok := sarifLocationIdentityFromLocation(location)
		if !ok {
			continue
		}
		identities = append(identities, identity)
	}
	sortSARIFIdentityByJSON(identities)
	return identities
}

func sarifLocationIdentityFromLocation(location *sarif.Location) (sarifLocationIdentity, bool) {
	if location == nil || location.PhysicalLocation == nil {
		return sarifLocationIdentity{}, false
	}
	physical := location.PhysicalLocation
	identity := sarifLocationIdentity{
		URI:       sarifArtifactURI(physical.ArtifactLocation),
		URIBaseID: sarifArtifactBaseID(physical.ArtifactLocation),
	}
	if physical.Region != nil {
		identity.StartLine = intPointerValue(physical.Region.StartLine)
		identity.StartColumn = intPointerValue(physical.Region.StartColumn)
		identity.EndLine = intPointerValue(physical.Region.EndLine)
		identity.EndColumn = intPointerValue(physical.Region.EndColumn)
	}
	return identity, identity != (sarifLocationIdentity{})
}

func sarifArtifactURI(location *sarif.ArtifactLocation) string {
	if location == nil {
		return ""
	}
	return normalizeSARIFIdentityPart(stringPointerValue(location.URI))
}

func sarifArtifactBaseID(location *sarif.ArtifactLocation) string {
	if location == nil {
		return ""
	}
	return normalizeSARIFIdentityPart(stringPointerValue(location.URIBaseId))
}

func sarifMessageText(message sarif.Message) string {
	if message.Text != nil {
		return strings.TrimSpace(*message.Text)
	}
	if message.Markdown != nil {
		return strings.TrimSpace(*message.Markdown)
	}
	if message.ID != nil {
		return strings.TrimSpace(*message.ID)
	}
	return strings.TrimSpace(strings.Join(message.Arguments, "\x00"))
}

func stringPointerValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func intPointerValue(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}

// resolveRelatedLocations resolves the paths of ac's failed rules to their locations in the source
// manifest, using the same locationResolver already built for the fix location. Unlike
// resolveFixLocation, which returns one location for the highest-priority remediation path, this
// resolves every path independently so each field that actually caused the failure can get its own
// location instead of all sharing the fix location. Every ReviewPath is kept. A DeletePath or
// FixPath is kept only when it resolves somewhere other than primary: the result's own location
// already points there, so a related location would only repeat it. A path owned by another
// resource, such as a related object's, is left out. A Kustomize- or Helm-rendered
// resource has no docIndex, so its paths are resolved in the file it came from, as the primary
// location is, and only for fields that come straight from that file. A path that doesn't resolve
// is omitted rather than defaulted to line 1 - a relatedLocation with a fabricated line number
// would be worse than no relatedLocation at all.
func resolveRelatedLocations(opaSessionObj *cautils.OPASessionObj, locationResolver *locationresolver.PathLocationResolver, ac *resourcesresults.ResourceAssociatedControl, resourceID string, primary locationresolver.Location) map[string]locationresolver.Location {
	if opaSessionObj == nil {
		return nil
	}
	// fix is set for a FixPath, whose field a fix may add, so the source need
	// not write it yet.
	var locate func(path string, fix bool) (locationresolver.Location, bool)
	if tf, ok := opaSessionObj.TerraformSourceLocations[resourceID]; ok {
		locate = func(path string, fix bool) (locationresolver.Location, bool) {
			field, ok := tf.Field(path)
			if !ok && fix {
				// As in a manifest, an absent field gets its nearest ancestor.
				field, ok = tf.FieldOrAncestor(path)
			}
			return locationresolver.Location{Line: field.Line, Column: field.Column}, ok
		}
	} else if locationResolver == nil {
		return nil
	} else if docIndex, ok := getDocIndex(opaSessionObj, resourceID); ok {
		locate = func(path string, _ bool) (locationresolver.Location, bool) {
			location, err := locationResolver.ResolveLocation(path, docIndex)
			return location, err == nil && location.Line > 0
		}
	} else if origin := originFileLocator(opaSessionObj, locationResolver, resourceID); origin != nil {
		locate = func(path string, _ bool) (locationresolver.Location, bool) { return origin(path) }
	} else {
		return nil
	}

	var locations map[string]locationresolver.Location
	for i := range ac.ResourceAssociatedRules {
		if !cautils.RuleStatus(&opaSessionObj.Report.SummaryDetails, ac.GetID(), &ac.ResourceAssociatedRules[i]).IsFailed() {
			continue
		}
		for _, p := range ac.ResourceAssociatedRules[i].Paths {
			// A rule can add the paths of a related object, with that object's
			// ID. Resolved in this resource's document, they would point at the
			// wrong object. An empty ID means the path is this resource's own.
			if p.ResourceID != "" && p.ResourceID != resourceID {
				continue
			}
			for _, candidate := range []struct {
				path string
				fix  bool
			}{{p.ReviewPath, false}, {p.DeletePath, false}, {p.FixPath.Path, true}} {
				path := candidate.path
				if path == "" {
					continue
				}
				if _, seen := locations[path]; seen {
					continue
				}
				location, ok := locate(path, candidate.fix)
				if !ok || path != p.ReviewPath && location == primary {
					continue
				}
				if locations == nil {
					locations = make(map[string]locationresolver.Location)
				}
				locations[path] = location
			}
		}
	}
	return locations
}

// isTransformedImage reports whether an image reference has been transformed
// via pseudonymization (--hide) or encryption (--encrypt).
// Pseudonyms follow the "img-<32-hex-char>" format generated by
// anonymizer.MappingTransformer, while encrypted references use the
// "ENC[AES256_GCM,...]" envelope.
func isTransformedImage(img string) bool {
	if strings.HasPrefix(img, "ENC[") {
		return true
	}
	if strings.HasPrefix(img, "img-") && len(img) == 36 {
		for i := 4; i < 36; i++ {
			c := img[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
		return true
	}
	return false
}

// sanitizeImageScanData aligns image source metadata with the (potentially anonymized
// or encrypted) scan.Image identifier before generating SARIF runs. When --hide or
// --encrypt is used, this prevents cleartext image references, tags, digests, and raw
// OCI manifests in scan.SBOM from leaking into SARIF finding messages or locations.
// For untransformed scans, the original source name and metadata are preserved without
// heuristic string matching, ensuring finding fingerprints remain stable across tag updates
// even for source-qualified image references (e.g. registry:nginx:1.25).
func sanitizeImageScanData(scan cautils.ImageScanData) cautils.ImageScanData {
	isTransformed := isTransformedImage(scan.Image)
	targetImage := scan.Image

	sanitizeSourceDesc := func(src source.Description) source.Description {
		if isTransformed && targetImage != "" {
			src.Name = targetImage
		}
		switch meta := src.Metadata.(type) {
		case source.ImageMetadata:
			if isTransformed {
				if targetImage != "" {
					meta.UserInput = targetImage
				}
				meta.Tags = nil
				meta.RepoDigests = nil
				meta.RawManifest = nil
				meta.RawConfig = nil
			}
			src.Metadata = meta
		case *source.ImageMetadata:
			if meta != nil {
				copyMeta := *meta
				if isTransformed {
					if targetImage != "" {
						copyMeta.UserInput = targetImage
					}
					copyMeta.Tags = nil
					copyMeta.RepoDigests = nil
					copyMeta.RawManifest = nil
					copyMeta.RawConfig = nil
				}
				src.Metadata = copyMeta
			} else if isTransformed && targetImage != "" {
				src.Metadata = source.ImageMetadata{UserInput: targetImage}
			}
		default:
			if isTransformed && targetImage != "" {
				src.Metadata = source.ImageMetadata{UserInput: targetImage}
			}
		}
		return src
	}

	if scan.SBOM != nil {
		sbomCopy := *scan.SBOM
		sbomCopy.Source = sanitizeSourceDesc(sbomCopy.Source)
		scan.SBOM = &sbomCopy
	} else if isTransformed {
		scan.SBOM = &sbom.SBOM{
			Source: sanitizeSourceDesc(source.Description{}),
		}
	}

	if scan.Context.Source != nil {
		ctxSrc := sanitizeSourceDesc(*scan.Context.Source)
		scan.Context.Source = &ctxSrc
	}

	return scan
}

// Grype combines the vulnerability and package name into a single rule
// ID. Both can contain hyphens, so a prefix cannot identify a finding.
func addImageVEXStatuses(runs []*sarif.Run, matches []models.Match, statuses map[string]cautils.VexStatus) {
	ids := make(map[string]string, len(matches))
	for _, m := range matches {
		id := m.Vulnerability.ID
		rule := id + "-" + m.Artifact.Name
		if previous, ok := ids[rule]; ok && previous != id {
			// Different vulnerabilities sharing one rule must retain their severity.
			ids[rule] = ""
			continue
		}
		ids[rule] = id
	}
	suppression := func(rule string) (cautils.VexStatus, bool) {
		id := ids[rule]
		status := statuses[cautils.VEXStatusKey(id)]
		return status, id != "" && (status.Status == "not_affected" || status.Status == "fixed")
	}
	for _, run := range runs {
		for _, result := range run.Results {
			if result == nil || result.RuleID == nil {
				continue
			}
			if status, ok := suppression(*result.RuleID); ok {
				result.WithLevel("note")
				if result.Message.Text != nil {
					msg := fmt.Sprintf("%s\nVEX Status: %s. Justification: %s", *result.Message.Text, status.Status, status.Justification)
					result.Message.Text = &msg
				}
			}
		}
		if run.Tool.Driver != nil {
			for _, rule := range run.Tool.Driver.Rules {
				if _, ok := suppression(rule.ID); ok && rule.Properties != nil {
					rule.Properties["security-severity"] = "0.0"
				}
			}
		}
	}
}

// buildImageScanRuns constructs SARIF runs for the provided container image scan results,
// applying image source metadata sanitization, VEX status enrichment, Kubescape driver
// naming, and finding fingerprints. When isCombinedScan is true, or when multiple image
// results are scanned, each image run receives its own automationDetails.id so that
// its category does not collide with the configuration scan run or sibling image runs.
func (sp *SARIFPrinter) buildImageScanRuns(scanResults []cautils.ImageScanData, isCombinedScanOpt ...bool) ([]*sarif.Run, error) {
	isCombinedScan := false
	if len(isCombinedScanOpt) > 0 {
		isCombinedScan = isCombinedScanOpt[0]
	}
	var runs []*sarif.Run
	for _, scan := range scanResults {
		sanitizedScan := sanitizeImageScanData(scan)

		model, err := models.NewDocument(clio.Identification{}, sanitizedScan.Packages, sanitizedScan.Context,
			sanitizedScan.Matches, sanitizedScan.IgnoredMatches, sanitizedScan.VulnerabilityProvider, nil, nil, models.DefaultSortStrategy, false)
		if err != nil {
			return nil, fmt.Errorf("failed to create document: %w", err)
		}

		// Render into an in-memory buffer rather than sp.writer directly: when no
		// --output file is given, sp.writer is os.Stdout, and reopening it by
		// name below to patch the driver name would deadlock if stdout is a pipe
		// (this process still holds the write end open, so a second reader on
		// the same pipe never sees EOF). Rendering and patching in memory, then
		// writing to sp.writer exactly once, avoids that entirely.
		var rendered bytes.Buffer
		pres := grypesarif.NewPresenter(models.PresenterConfig{Document: model, SBOM: sanitizedScan.SBOM})
		if err := pres.Present(&rendered); err != nil {
			return nil, err
		}

		var sarifReport sarif.Report
		if err := json.Unmarshal(rendered.Bytes(), &sarifReport); err != nil {
			return nil, err
		}
		addImageExploitProperties(sarifReport.Runs, model.Matches)

		if len(scan.VexStatuses) > 0 {
			addImageVEXStatuses(sarifReport.Runs, model.Matches, scan.VexStatuses)
		}

		// Patch driver name to Kubescape and aggregate runs
		for _, run := range sarifReport.Runs {
			if run.Tool.Driver != nil {
				run.Tool.Driver.Name = "Kubescape"
			}
			addImageSARIFFingerprints(run)
			// GitHub Code Scanning rejects a file in which two runs share a tool and
			// a category, and every image run has the same driver name. A lone run
			// (a standalone scan of exactly one image) keeps no category, so one
			// given at upload time still applies to it. In a multi-image scan or a
			// combined posture+image scan, the report contains several runs and each
			// image run must carry its own category to avoid collisions.
			if len(scanResults) > 1 || isCombinedScan {
				run.WithAutomationDetails(sarifImageRunCategory(sanitizedScan))
			}
			runs = append(runs, run)
		}
	}
	return runs, nil
}

// sarifImageRunCategory names a run's category after its image. GitHub reads
// whatever follows the last slash of the id as a run ID, and an image reference
// has slashes of its own, so the trailing slash keeps the whole id the category.
func sarifImageRunCategory(scan cautils.ImageScanData) *sarif.RunAutomationDetails {
	id := "kubescape-image/" + scan.Target() + "/"
	return &sarif.RunAutomationDetails{ID: &id}
}

// printImageScan renders standalone container image vulnerability scan results
// into a complete SARIF v2.1.0 report.
func (sp *SARIFPrinter) printImageScan(scanResults []cautils.ImageScanData) error {
	combinedReport, err := sarif.New(sarif.Version210)
	if err != nil {
		return err
	}

	runs, err := sp.buildImageScanRuns(scanResults)
	if err != nil {
		return err
	}

	for _, run := range runs {
		combinedReport.AddRun(run)
	}

	updatedSarifReport, err := json.MarshalIndent(combinedReport, "", "  ")
	if err != nil {
		return err
	}

	if _, err := sp.writer.Write(updatedSarifReport); err != nil {
		return fmt.Errorf("failed to write SARIF report: %w", err)
	}

	return nil
}

func (sp *SARIFPrinter) PrintNextSteps() {

}

// ActionPrint writes scan results to the configured SARIF writer. For posture scans,
// it streams the configuration run and appends any container image vulnerability runs.
// For standalone image scans, it generates a multi-run vulnerability report.
func (sp *SARIFPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if sp == nil {
		return fmt.Errorf("failed to write sarif results: printer is nil")
	}
	if err := printer.PrepareOutput(sp.writer); err != nil {
		return err
	}
	if opaSessionObj == nil || opaSessionObj.Report == nil {
		if len(imageScanData) == 0 {
			return fmt.Errorf("failed to write results in sarif format: no data provided")
		}

		if sp.writer == nil {
			return fmt.Errorf("failed to write sarif results: output writer is nil")
		}

		// image scan
		if err := sp.printImageScan(imageScanData); err != nil {
			logger.L().Ctx(ctx).Error("failed to write results in sarif format", helpers.Error(err))
			return fmt.Errorf("failed to write results in sarif format: %w", err)
		}
	} else {
		if sp.writer == nil {
			return fmt.Errorf("failed to write sarif results: output writer is nil")
		}

		// configuration scan, with image scan runs appended when present
		// configuration scan, with image scan runs appended when present
		var imageRuns []*sarif.Run
		if len(imageScanData) > 0 {
			var err error
			imageRuns, err = sp.buildImageScanRuns(imageScanData, true)
			if err != nil {
				logger.L().Ctx(ctx).Error("failed to write results in sarif format", helpers.Error(err))
				return fmt.Errorf("failed to write results in sarif format: %w", err)
			}
		}

		if err := sp.printConfigurationScan(ctx, opaSessionObj, imageRuns...); err != nil {
			logger.L().Ctx(ctx).Error("failed to write results in sarif format", helpers.Error(err))
			return fmt.Errorf("failed to write results in sarif format: %w", err)
		}
	}
	printer.LogOutputFile(sp.writer.Name())
	return nil
}

// configurationResult builds the SARIF result for one control on one resource,
// including its fix regions. It reports false when the control is missing from
// the summary, in which case there is nothing to report.
func (sp *SARIFPrinter) configurationResult(ctx context.Context, opaSessionObj *cautils.OPASessionObj, cache *fixReportCache, locationResolver *locationresolver.PathLocationResolver, resource scannedResource, ac resourcesresults.ResourceAssociatedControl, ruleIndexes map[string]int, logicalIDs map[string]string, terraformIDs sarifTerraformIDs) (*sarif.Result, bool) {
	ctl := opaSessionObj.Report.SummaryDetails.Controls.GetControl(reportsummary.EControlCriteriaID, ac.GetID())
	if ctl == nil {
		logger.L().Debug("control not found in summary details, skipping", helpers.String("controlID", ac.GetID()))
		return nil, false
	}
	location := locationresolver.Location{Line: 1, Column: 1}
	var precise bool
	var relatedLocations map[string]locationresolver.Location
	if !resource.privateCheckout {
		location, precise = resolveFixLocationWithPrecision(opaSessionObj, locationResolver, &ac, resource.resourceID)
		relatedLocations = resolveRelatedLocations(opaSessionObj, locationResolver, &ac, resource.resourceID, location)
	}
	rsrc, _ := opaSessionObj.GetResource(resource.resourceID)
	var prioritized *prioritization.PrioritizedResource
	if opaSessionObj.ResourcesPrioritized != nil {
		if pr, ok := opaSessionObj.ResourcesPrioritized[resource.resourceID]; ok {
			prioritized = &pr
		}
	}
	// Cluster scan paths are built already escaped.
	uri := resource.relPath
	if !resource.isVirtual {
		uri = sarifFileURI(resource.relPath)
	}
	r := sp.createResult(ctl, resource.relPath, uri, location, &ac, resource.resourceID, rsrc, relatedLocations, prioritized, opaSessionObj.PreservedValuesForResource(resource.resourceID))
	snapshot := !resource.isVirtual && cautils.IsPlainManifestSource(reportedSource(opaSessionObj, resource.resourceID)) && opaSessionObj.ManifestDigests.Has(resource.absPath)
	if snapshot {
		// Preserve the existing location-based fingerprint for precise results.
		// A fallback line is for display only. The logical key survives both.
		logicalID := resource.resourceID
		if id, ok := logicalIDs[resource.resourceID]; ok {
			logicalID = id
		}
		r.PartialFingerprints["kubescapeLogicalFindingFingerprint"] = sarifFindingFingerprint(ctl.GetID(), logicalID, resource.relPath, locationresolver.Location{}, &ac, logicalIDs)
		if !precise {
			delete(r.PartialFingerprints, sarifFingerprintName)
		}
	}
	// The line is part of this version too, so a fallback line leaves it out. A
	// Terraform resource keeps it with the line of its block, but an RBAC subject
	// has no block.
	if _, _, subject := rbacSubjectBinding(rsrc); precise || !snapshot && !subject {
		if fingerprint, ok := terraformIDs.fingerprint(opaSessionObj, ctl.GetID(), resource.resourceID, resource.relPath, location, &ac); ok {
			r.PartialFingerprints[sarifFingerprintNameV2] = fingerprint
		}
	}
	addRBACSubjectRelatedLocations(r, opaSessionObj, cache, &ac, resource.resourceID)
	r.WithRuleIndex(ruleIndexes[ctl.GetID()])
	// kind stays "" when rsrc is nil (the resource lookup missed) --
	// collectFixes below treats an unresolved kind as sensitive,
	// the same fail-closed rule csvControlPaths applies.
	kind := ""
	if rsrc != nil {
		kind = rsrc.GetKind()
	}
	if !resource.isVirtual && cache != nil {
		// An unresolved field can be added, but an unverified document index
		// must never be used to generate edits.
		documentResolved := precise
		if snapshot && !documentResolved {
			_, documentResolved = lookupDocumentLocation(opaSessionObj, locationResolver, resource.resourceID)
		}
		if !snapshot || documentResolved {
			collectFixes(ctx, cache, r, ac, opaSessionObj, resource.resourceID, uri, resource.absPath, kind, sp.showSecrets)
		}
	}
	return r, true
}

// printConfigurationScan renders configuration scan results to the SARIF printer's
// writer, appending any additional image vulnerability runs.
func (sp *SARIFPrinter) printConfigurationScan(ctx context.Context, opaSessionObj *cautils.OPASessionObj, additionalRuns ...*sarif.Run) error {
	return sp.writeConfigurationSARIF(ctx, sp.writer, opaSessionObj, additionalRuns...)
}

// sarifLogicalResourceIDs uses named Kubernetes identities only when they are
// unique within a source file. Duplicate or unnamed resources keep their indexed
// IDs, avoiding collisions when the scan cannot distinguish them by name.
func sarifLogicalResourceIDs(session *cautils.OPASessionObj, basePath string) map[string]string {
	type identity struct{ file, object, logicalPath string }
	candidates := make(map[string]identity)
	counts := make(map[identity]int)
	for _, id := range session.GetCatalog().ListIDs() {
		resource, _ := session.GetResource(id)
		local, ok := resource.(*localworkload.LocalWorkload)
		if !ok || local == nil || local.BaseObject == nil {
			continue
		}
		source := reportedSource(session, id)
		if !cautils.IsPlainManifestSource(source) || source.RelativePath == "" {
			continue
		}
		workloadPath := local.GetPath()
		if i := strings.LastIndex(workloadPath, ":"); i >= 0 {
			workloadPath = workloadPath[:i]
		}
		// RelativePath is checkout-relative even when the catalog has added
		// a prefix to the workload path to separate multiple inputs.
		if remote := session.CloneIdentities[session.CloneRoots[id]]; remote != "" {
			workloadPath = filepath.Join(remote, source.RelativePath)
		}
		key := identity{
			file:        filepath.Join(manifestRoot(session, id, source, basePath), source.RelativePath),
			object:      local.BaseObject.GetID(),
			logicalPath: filepath.ToSlash(workloadPath),
		}
		if local.GetName() == "" {
			key.object = ""
		}
		candidates[id] = key
		counts[key]++
	}
	ids := make(map[string]string)
	for id, key := range candidates {
		if key.object != "" && counts[key] == 1 {
			ids[id] = "path=" + key.logicalPath + "/kubernetes=" + key.object
		} else if session.CloneIdentities[session.CloneRoots[id]] != "" {
			// Reproduce the indexed ID without changing the scanned workload.
			resource, _ := session.GetResource(id)
			indexed := localworkload.NewLocalWorkload(maps.Clone(resource.GetObject()))
			indexedPath := filepath.FromSlash(key.logicalPath)
			original := indexed.GetPath()
			if i := strings.LastIndex(original, ":"); i >= 0 {
				indexedPath += original[i:]
			}
			indexed.SetPath(indexedPath)
			ids[id] = indexed.GetID()
		}
	}
	return ids
}

// writeConfigurationSARIF writes a streaming SARIF v2.1.0 report for the given OPA session,
// optionally appending additional runs (such as container image vulnerability runs)
// to the top-level runs array.
func (sp *SARIFPrinter) writeConfigurationSARIF(ctx context.Context, w io.Writer, opaSessionObj *cautils.OPASessionObj, additionalRuns ...*sarif.Run) error {
	startedAt := opaSessionObj.Report.ReportGenerationTime
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}

	report, err := sarif.New(sarif.Version210)
	if err != nil {
		return err
	}

	run := sarif.NewRunWithInformationURI(toolName, toolInfoURI)
	basePath := getBasePathFromMetadata(opaSessionObj)
	logicalIDs := sarifLogicalResourceIDs(opaSessionObj, basePath)
	failed := make([]scannedResource, 0, len(opaSessionObj.ResourcesResult))
	for resourceID, result := range opaSessionObj.ResourcesResult {
		if !cautils.ResourceStatus(&opaSessionObj.Report.SummaryDetails, &result).IsFailed() && !hasSARIFSuppressedFinding(&opaSessionObj.Report.SummaryDetails, result) {
			continue
		}

		resourceSource := reportedSource(opaSessionObj, resourceID)
		relPath := resourceSource.RelativePath

		// Github Code Scanning considers results not associated to a file path
		// meaningless and invalid when uploading, and the location written to the
		// report is the relative path alone, so a base path cannot stand in for a
		// missing one. For live cluster scans, synthesize a stable virtual location
		// so external consumers (DefectDojo, GitLab, etc.) do not drop findings.
		var isVirtual bool
		if relPath == "" {
			if isClusterScan(opaSessionObj) {
				isVirtual = true
				if rsrc, ok := opaSessionObj.GetResource(resourceID); ok && rsrc != nil {
					ns := rsrc.GetNamespace()
					if ns == "" {
						ns = "_cluster"
					}
					kind := strings.ToLower(rsrc.GetKind())
					if kind == "" {
						kind = "resource"
					}
					name := rsrc.GetName()
					if name == "" {
						name = "unnamed"
					}
					relPath = fmt.Sprintf("cluster/%s/%s/%s.yaml", url.PathEscape(ns), url.PathEscape(kind), url.PathEscape(name))
				} else {
					cleanID := strings.Trim(strings.ReplaceAll(resourceID, "//", "/"), "/")
					if cleanID == "" {
						cleanID = "unknown"
					}
					parts := strings.Split(cleanID, "/")
					for i, p := range parts {
						parts[i] = url.PathEscape(p)
					}
					relPath = fmt.Sprintf("cluster/resources/%s.yaml", strings.Join(parts, "/"))
				}
			} else {
				continue
			}
		}

		failed = append(failed, scannedResource{
			resourceID:      resourceID,
			relPath:         filepath.ToSlash(relPath),
			absPath:         filepath.Join(manifestRoot(opaSessionObj, resourceID, resourceSource, basePath), relPath),
			privateCheckout: privateManifestRoot(opaSessionObj, resourceID, resourceSource) != "",
			isVirtual:       isVirtual,
		})
	}

	ordered := groupByManifest(failed)
	// Rules are compact and precede results. Retain their indexes, not a
	// second graph of findings, locations and fixes.
	ruleIndexes := make(map[string]int)
	for _, resource := range ordered {
		for _, ac := range sortedSARIFControls(opaSessionObj.ResourcesResult[resource.resourceID].AssociatedControls) {
			if !cautils.ControlStatus(&opaSessionObj.Report.SummaryDetails, &ac).IsFailed() && !isSARIFSuppressedControl(&opaSessionObj.Report.SummaryDetails, ac) {
				continue
			}
			ctl := opaSessionObj.Report.SummaryDetails.Controls.GetControl(reportsummary.EControlCriteriaID, ac.GetID())
			if ctl == nil {
				continue
			}
			if _, exists := ruleIndexes[ctl.GetID()]; !exists {
				ruleIndexes[ctl.GetID()] = len(run.Tool.Driver.Rules)
				sp.addRule(run, ctl)
			}
		}
	}

	skippedControls := collectSkippedControls(opaSessionObj)
	for _, sc := range skippedControls {
		if _, exists := ruleIndexes[sc.controlID]; exists {
			continue
		}
		var ctl reportsummary.IControlSummary
		if opaSessionObj.Report != nil {
			ctl = opaSessionObj.Report.SummaryDetails.Controls.GetControl(reportsummary.EControlCriteriaID, sc.controlID)
		}
		if ctl == nil {
			name := sc.name
			if name == "" {
				name = sc.controlID
			}
			ctl = &reportsummary.ControlSummary{
				ControlID:   sc.controlID,
				Name:        name,
				Description: sc.description,
				Remediation: sc.remediation,
				ScoreFactor: sc.scoreFactor,
			}
		}
		ruleIndexes[sc.controlID] = len(run.Tool.Driver.Rules)
		sp.addRule(run, ctl)
	}

	stream := newJSONStream(w)
	stream.raw("{\n  \"version\":")
	stream.value(report.Version)
	stream.raw(",\n  \"$schema\":")
	stream.value(report.Schema)
	stream.raw(",\n  \"runs\": [\n    {\n      \"tool\": ")
	stream.encoder.SetIndent("      ", "  ")
	stream.value(run.Tool)
	// Run.Results has no omitempty tag. Never marshal the run as a header:
	// that would emit a second results key before the streamed array.
	stream.raw(",\n      \"results\": [")
	stream.encoder.SetIndent("        ", "  ")
	firstResult := true
	terraformIDs := newSARIFTerraformIDs(opaSessionObj)
	caches := manifestCache{digests: opaSessionObj.ManifestDigests}
	for _, resource := range ordered {
		if stream.err != nil {
			return fmt.Errorf("failed to write SARIF report: %w", stream.err)
		}
		var cache *fixReportCache
		var locationResolver *locationresolver.PathLocationResolver
		if !resource.isVirtual && !resource.privateCheckout {
			cache = caches.forSource(resource.absPath, reportedSource(opaSessionObj, resource.resourceID))
			locationResolver = cache.locationResolver(resource.absPath, "SARIF")
		}

		for _, toPin := range sortedSARIFControls(opaSessionObj.ResourcesResult[resource.resourceID].AssociatedControls) {
			if stream.err != nil {
				return fmt.Errorf("failed to write SARIF report: %w", stream.err)
			}
			ac := toPin
			split := splitSARIFExceptions(&opaSessionObj.Report.SummaryDetails, ac)

			if cautils.ControlStatus(&opaSessionObj.Report.SummaryDetails, &ac).IsFailed() {
				r, ok := sp.configurationResult(ctx, opaSessionObj, cache, locationResolver, resource, split.visible, ruleIndexes, logicalIDs, terraformIDs)
				if !ok {
					continue
				}
				addSARIFAlertOnlyProperties(r, split.alertOnlyExceptions)
				stream.separator(&firstResult)
				stream.raw("\n        ")
				stream.value(r)
			}

			// The finding a disable exception removed stays in the report as a
			// suppressed result, so the exception leaves an audit trail.
			if split.hasSuppressed && !ac.GetStatus(nil).IsSkipped() {
				r, ok := sp.configurationResult(ctx, opaSessionObj, cache, locationResolver, resource, split.suppressed, ruleIndexes, logicalIDs, terraformIDs)
				if !ok {
					continue
				}
				addSARIFAlertOnlyProperties(r, split.suppressedAlertOnlyExceptions)
				stream.separator(&firstResult)
				stream.raw("\n        ")
				stream.value(newSARIFSuppressedResult(r, split.suppressingExceptions))
			}
		}
	}

	finishedAt := time.Now().UTC()
	executionSuccessful := true
	inv := &sarif.Invocation{
		StartTimeUTC:        &startedAt,
		EndTimeUTC:          &finishedAt,
		ExecutionSuccessful: &executionSuccessful,
	}

	if opaSessionObj.ScanCoverage.TotalControls > 0 {
		if inv.Properties == nil {
			inv.Properties = make(sarif.Properties)
		}
		inv.Properties["coverageScore"] = cautils.ComplianceScoreToString(opaSessionObj.ScanCoverage.CoverageScore, 2)
		inv.Properties["evaluatedControls"] = strconv.Itoa(opaSessionObj.ScanCoverage.EvaluatedControls)
		inv.Properties["totalControls"] = strconv.Itoa(opaSessionObj.ScanCoverage.TotalControls)
		inv.Properties["degraded"] = strconv.FormatBool(opaSessionObj.ScanCoverage.Degraded)
	}

	if opaSessionObj.ScanCoverage.Degraded {
		scoreStr := cautils.ComplianceScoreToString(opaSessionObj.ScanCoverage.CoverageScore, 2)
		degradedMsg := fmt.Sprintf("Scan coverage is degraded (%s%%): %d of %d controls evaluated",
			scoreStr, opaSessionObj.ScanCoverage.EvaluatedControls, opaSessionObj.ScanCoverage.TotalControls)
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications,
			sarif.NewNotification().
				WithLevel(string(sarifSeverityLevelWarning)).
				WithTextMessage(degradedMsg))

		// Name each manifest file the scan skipped, as the GitLab SAST report does.
		manifests := append([]cautils.SkippedManifest(nil), opaSessionObj.ScanCoverage.SkippedManifests...)
		sort.Slice(manifests, func(i, j int) bool {
			if manifests[i].Path != manifests[j].Path {
				return manifests[i].Path < manifests[j].Path
			}
			return manifests[i].Reason < manifests[j].Reason
		})
		for _, m := range manifests {
			notification := sarif.NewNotification().
				WithLevel(string(sarifSeverityLevelWarning)).
				WithTextMessage(fmt.Sprintf("Manifest %s was skipped: %s",
					skippedManifestDisplayPath(m.Path, basePath), skippedManifestReason(m.Reason, sp.showSecrets)))
			// Only a path under the scan root is a usable artifact location. One
			// outside it, or an input pattern kept as typed, stays in the message.
			if basePath != "" {
				if rel, err := cautils.RelativeToRoot(basePath, m.Path); err == nil && isRepositoryRelative(rel) {
					notification.AddLocation(sarif.NewLocationWithPhysicalLocation(
						sarif.NewPhysicalLocation().WithArtifactLocation(sarif.NewSimpleArtifactLocation(sarifFileURI(rel)))))
				}
			}
			inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, notification)
		}

		for _, sc := range skippedControls {
			msg := fmt.Sprintf("Control %s was not evaluated: %s", sc.controlID, sc.reason)
			if sc.reason == "" {
				msg = fmt.Sprintf("Control %s was not evaluated", sc.controlID)
			}
			ruleRef := sarif.NewReportingDescriptorReference().WithId(sc.controlID)
			if idx, ok := ruleIndexes[sc.controlID]; ok {
				ruleRef = ruleRef.WithIndex(idx)
			}
			inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications,
				sarif.NewNotification().
					WithLevel(string(sarifSeverityLevelWarning)).
					WithAssociatedRule(ruleRef).
					WithTextMessage(msg))
		}
	}

	run.Invocations = append(run.Invocations, inv)

	stream.raw("\n      ],\n      \"invocations\": ")
	stream.encoder.SetIndent("      ", "  ")
	stream.value(run.Invocations)
	if len(additionalRuns) == 0 {
		stream.raw("\n    }\n  ]\n}\n")
	} else {
		stream.raw("\n    }")
		for _, additionalRun := range additionalRuns {
			stream.raw(",\n    ")
			stream.encoder.SetIndent("    ", "  ")
			stream.value(additionalRun)
		}
		stream.raw("\n  ]\n}\n")
	}
	if stream.err != nil {
		return fmt.Errorf("failed to write SARIF report: %w", stream.err)
	}
	return nil
}

func sortedSARIFControls(controls []resourcesresults.ResourceAssociatedControl) []resourcesresults.ResourceAssociatedControl {
	ordered := slices.Clone(controls)
	slices.SortFunc(ordered, func(a, b resourcesresults.ResourceAssociatedControl) int {
		return strings.Compare(a.ControlID, b.ControlID)
	})
	return ordered
}

// resolveFixLocation resolves a failed control's location in the manifest, falling back to the
// kind key of the resource's document, then to line 1. Shared by the SARIF and GitLab SAST printers
func resolveFixLocation(opaSessionObj *cautils.OPASessionObj, locationResolver *locationresolver.PathLocationResolver, ac *resourcesresults.ResourceAssociatedControl, resourceID string) locationresolver.Location {
	location, _ := resolveFixLocationWithPrecision(opaSessionObj, locationResolver, ac, resourceID)
	return location
}

func resolveFixLocationWithPrecision(opaSessionObj *cautils.OPASessionObj, resolver *locationresolver.PathLocationResolver, ac *resourcesresults.ResourceAssociatedControl, resourceID string) (locationresolver.Location, bool) {
	if location, precise := lookupFixLocation(opaSessionObj, resolver, ac, resourceID); location.Line > 0 {
		return location, precise
	}
	if location, ok := lookupDocumentLocation(opaSessionObj, resolver, resourceID); ok {
		return location, false
	}
	// Rendered resources have no document index. Match their fields to the
	// origin file before falling back to the kind line.
	if locate := originFileLocator(opaSessionObj, resolver, resourceID); locate != nil {
		if paths := AssistedRemediationPathsToString(ac); len(paths) > 0 && paths[0] != "" {
			if location, ok := locate(paths[0]); ok {
				return location, true
			}
		}
		if location, ok := locate("kind"); ok {
			return location, false
		}
	}
	return locationresolver.Location{Line: 1, Column: 1}, false
}

// lookupDocumentLocation returns the location of the kind key in the resource's own
// document. A control with no failed or fix path, such as one about a naked pod,
// flags the whole object; in a file with several documents, line 1 would belong to
// the first of them, not to this resource.
func lookupDocumentLocation(opaSessionObj *cautils.OPASessionObj, locationResolver *locationresolver.PathLocationResolver, resourceID string) (locationresolver.Location, bool) {
	if opaSessionObj == nil || locationResolver == nil {
		return locationresolver.Location{}, false
	}
	docIndex, ok := getDocIndex(opaSessionObj, resourceID)
	if !ok {
		return locationresolver.Location{}, false
	}
	location, _ := locationResolver.ResolveLocation("kind", docIndex)
	return location, location.Line > 0
}

func lookupFixLocation(opaSessionObj *cautils.OPASessionObj, locationResolver *locationresolver.PathLocationResolver, ac *resourcesresults.ResourceAssociatedControl, resourceID string) (locationresolver.Location, bool) {
	if opaSessionObj == nil {
		return locationresolver.Location{}, false
	}
	if tf, ok := opaSessionObj.TerraformSourceLocations[resourceID]; ok {
		paths := AssistedRemediationPathsToString(ac)
		if ac != nil {
			for _, rule := range ac.ResourceAssociatedRules {
				for _, entry := range rule.Paths {
					if entry.FailedPath != "" {
						paths = append(paths, entry.FailedPath)
					}
				}
			}
		}
		for _, path := range paths {
			if field, ok := tf.Field(path); ok {
				return locationresolver.Location{Line: field.Line, Column: field.Column}, true
			}
		}
		return locationresolver.Location{Line: tf.Line, Column: tf.Column}, false
	}
	if locationResolver == nil {
		return locationresolver.Location{}, false
	}
	fixPaths := AssistedRemediationPathsToString(ac)
	docIndex, ok := getDocIndex(opaSessionObj, resourceID)
	if !ok {
		docIndex, fixPaths, ok = rbacSubjectPaths(opaSessionObj, resourceID, fixPaths)
	}
	if !ok || len(fixPaths) == 0 || fixPaths[0] == "" {
		return locationresolver.Location{}, false
	}
	location, precise, _ := locationResolver.ResolveLocationWithPrecision(fixPaths[0], docIndex)
	return location, precise
}

func calculateMove(str string, file []string, endColumn int, endLine int) (int, int, bool) {
	num, err := strconv.Atoi(str)
	if err != nil {
		logger.L().Debug(fmt.Sprintf("failed to get move from string %s", str), helpers.Error(err))
		return 0, 0, false
	}
	// endLine is 1-indexed, so 0 is as out of range as len(file)+1
	if endLine < 1 || endLine > len(file) {
		return 0, 0, false
	}
	for num+endColumn-1 > utf8.RuneCountInString(file[endLine-1]) {
		num -= utf8.RuneCountInString(file[endLine-1]) - endColumn + 2
		endLine++
		endColumn = 1
		// the delta can claim more characters than the file holds, so the
		// bound needs re-checking on every step of the walk
		if endLine > len(file) {
			return 0, 0, false
		}
	}
	endColumn += num
	return endLine, endColumn, true
}

func collectDiffs(dmp *diffmatchpatch.DiffMatchPatch, diffs []diffmatchpatch.Diff, result *sarif.Result, filepath string, fileAsString string) {
	addFixRegions(result, filepath, diffRegions(dmp, diffs, fileAsString))
}

// diffRegions walks the diff delta and returns the replacement regions it
// describes. Kept separate from attaching them to a result so the walk depends on
// nothing but the manifest and the diff, which is what lets it be cached per
// (manifest, fix expression) and reused across controls (see fixReportCache).
func diffRegions(dmp *diffmatchpatch.DiffMatchPatch, diffs []diffmatchpatch.Diff, fileAsString string) []fixRegion {
	file := strings.Split(fileAsString, "\n")
	regions := []fixRegion{}
	text := ""
	startLine := 1
	startColumn := 1
	endLine := 1
	endColumn := 1

	delta := strings.Split(dmp.DiffToDelta(diffs), "\t")
	for index, seg := range delta {
		// DiffToDelta returns "" for an empty diff set, which Split turns into
		// a single empty segment carrying no operation byte
		if seg == "" {
			continue
		}
		switch seg[0] {
		case '+':
			var err error
			// DiffToDelta turns an escaped "+" back into a literal one, which
			// QueryUnescape would read as a space. Escape it first, as go-diff's
			// own DiffFromDelta does.
			text, err = url.QueryUnescape(strings.ReplaceAll(seg[1:], "+", "%2b"))
			if err != nil {
				logger.L().Debug("failed to unescape string", helpers.Error(err))
				continue
			}
			if closesFixRegion(delta, index) {
				regions = append(regions, fixRegion{startLine, startColumn, endLine, endColumn, text})
			}
		case '-':
			// commit the position only on success: the (0, 0) failure return
			// is not a valid SARIF location and breaks the next move
			newLine, newColumn, ok := calculateMove(seg[1:], file, endColumn, endLine)
			if !ok {
				continue
			}
			endLine, endColumn = newLine, newColumn
			if closesFixRegion(delta, index) {
				regions = append(regions, fixRegion{startLine, startColumn, endLine, endColumn, text})
			}
		case '=':
			newLine, newColumn, ok := calculateMove(seg[1:], file, endColumn, endLine)
			if !ok {
				continue
			}
			endLine, endColumn = newLine, newColumn
			startLine = endLine
			startColumn = endColumn
			text = ""
		}
	}

	return regions
}

// addFixRegions attaches the regions of one edit to a result as one fix. A
// viewer applies a fix as a whole and each fix by itself, so regions that only
// make sense together, such as the two that turn "privileged" into "baseline",
// have to be replacements of the same fix.
func addFixRegions(result *sarif.Result, filepath string, regions []fixRegion) {
	if len(regions) == 0 {
		return
	}
	artifactChange := sarif.NewArtifactChange(sarif.NewSimpleArtifactLocation(filepath))
	for _, region := range regions {
		artifactChange.WithReplacement(sarif.NewReplacement(
			sarif.NewRegion().
				WithStartLine(region.startLine).
				WithStartColumn(region.startColumn).
				WithEndLine(region.endLine).
				WithEndColumn(region.endColumn),
		).WithInsertedContent(sarif.NewArtifactContent().WithText(region.text)))
	}

	// check if the fix is already added. The incoming change is hashed once, not
	// per comparison: the hash marshals and SHA-256s the same value every time.
	changeHash := hashArtifactChange(artifactChange)
	for _, fix := range result.Fixes {
		for _, ac := range fix.ArtifactChanges {
			if hashArtifactChange(ac) == changeHash {
				return
			}
		}
	}
	result.AddFix(sarif.NewFix().WithArtifactChanges([]*sarif.ArtifactChange{artifactChange}))
}

// closesFixRegion reports whether the segment at index ends the replacement region:
// the next operation segment resumes unchanged content, or there is none left
func closesFixRegion(delta []string, index int) bool {
	for i := index + 1; i < len(delta); i++ {
		// empty segments carry no operation and are skipped by the walk too,
		// so they cannot hold the region open
		if delta[i] == "" {
			continue
		}
		return delta[i][0] == '='
	}
	return true
}

// collectFixes builds the SARIF "fixes" suggestions from each failed rule's
// FixPath. This is a second, independent place FixPath.Value gets
// serialized into the report -- separate from the Message.Text path
// addResult builds via AssistedRemediationPathsWithCurrentValuesFiltered --
// so it applies the same isSensitivePath redaction itself rather than
// relying on that filtering having already happened. kind == "" (the
// resource lookup that would have supplied it missed) is treated as
// sensitive: fail closed rather than guess a value is safe to reveal.
func collectFixes(ctx context.Context, cache *fixReportCache, result *sarif.Result, ac resourcesresults.ResourceAssociatedControl, opaSessionObj *cautils.OPASessionObj, resourceID string, filepath string, rsrcAbsPath string, kind string, showSecrets bool) {
	// the index is the resource's, not a fix path's, so without one there is
	// nothing to report
	documentIndex, ok := getDocIndex(opaSessionObj, resourceID)
	if !ok {
		return
	}

	for _, rule := range ac.ResourceAssociatedRules {
		if !cautils.RuleStatus(&opaSessionObj.Report.SummaryDetails, ac.GetID(), &rule).IsFailed() {
			continue
		}

		for _, rulePaths := range rule.Paths {
			fixPath := rulePaths.FixPath.Path
			if fixPath == "" {
				continue
			}

			value := rulePaths.FixPath.Value
			if !showSecrets && (kind == "" || isSensitivePath(kind, fixPath)) {
				value = redactedValue
			}

			// Empty means the path is not a plain yaml path and must not be
			// evaluated as a yq expression.
			yamlExpression := fixhandler.FixPathToValidYamlExpression(fixPath, value, documentIndex)
			if yamlExpression == "" {
				continue
			}
			addFixRegions(result, filepath, cache.fixRegions(ctx, rsrcAbsPath, yamlExpression))
		}
	}
}

func getDocIndex(opaSessionObj *cautils.OPASessionObj, resourceID string) (int, bool) {
	resource, ok := opaSessionObj.GetResource(resourceID)
	if !ok || resource == nil {
		return 0, false
	}
	localworkload, ok := resource.(*localworkload.LocalWorkload)
	if !ok {
		return 0, false
	}

	// GetPath() is "<file path>:<document index>". Split on the *last* colon,
	// not the first/second: strings.Split(path, ":")[1] silently picks the
	// wrong segment for any path containing more than one colon (e.g. a
	// Windows path like "C:\repo\deploy.yaml:0"), producing a non-numeric
	// value that Atoi rejects and this function reporting "no doc index"
	// even though one exists. We also explicitly ignore the volume name
	// to prevent treating a drive letter colon as the document index separator.
	// This matches how fixhandler.getFilePathAndIndex parses the same convention.
	path := localworkload.GetPath()
	volume := filepath.VolumeName(path)
	pathWithoutVolume := path[len(volume):]

	lastColon := strings.LastIndex(pathWithoutVolume, ":")
	if lastColon == -1 {
		return 0, false
	}
	lastColon += len(volume)

	docIndex, err := strconv.Atoi(path[lastColon+1:])
	if err != nil {
		return 0, false
	}
	return docIndex, true
}

// rbacSubjectBinding returns the binding an RBAC subject was built from, and its
// index in the subject's relatedObjects. A scan builds a subject from a binding and
// a role, so the subject has no manifest of its own: it is reported where the
// binding names it.
func rbacSubjectBinding(resource workloadinterface.IMetadata) (workloadinterface.IMetadata, int, bool) {
	return cautils.RBACSubjectBinding(resource)
}

// reportedSource returns the manifest a failed resource is reported in. An RBAC
// subject without a source of its own uses its binding's.
func reportedSource(opaSessionObj *cautils.OPASessionObj, resourceID string) reporthandling.Source {
	if opaSessionObj == nil || opaSessionObj.ResourceSource == nil {
		return reporthandling.Source{}
	}
	resource, _ := opaSessionObj.GetResource(resourceID)
	source, _ := cautils.ResolveResourceSource(resource, resourceID, opaSessionObj.ResourceSource)
	return source
}

// RBACSubjectLocation is rbacSubjectPaths for other packages: for an RBAC
// subject, the document index of its binding and the given paths rewritten to
// point into that document, the subject's own entry first. ok is false for any
// other resource. The language server uses it to place a subject's diagnostic.
func RBACSubjectLocation(opaSessionObj *cautils.OPASessionObj, resourceID string, paths []string) (docIndex int, bindingPaths []string, ok bool) {
	if opaSessionObj == nil {
		return 0, nil, false
	}
	return rbacSubjectPaths(opaSessionObj, resourceID, paths)
}

// rbacSubjectPaths returns the binding's document and the subject's paths inside
// it. A subject's paths are written as relatedObjects[i].<path>, and only the
// binding's can be resolved in the binding's document. The subject's own entry
// comes first whatever order the rule reports, followed by roleRef.name and then
// any other binding paths; a rule with no binding path falls back to kind.
func rbacSubjectPaths(opaSessionObj *cautils.OPASessionObj, resourceID string, paths []string) (int, []string, bool) {
	resource, _ := opaSessionObj.GetResource(resourceID)
	binding, index, ok := rbacSubjectBinding(resource)
	if !ok {
		return 0, nil, false
	}
	docIndex, ok := getDocIndex(opaSessionObj, binding.GetID())
	if !ok {
		return 0, nil, false
	}
	prefix := fmt.Sprintf("relatedObjects[%d].", index)
	var subjectPaths, roleRefPaths, otherPaths []string
	for _, path := range paths {
		rest, found := strings.CutPrefix(path, prefix)
		switch {
		case !found:
		case strings.HasPrefix(rest, "subjects["):
			subjectPaths = append(subjectPaths, rest)
		case rest == "roleRef.name":
			roleRefPaths = append(roleRefPaths, rest)
		default:
			otherPaths = append(otherPaths, rest)
		}
	}
	bindingPaths := append(append(subjectPaths, roleRefPaths...), otherPaths...)
	if len(bindingPaths) == 0 {
		bindingPaths = []string{"kind"}
	}
	return docIndex, bindingPaths, true
}

// addRBACSubjectRelatedLocations points an RBAC subject's finding at the fields
// of its binding and role that caused it, each in its own manifest: a role is
// often in a different file from the binding that grants it. A role's file is
// decoded into the binding file's cache, so it is dropped with it.
func addRBACSubjectRelatedLocations(result *sarif.Result, opaSessionObj *cautils.OPASessionObj, cache *fixReportCache, ac *resourcesresults.ResourceAssociatedControl, resourceID string) {
	resource, _ := opaSessionObj.GetResource(resourceID)
	if _, _, ok := rbacSubjectBinding(resource); !ok || cache == nil {
		return
	}
	related := resource.(*objectsenvelopes.RegoResponseVectorObject).GetRelatedObjects()
	basePath := getBasePathFromMetadata(opaSessionObj)

	var paths []string
	for i := range ac.ResourceAssociatedRules {
		if !cautils.RuleStatus(&opaSessionObj.Report.SummaryDetails, ac.GetID(), &ac.ResourceAssociatedRules[i]).IsFailed() {
			continue
		}
		for _, p := range ac.ResourceAssociatedRules[i].Paths {
			if p.ReviewPath != "" && !slices.Contains(paths, p.ReviewPath) {
				paths = append(paths, p.ReviewPath)
			}
		}
	}
	sort.Strings(paths)

	for _, path := range paths {
		inner, found := strings.CutPrefix(path, "relatedObjects[")
		number, rest, cut := strings.Cut(inner, "].")
		index, err := strconv.Atoi(number)
		if !found || !cut || err != nil || index < 0 || index >= len(related) {
			continue
		}
		object := related[index]
		source := opaSessionObj.ResourceSource[object.GetID()]
		if source.RelativePath == "" {
			continue
		}
		var location locationresolver.Location
		var precise bool
		message := path
		artifactPath := source.RelativePath
		if tf, ok := opaSessionObj.TerraformSourceLocations[object.GetID()]; ok {
			location = locationresolver.Location{Line: tf.Line, Column: tf.Column}
			if field, ok := tf.Field(rest); ok {
				location = locationresolver.Location{Line: field.Line, Column: field.Column}
			}
		} else {
			docIndex, found := getDocIndex(opaSessionObj, object.GetID())
			if !found {
				continue
			}
			root := manifestRoot(opaSessionObj, object.GetID(), source, basePath)
			if privateManifestRoot(opaSessionObj, object.GetID(), source) != "" {
				continue
			}
			resolver := cache.resolverFor(filepath.Join(root, source.RelativePath), "SARIF", cautils.IsPlainManifestSource(source))
			if resolver == nil {
				continue
			}
			location, precise, err = resolver.ResolveLocationWithPrecision(rest, docIndex)
			if isAggregatedClusterRole(object) && (err != nil || location.Line == 0 || !precise) {
				inheritedLocation, inheritedPath, contributor, inheritedPrecise, inheritedRule, ok := inheritedClusterRoleLocation(opaSessionObj, cache, basePath, object, rest)
				switch {
				case inheritedRule && ok:
					location = inheritedLocation
					artifactPath = inheritedPath
					message = fmt.Sprintf("%s (inherited from ClusterRole %s)", path, contributor)
					if !inheritedPrecise {
						message += " (approximate location)"
					}
				case inheritedRule:
					if err != nil || location.Line == 0 {
						if fallback, fallbackErr := resolver.ResolveLocation("rules", docIndex); fallbackErr == nil && fallback.Line != 0 {
							location = fallback
						} else if fallback, fallbackErr := resolver.ResolveLocation("kind", docIndex); fallbackErr == nil && fallback.Line != 0 {
							location = fallback
						}
					}
					if location.Line == 0 {
						continue
					}
					message = path + " (approximate fallback: rule may be inherited through ClusterRole aggregation)"
				default:
					if err != nil || location.Line == 0 {
						continue
					}
					if !precise {
						message = path + " (approximate location)"
					}
				}
			} else if err != nil || location.Line == 0 {
				continue
			}
		}
		result.AddRelatedLocation(
			sarif.NewLocation().
				WithMessage(sarif.NewTextMessage(message)).
				WithPhysicalLocation(
					sarif.NewPhysicalLocation().
						WithArtifactLocation(sarif.NewSimpleArtifactLocation(sarifFileURI(artifactPath))).
						WithRegion(sarif.NewRegion().WithStartLine(location.Line).WithStartColumn(location.Column)),
				),
		)
	}
}

func getBasePathFromMetadata(opaSessionObj *cautils.OPASessionObj) string {
	if opaSessionObj == nil || opaSessionObj.Metadata == nil {
		return ""
	}
	switch opaSessionObj.Metadata.ScanMetadata.ScanningTarget {
	case v2.GitLocal:
		if repo := opaSessionObj.Metadata.ContextMetadata.RepoContextMetadata; repo != nil {
			return repo.LocalRootPath
		}
		return ""
	case v2.Directory:
		if dir := opaSessionObj.Metadata.ContextMetadata.DirectoryContextMetadata; dir != nil {
			return dir.BasePath
		}
		return ""
	case v2.File:
		if opaSessionObj.Metadata.ContextMetadata.FileContextMetadata != nil {
			return cautils.FileScanRootPath(opaSessionObj.Metadata.ContextMetadata.FileContextMetadata.FilePath)
		}
		return ""
	default:
		return ""
	}
}

// manifestRoot resolves private checkout paths only for disk reads. Reported
// sources and artifact URIs must never contain a temporary checkout path.
func manifestRoot(session *cautils.OPASessionObj, id string, source reporthandling.Source, base string) string {
	if root := privateManifestRoot(session, id, source); root != "" {
		return root
	}
	return effectiveBasePath(source, base)
}

func privateManifestRoot(session *cautils.OPASessionObj, id string, source reporthandling.Source) string {
	if source.Path == "" && !session.SourcePathsAnonymized && len(session.CloneRoots) != 0 {
		if session.ResourceSource[id].RelativePath == "" {
			resource, _ := session.GetResource(id)
			if binding, _, ok := cautils.RBACSubjectBinding(resource); ok {
				id = binding.GetID()
			}
		}
		return session.CloneRoots[id]
	}
	return ""
}

// effectiveBasePath returns the root a resource's RelativePath resolves against. The
// resource's own Source.Path is authoritative because it is the root the relative path
// was computed from, which the scan-wide base path is not: it covers only the first
// input pattern of a multi-input scan. Sources that intentionally carry no path
// (cloned repos) fall back to it.
func effectiveBasePath(resourceSource reporthandling.Source, basePath string) string {
	if resourceSource.Path != "" {
		return resourceSource.Path
	}
	return basePath
}

// sarifFileURI writes a repository-relative path as a SARIF artifact URI. The
// path is percent-encoded ("#" would otherwise start a fragment, and a space is
// not allowed in a URI); "/" separators are kept.
func sarifFileURI(relPath string) string {
	return (&url.URL{Path: filepath.ToSlash(relPath)}).String()
}

// generateRemediationMessage generates a remediation message for the given control summary
func (sp *SARIFPrinter) generateRemediationMessage(control reportsummary.IControlSummary) string {
	return fmt.Sprintf("Remediation: %s", control.GetRemediation())
}
func hashArtifactChange(artifactChange *sarif.ArtifactChange) [32]byte {
	acJson, _ := json.Marshal(artifactChange)
	return sha256.Sum256(acJson)
}

// CloseWriter closes the SARIF output writer, returning any error from flushing or closing.
func (p *SARIFPrinter) CloseWriter() error {
	if p != nil && p.writer != nil && p.writer != os.Stdout {
		return printer.CloseOutput(p.writer)
	}
	return nil
}
