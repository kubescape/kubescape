package diff

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/findinglocations"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
)

const statusAbsent = "absent"

// Granularity selects the unit used to compare failures.
type Granularity string

const (
	// GranularityEvidence compares failed rules and their failed/review paths.
	// It is the default because a control can gain a regression while remaining
	// failed at the aggregate level.
	GranularityEvidence Granularity = "evidence"
	// GranularityControl preserves the pre-evidence resource+control behavior.
	GranularityControl Granularity = "control"
)

// Options controls the comparison without changing report parsing.
type Options struct {
	Granularity Granularity
}

// ControlChange represents one comparable failure unit. The first six fields
// are retained for compatibility with consumers of the original diff format.
type ControlChange struct {
	ResourceID         string `json:"resourceID"`
	ControlID          string `json:"controlID"`
	ControlName        string `json:"controlName"`
	Severity           string `json:"severity"`
	BaseStatus         string `json:"baseStatus"`
	HeadStatus         string `json:"headStatus"`
	RuleName           string `json:"ruleName,omitempty"`
	EvidenceType       string `json:"evidenceType,omitempty"`
	Path               string `json:"path,omitempty"`
	EvidenceResourceID string `json:"evidenceResourceID,omitempty"`
	Reason             string `json:"reason,omitempty"`
	SourcePath         string `json:"sourcePath,omitempty"`
}

// ChangeSet groups comparable regressions and explicitly separates results
// that cannot be classified safely. Incomparable failures never appear as
// resolved, avoiding false-green output when scan scope or coverage changed.
type ChangeSet struct {
	New          []ControlChange `json:"new"`
	Resolved     []ControlChange `json:"resolved"`
	Unchanged    []ControlChange `json:"unchanged"`
	Incomparable []ControlChange `json:"incomparable,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`

	// headLocations is the head report's findingLocations field, for the CI
	// formats to find the line of a finding.
	headLocations *findinglocations.Table
}

type key struct {
	resourceID string
	controlID  string
}

// Compute loads two scan JSON reports and compares failed evidence. It keeps
// the existing signature while making the safe evidence behavior the default.
func Compute(basePath, headPath string) (*ChangeSet, error) {
	return ComputeWithOptions(basePath, headPath, Options{Granularity: GranularityEvidence})
}

// ComputeWithOptions loads and compares two scan reports.
func ComputeWithOptions(basePath, headPath string, options Options) (*ChangeSet, error) {
	granularity, err := normalizeGranularity(options.Granularity)
	if err != nil {
		return nil, err
	}

	base, err := loadReport(basePath)
	if err != nil {
		if errors.Is(err, ErrEncryptedReport) {
			return nil, err
		}
		return nil, fmt.Errorf("loading base report: %w", err)
	}
	head, err := loadReport(headPath)
	if err != nil {
		if errors.Is(err, ErrEncryptedReport) {
			return nil, err
		}
		return nil, fmt.Errorf("loading head report: %w", err)
	}

	return compareReports(base, head, granularity), nil
}

// ComputeFromJSON compares two scan reports that are already in memory, such as
// the output of ResultsHandler.ToJson, without writing them to disk. The
// reports are validated and compared exactly as ComputeWithOptions does for
// report files.
func ComputeFromJSON(baseJSON, headJSON []byte, options Options) (*ChangeSet, error) {
	granularity, err := normalizeGranularity(options.Granularity)
	if err != nil {
		return nil, err
	}
	for name, data := range map[string][]byte{"base": baseJSON, "head": headJSON} {
		if len(data) > maxReportSize {
			return nil, fmt.Errorf("%s report: %w: exceeds the %d byte limit", name, errReportTooLarge, int64(maxReportSize))
		}
	}

	base, err := parseReport(baseJSON)
	if err != nil {
		if errors.Is(err, ErrEncryptedReport) {
			return nil, fmt.Errorf("cannot diff encrypted base report: decrypt first with 'kubescape decrypt': %w", ErrEncryptedReport)
		}
		return nil, fmt.Errorf("loading base report: %w", err)
	}
	head, err := parseReport(headJSON)
	if err != nil {
		if errors.Is(err, ErrEncryptedReport) {
			return nil, fmt.Errorf("cannot diff encrypted head report: decrypt first with 'kubescape decrypt': %w", ErrEncryptedReport)
		}
		return nil, fmt.Errorf("loading head report: %w", err)
	}

	return compareReports(base, head, granularity), nil
}

// ValidateGranularity validates a CLI/API value without reading reports.
func ValidateGranularity(value string) error {
	_, err := normalizeGranularity(Granularity(value))
	return err
}

// CompareReports detects the kind of each report and dispatches to the
// matching comparison routine, exactly as the CLI "diff" command does: image
// vulnerability reports are compared with ComputeVulnerabilities, posture
// reports with ComputeWithOptions. Comparing a posture report against a
// vulnerability report returns ErrMixedReportKinds instead of silently
// treating them as comparable; an unreadable report is left for the
// underlying loader to describe. Exactly one of the two returned change sets
// is non-nil, matching the returned ReportKind, so callers (CLI formatting,
// the MCP diff tool, ...) share this one dispatch instead of reimplementing
// it.
func CompareReports(basePath, headPath string, options Options) (ReportKind, *ChangeSet, *VulnerabilityChangeSet, error) {
	baseKind, headKind := ReportKindOf(basePath), ReportKindOf(headPath)
	if baseKind != UnreadableReport && headKind != UnreadableReport && baseKind != headKind {
		return UnreadableReport, nil, nil, ErrMixedReportKinds
	}

	if baseKind == VulnerabilityReport || headKind == VulnerabilityReport {
		if err := validateVulnerabilityGranularity(options.Granularity); err != nil {
			return VulnerabilityReport, nil, nil, err
		}
		cs, err := ComputeVulnerabilities(basePath, headPath)
		if err != nil {
			return VulnerabilityReport, nil, nil, err
		}
		return VulnerabilityReport, nil, cs, nil
	}

	cs, err := ComputeWithOptions(basePath, headPath, options)
	if err != nil {
		return PostureReport, nil, nil, err
	}
	return PostureReport, cs, nil, nil
}

// CompareReportsFromJSON compares reports already read by the caller. This is
// useful when file access must be anchored to a directory descriptor: the
// comparison consumes the exact bytes that were safely opened, without
// resolving and reopening their paths.
func CompareReportsFromJSON(baseJSON, headJSON []byte, options Options) (ReportKind, *ChangeSet, *VulnerabilityChangeSet, error) {
	baseKind, headKind := ReportKindOfJSON(baseJSON), ReportKindOfJSON(headJSON)
	if baseKind != UnreadableReport && headKind != UnreadableReport && baseKind != headKind {
		return UnreadableReport, nil, nil, ErrMixedReportKinds
	}

	if baseKind == VulnerabilityReport || headKind == VulnerabilityReport {
		if err := validateVulnerabilityGranularity(options.Granularity); err != nil {
			return VulnerabilityReport, nil, nil, err
		}
		cs, err := ComputeVulnerabilitiesFromJSON(baseJSON, headJSON)
		if err != nil {
			return VulnerabilityReport, nil, nil, err
		}
		return VulnerabilityReport, nil, cs, nil
	}

	cs, err := ComputeFromJSON(baseJSON, headJSON, options)
	if err != nil {
		return PostureReport, nil, nil, err
	}
	return PostureReport, cs, nil, nil
}

func validateVulnerabilityGranularity(value Granularity) error {
	granularity, err := normalizeGranularity(value)
	if err != nil {
		return err
	}
	if granularity == GranularityControl {
		return fmt.Errorf("granularity %q applies only to posture reports: image vulnerability reports are compared by vulnerability, package and package type", granularity)
	}
	return nil
}

func normalizeGranularity(value Granularity) (Granularity, error) {
	if value == "" {
		return GranularityEvidence, nil
	}
	value = Granularity(strings.ToLower(strings.TrimSpace(string(value))))
	switch value {
	case GranularityEvidence, GranularityControl:
		return value, nil
	default:
		return "", fmt.Errorf("invalid diff granularity %q, supported granularities: evidence, control", value)
	}
}

func compareReports(base, head *scanReport, granularity Granularity) *ChangeSet {
	// Start the always-present buckets empty rather than nil, as the image
	// vulnerability diff does, so an empty bucket is written as [] in JSON and
	// YAML instead of null.
	cs := &ChangeSet{
		New:       []ControlChange{},
		Resolved:  []ControlChange{},
		Unchanged: []ControlChange{},
	}
	baseMap := buildMap(base)
	headMap := buildMap(head)
	baseSeverity := buildSeverityMap(base)
	headSeverity := buildSeverityMap(head)

	if reasons := incompatibleScopeReasons(base, head); len(reasons) > 0 {
		cs.Warnings = append(cs.Warnings, reasons...)
		markAllFailuresIncomparable(cs, baseMap, headMap, baseSeverity, headSeverity, granularity, reasons[0])
		populateSourcePaths(cs, base, head)
		sortChangeSet(cs)
		return cs
	}

	baseToHead, ambiguous := matchLocalManifestIDs(base, head)
	headToBase := make(map[string]string, len(baseToHead))
	for baseID, headID := range baseToHead {
		headToBase[headID] = baseID
	}
	// A new local file can take an Azure workload's old ID. Rebuild
	// the index so neither that file nor a moved workload overwrites a
	// control, including when comparing the same scans in reverse.
	if len(baseToHead) > 0 || len(base.AzureManifestIDs) > 0 || len(head.AzureManifestIDs) > 0 {
		reassigned := azureSourceChanges(base, head)
		aligned := make(map[key]controlEntry, len(baseMap))
		for k, control := range baseMap {
			id := k.resourceID
			if target := baseToHead[id]; target != "" {
				k.resourceID = target
			} else if headToBase[id] != "" || reassigned[id] || differentAzureManifests(base, head, id, id) {
				if control.Status.InnerStatus == string(apis.StatusFailed) {
					classifyBaseFailure(cs, head, k, control, controlEntry{}, false, statusAbsent, baseSeverity, granularity)
				}
				continue
			}
			aligned[k] = control
		}
		baseMap = aligned
	}

	keys := unionKeys(baseMap, headMap)
	for _, controlKey := range keys {
		baseKey := controlKey
		if baseID, ok := headToBase[controlKey.resourceID]; ok {
			baseKey.resourceID = baseID
		}
		baseControl, inBase := baseMap[controlKey]
		headControl, inHead := headMap[controlKey]
		baseStatus := statusOf(baseControl, inBase)
		headStatus := statusOf(headControl, inHead)

		// A path hash can change when a formerly merged resource splits
		// into project-specific IDs. Missing IDs alone cannot prove a change.
		if ambiguous[controlKey.resourceID] {
			const reason = "multiple resources share a legacy Azure manifest ID"
			if baseStatus == string(apis.StatusFailed) {
				appendFindings(&cs.Incomparable, findingsForControl(baseKey, baseControl, baseSeverity[controlKey.controlID], granularity), baseStatus, headStatus, reason)
			}
			if headStatus == string(apis.StatusFailed) {
				appendFindings(&cs.Incomparable, findingsForControl(controlKey, headControl, headSeverity[controlKey.controlID], granularity), baseStatus, headStatus, reason)
			}
			continue
		}

		switch {
		case baseStatus == string(apis.StatusFailed) && headStatus == string(apis.StatusFailed):
			compareFailedPair(cs, base, head, baseKey, controlKey, baseControl, headControl, baseSeverity, headSeverity, granularity, baseToHead, ambiguous)
		case headStatus == string(apis.StatusFailed):
			classifyHeadFailure(cs, base, controlKey, baseControl, headControl, inBase, baseStatus, headSeverity, granularity)
		case baseStatus == string(apis.StatusFailed):
			classifyBaseFailure(cs, head, baseKey, baseControl, headControl, inHead, headStatus, baseSeverity, granularity)
		}
	}

	populateSourcePaths(cs, base, head)
	sortChangeSet(cs)
	return cs
}

// matchLocalManifestIDs reconciles recorded Azure ID transitions and unique
// local manifest document shifts. A unique project match takes precedence
// when the same ID has been reassigned to another file.
func matchLocalManifestIDs(base, head *scanReport) (map[string]string, map[string]bool) {
	matches := make(map[string]string)
	ambiguous := make(map[string]bool)
	var leftIDs, rightIDs map[string]string
	if len(base.AzureManifestIDs) > 0 && len(head.AzureManifestIDs) > 0 {
		leftIDs, rightIDs = uniqueAzureIDs(base), uniqueAzureIDs(head)
		for stable, b := range leftIDs {
			if h := rightIDs[stable]; b != "" && h != "" && b != h {
				matches[b] = h
			}
		}
	}
	// Ref-qualified identities disambiguate concurrent refs while preserving
	// repository-level matching when there is only one candidate on each side.
	if len(base.AzureRefManifestIDs) > 0 && len(head.AzureRefManifestIDs) > 0 {
		refReport := func(report *scanReport) *scanReport {
			return &scanReport{AzureManifestIDs: report.AzureRefManifestIDs, AzureAmbiguousManifestIDs: refAmbiguousIDs(report), Resources: report.Resources, Results: report.Results}
		}
		baseRef := refReport(base)
		headRef := refReport(head)
		headRefs := uniqueAzureIDs(headRef)
		for ref, b := range uniqueAzureIDs(baseRef) {
			h := headRefs[ref]
			stable := base.AzureManifestIDs[b]
			if b != "" && h != "" && b != h && stable != "" && stable == head.AzureManifestIDs[h] && (leftIDs[stable] == "" || leftIDs[stable] == b) && (rightIDs[stable] == "" || rightIDs[stable] == h) {
				matches[b] = h
			}
		}
	}
	claimedHeads := make(map[string]bool, len(matches))
	for _, headID := range matches {
		claimedHeads[headID] = true
	}
	if len(base.LegacyAzureResourceIDs) > 0 || len(head.LegacyAzureResourceIDs) > 0 {
		matchAzureAnchorChanges(base, head, matches, claimedHeads, ambiguous)
	}
	var baseIDs, headIDs map[string]int
	baseRefAmbiguous, headRefAmbiguous := make(map[string]bool), make(map[string]bool)
	for _, id := range refAmbiguousIDs(base) {
		baseRefAmbiguous[id] = true
	}
	for _, id := range refAmbiguousIDs(head) {
		headRefAmbiguous[id] = true
	}
	headManifestIDs := localManifestIDs(head)
	for identity, left := range localManifestIDs(base) {
		right := headManifestIDs[identity]
		if len(left) != 1 || len(right) != 1 || left[0] == right[0] {
			continue
		}
		b, h := left[0], right[0]
		stable := base.AzureManifestIDs[b]
		baseRef, headRef := base.AzureRefManifestIDs[b], head.AzureRefManifestIDs[h]
		concurrentRefs := stable != "" && stable == head.AzureManifestIDs[h] && baseRef != "" && headRef != "" && baseRef != headRef && (leftIDs[stable] == "" || rightIDs[stable] == "")
		if differentAzureManifests(base, head, b, h) || ambiguous[b] || ambiguous[h] || baseRefAmbiguous[b] || headRefAmbiguous[h] || concurrentRefs || matches[b] != "" || claimedHeads[h] {
			continue
		}
		if baseIDs == nil {
			baseIDs, headIDs = originalManifestIDCounts(base), originalManifestIDCounts(head)
		}
		// Older reports lack stable IDs. An aliased file can still be
		// identified after a local file takes its old qualified path.
		displaced := identity[2] != "" && base.LegacyAzureResourceIDs[b] != "" && head.LegacyAzureResourceIDs[h] != "" &&
			head.LegacyAzureResourceIDs[b] == "" && base.LegacyAzureResourceIDs[h] == ""
		if baseIDs[b] == 1 && headIDs[h] == 1 && (headIDs[b] == 0 && baseIDs[h] == 0 || displaced) {
			matches[b] = h
		}
	}
	return matches, ambiguous
}

func refAmbiguousIDs(report *scanReport) []string {
	if report.AzureAmbiguousRefManifestIDs != nil {
		return report.AzureAmbiguousRefManifestIDs
	}
	// Older filtered reports cannot distinguish duplicate refs from duplicate
	// documents within one ref.
	return report.AzureAmbiguousManifestIDs
}

func differentAzureManifests(base, head *scanReport, b, h string) bool {
	// An explicit empty object means a file scan with no Azure workloads.
	// A missing field (nil) is an older or anonymized report.
	return base.AzureManifestIDs != nil && head.AzureManifestIDs != nil && base.AzureManifestIDs[b] != head.AzureManifestIDs[h]
}

// An exact ID can pass from a removed Azure workload to a local file.
// If one report has no Azure metadata, it could also be an older report.
// Only reject that pairing when the recorded source files differ.
func azureSourceChanges(base, head *scanReport) map[string]bool {
	baseHasIDs, headHasIDs := base.AzureManifestIDs != nil, head.AzureManifestIDs != nil
	if baseHasIDs == headHasIDs {
		return nil
	}
	changed := map[string]bool{}
	left, right := buildSourcePathMap(base), buildSourcePathMap(head)
	for id, file := range left {
		if file != "" && right[id] != "" && file != right[id] && (base.AzureManifestIDs[id] != "" || head.AzureManifestIDs[id] != "") {
			changed[id] = true
		}
	}
	return changed
}

// Multiple documents with the same identity in a file cannot be paired
// by their index-independent ID. Leave them to exact and legacy ID matching.
func uniqueAzureIDs(report *scanReport) map[string]string {
	byManifest := make(map[string]string)
	counts := manifestIDsWithEvidence(report)
	// Identities without findings still establish that a repository identity
	// is shared by multiple scanned resources (for example, two refs).
	for id := range report.AzureManifestIDs {
		if counts[id] == 0 {
			counts[id] = 1
		}
	}
	for id, count := range counts {
		stable := report.AzureManifestIDs[id]
		if stable == "" {
			continue
		}
		if _, exists := byManifest[stable]; exists || count != 1 {
			byManifest[stable] = ""
		} else {
			byManifest[stable] = id
		}
	}
	for _, id := range report.AzureAmbiguousManifestIDs {
		if stable := report.AzureManifestIDs[id]; stable != "" {
			byManifest[stable] = ""
		}
	}
	return byManifest
}

// Match only explicitly recorded Azure anchor changes. Identical relative paths
// and workload names alone do not distinguish a split from unrelated changes.
func matchAzureAnchorChanges(base, head *scanReport, matches map[string]string, claimedHeads, ambiguous map[string]bool) {
	baseIDs, headIDs := manifestIDsWithEvidence(base), manifestIDsWithEvidence(head)
	add := func(previous, current map[string]int, aliases map[string]string, duplicated []string, reverse bool) {
		duplicates := make(map[string]bool, len(duplicated))
		for _, id := range duplicated {
			duplicates[id] = true
		}
		groups := make(map[string][]string)
		for id, legacy := range aliases {
			// A duplicate stable identity can still have a unique legacy ID
			// per document. Reserve both endpoints of every stronger match.
			b, h := legacy, id
			if reverse {
				b, h = h, b
			}
			if matches[b] != "" || claimedHeads[h] || ambiguous[b] || ambiguous[h] || differentAzureManifests(base, head, b, h) {
				continue
			}
			if previous[id] == 0 && current[id] == 1 && previous[legacy] == 1 && current[legacy] == 0 {
				groups[legacy] = append(groups[legacy], id)
			}
		}
		for legacy, qualified := range groups {
			if len(qualified) == 1 && !duplicates[qualified[0]] {
				if reverse {
					matches[qualified[0]] = legacy
					claimedHeads[legacy] = true
				} else {
					matches[legacy] = qualified[0]
					claimedHeads[qualified[0]] = true
				}
				continue
			}
			ambiguous[legacy] = true
			for _, id := range qualified {
				ambiguous[id] = true
			}
		}
	}
	add(baseIDs, headIDs, head.LegacyAzureResourceIDs, head.AzureAmbiguousLegacyIDs, false)
	add(headIDs, baseIDs, base.LegacyAzureResourceIDs, base.AzureAmbiguousLegacyIDs, true)
}

func manifestIDsWithEvidence(report *scanReport) map[string]int {
	ids := originalManifestIDCounts(report)
	note := func(id string) {
		if id != "" && ids[id] == 0 {
			ids[id] = 1
		}
	}
	for _, result := range report.Results {
		for _, control := range result.AssociatedControls {
			for _, rule := range control.Rules {
				for _, id := range rule.RelatedResourcesIDs {
					note(id)
				}
				for _, path := range rule.Paths {
					note(path.ResourceID)
				}
			}
		}
	}
	return ids
}

func originalManifestIDCounts(report *scanReport) map[string]int {
	ids := make(map[string]int, len(report.Resources))
	for _, resource := range report.Resources {
		ids[resource.ResourceID]++
	}
	for _, result := range report.Results {
		if ids[result.ResourceID] == 0 {
			ids[result.ResourceID] = 1
		}
	}
	return ids
}

func localManifestIDs(report *scanReport) map[[3]string][]string {
	ids := make(map[[3]string][]string)
	for _, resource := range report.Resources {
		if resource.Source == nil {
			continue
		}
		file, ok := normalizeRepoRelativePath(resource.Source.RelativePath)
		if !ok {
			continue
		}
		identity, ok := localManifestIdentity(resource)
		if !ok {
			continue
		}
		// Relative paths alone cannot distinguish Azure projects. Match
		// aliased workloads only within the same anchored file across index shifts.
		var anchored string
		if report.LegacyAzureResourceIDs[resource.ResourceID] != "" {
			if resource.Object == nil {
				continue
			}
			path := resource.Object.SourcePath
			i := strings.LastIndexByte(path, ':')
			if i <= 0 {
				continue
			}
			if _, err := strconv.ParseUint(path[i+1:], 10, 64); err != nil {
				continue
			}
			anchored, ok = normalizeRepoRelativePath(path[:i])
			if !ok {
				continue
			}
			// The loader adds this prefix only to avoid a reserved local ID.
			if prefix, rest, found := strings.Cut(anchored, "/"); found && strings.HasPrefix(prefix, "~azure-") {
				if _, err := strconv.ParseUint(strings.TrimPrefix(prefix, "~azure-"), 10, 64); err == nil {
					anchored = rest
				}
			}
			if anchored == file {
				anchored = ""
			}
		}
		key := [3]string{file, identity, anchored}
		ids[key] = append(ids[key], resource.ResourceID)
	}
	return ids
}

// localManifestPathPattern matches the path hash a local manifest's resource
// ID starts with; a subject's ID holds one per related object.
var localManifestPathPattern = regexp.MustCompile(`(^|/)path=\d+/api=`)

// localManifestIdentity returns what identifies a resource from a local
// manifest without the path hashes, which include the document index.
func localManifestIdentity(resource resourceEntry) (string, bool) {
	// Only a subject's ID joins several local objects' IDs. Any other resource,
	// a custom resource with its own relatedObjects field included, and a
	// subject with a single related object keep the identity after the hash.
	if subject := resource.Object; subject != nil && len(subject.RelatedObjects) > 0 && subject.Ref.Kind != "" && subject.Ref.Name != "" &&
		len(localManifestPathPattern.FindAllStringIndex(resource.ResourceID, 2)) == 2 {
		// The related objects' IDs are sorted with their path hashes. Use the
		// subject and its related objects' API identities, sorted without them.
		related := make([]string, 0, len(subject.RelatedObjects))
		for _, object := range subject.RelatedObjects {
			if object.Kind == "" || object.Name == "" {
				return "", false
			}
			related = append(related, object.String())
		}
		sort.Strings(related)
		return "subject=" + subject.Ref.String() + " related=" + strings.Join(related, ","), true
	}
	prefix, identity, ok := strings.Cut(resource.ResourceID, "/api=")
	if !ok || !strings.Contains(identity, "/") || strings.HasSuffix(identity, "/") {
		return "", false
	}
	hash, ok := strings.CutPrefix(prefix, "path=")
	if !ok {
		return "", false
	}
	if _, err := strconv.ParseUint(hash, 10, 32); err != nil {
		return "", false
	}
	// The path hash includes the document index. The API suffix carries
	// the object's identity, and the file keeps separate copies distinct.
	return identity, true
}

func populateSourcePaths(cs *ChangeSet, base, head *scanReport) {
	cs.headLocations = head.locations
	basePaths := buildSourcePathMap(base)
	headPaths := buildSourcePathMap(head)
	if len(basePaths) == 0 && len(headPaths) == 0 {
		return
	}
	assign := func(changes []ControlChange, preferBase bool) {
		for i := range changes {
			id := changes[i].ResourceID
			if preferBase {
				if p, ok := basePaths[id]; ok {
					changes[i].SourcePath = p
					continue
				}
				if p, ok := headPaths[id]; ok {
					changes[i].SourcePath = p
				}
			} else {
				if p, ok := headPaths[id]; ok {
					changes[i].SourcePath = p
					continue
				}
				if p, ok := basePaths[id]; ok {
					changes[i].SourcePath = p
				}
			}
		}
	}
	assign(cs.New, false)
	assign(cs.Unchanged, false)
	assign(cs.Incomparable, false)
	assign(cs.Resolved, true)
}

func buildSourcePathMap(r *scanReport) map[string]string {
	if r == nil || len(r.Resources) == 0 {
		return nil
	}
	paths := make(map[string]string, len(r.Resources))
	for _, res := range r.Resources {
		if res.ResourceID == "" || res.Source == nil {
			continue
		}
		if isKustomizeDirectorySource(res.Source) {
			// Recorded as unknown, so the file the other report has for this
			// resource is not used: it may not exist in this version.
			paths[res.ResourceID] = ""
			continue
		}
		if rel, ok := normalizeRepoRelativePath(res.Source.RelativePath); ok {
			paths[res.ResourceID] = rel
		}
	}
	return paths
}

// isKustomizeDirectorySource reports whether the relative path of a source is the
// Kustomize directory the resource was rendered from, which the scan reports when
// it does not know the file. The file type is the same in both cases.
func isKustomizeDirectorySource(source *resourceSourceInfo) bool {
	if source.FileType != reporthandling.SourceTypeKustomizeDirectory || source.KustomizeDirectoryName == "" || source.RelativePath == "" {
		return false
	}
	clean := func(p string) string { return path.Clean(strings.ReplaceAll(p, "\\", "/")) }
	root, directory, relative := clean(source.Path), clean(source.KustomizeDirectoryName), clean(source.RelativePath)
	if relative == "." {
		// The directory is the scan root itself.
		return true
	}
	// Older reports of a scan through a symlink have it resolved in the root only.
	// They can't tell the directory from a file, so they keep the path.
	return directory == path.Join(root, relative)
}

func normalizeRepoRelativePath(raw string) (string, bool) {
	// Normalize Windows separators on every platform without trimming filenames.
	slash := strings.ReplaceAll(raw, "\\", "/")
	cleaned := path.Clean(slash)
	if strings.TrimSpace(cleaned) == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	// Cleaning can remove or expose a drive prefix.
	for _, candidate := range []string{slash, cleaned} {
		if len(candidate) >= 2 && candidate[1] == ':' && ((candidate[0] >= 'a' && candidate[0] <= 'z') || (candidate[0] >= 'A' && candidate[0] <= 'Z')) {
			return "", false
		}
	}
	return cleaned, true
}

func compareFailedPair(cs *ChangeSet, base, head *scanReport, baseKey, headKey key, baseControl, headControl controlEntry, baseSeverity, headSeverity map[string]string, granularity Granularity, baseToHead map[string]string, ambiguous map[string]bool) {
	baseFindings := findingsForControl(baseKey, baseControl, baseSeverity[baseKey.controlID], granularity)
	headFindings := findingsForControl(headKey, headControl, headSeverity[headKey.controlID], granularity)

	if granularity == GranularityEvidence && evidenceDetailMismatch(baseFindings, headFindings) {
		reason := "reports use different failed evidence detail; aggregate, rule-level, and path-level failures cannot be compared safely"
		appendFindings(&cs.Incomparable, baseFindings, string(apis.StatusFailed), string(apis.StatusFailed), reason)
		appendFindings(&cs.Incomparable, headFindings, string(apis.StatusFailed), string(apis.StatusFailed), reason)
		return
	}

	var baseIDs, headIDs map[string]string
	if base.AzureManifestIDs != nil && head.AzureManifestIDs != nil {
		baseIDs, headIDs = base.AzureManifestIDs, head.AzureManifestIDs
	}
	baseByFingerprint := indexFindings(baseFindings, baseToHead, baseIDs)
	headByFingerprint := indexFindings(headFindings, nil, headIDs)
	for fingerprint, finding := range headByFingerprint {
		if _, exists := baseByFingerprint[fingerprint]; exists {
			cs.Unchanged = append(cs.Unchanged, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), ""))
		} else {
			if ambiguous[fingerprint.evidenceResourceID] {
				cs.Incomparable = append(cs.Incomparable, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), "evidence refers to an ambiguous manifest ID"))
				continue
			}
			if reason := existingFailureNewRisk(base, baseControl, headKey.controlID, finding.fingerprint.ruleName); reason != "" {
				cs.Incomparable = append(cs.Incomparable, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), reason))
				continue
			}
			cs.New = append(cs.New, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), ""))
		}
	}
	for fingerprint, finding := range baseByFingerprint {
		if _, exists := headByFingerprint[fingerprint]; !exists {
			if ambiguous[fingerprint.evidenceResourceID] {
				cs.Incomparable = append(cs.Incomparable, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), "evidence refers to an ambiguous manifest ID"))
				continue
			}
			if reason := existingFailureResolutionRisk(head, headControl, headKey.controlID, finding.fingerprint.ruleName); reason != "" {
				cs.Incomparable = append(cs.Incomparable, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), reason))
				continue
			}
			cs.Resolved = append(cs.Resolved, finding.change(string(apis.StatusFailed), string(apis.StatusFailed), ""))
		}
	}
}

func classifyHeadFailure(cs *ChangeSet, base *scanReport, controlKey key, baseControl, headControl controlEntry, inBase bool, baseStatus string, severity map[string]string, granularity Granularity) {
	findings := findingsForControl(controlKey, headControl, severity[controlKey.controlID], granularity)
	if inBase && !isConclusiveNonFailure(baseControl) {
		reason := fmt.Sprintf("base control status %q is not a conclusive non-failure", displayStatus(baseStatus))
		appendFindings(&cs.Incomparable, findings, baseStatus, string(apis.StatusFailed), reason)
		return
	}
	if !inBase && controlDefinitelyOutOfScope(base, controlKey.controlID) {
		reason := "control is not present in the base report's declared control scope"
		appendFindings(&cs.Incomparable, findings, statusAbsent, string(apis.StatusFailed), reason)
		return
	}
	if !inBase {
		if reason := absentNewFailureRisk(base, controlKey.controlID); reason != "" {
			appendFindings(&cs.Incomparable, findings, statusAbsent, string(apis.StatusFailed), reason)
			return
		}
	}
	appendFindings(&cs.New, findings, baseStatus, string(apis.StatusFailed), "")
}

func classifyBaseFailure(cs *ChangeSet, head *scanReport, controlKey key, baseControl, headControl controlEntry, inHead bool, headStatus string, severity map[string]string, granularity Granularity) {
	findings := findingsForControl(controlKey, baseControl, severity[controlKey.controlID], granularity)
	if inHead {
		if !isConclusiveNonFailure(headControl) {
			reason := fmt.Sprintf("head control status %q is not a conclusive resolution", displayStatus(headStatus))
			appendFindings(&cs.Incomparable, findings, string(apis.StatusFailed), headStatus, reason)
			return
		}
		appendFindings(&cs.Resolved, findings, string(apis.StatusFailed), headStatus, "")
		return
	}

	if reason := absentResolutionRisk(head, controlKey.controlID); reason != "" {
		appendFindings(&cs.Incomparable, findings, string(apis.StatusFailed), statusAbsent, reason)
		return
	}
	appendFindings(&cs.Resolved, findings, string(apis.StatusFailed), statusAbsent, "")
}

// isConclusiveNonFailure reports whether a control really passed. A pass that was
// not evaluated, or that the scan reached without reading every resource the
// control needs, may hide a failure. The rules are checked too, because the
// sub-status of an exception replaces incompleteCoverage on the control.
func isConclusiveNonFailure(control controlEntry) bool {
	for _, rule := range control.Rules {
		if rule.SubStatus == string(apis.SubStatusIncompleteCoverage) {
			return false
		}
	}
	return control.Status.InnerStatus == string(apis.StatusPassed) &&
		control.Status.SubStatus != string(apis.SubStatusNotEvaluated) &&
		control.Status.SubStatus != string(apis.SubStatusIncompleteCoverage)
}

func existingFailureNewRisk(report *scanReport, control controlEntry, controlID, ruleName string) string {
	if reason := absentNewFailureRisk(report, controlID); reason != "" {
		return reason
	}
	return notEvaluatedRuleReason(control, ruleName, "base", "new")
}

func existingFailureResolutionRisk(report *scanReport, control controlEntry, controlID, ruleName string) string {
	if reason := absentResolutionRisk(report, controlID); reason != "" {
		return reason
	}
	return notEvaluatedRuleReason(control, ruleName, "head", "resolved")
}

func notEvaluatedRuleReason(control controlEntry, ruleName, side, action string) string {
	if control.Status.SubStatus == string(apis.SubStatusNotEvaluated) {
		return fmt.Sprintf("%s control was not evaluated, so missing evidence cannot be classified as %s", side, action)
	}
	for _, rule := range control.Rules {
		if rule.Name == ruleName && rule.SubStatus == string(apis.SubStatusNotEvaluated) {
			return fmt.Sprintf("%s rule %q was not evaluated, so missing evidence cannot be classified as %s", side, ruleName, action)
		}
	}
	return ""
}

func displayStatus(status string) string {
	if status == "" {
		return "unknown"
	}
	return status
}

func statusOf(control controlEntry, exists bool) string {
	if !exists {
		return statusAbsent
	}
	return control.Status.InnerStatus
}

func unionKeys(base, head map[key]controlEntry) []key {
	set := make(map[key]struct{}, len(base)+len(head))
	for k := range base {
		set[k] = struct{}{}
	}
	for k := range head {
		set[k] = struct{}{}
	}
	keys := make([]key, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].resourceID != keys[j].resourceID {
			return keys[i].resourceID < keys[j].resourceID
		}
		return keys[i].controlID < keys[j].controlID
	})
	return keys
}

func markAllFailuresIncomparable(cs *ChangeSet, baseMap, headMap map[key]controlEntry, baseSeverity, headSeverity map[string]string, granularity Granularity, reason string) {
	baseFindings := make(map[findingFingerprint]finding)
	for controlKey, control := range baseMap {
		if control.Status.InnerStatus != string(apis.StatusFailed) {
			continue
		}
		for _, f := range findingsForControl(controlKey, control, baseSeverity[controlKey.controlID], granularity) {
			baseFindings[f.fingerprint] = f
		}
	}

	headFindings := make(map[findingFingerprint]finding)
	for controlKey, control := range headMap {
		if control.Status.InnerStatus != string(apis.StatusFailed) {
			continue
		}
		for _, f := range findingsForControl(controlKey, control, headSeverity[controlKey.controlID], granularity) {
			headFindings[f.fingerprint] = f
		}
	}

	seen := make(map[findingFingerprint]struct{})
	for fp, finding := range baseFindings {
		seen[fp] = struct{}{}
		baseStatus := string(apis.StatusFailed)
		var headStatus string
		if headFinding, existsInHeadFailures := headFindings[fp]; existsInHeadFailures {
			headStatus = string(apis.StatusFailed)
			finding = headFinding
		} else {
			headControl, inHead := headMap[key{resourceID: fp.resourceID, controlID: fp.controlID}]
			headStatus = statusOf(headControl, inHead)
		}
		cs.Incomparable = append(cs.Incomparable, finding.change(baseStatus, headStatus, reason))
	}

	for fp, finding := range headFindings {
		if _, exists := seen[fp]; exists {
			continue
		}
		seen[fp] = struct{}{}
		headStatus := string(apis.StatusFailed)
		var baseStatus string
		if _, existsInBaseFailures := baseFindings[fp]; existsInBaseFailures {
			baseStatus = string(apis.StatusFailed)
		} else {
			baseControl, inBase := baseMap[key{resourceID: fp.resourceID, controlID: fp.controlID}]
			baseStatus = statusOf(baseControl, inBase)
		}
		cs.Incomparable = append(cs.Incomparable, finding.change(baseStatus, headStatus, reason))
	}
}

func appendFindings(destination *[]ControlChange, findings []finding, baseStatus, headStatus, reason string) {
	for _, item := range findings {
		*destination = append(*destination, item.change(baseStatus, headStatus, reason))
	}
}

func sortChangeSet(cs *ChangeSet) {
	sortChanges(cs.New)
	sortChanges(cs.Resolved)
	sortChanges(cs.Unchanged)
	sortChanges(cs.Incomparable)
	sort.Strings(cs.Warnings)
}

func sortChanges(changes []ControlChange) {
	sort.Slice(changes, func(i, j int) bool {
		left, right := changes[i], changes[j]
		if leftRank, rightRank := severityRank(left.Severity), severityRank(right.Severity); leftRank != rightRank {
			return leftRank > rightRank
		}
		if left.ResourceID != right.ResourceID {
			return left.ResourceID < right.ResourceID
		}
		if left.ControlID != right.ControlID {
			return left.ControlID < right.ControlID
		}
		if left.RuleName != right.RuleName {
			return left.RuleName < right.RuleName
		}
		if left.EvidenceType != right.EvidenceType {
			return left.EvidenceType < right.EvidenceType
		}
		if left.Path != right.Path {
			return left.Path < right.Path
		}
		if left.EvidenceResourceID != right.EvidenceResourceID {
			return left.EvidenceResourceID < right.EvidenceResourceID
		}
		return left.Reason < right.Reason
	})
}

// severityRank trims surrounding whitespace, as shared.ValidateSeverity does,
// so a padded threshold ranks like its trimmed form instead of 0 (which
// FilterBySeverity would treat as "keep everything").
func severityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// FilterBySeverity returns changes at or above the requested threshold. A
// change whose severity cannot be resolved to a known bucket (severityRank
// returns 0 for anything other than low/medium/high/critical, e.g. a control
// with a zero or missing baseScore) is treated as at or above any threshold
// rather than silently excluded - the same fail-closed policy
// enforceSeverityThresholds already applies to the plain scan gate for the
// identical case (see countFailedResourcesWithUnbucketedSeverity in
// cmd/scan/framework.go). Dropping a finding whose real severity is simply
// unknown would be the exact "false-green output" ChangeSet's own doc
// comment says Incomparable findings exist to prevent.
func FilterBySeverity(changes []ControlChange, threshold string) []ControlChange {
	if threshold == "" {
		return changes
	}
	minimum := severityRank(threshold)
	filtered := make([]ControlChange, 0, len(changes))
	for _, change := range changes {
		if rank := severityRank(change.Severity); rank == 0 || rank >= minimum {
			filtered = append(filtered, change)
		}
	}
	return filtered
}
