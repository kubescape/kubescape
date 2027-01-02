package fixhandler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/jwalton/gchalk"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/kubescape/v4/internal/termcolor"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mattn/go-isatty"
	"github.com/mikefarah/yq/v4/pkg/yqlib"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

const UserValuePrefix = "YOUR_"

// userValuePattern matches a value, or the value of a command line flag, that
// is a placeholder: YOUR_VALUE or <your-tls-definition>.
var userValuePattern = regexp.MustCompile(`(^|=)(` + UserValuePrefix + `|<[^<>]+>$)`)

// needsUserValue reports whether the value of a fix is a placeholder the user
// has to replace.
func needsUserValue(value string) bool {
	return userValuePattern.MatchString(value)
}

const windowsNewline = "\r\n"
const unixNewline = "\n"
const oldMacNewline = "\r"

// maxReportSize bounds report files parsed from disk (100 MiB), preventing
// uncontrolled memory allocation from oversized inputs or decompression bombs (CWE-400).
const maxReportSize = 100 * 1024 * 1024

var (
	errReportNotRegular = errors.New("report is not a regular file")
	errReportTooLarge   = errors.New("report is too large")
)

// openReport opens path for reading and rejects non-regular files (such as FIFOs,
// device nodes, or directories). O_NONBLOCK ensures that opening a FIFO without a writer
// fails or returns immediately rather than blocking the process indefinitely.
func openReport(path string) (*os.File, error) {
	file, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file. Please provide a JSON report file path", path)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%w: %q", errReportNotRegular, path)
	}
	return file, nil
}

// readReportFile returns the contents of the report at path, reading at most
// maxReportSize bytes so that reading remains bounded.
func readReportFile(path string) ([]byte, error) {
	file, err := openReport(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxReportSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read report file: %w", err)
	}
	if len(data) > maxReportSize {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", errReportTooLarge, path, int64(maxReportSize))
	}
	// A report saved from Windows PowerShell 5.1 can carry a UTF-8 or UTF-16
	// byte order mark, which encoding/json rejects at the first byte.
	data, err = textencoding.DecodeBOM(data)
	if err != nil {
		return nil, fmt.Errorf("failed to read report file %q: %w", path, err)
	}
	return data, nil
}

func NewFixHandler(fixInfo *metav1.FixInfo) (*FixHandler, error) {
	return NewFixHandlerWithRoot(fixInfo, nil)
}

// NewFixHandlerWithRoot constructs a fixer whose source-manifest reads are
// anchored to root. The caller owns root and must keep it open until the
// handler has finished preparing and rendering fixes. A nil root preserves the
// path-based behavior of NewFixHandler.
func NewFixHandlerWithRoot(fixInfo *metav1.FixInfo, root *os.Root) (*FixHandler, error) {
	if fixInfo == nil {
		return nil, errors.New("uninitialized fix parameters")
	}
	byteValue, err := readReportFile(fixInfo.ReportFile)
	if err != nil {
		return nil, err
	}

	var reportObj reporthandlingv2.PostureReport
	if err = json.Unmarshal(byteValue, &reportObj); err != nil {
		// Heuristic: if the file looks like YAML rather than JSON, give the
		// user a clearer message than the raw json decoder error.
		trimmed := strings.TrimLeft(string(byteValue), " \t\r\n")
		if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
			return nil, fmt.Errorf("%q does not look like a kubescape JSON scan report. Run `kubescape scan --format json --output <file>` first and pass that file to `kubescape fix`", fixInfo.ReportFile)
		}
		return nil, fmt.Errorf("failed to parse %q as a kubescape JSON scan report: %w", fixInfo.ReportFile, err)
	}

	if err = validateReportStructure(byteValue, &reportObj); err != nil {
		return nil, err
	}

	if err = isSupportedScanningTarget(&reportObj); err != nil {
		return nil, err
	}

	// A cluster report has no local root: its resources are live objects, never
	// files. Both checks below exist to locate and constrain manifests on disk,
	// so neither has anything to act on — and getLocalPath returns "" for a
	// cluster target, which would fail the stat outright.
	var localPath string
	if !isClusterReport(&reportObj) {
		localPath = getLocalPath(&reportObj)
		if _, err = statPathWithRoot(root, localPath); err != nil {
			return nil, err
		}

		// localPath comes straight out of the report (RepoContextMetadata.LocalRootPath /
		// DirectoryContextMetadata.BasePath / dirname(FileContextMetadata.FilePath)), which
		// is untrusted input if fixInfo.ReportFile came from somewhere the caller doesn't
		// fully control. By default we still trust it, exactly as before - kubescape fix
		// has no other way to know where a report's files live. If the caller passed
		// --base-path, though, require the report's claimed location to actually resolve
		// inside it before accepting it as the fix root.
		if fixInfo.BasePath != "" {
			// normalized once, here: resourceBasePath checks every resource's source path
			// against the stored value, and a padded one fails that check and falls back
			// to the report-wide root
			fixInfo.BasePath = strings.TrimSpace(fixInfo.BasePath)
			if fixInfo.BasePath == "" {
				return nil, errors.New("--base-path needs a directory path")
			}
			resolvedLocalPath, err := filepath.EvalSymlinks(localPath)
			if err != nil {
				return nil, fmt.Errorf("failed to resolve report's scan path %q: %w", localPath, err)
			}
			resolvedBasePath, err := filepath.EvalSymlinks(fixInfo.BasePath)
			if err != nil {
				return nil, fmt.Errorf("invalid --base-path %q: %w", fixInfo.BasePath, err)
			}
			if !isPathContained(resolvedBasePath, resolvedLocalPath) {
				return nil, fmt.Errorf("report's scan path %q is outside --base-path %q; refusing to trust the report's location claim", localPath, fixInfo.BasePath)
			}
		}
	}

	controls := newControlSelector(fixInfo.IncludeControls, fixInfo.SkipControls)
	containerProfile, err := loadContainerProfile(fixInfo.ContainerProfilePath, controls)
	if err != nil {
		return nil, err
	}

	yqlib.GetLogger().SetLevel(slog.LevelError)

	return &FixHandler{
		fixInfo:          fixInfo,
		reportObj:        &reportObj,
		localBasePath:    localPath,
		sourceRoot:       root,
		controls:         controls,
		containerProfile: containerProfile,
	}, nil
}

// loadContainerProfile reads and parses the --container-profile at path. It
// runs while the handler is built, before any fix is planned or written, so a
// profile that cannot be used stops the run with the manifests untouched
// instead of being dropped with a warning. A control selection disables drift
// remediation, since profile fixes belong to no control and cannot be
// selected: the file is then not read, and one warning says so. It returns nil
// when path is empty.
func loadContainerProfile(path string, controls controlSelector) (*storagev1beta1.ContainerProfile, error) {
	if path == "" {
		return nil, nil
	}
	if controls.active() {
		logger.L().Warning(fmt.Sprintf("--container-profile %q is not read: %s disables drift remediation, because profile fixes belong to no control and cannot be selected; only the selected controls are fixed",
			path, controls.describe()))
		return nil, nil
	}
	data, err := readManifestFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read --container-profile %q: %w", path, err)
	}
	var profile storagev1beta1.ContainerProfile
	if err := json.Unmarshal(data, &profile); err != nil {
		return nil, fmt.Errorf("failed to parse --container-profile %q as a ContainerProfile JSON document: %w", path, err)
	}
	return &profile, nil
}

func statPathWithRoot(root *os.Root, path string) (os.FileInfo, error) {
	if root == nil {
		return os.Stat(path)
	}
	rel, err := pathRelativeToRoot(root, path)
	if err != nil {
		return nil, err
	}
	return root.Stat(rel)
}

func pathRelativeToRoot(root *os.Root, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	// Resolve existing in-root symlinks before opening through Root. This keeps
	// the fixer's existing support for symlinks that point back into the scan
	// tree; the rooted operation below still rejects a replacement that points
	// outside after this resolution.
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	rootPath, err := filepath.Abs(root.Name())
	if err != nil {
		return "", err
	}
	rootPath, err = filepath.EvalSymlinks(rootPath)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(rootPath, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q is outside the opened source root", path)
	}
	return rel, nil
}

const invalidReportFileErr = "invalid report file: not a valid kubescape scan report. Please provide a JSON file generated by 'kubescape scan --format json'"

func validateReportStructure(raw []byte, report *reporthandlingv2.PostureReport) error {
	if hasSupportedLocalContext(report) {
		return nil
	}
	// Recognize cluster/remote reports (scanMetadata can be empty since Cluster is enum 0 + omitempty) so isSupportedScanningTarget returns the precise error
	if hasRecognizedScanContext(report) {
		return nil
	}
	if looksLikeKubescapeReport(raw) {
		return nil
	}
	return errors.New(invalidReportFileErr)
}

// hasRecognizedScanContext reports whether the report carries any known context metadata type (Cluster, Repo, File, Directory, or Helm)
func hasRecognizedScanContext(report *reporthandlingv2.PostureReport) bool {
	ctx := report.Metadata.ContextMetadata
	return ctx.ClusterContextMetadata != nil ||
		ctx.RepoContextMetadata != nil ||
		ctx.FileContextMetadata != nil ||
		ctx.DirectoryContextMetadata != nil ||
		ctx.HelmContextMetadata != nil
}

func hasSupportedLocalContext(report *reporthandlingv2.PostureReport) bool {
	switch report.Metadata.ScanMetadata.ScanningTarget {
	case reporthandlingv2.GitLocal:
		return report.Metadata.ContextMetadata.RepoContextMetadata != nil &&
			report.Metadata.ContextMetadata.RepoContextMetadata.LocalRootPath != ""
	case reporthandlingv2.Directory:
		return report.Metadata.ContextMetadata.DirectoryContextMetadata != nil &&
			report.Metadata.ContextMetadata.DirectoryContextMetadata.BasePath != ""
	case reporthandlingv2.File:
		return report.Metadata.ContextMetadata.FileContextMetadata != nil &&
			report.Metadata.ContextMetadata.FileContextMetadata.FilePath != ""
	default:
		return false
	}
}

func looksLikeKubescapeReport(raw []byte) bool {
	var shape struct {
		Metadata       json.RawMessage `json:"metadata"`
		GenerationTime json.RawMessage `json:"generationTime"`
		SummaryDetails json.RawMessage `json:"summaryDetails"`
		Results        json.RawMessage `json:"results"`
		Resources      json.RawMessage `json:"resources"`
		Attributes     json.RawMessage `json:"attributes"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return false
	}
	if len(shape.Metadata) == 0 {
		return false
	}
	// Require a non-empty scanMetadata object, but don't gate on scanningTarget
	var metaShape struct {
		ScanMetadata map[string]json.RawMessage `json:"scanMetadata"`
	}
	if err := json.Unmarshal(shape.Metadata, &metaShape); err != nil || len(metaShape.ScanMetadata) == 0 {
		return false
	}
	return len(shape.GenerationTime) > 0 ||
		len(shape.SummaryDetails) > 0 ||
		len(shape.Results) > 0 ||
		len(shape.Resources) > 0 ||
		len(shape.Attributes) > 0
}

func isSupportedScanningTarget(report *reporthandlingv2.PostureReport) error {
	scanningTarget := report.Metadata.ScanMetadata.ScanningTarget
	if scanningTarget == reporthandlingv2.GitLocal || scanningTarget == reporthandlingv2.Directory || scanningTarget == reporthandlingv2.File {
		return nil
	}
	// A cluster scan records live objects rather than manifests, so there is
	// nothing on disk to rewrite. Those resources are patched in memory and the
	// result is emitted for the user to apply, so the report is still usable.
	if isClusterReport(report) {
		return nil
	}

	return fmt.Errorf("unsupported scanning target. Supported scanning targets are: a cluster, a local git repo, a directory or a file")
}

// isClusterReport reports whether the report came from a live-cluster scan, in
// which case no resource has a file on disk and every fix is rendered from the
// scanned object instead.
//
// The cluster context metadata is part of the test, not decoration. Cluster is
// the zero value of ScanningTarget and the field is tagged omitempty, so a
// report that never had a scanningTarget — a truncated file, a hand-rolled
// document, a report from a tool that writes the enum differently —
// deserializes as a cluster scan. Every real cluster scan records its context
// (cautils.setContextMetadata, and OPASessionObj fills it in unconditionally),
// so requiring it keeps those malformed reports on the "unsupported scanning
// target" error they returned before rather than being quietly accepted as an
// empty cluster scan that reports nothing to fix.
func isClusterReport(report *reporthandlingv2.PostureReport) bool {
	return report != nil &&
		report.Metadata.ScanMetadata.ScanningTarget == reporthandlingv2.Cluster &&
		report.Metadata.ContextMetadata.ClusterContextMetadata != nil
}

// IsClusterPostureReport reports whether report came from a live-cluster scan,
// by the same test NewFixHandler applies. A caller that must decide how to treat
// a report before loading it (for example, whether it names files on disk) uses
// this rather than re-deriving the rule.
func IsClusterPostureReport(report *reporthandlingv2.PostureReport) bool {
	return isClusterReport(report)
}

func (h *FixHandler) isClusterReport() bool {
	return isClusterReport(h.reportObj)
}

// IsClusterReport reports whether the loaded report came from a live-cluster
// scan, so the caller knows to render manifests with RenderFixes rather than
// rewrite files with ApplyChanges.
func (h *FixHandler) IsClusterReport() bool {
	return h.isClusterReport()
}

func getLocalPath(report *reporthandlingv2.PostureReport) string {
	if report == nil {
		return ""
	}
	switch report.Metadata.ScanMetadata.ScanningTarget {
	case reporthandlingv2.GitLocal:
		if repo := report.Metadata.ContextMetadata.RepoContextMetadata; repo != nil {
			return repo.LocalRootPath
		}
		return ""
	case reporthandlingv2.Directory:
		return report.Metadata.ContextMetadata.DirectoryContextMetadata.BasePath
	case reporthandlingv2.File:
		return cautils.FileScanRootPath(report.Metadata.ContextMetadata.FileContextMetadata.FilePath)
	default:
		return ""
	}
}

// resourceBasePath returns the root the resource's relative path resolves against. The
// resource's own Source.Path is the root the scan computed that relative path from, so
// it stays correct where the report-wide base path does not: multi-input scans record
// only the first input, and a single-file scan records the file rather than its root. In
// both, Source.Path is an ancestor of the report-wide path rather than a descendant.
//
// Only an absolute root is accepted: the scanner always records one, and a relative value
// would resolve against the process working directory rather than anything in the report.
// Reports without a usable root (cloned repos, older reports) keep using the report-wide
// path. Traversal is contained where it can actually occur, on the join in
// reportControlSelection states how much of the report a control selection
// leaves in scope. Selecting nothing is not an error - a targeted control can
// legitimately have passed - but it is indistinguishable from a mistyped ID
// without saying so.
func (h *FixHandler) reportControlSelection(ctx context.Context) {
	selected, total := h.controlSelectionCounts()

	if selected == 0 {
		logger.L().Ctx(ctx).Warning(fmt.Sprintf("%s excluded all %d flagged control instances; nothing will be remediated",
			h.controls.describe(), total))
		return
	}
	logger.L().Info(fmt.Sprintf("%s selected %d of %d flagged control instances", h.controls.describe(), selected, total))
}

// failingRules returns ac restricted to the rules that still fail in the
// frameworks that contain the control, so a rule excepted for those frameworks
// is not remediated.
func (h *FixHandler) failingRules(ac *resourcesresults.ResourceAssociatedControl) *resourcesresults.ResourceAssociatedControl {
	failing := cautils.FailedRules(&h.reportObj.SummaryDetails, *ac)
	return &failing
}

// controlSelectionCounts reports how many of the report's failed
// (resource, control) tuples the current selection keeps.
func (h *FixHandler) controlSelectionCounts() (selected, total int) {
	for _, result := range h.reportObj.Results {
		if !cautils.ResourceStatus(&h.reportObj.SummaryDetails, &result).IsFailed() {
			continue
		}
		for i := range result.AssociatedControls {
			ac := &result.AssociatedControls[i]
			if !cautils.ControlStatus(&h.reportObj.SummaryDetails, ac).IsFailed() {
				continue
			}
			total++
			if h.controls.selects(ac.GetID()) {
				selected++
			}
		}
	}
	return selected, total
}

// PrepareResourcesToFix.
//
// Source.Path is as report-supplied as the report-wide path, so --base-path has to
// constrain it too: without this it would be the one way a report could still name a fix
// root outside the anchor the caller vouched for.
func (h *FixHandler) resourceBasePath(resourceObj *reporthandling.Resource) string {
	if resourceObj == nil || resourceObj.Source == nil {
		return h.localBasePath
	}
	sourcePath := resourceObj.Source.Path
	if sourcePath == "" || !filepath.IsAbs(sourcePath) {
		return h.localBasePath
	}
	if h.fixInfo != nil && h.fixInfo.BasePath != "" && !isPathContained(h.fixInfo.BasePath, sourcePath) {
		logger.L().Debug("ignoring resource source path outside --base-path",
			helpers.String("sourcePath", sanitizeForLog(sourcePath)), helpers.String("basePath", h.fixInfo.BasePath))
		return h.localBasePath
	}
	return sourcePath
}

// countResourcesPerFile tallies the resources the scan read from each manifest,
// keyed by the manifest's resolved path (see resourceFileKey).
//
// Overlapping inputs read one manifest more than once: outside git,
// `scan w w/apps` reads w/apps/deploy.yaml through both roots and records it as
// apps/deploy.yaml and as deploy.yaml. The recorded paths differ, so both
// observations survive as separate resources, and summed per file they would
// read as one document declaring two resources — a kind: List — skipping a
// plain manifest. So the resources are counted per root the file was read
// through, and the file's count is the largest of those: a root sees each
// resource of the file once, every member of a List included.
type fileDocKey struct {
	file string
	doc  int
}

func (h *FixHandler) countResourcesPerFile(resources map[string]*reporthandling.Resource) (map[string]int, map[fileDocKey]int) {
	type observation struct {
		file, root string
		doc        int
	}
	perObservation := make(map[observation]int, len(resources))
	perFileObs := make(map[struct{ file, root string }]int, len(resources))
	for _, resource := range resources {
		if resource == nil {
			continue
		}
		relativePath, docIdx, err := h.getFilePathAndIndex(h.getPathFromRawResource(resource.GetObject()))
		if err != nil {
			continue
		}
		root := filepath.Clean(h.resourceBasePath(resource))
		file := filepath.Join(root, relativePath)
		perFileObs[struct{ file, root string }{file, root}]++
		perObservation[observation{file, root, docIdx}]++
	}

	perFile := make(map[string]int, len(perFileObs))
	for seen, count := range perFileObs {
		if count > perFile[seen.file] {
			perFile[seen.file] = count
		}
	}
	perDoc := make(map[fileDocKey]int, len(perObservation))
	for seen, count := range perObservation {
		k := fileDocKey{seen.file, seen.doc}
		if count > perDoc[k] {
			perDoc[k] = count
		}
	}
	return perFile, perDoc
}

// resourceFileKey is the manifest a resource was read from, without the
// document index the report appends to it, resolved against the resource's own
// root. The path the report records is relative to that root, and outside a git
// repository each input of a multi-input scan is its own root: keyed by the
// recorded path alone, apps/web/deploy.yaml and infra/db/deploy.yaml both read
// as "deploy.yaml", one file holding two resources, and dropWrappedResources
// skipped both as a kind: List wrapper (#4042).
func (h *FixHandler) resourceFileKey(resource *reporthandling.Resource) string {
	root, relativePath, ok := h.localManifest(resource)
	if !ok {
		return ""
	}
	return filepath.Join(root, relativePath)
}

// localManifest returns the root a resource's manifest resolves against and the
// manifest's path relative to it, or ok=false for a resource with no manifest
// on disk. The root is resourceBasePath's, the one resolveResourceSource
// resolves the file against, so everything keyed on it agrees with where the
// file is actually read from and written to.
func (h *FixHandler) localManifest(resource *reporthandling.Resource) (root, relativePath string, ok bool) {
	if resource == nil {
		return "", "", false
	}
	relativePath, _, err := h.getFilePathAndIndex(h.getPathFromRawResource(resource.GetObject()))
	if err != nil {
		return "", "", false
	}
	return filepath.Clean(h.resourceBasePath(resource)), relativePath, true
}

// scanRoots returns the distinct roots the report's manifests were read from,
// sorted. A scan inside a git repository has one, the repository root, however
// many inputs it had; so does a scan of a single input. A multi-input scan
// outside git has one per input.
//
// It covers every manifest the scan read, not only the ones being fixed, so
// that anything derived from it depends on what was scanned rather than on
// which files happened to fail or which controls were selected.
func (h *FixHandler) scanRoots() []string {
	_, roots := h.scannedManifests()
	return roots
}

// scannedManifests returns every manifest the report's resources were read
// from, resolved the way resolveResourceSource resolves them, and the distinct
// roots they were read through. Both are sorted. Passing manifests and ones
// outside the current control selection are included: they were scanned all
// the same.
func (h *FixHandler) scannedManifests() (files, roots []string) {
	seenFiles := make(map[string]bool)
	seenRoots := make(map[string]bool)
	for _, resource := range h.buildResourcesMap() {
		root, relativePath, ok := h.localManifest(resource)
		if !ok || root == "" || root == "." {
			continue
		}
		if file := filepath.Join(root, relativePath); !seenFiles[file] {
			seenFiles[file] = true
			files = append(files, file)
		}
		if !seenRoots[root] {
			seenRoots[root] = true
			roots = append(roots, root)
		}
	}
	sort.Strings(files)
	sort.Strings(roots)
	return files, roots
}

// scannedFileSet indexes the scanned manifests for overwritesScannedManifest:
// by absolute path, and by identity for the ones still on disk.
type scannedFileSet struct {
	paths map[string]string // absolute path -> scanned path
	infos []scannedFileInfo
}

type scannedFileInfo struct {
	path string
	info os.FileInfo
}

func (h *FixHandler) scannedFiles(extra ...string) scannedFileSet {
	files, _ := h.scannedManifests()
	set := scannedFileSet{paths: make(map[string]string, len(files)+len(extra))}
	for _, file := range append(files, extra...) {
		abs, err := filepath.Abs(file)
		if err != nil {
			abs = filepath.Clean(file)
		}
		if _, seen := set.paths[abs]; seen {
			continue
		}
		set.paths[abs] = file
		if info, err := os.Stat(file); err == nil {
			set.infos = append(set.infos, scannedFileInfo{path: file, info: info})
		}
	}
	return set
}

// overwritesScannedManifest returns the scanned manifest destination would
// overwrite, if any: one at the same path, or one the destination already
// names under another, through a hard link or a symlink.
func (set scannedFileSet) overwritesScannedManifest(destination string) (string, bool) {
	if abs, err := filepath.Abs(destination); err == nil {
		if scanned, ok := set.paths[abs]; ok {
			return scanned, true
		}
	}
	existing, err := os.Stat(destination)
	if err != nil {
		return "", false
	}
	for _, scanned := range set.infos {
		if os.SameFile(existing, scanned.info) {
			return scanned.path, true
		}
	}
	return "", false
}

// sharedScanRoot returns the deepest directory containing every scan root, or ""
// when the scan has a single root, whose recorded relative paths are already a
// tree. It fails when the roots share no directory at all, as inputs on two
// Windows volumes do.
func (h *FixHandler) sharedScanRoot() (string, error) {
	roots := h.scanRoots()
	if len(roots) < 2 {
		return "", nil
	}

	shared := roots[0]
	for _, root := range roots[1:] {
		for !isLexicallyWithin(shared, root) {
			parent := filepath.Dir(shared)
			if parent == shared {
				return "", fmt.Errorf("the scanned inputs %q and %q share no common directory to lay out --output-dir under; fix them in separate runs", roots[0], root)
			}
			shared = parent
		}
	}
	return shared, nil
}

// isLexicallyWithin reports whether target is base or lies below it, comparing
// the paths as written. Both come from resourceBasePath, which has already
// decided which root each manifest is read from.
func isLexicallyWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (h *FixHandler) buildResourcesMap() map[string]*reporthandling.Resource {
	resourceIdToRawResource := make(map[string]*reporthandling.Resource)
	for i := range h.reportObj.Resources {
		resourceIdToRawResource[h.reportObj.Resources[i].GetID()] = &h.reportObj.Resources[i]
	}
	for i := range h.reportObj.Results {
		if h.reportObj.Results[i].RawResource == nil {
			continue
		}
		resourceIdToRawResource[h.reportObj.Results[i].RawResource.GetID()] = h.reportObj.Results[i].RawResource
	}

	return resourceIdToRawResource
}

func (h *FixHandler) getPathFromRawResource(obj map[string]any) string {
	if localworkload.IsTypeLocalWorkload(obj) {
		localwork := localworkload.NewLocalWorkload(obj)
		return localwork.GetPath()
	} else if objectsenvelopes.IsTypeRegoResponseVector(obj) {
		regoResponseVectorObject := objectsenvelopes.NewRegoResponseVectorObject(obj)
		relatedObjects := regoResponseVectorObject.GetRelatedObjects()
		for _, relatedObject := range relatedObjects {
			if localworkload.IsTypeLocalWorkload(relatedObject.GetObject()) {
				return relatedObject.(*localworkload.LocalWorkload).GetPath()
			}
		}
	}

	return ""
}

// resourceSource is where a resource's YAML can be read from and written back
// to. It is resolved once per resource, ahead of any expression building, so
// that a resource the fixer cannot touch is identified before any work is done
// on it.
type resourceSource struct {
	// filePath is the manifest to patch, already resolved against the
	// resource's own base path and containment-checked. Empty when skipReason
	// is set.
	filePath string
	// documentIndex is the resource's position within a multi-document file.
	documentIndex int
	// relativePath is filePath as the report recorded it, relative to the
	// resource's own base path. --output-dir mirrors it, so a fixed copy lands
	// at the same place in the output tree as its source has in the scanned one.
	relativePath string
	// reportedPath is the raw path the report recorded for this resource. It is
	// kept separately from filePath because the user-facing skip entry needs it
	// even on the paths where resolution never produced a filePath.
	reportedPath string
	// inMemory marks a resource with no manifest on disk, patched by rendering
	// the scanned object instead of rewriting a file.
	inMemory bool
	// isKustomizeOverlay marks a resource that originates from a Kustomize overlay.
	isKustomizeOverlay  bool
	kustomizeOverlayDir string
	// skipReason, when non-empty, means this resource cannot be fixed. The
	// caller re-reports the resource's failed controls as unfixed rather than
	// dropping them.
	skipReason string
}

// lastUnmarkedEnvFromVersion is the last release whose scan removed envFrom
// from a cluster workload without leaving a placeholder.
const lastUnmarkedEnvFromVersion = "v4.0.23"

const envFromUnknown = "skipped: this report may have dropped envFrom without a marker; rescan with a Kubescape release newer than " + lastUnmarkedEnvFromVersion

// envFromMayBeMissing reports whether a container of obj could have had an
// envFrom that the report does not show. A report that names no release newer
// than lastUnmarkedEnvFromVersion, or no release at all, cannot prove otherwise.
func envFromMayBeMissing(obj map[string]any, version string) bool {
	if semver.IsValid(version) && semver.Compare(version, lastUnmarkedEnvFromVersion) > 0 {
		return false
	}
	workload := podWorkload(obj)
	if workload == nil {
		return false
	}
	// envFrom is only ever set on a container, so a resource without one, such
	// as a Role, has nothing to lose.
	containers, _ := workload.GetContainers()
	initContainers, _ := workload.GetInitContainers()
	ephemeral, _ := workload.GetEphemeralContainers()
	return len(containers)+len(initContainers)+len(ephemeral) > 0
}

// podWorkload wraps obj so its containers can be read. A PodTemplate keeps its
// pod spec at template.spec, where workloadinterface does not look, so it is
// returned as the Pod it describes.
func podWorkload(obj map[string]any) *workloadinterface.Workload {
	if kind, _ := obj["kind"].(string); kind == "PodTemplate" {
		if spec, ok := workloadinterface.InspectMap(obj, "template", "spec"); ok {
			obj = map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": obj["metadata"], "spec": spec}
		}
	}
	return workloadinterface.NewWorkloadObj(obj)
}

// redactedContentReason reports why a resource's recorded copy is not a
// faithful one, or "" when it is.
//
// A scan report is built for reporting, not for round-tripping. Before results
// are aggregated, updateResults calls removeData over every resource
// (opaprocessor/processorhandlerutils.go), which for a workload replaces every
// container env value with "XXXXXX" and drops valueFrom/envFrom, and for a
// Secret or ConfigMap redacts data/stringData. Rendering a manifest from such a
// copy would hand the user YAML that overwrites their real configuration with
// the redaction placeholder — verified against a real cluster, where the two
// DaemonSets carrying env vars came back with "value": "XXXXXX".
//
// The file scan path is unaffected because it patches the manifest on disk and
// only reads the report to decide which edits to make. The cluster path has no
// file, so it has to decline these instead.
//
// removeData also masks secret-looking values outside env: flag values in
// container args and commands, probe and lifecycle HTTP headers, URL
// passwords and annotations with secret-looking keys (opaprocessor/redact.go).
// The placeholder there is often only part of a string, as in
// "--db-password=XXXXXX", so the last check searches every string in the
// object for it rather than comparing whole values. Searching everything also
// covers masking added to the scanner later.
//
// What removeData strips besides these — the last-applied annotation,
// managedFields and status — this package removes deliberately anyway.
//
// envFrom is replaced with one reference-free entry carrying the placeholder
// (opaprocessor redactEnvFrom), so a container that used only envFrom is
// declined by the envFrom check below. Reports written by earlier versions
// dropped envFrom without a marker and cannot be told apart from a workload
// that never had one; envFromMayBeMissing declines those.
func redactedContentReason(obj map[string]any) string {
	switch kind, _ := obj["kind"].(string); kind {
	case "Secret", "ConfigMap":
		return "skipped: scan reports redact this resource's data, so a rendered manifest would not be faithful"
	}

	workload := podWorkload(obj)
	if workload == nil {
		return ""
	}

	const envRedacted = "skipped: scan reports redact container environment variables, so a rendered manifest would overwrite them"

	if containers, err := workload.GetContainers(); err == nil {
		for i := range containers {
			if len(containers[i].Env) > 0 || len(containers[i].EnvFrom) > 0 {
				return envRedacted
			}
		}
	}
	if initContainers, err := workload.GetInitContainers(); err == nil {
		for i := range initContainers {
			if len(initContainers[i].Env) > 0 || len(initContainers[i].EnvFrom) > 0 {
				return envRedacted
			}
		}
	}
	if ephemeral, err := workload.GetEphemeralContainers(); err == nil {
		for i := range ephemeral {
			if len(ephemeral[i].Env) > 0 || len(ephemeral[i].EnvFrom) > 0 {
				return envRedacted
			}
		}
	}

	if containsRedactedValue(obj) {
		return "skipped: manifest contains scanner-redacted values that cannot be safely restored"
	}

	return ""
}

// containsRedactedValue recursively checks whether an object contains
// scanner-redacted values, even when they appear inside larger strings.
func containsRedactedValue(v any) bool {
	switch v := v.(type) {
	case string:
		return strings.Contains(v, "XXXXXX")

	case map[string]any:
		for _, value := range v {
			if containsRedactedValue(value) {
				return true
			}
		}

	case []any:
		for _, item := range v {
			if containsRedactedValue(item) {
				return true
			}
		}
	}

	return false
}

// clusterResourceLocation stands in for the file path a cluster resource does
// not have, in both the skip entries and the unfixed-control listing, so the
// two cannot describe the same resource differently.
const clusterResourceLocation = "cluster"

// hasOwnerReferences reports whether a Kubernetes object is managed by another
// resource.
func hasOwnerReferences(obj map[string]any) bool {
	metadata, ok := obj["metadata"].(map[string]any)
	if !ok {
		return false
	}
	owners, ok := metadata["ownerReferences"].([]any)
	return ok && len(owners) > 0
}

// resolveClusterResourceSource handles a resource from a live-cluster scan.
// There is no manifest to locate, so the only question is whether the recorded
// object is something a manifest can be rendered from.
func (h *FixHandler) resolveClusterResourceSource(resourceObj *reporthandling.Resource) resourceSource {
	obj := resourceObj.GetObject()

	// A cluster resource has no path, but the skip entries still have to say
	// where it came from: left empty they render as "<unknown>", which reads as
	// the fixer having lost track of the resource rather than the resource
	// simply having no file. Skips are the common case here — Secrets,
	// ConfigMaps, owned pods and env-bearing workloads are all declined — so
	// most of this command's output would otherwise look like a defect.
	src := resourceSource{reportedPath: clusterResourceLocation}

	// A RegoResponseVector is a rule's finding over several related objects
	// (RBAC bindings, cloud configuration), not one addressable resource, so
	// there is no single manifest to emit for it.
	if objectsenvelopes.IsTypeRegoResponseVector(obj) {
		src.skipReason = "skipped: not a single patchable workload"
		return src
	}

	// Without both of these the rendered YAML is not a manifest anything could
	// apply, so emitting it would be worse than saying nothing.
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	if apiVersion == "" || kind == "" {
		src.skipReason = "skipped: resource is not a complete Kubernetes object"
		return src
	}

	// A resource owned by another cannot be patched where it stands, so emitting
	// a manifest for it would hand the user something that does not apply. The
	// owner recreates it from its own template, and for a Pod the API server
	// rejects nearly every spec change outright:
	//
	//	pod updates may not change fields other than `spec.containers[*].image` ...
	//
	// Static control-plane pods are the sharpest case — owned by the Node and
	// rendered by the kubelet from files on it. Verified against a real kind
	// cluster, where kubectl refused exactly these four.
	//
	// This checks ownerReferences directly rather than using
	// k8sinterface.WorkloadHasParent, which returns false for a Pod that plainly
	// has an owner and so would not catch this.
	if hasOwnerReferences(obj) {
		src.skipReason = "skipped: managed by another resource; fix its owner instead"
		return src
	}

	// Last, because it is the most expensive check and the least likely to fire.
	if reason := redactedContentReason(obj); reason != "" {
		src.skipReason = reason
		return src
	}
	if envFromMayBeMissing(obj, h.RecordedKubescapeVersion()) {
		src.skipReason = envFromUnknown
		return src
	}

	// documentIndex stays 0: a rendered resource is always a single document,
	// which is what the select(di==0) in the fix expressions addresses.
	src.inMemory = true
	return src
}

// resolveResourceSource decides where a resource's YAML lives, or why it cannot
// be reached: a local manifest for a file-based scan, or the scanned object
// itself for a cluster scan.
func (h *FixHandler) resolveResourceSource(ctx context.Context, resourceObj *reporthandling.Resource) resourceSource {
	if h.isClusterReport() {
		return h.resolveClusterResourceSource(resourceObj)
	}

	src := resourceSource{
		reportedPath: h.getPathFromRawResource(resourceObj.GetObject()),
	}

	// Determine an upfront reason if we already know this resource is not
	// fixable, so we can still surface its failed controls as "unfixed".
	if src.reportedPath == "" {
		src.skipReason = "skipped: resource has no local file path"
		return src
	}
	if resourceObj.Source == nil || !isFixableSourceType(resourceObj.Source.FileType) {
		src.skipReason = "skipped: source is not a YAML or JSON file"
		return src
	}
	// A manifest with only metadata.generateName is scanned under an empty
	// name. The editor verifies every fix of a file by name before writing any,
	// so letting this one in would block the fixes of the named resources
	// beside it. It is declined here instead, on its own, at the document it
	// was scanned from.
	if resourceObj.GetName() == "" {
		if _, idx, err := h.getFilePathAndIndex(src.reportedPath); err == nil {
			src.documentIndex = idx
		}
		src.skipReason = noNameSkipReason
		return src
	}

	if resourceObj.Source.FileType == reporthandling.SourceTypeKustomizeDirectory {
		return h.resolveKustomizeOverlaySource(ctx, resourceObj, src.reportedPath)
	}

	relativePath, idx, err := h.getFilePathAndIndex(src.reportedPath)
	if err != nil {
		logger.L().Ctx(ctx).Warning("Skipping invalid resource path: " + sanitizeForLog(src.reportedPath))
		src.skipReason = "skipped: invalid resource path"
		return src
	}

	// the resource's own root, not the report-wide one: a single-file
	// scan records the file rather than its root, and a multi-input
	// scan records only the first input. relativePath is report input
	// and is the field that can carry "..", so the file this package
	// writes to must still land inside the root it resolved against.
	basePath := h.resourceBasePath(resourceObj)
	candidatePath := filepath.Join(basePath, relativePath)
	if _, err := statPathWithRoot(h.sourceRoot, candidatePath); err != nil {
		// Checked before containment so EvalSymlinks (inside
		// isPathContained) has something to resolve, and so a
		// missing file is reported as such rather than as
		// "escapes scanned directory".
		logger.L().Ctx(ctx).Warning("Skipping missing file: " + sanitizeForLog(candidatePath))
		src.skipReason = "skipped: file not found"
		return src
	}
	if !isPathContained(basePath, candidatePath) {
		logger.L().Ctx(ctx).Warning("Skipping resource path that escapes the scanned directory: " + sanitizeForLog(src.reportedPath))
		src.skipReason = "skipped: resource path escapes scanned directory"
		return src
	}

	src.filePath = candidatePath
	src.relativePath = relativePath
	src.documentIndex = idx
	return src
}

// PrepareResourcesToFix returns the YAML-source resources that the existing
// remediation pipeline can patch. Helm-rendered resources are split off into
// PrepareHelmSuggestions because their fix paths reference rendered output
// that has no reliable line mapping back to the source template.
func (h *FixHandler) PrepareResourcesToFix(ctx context.Context) []ResourceFixInfo {
	resourceIdToResource := h.buildResourcesMap()

	if h.controls.active() {
		h.reportControlSelection(ctx)
	}

	resourcesToFix := make([]ResourceFixInfo, 0)
	resourcesPerFile, resourcesPerDoc := h.countResourcesPerFile(resourceIdToResource)
	h.unfixedControls = h.unfixedControls[:0]
	h.fixedControlsCount = 0
	h.fixedControls = h.fixedControls[:0]
	removalManifests := make(map[string]*removalManifest)

	// The profile was loaded, or refused with an error, when the handler was
	// built (see loadContainerProfile). Profile drift fixes are derived from
	// observed runtime behaviour, not from a control, so nothing attributes them
	// to a selected one: applying them under a selection would edit the manifest
	// for controls the user excluded. The loader already skips the profile and
	// warns under a selection; this keeps that true for a selection set later.
	containerProfile := h.containerProfile
	if h.controls.active() {
		containerProfile = nil
	}

	for _, result := range h.reportObj.Results {
		if !cautils.ResourceStatus(&h.reportObj.SummaryDetails, &result).IsFailed() {
			continue
		}

		resourceID := result.ResourceID
		resourceObj := resourceIdToResource[resourceID]
		if resourceObj == nil {
			// The report references a resource ID with no backing resource data.
			// We cannot fix it, but it is still a failed control the user must
			// remediate manually — surface it rather than dropping it.
			logger.L().Ctx(ctx).Warning("Skipping result with no resource data in report: " + sanitizeForLog(resourceID))
			for i := range result.AssociatedControls {
				ac := &result.AssociatedControls[i]
				if !cautils.ControlStatus(&h.reportObj.SummaryDetails, ac).IsFailed() || !h.controls.selects(ac.GetID()) {
					continue
				}
				h.unfixedControls = append(h.unfixedControls, UnfixedControl{
					ControlID:    ac.GetID(),
					ControlName:  ac.GetName(),
					ResourceName: resourceID,
					ResourceID:   resourceID,
					Reason:       "skipped: resource data missing from report",
				})
			}
			continue
		}
		src := h.resolveResourceSource(ctx, resourceObj)

		if src.skipReason != "" {
			for i := range result.AssociatedControls {
				ac := &result.AssociatedControls[i]
				if !cautils.ControlStatus(&h.reportObj.SummaryDetails, ac).IsFailed() || !h.controls.selects(ac.GetID()) {
					continue
				}
				h.unfixedControls = append(h.unfixedControls, UnfixedControl{
					ControlID:     ac.GetID(),
					ControlName:   ac.GetName(),
					ResourceName:  resourceObj.GetName(),
					ResourceKind:  resourceObj.GetKind(),
					FilePath:      sanitizeForLog(src.reportedPath),
					ResourceID:    resourceID,
					DocumentIndex: src.documentIndex,
					Reason:        src.skipReason,
				})
			}
			continue
		}

		// Where an unfixed control gets reported as living. A cluster resource
		// has no path, and leaving it empty renders as "<unknown>", which reads
		// like the fixer lost track of the resource rather than the resource
		// simply having no file.
		location := sanitizeForLog(src.filePath)
		if src.inMemory {
			location = clusterResourceLocation
		}

		rfi := ResourceFixInfo{
			FilePath:            src.filePath,
			relativePath:        src.relativePath,
			reportedPath:        src.reportedPath,
			fileKey:             h.resourceFileKey(resourceObj),
			Resource:            resourceObj,
			YamlExpressions:     make(map[string]armotypes.FixPath, 0),
			DocumentIndex:       src.documentIndex,
			inMemory:            src.inMemory,
			isKustomizeOverlay:  src.isKustomizeOverlay,
			kustomizeOverlayDir: src.kustomizeOverlayDir,
		}

		// Tentative unfixed entries for this resource. We collect them locally
		// so a post-loop reconciliation pass can promote controls whose failed
		// paths are covered by another control's planned YamlExpressions.
		type pendingUnfixed struct {
			entry UnfixedControl
			ac    *resourcesresults.ResourceAssociatedControl
		}
		var tentativeUnfixed []pendingUnfixed
		var selected []*resourcesresults.ResourceAssociatedControl

		for i := range result.AssociatedControls {
			ac := &result.AssociatedControls[i]
			if !cautils.ControlStatus(&h.reportObj.SummaryDetails, ac).IsFailed() || !h.controls.selects(ac.GetID()) {
				continue
			}

			selected = append(selected, ac)
			added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(src.documentIndex, h.failingRules(ac), h.fixInfo.SkipUserValues)

			rfi.failedControls = append(rfi.failedControls, UnfixedControl{
				ControlID:     ac.GetID(),
				ControlName:   ac.GetName(),
				ResourceName:  resourceObj.GetName(),
				ResourceKind:  resourceObj.GetKind(),
				FilePath:      location,
				ResourceID:    resourceID,
				DocumentIndex: src.documentIndex,
			})

			// Fully auto-remediated: every failed path produced an expression.
			if added > 0 && len(skipped) == 0 {
				h.fixedControlsCount++
				rfi.fixedCount++
				rfi.fixedControls = append(rfi.fixedControls, rfi.failedControls[len(rfi.failedControls)-1])
				continue
			}

			// Partial or fully unfixed — surface as needing manual work. The
			// concrete fixes (if any) are still applied via rfi.YamlExpressions,
			// but the control is not counted as fully fixed because rules under
			// it remain unaddressed.
			reason := noAutoFixReason
			if len(skipped) > 0 {
				reason = skipped[0]
			}
			if added > 0 {
				reason = partialReasonPrefix + reason
			}
			tentativeUnfixed = append(tentativeUnfixed, pendingUnfixed{
				entry: UnfixedControl{
					ControlID:     ac.GetID(),
					ControlName:   ac.GetName(),
					ResourceName:  resourceObj.GetName(),
					ResourceKind:  resourceObj.GetKind(),
					FilePath:      location,
					ResourceID:    resourceID,
					DocumentIndex: src.documentIndex,
					Reason:        reason,
				},
				ac: ac,
			})
		}

		// A selected control can have no fix of its own and be remediated only
		// by another control's fix path (C-0057, see below). Pull in just those
		// edits, so --include-controls matches what a full run does for it.
		uncovered := make([]*resourcesresults.ResourceAssociatedControl, 0, len(tentativeUnfixed))
		for _, pu := range tentativeUnfixed {
			uncovered = append(uncovered, pu.ac)
		}
		h.addCoveringFixes(&rfi, src.documentIndex, result.AssociatedControls, uncovered)

		if containerProfile != nil {
			var rawManifest []byte
			if resourceObj != nil && resourceObj.GetObject() != nil {
				rawManifest, _ = json.Marshal(resourceObj.GetObject())
			}

			var workloadKind string
			var containerName string

			if resourceObj != nil {
				workloadKind = resourceObj.GetKind()
			}

			// Verify resourceObj matches containerProfile's workload labels
			labels := containerProfile.GetLabels()
			profileMatches := true
			if labels != nil {
				containerName = labels["kubescape.io/workload-container-name"]
				profileKind := labels["kubescape.io/workload-kind"]
				profileName := labels["kubescape.io/workload-name"]
				profileNamespace := labels["kubescape.io/workload-namespace"]

				if resourceObj != nil {
					if profileKind != "" && !strings.EqualFold(profileKind, resourceObj.GetKind()) {
						profileMatches = false // Kind mismatch, skip drift detection for this resource
					}
					if profileName != "" && profileName != resourceObj.GetName() {
						profileMatches = false // Name mismatch, skip drift detection for this resource
					}
					if profileNamespace != "" && profileNamespace != resourceObj.GetNamespace() {
						profileMatches = false // Namespace mismatch, skip drift detection for this resource
					}
				}
			}

			if profileMatches && resourceObj != nil {
				// Without a container to compare, DetectProfileDrift returns nothing.
				if image, imagePath, note := profileTarget(resourceObj.GetObject(), workloadKind, containerName); note == "" {
					rfi.profileImagePath = imagePath
					if note = ProfileImageNote(containerProfile, image, nil); note != "" {
						note += ". Manifests do not say which image is running, so only image names and pinned digests are compared, and a tag that was pushed again is not detected"
					} else if err := h.checkProfileImageInFile(ctx, &rfi, removalManifests); err != nil {
						note = err.Error()
					}
					if note != "" {
						profileMatches = false
						// The user passed the profile on purpose, so say why it fixes nothing here.
						logger.L().Ctx(ctx).Warning(fmt.Sprintf("Skipping container profile %q for %s %q: %s",
							sanitizeForLog(containerProfile.GetName()), sanitizeForLog(workloadKind), sanitizeForLog(resourceObj.GetName()), sanitizeForLog(note)))
					}
				}
			}

			fromProfile := false
			if profileMatches {
				fixes := DetectProfileDrift(rawManifest, containerProfile, workloadKind, containerName, rfi.DocumentIndex)
				for _, fix := range fixes {
					// Keep concrete control-planned fixes (e.g. capabilities.drop: ["ALL"])
					// rather than letting profile drift overwrite or weaken them.
					if hasConcretePlannedFix(rfi.YamlExpressions, fix.FixPath.Path) {
						continue
					}
					fix = mergeDropElementWrites(rfi.YamlExpressions, fix, rfi.DocumentIndex)
					rfi.YamlExpressions[fix.YamlExpression] = fix.FixPath
					fromProfile = true
				}
			}
			if !fromProfile {
				rfi.profileImagePath = ""
			}
		}

		dropShadowedPlaceholders(rfi.YamlExpressions)
		planned := dropWeakerPodSecurityLevels(resourceObj.GetKind(), slices.Collect(maps.Values(rfi.YamlExpressions)))
		maps.DeleteFunc(rfi.YamlExpressions, func(_ string, fp armotypes.FixPath) bool { return !slices.Contains(planned, fp) })

		// Last, so that a field another fix writes, such as privileged = false,
		// is not removed as well.
		removals := h.planRemovals(ctx, &rfi, resourceID, selected, removalManifests)

		// Reconcile tentative-unfixed entries against the final set of planned
		// YamlExpressions for this resource: a control's failed paths may be
		// covered by another control's FixPath (e.g. C-0016's
		// "privileged = false" also remediates C-0057). Promote those to
		// fixed instead of misleading the user with "no auto-fix available".
		plannedPaths := plannedPathsFromExpressions(rfi.YamlExpressions)
		for _, pu := range tentativeUnfixed {
			if len(plannedPaths) > 0 && controlIsCoveredByPlannedPaths(h.failingRules(pu.ac), plannedPaths) {
				h.fixedControlsCount++
				rfi.fixedCount++
				rfi.fixedControls = append(rfi.fixedControls, withoutReason(pu.entry))
				continue
			}
			entry := pu.entry
			entry.Reason = removals[pu.ac].reason(entry.Reason)
			if !strings.HasPrefix(entry.Reason, partialReasonPrefix) && controlIsPartlyCoveredByPlannedPaths(h.failingRules(pu.ac), plannedPaths) {
				entry.Reason = partlyCoveredReason(entry.Reason)
			}
			h.unfixedControls = append(h.unfixedControls, entry)
		}

		// Recorded for every resource, not only those that end up in
		// resourcesToFix, because fixedControlsCount counted them all.
		h.fixedControls = append(h.fixedControls, rfi.fixedControls...)

		if len(rfi.YamlExpressions) > 0 {
			resourcesToFix = append(resourcesToFix, rfi)
		}
	}

	return h.dropWrappedResources(ctx, resourcesToFix, resourcesPerFile, resourcesPerDoc)
}

// addCoveringFixes adds to rfi the fix paths of controls the selection left out
// when one of them writes exactly a field that a selected, still unfixed control
// failed on. The bundled C-0057 rule only has a delete path for the privileged
// field, and the edit a full run credits to it is the `privileged = false` fix
// path of C-0016. Selecting C-0057 alone dropped C-0016 before planning, so the
// control was reported as having no auto-fix.
//
// Only the matching edit is taken, not the unselected control's other fixes, and
// a control named in --skip-controls is never used: skip always wins.
func (h *FixHandler) addCoveringFixes(rfi *ResourceFixInfo, documentIndex int, controls []resourcesresults.ResourceAssociatedControl, uncovered []*resourcesresults.ResourceAssociatedControl) {
	if len(uncovered) == 0 {
		return
	}
	for i := range controls {
		other := &controls[i]
		if !cautils.ControlStatus(&h.reportObj.SummaryDetails, other).IsFailed() ||
			h.controls.selects(other.GetID()) || h.controls.skipped(other.GetID()) {
			continue
		}
		candidate := ResourceFixInfo{YamlExpressions: make(map[string]armotypes.FixPath)}
		candidate.addYamlExpressionsFromResourceAssociatedControl(documentIndex, h.failingRules(other), h.fixInfo.SkipUserValues)
		for expr, fp := range candidate.YamlExpressions {
			for _, ac := range uncovered {
				if plannedFixWritesFailedPath(plannedFix{Path: fp.Path, Value: fp.Value}, h.failingRules(ac)) {
					rfi.YamlExpressions[expr] = fp
					break
				}
			}
		}
	}
}

// dropWrappedResources removes resources whose fix paths would not resolve
// against the document they were read from. A fix path is relative to its own
// resource, but the expression is evaluated at the document root, so the two
// only agree when the document is the resource. A manifest that wraps several
// resources in one document, kind: List being the usual case, breaks that: the
// paths are written to the wrapper and the file gains a spec block belonging to
// none of them.
//
// A file yielding fewer documents than the resources read from it is wrapped.
// The count comes from every resource the scan recorded, not from the failing
// ones: a List whose other members passed is still a List. A List of a single
// item has as many documents as resources, so its document is recognised by its
// shape instead. Genuine multi-document YAML has one document per resource and
// is untouched.
func (h *FixHandler) dropWrappedResources(ctx context.Context, resourcesToFix []ResourceFixInfo, resourcesPerFile map[string]int, resourcesPerDoc map[fileDocKey]int) []ResourceFixInfo {
	type fileDocInfo struct {
		checked     bool
		hasWrapped  bool
		totalDocs   int
		wrappedDocs map[int]bool
	}
	fileInfo := make(map[string]fileDocInfo, len(resourcesPerFile))
	for i := range resourcesToFix {
		// Multi-document wrapping is a property of a manifest file. An
		// in-memory resource has none, and its empty FilePath would otherwise
		// key every cluster resource together.
		if resourcesToFix[i].inMemory {
			continue
		}
		filePath := resourcesToFix[i].FilePath
		resources := resourcesPerFile[resourcesToFix[i].fileKey]
		if fileInfo[filePath].checked {
			continue
		}
		documents, wrappedDocs, err := inspectDocumentsWithRoot(ctx, filePath, h.sourceRoot)
		if err != nil {
			// Leave it to the apply step, which reports the parse error itself.
			continue
		}
		fileInfo[filePath] = fileDocInfo{
			checked:     true,
			hasWrapped:  resources > 1 && (documents < resources || len(wrappedDocs) > 0),
			totalDocs:   documents,
			wrappedDocs: wrappedDocs,
		}
	}

	kept := make([]ResourceFixInfo, 0, len(resourcesToFix))
	for i := range resourcesToFix {
		rfi := resourcesToFix[i]
		if rfi.inMemory {
			kept = append(kept, rfi)
			continue
		}
		info := fileInfo[rfi.FilePath]
		docCount := resourcesPerDoc[fileDocKey{rfi.fileKey, rfi.DocumentIndex}]
		isWrappedDoc := docCount > 1 || (info.checked && info.hasWrapped && (rfi.DocumentIndex < 0 || rfi.DocumentIndex >= info.totalDocs || info.wrappedDocs[rfi.DocumentIndex]))
		// The only resource of its file: a document index that no longer matches
		// is left to the apply step, which names the resource it expected.
		onlyItem := !isWrappedDoc && info.wrappedDocs[rfi.DocumentIndex]
		if !isWrappedDoc && !onlyItem {
			kept = append(kept, rfi)
			continue
		}

		reason := "skipped: the file declares several resources in one document or changed since the scan; re-scan if it changed"
		if onlyItem {
			reason = "skipped: the resource is an item of a list document (such as kind: List), which fix does not edit"
		}
		h.fixedControlsCount -= rfi.fixedCount
		h.withdrawFixedControls(rfi.fixedControls)
		h.withdrawPartialControls(rfi.failedControls)
		for _, unfixed := range rfi.failedControls {
			unfixed.Reason = reason
			h.unfixedControls = append(h.unfixedControls, unfixed)
		}
	}
	return kept
}

// PrepareHelmSuggestions collects fix guidance for resources whose Source is a
// Helm chart. We never auto-edit template files for these: the fix paths are
// keyed against rendered YAML, and the previous attempts at mapping rendered
// lines back to template lines (#1215/#1551/#1620/#1628) all foundered on
// range, conditionals, whitespace trimming, and partials. Instead we surface
// the rule's intent plus the .Values.* keys the template statically reads, so
// the user can edit values.yaml themselves.
func (h *FixHandler) PrepareHelmSuggestions(ctx context.Context) []HelmFixSuggestion {
	resourceIdToResource := h.buildResourcesMap()
	suggestions := make([]HelmFixSuggestion, 0)

	for _, result := range h.reportObj.Results {
		if !cautils.ResourceStatus(&h.reportObj.SummaryDetails, &result).IsFailed() {
			continue
		}
		resourceObj := resourceIdToResource[result.ResourceID]
		if resourceObj == nil || resourceObj.Source == nil {
			continue
		}
		if resourceObj.Source.FileType != reporthandling.SourceTypeHelmChart {
			continue
		}

		var fixPaths, manualFixPaths []armotypes.FixPath
		for i := range result.AssociatedControls {
			ac := &result.AssociatedControls[i]
			if !cautils.ControlStatus(&h.reportObj.SummaryDetails, ac).IsFailed() || !h.controls.selects(ac.GetID()) {
				continue
			}
			for _, rule := range ac.ResourceAssociatedRules {
				if !cautils.RuleStatus(&h.reportObj.SummaryDetails, ac.GetID(), &rule).IsFailed() {
					continue
				}
				for _, rp := range rule.Paths {
					if rp.FixPath.Path == "" {
						continue
					}
					if needsUserValue(rp.FixPath.Value) && h.fixInfo.SkipUserValues {
						manualFixPaths = append(manualFixPaths, rp.FixPath)
						continue
					}
					fixPaths = append(fixPaths, rp.FixPath)
				}
			}
		}
		if len(fixPaths) == 0 && len(manualFixPaths) == 0 {
			continue
		}

		allowedBasePath := ""
		var helmOpts cautils.HelmValueOptions
		if h.fixInfo != nil {
			allowedBasePath = h.fixInfo.BasePath
			helmOpts = h.fixInfo.HelmValueOptions
		}

		suggestions = append(suggestions, HelmFixSuggestion{
			Resource:         resourceObj,
			ChartPath:        resourceObj.Source.HelmPath,
			ChartName:        resourceObj.Source.HelmChartName,
			TemplateFile:     resourceObj.Source.HelmTemplateFile,
			ValuesPaths:      resourceObj.Source.HelmValuesPaths,
			ValuesScope:      helmValuesScope(resourceObj.Source.HelmPath, resourceObj.Source.RelativePath),
			FixPaths:         fixPaths,
			ManualFixPaths:   manualFixPaths,
			AllowedBasePath:  allowedBasePath,
			HelmValueOptions: helmOpts,
		})
	}
	return suggestions
}

// ExportableHelmSuggestions returns the suggestions that hold at least one edit
// with a known value. Only these may feed --output-helm-values and
// --output-kustomize; a suggestion with manual edits alone is guidance to print.
func ExportableHelmSuggestions(suggestions []HelmFixSuggestion) []HelmFixSuggestion {
	exportable := make([]HelmFixSuggestion, 0, len(suggestions))
	for _, s := range suggestions {
		if len(s.FixPaths) > 0 {
			exportable = append(exportable, s)
		}
	}
	return exportable
}

// PrintHelmSuggestions renders the Helm fix guidance to the logger. It is
// always print-only — we never write edits for Helm sources because we cannot
// guarantee the .Values key for a given fix path. The user opens values.yaml
// and applies the change deliberately.
func (h *FixHandler) PrintHelmSuggestions(suggestions []HelmFixSuggestion) {
	if len(suggestions) == 0 {
		return
	}
	logger.L().Info(h.formatHelmSuggestions(suggestions))
}

func (h *FixHandler) formatHelmSuggestions(suggestions []HelmFixSuggestion) string {
	if len(suggestions) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\nHelm-rendered resources cannot be patched in place. Suggested values.yaml edits:\n\n")

	var hasContainerWorkload bool
	for _, s := range suggestions {
		if s.Resource != nil && len(getContainersFromObj(s.Resource.GetObject())) > 0 {
			hasContainerWorkload = true
			break
		}
	}
	if hasContainerWorkload {
		sb.WriteString("(Note: Kustomize patch generation via --output-kustomize declines container resources from ordinary scan reports because environment configuration is redacted and programmatic scan-time provenance is not supplied through the ordinary producer.)\n\n")
	}
	for _, s := range suggestions {
		fmt.Fprintf(&sb, "Chart: %s (%s)\n", s.ChartName, s.ChartPath)
		if s.TemplateFile != "" {
			fmt.Fprintf(&sb, "Template: %s\n", s.TemplateFile)
		}
		if s.Resource != nil {
			fmt.Fprintf(&sb, "Resource: %s/%s\n", s.Resource.GetKind(), s.Resource.GetName())
		}
		if len(s.FixPaths) > 0 {
			sb.WriteString("Required changes (rendered-YAML paths):\n")
			for i, fp := range s.FixPaths {
				fmt.Fprintf(&sb, "\t%d) %s = %s\n", i+1, fp.Path, fp.Value)
			}
		}
		if len(s.ManualFixPaths) > 0 {
			sb.WriteString("Changes that need your own value (rendered-YAML paths, replace each <placeholder>):\n")
			for i, fp := range s.ManualFixPaths {
				fmt.Fprintf(&sb, "\t%d) %s = %s\n", i+1, fp.Path, fp.Value)
			}
		}
		correlated := CorrelateFixPathsWithValues(s.FixPaths, s.ValuesPaths)
		correlatedFixPaths := make(map[string]bool)
		correlatedValuesKeys := make(map[string]bool)
		if len(correlated) > 0 {
			sb.WriteString("Correlated .Values edits:\n")
			for _, c := range correlated {
				correlatedFixPaths[c.FixPath] = true
				correlatedValuesKeys[c.ValuesPath] = true
				fmt.Fprintf(&sb, "\t- .Values.%s = %s\n", c.ValuesPath, c.Value)
			}
			if proposedYAML, err := GenerateProposedValuesYAML(correlated); err == nil && proposedYAML != "" {
				sb.WriteString("Proposed values.yaml structure:\n")
				for _, line := range strings.Split(proposedYAML, "\n") {
					fmt.Fprintf(&sb, "\t%s\n", line)
				}
			}
		}

		if len(s.ValuesPaths) > 0 {
			hasUncorrelatedFixPaths := len(correlatedFixPaths) < len(s.FixPaths) || len(s.ManualFixPaths) > 0
			if hasUncorrelatedFixPaths {
				var candidatesToShow []string
				for _, v := range s.ValuesPaths {
					vClean := cleanValuesPath(v)
					if !correlatedValuesKeys[vClean] {
						candidatesToShow = append(candidatesToShow, vClean)
					}
				}
				if len(candidatesToShow) == 0 {
					for _, v := range s.ValuesPaths {
						candidatesToShow = append(candidatesToShow, cleanValuesPath(v))
					}
				}
				sb.WriteString("Candidate .Values keys referenced by this template:\n")
				for _, v := range candidatesToShow {
					fmt.Fprintf(&sb, "\t- .Values.%s\n", v)
				}
				if len(s.ManualFixPaths) > 0 {
					// The traced keys may have nothing to do with a field the template does not render yet.
					sb.WriteString("Edit one of these in values.yaml, or the template itself if none of them sets the field.\n")
				} else {
					sb.WriteString("Edit one of these in values.yaml to satisfy the change above.\n")
				}
			}
		} else {
			sb.WriteString("(No .Values.* references could be statically traced for this template — edit the template directly.)\n")
		}
		sb.WriteString("\n------\n")
	}
	return sb.String()
}

// UnfixedControls returns the failed (resource, control) tuples discovered during
// the most recent call to PrepareResourcesToFix that the fixer did not auto-remediate.
func (h *FixHandler) UnfixedControls() []UnfixedControl {
	return dedupUnfixedControlsForAccounting(h.unfixedControls)
}

// FixedControlsCount returns the number of failed (resource, control) tuples that
// the fixer produced at least one yaml edit for during the most recent call to
// PrepareResourcesToFix.
func (h *FixHandler) FixedControlsCount() int {
	return h.fixedControlsCount
}

// Phase tells PrintUnfixedControls whether the fixer has already written the
// planned changes to disk or is still in a planning state (dry-run, declined
// confirm, partial apply). The summary line phrases the verb accordingly.
type Phase int

const (
	// PhasePlanned: fixes have been planned but not (fully) written. Use for
	// --dry-run, declined confirm, and partial-apply paths.
	PhasePlanned Phase = iota
	// PhaseApplied: every planned fix was successfully written to disk.
	PhaseApplied
)

// dedupUnfixedControlsForDisplay returns a deduplicated copy of the unfixed controls
// slice, using ControlID|Kind/Name|FilePath as the dedup key. This intentionally
// collapses same-named resources across namespaces to match the printer's display limitations.
func dedupUnfixedControlsForDisplay(controls []UnfixedControl) []UnfixedControl {
	seen := make(map[string]bool, len(controls))
	out := make([]UnfixedControl, 0, len(controls))
	for _, u := range controls {
		key := u.ControlID + "|" + u.ResourceKind + "/" + u.ResourceName + "|" + u.FilePath
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u)
	}
	return out
}

// dedupUnfixedControlsForAccounting returns a deduplicated copy of the unfixed controls
// slice, using a strict identity key. This deduplicates identical failures for the exact
// same resource instance without collapsing visually similar resources.
func dedupUnfixedControlsForAccounting(controls []UnfixedControl) []UnfixedControl {
	seen := make(map[string]bool, len(controls))
	out := make([]UnfixedControl, 0, len(controls))
	for _, u := range controls {
		key := u.ControlID + "|" + u.ResourceID + "|" + fmt.Sprint(u.DocumentIndex) + "|" + u.FilePath
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u)
	}
	return out
}

var (
	isTerminal       = isatty.IsTerminal
	isCygwinTerminal = isatty.IsCygwinTerminal
)

// resolveColorLevel determines the ANSI color level to use for fix output.
// NO_COLOR and FORCE_COLOR decide first (see termcolor.EnvLevel), then
// TERM=dumb disables automatic color, and otherwise it falls back to
// dual-stream (stdout + stderr) TTY detection.
func resolveColorLevel() gchalk.ColorLevel {
	if level, ok := termcolor.EnvLevel(); ok {
		return level
	}
	if os.Getenv("TERM") == "dumb" {
		return gchalk.LevelNone
	}

	// Terminal detection: color is enabled only if both stdout and stderr are attached to a terminal.
	if (isTerminal(os.Stdout.Fd()) || isCygwinTerminal(os.Stdout.Fd())) &&
		(isTerminal(os.Stderr.Fd()) || isCygwinTerminal(os.Stderr.Fd())) {
		return gchalk.LevelBasic
	}

	return gchalk.LevelNone
}

// colorBuilder returns a gchalk.Builder whose level matches the resolved color policy,
// avoiding reliance on gchalk's process-startup global level which disables color if NO_COLOR="" is set.
func colorBuilder() *gchalk.Builder {
	return gchalk.New(gchalk.ForceLevel(resolveColorLevel()))
}

func shouldColor() bool {
	return resolveColorLevel() != gchalk.LevelNone
}

// PrintUnfixedControls logs the failed (resource, control) tuples that require
// manual remediation, deduplicating entries across multiple identical failures.
// The verb on the summary line reflects phase: "Auto-fixed" only when every
// planned fix was actually written; otherwise "Would auto-fix".
func (h *FixHandler) PrintUnfixedControls(phase Phase) {
	if len(h.unfixedControls) == 0 {
		return
	}

	logger.L().Warning(h.formatUnfixedControls(phase))
}

func (h *FixHandler) formatUnfixedControls(phase Phase) string {
	return h.formatUnfixedControlsWithBuilder(phase, colorBuilder())
}

func (h *FixHandler) formatUnfixedControlsWithColor(phase Phase, colored bool) string {
	level := gchalk.LevelNone
	if colored {
		level = gchalk.LevelBasic
	}
	return h.formatUnfixedControlsWithBuilder(phase, gchalk.New(gchalk.ForceLevel(level)))
}

func (h *FixHandler) formatUnfixedControlsWithBuilder(phase Phase, chalk *gchalk.Builder) string {
	if len(h.unfixedControls) == 0 {
		return ""
	}

	accountingRecords := dedupUnfixedControlsForAccounting(h.unfixedControls)
	totalFailed := h.fixedControlsCount + len(accountingRecords)

	deduped := dedupUnfixedControlsForDisplay(h.unfixedControls)
	var sb strings.Builder
	verb := "Would auto-fix"
	if phase == PhaseApplied {
		verb = "Auto-fixed"
	}
	fmt.Fprintf(&sb, "%s %d of %d flagged control instances. The following require manual remediation:\n",
		verb, h.fixedControlsCount, totalFailed)

	for _, u := range deduped {
		location := u.FilePath
		if location == "" {
			location = "<unknown>"
		}
		fmt.Fprintf(&sb, "  - %s %s on %s/%s (%s) — %s\n",
			chalk.WithBrightCyan().Bold(u.ControlID),
			u.ControlName,
			u.ResourceKind,
			u.ResourceName,
			chalk.Yellow(location),
			chalk.Red(u.Reason))
	}

	return sb.String()
}

func (h *FixHandler) PrintExpectedChanges(resourcesToFix []ResourceFixInfo) {
	logger.L().Info(h.formatExpectedChanges(resourcesToFix))
}

func (h *FixHandler) formatExpectedChanges(resourcesToFix []ResourceFixInfo) string {
	return formatExpectedChangesWithBuilder(resourcesToFix, colorBuilder())
}

func formatExpectedChangesWithColor(resourcesToFix []ResourceFixInfo, colored bool) string {
	level := gchalk.LevelNone
	if colored {
		level = gchalk.LevelBasic
	}
	return formatExpectedChangesWithBuilder(resourcesToFix, gchalk.New(gchalk.ForceLevel(level)))
}

func formatExpectedChangesWithBuilder(resourcesToFix []ResourceFixInfo, chalk *gchalk.Builder) string {
	var sb strings.Builder
	sb.WriteString("The following changes will be applied:\n")

	for _, resourceFixInfo := range resourcesToFix {
		// A cluster resource has no file. Printing an empty "File:" line reads
		// as a bug, so name where the resource actually came from instead.
		var resNamespace string
		var resName, resKind string
		if resourceFixInfo.Resource != nil {
			resNamespace = resourceFixInfo.Resource.GetNamespace()
			resName = resourceFixInfo.Resource.GetName()
			resKind = resourceFixInfo.Resource.GetKind()
		}

		switch {
		case resourceFixInfo.inMemory && resNamespace != "":
			fmt.Fprintf(&sb, "%s %s\n",
				chalk.WithBrightCyan().Bold("Source:"),
				chalk.BrightWhite(fmt.Sprintf("cluster, namespace %s", resNamespace)))
		case resourceFixInfo.inMemory:
			fmt.Fprintf(&sb, "%s %s\n",
				chalk.WithBrightCyan().Bold("Source:"),
				chalk.BrightWhite("cluster"))
		case resourceFixInfo.isKustomizeOverlay:
			fmt.Fprintf(&sb, "%s %s\n",
				chalk.WithBrightCyan().Bold("Kustomize overlay:"),
				chalk.BrightWhite(resourceFixInfo.kustomizeOverlayDir))
			if resourceFixInfo.reportedPath != "" {
				fmt.Fprintf(&sb, "%s %s\n",
					chalk.WithBrightCyan().Bold("Target manifest:"),
					chalk.BrightWhite(resourceFixInfo.reportedPath))
			}
			if resNamespace != "" {
				fmt.Fprintf(&sb, "%s %s\n",
					chalk.WithBrightCyan().Bold("Namespace:"),
					chalk.BrightWhite(resNamespace))
			}
		default:
			fmt.Fprintf(&sb, "%s %s\n",
				chalk.WithBrightCyan().Bold("File:"),
				chalk.BrightWhite(resourceFixInfo.FilePath))
			if resNamespace != "" {
				fmt.Fprintf(&sb, "%s %s\n",
					chalk.WithBrightCyan().Bold("Namespace:"),
					chalk.BrightWhite(resNamespace))
			}
			fmt.Fprintf(&sb, "%s %s\n",
				chalk.WithBrightCyan().Bold("Document index:"),
				chalk.BrightWhite(strconv.Itoa(resourceFixInfo.DocumentIndex)))
		}

		fmt.Fprintf(&sb, "%s %s\n",
			chalk.WithBrightCyan().Bold("Resource:"),
			chalk.BrightWhite(resName))
		fmt.Fprintf(&sb, "%s %s\n",
			chalk.WithBrightCyan().Bold("Kind:"),
			chalk.BrightWhite(resKind))
		sb.WriteString(chalk.Bold("Changes:") + "\n")

		paths := make([]plannedFix, 0, len(resourceFixInfo.YamlExpressions))
		for expression, fixPath := range resourceFixInfo.YamlExpressions {
			paths = append(paths, plannedFix{Path: fixPath.Path, Value: fixPath.Value, Remove: isRemoval(expression)})
		}
		sort.Slice(paths, func(i, j int) bool {
			return paths[i].Path < paths[j].Path
		})

		i := 1
		for _, fixPath := range paths {
			if fixPath.Remove {
				fmt.Fprintf(&sb, "\t%d) remove %s\n", i, chalk.BrightYellow(fixPath.Path))
			} else {
				fmt.Fprintf(&sb, "\t%d) %s = %s\n", i,
					chalk.BrightYellow(fixPath.Path),
					chalk.BrightGreen(fixPath.Value))
			}
			i++
		}
		sb.WriteString("\n------\n")
	}

	return sb.String()
}

// ApplyChanges writes the planned fixes. By default each manifest is rewritten
// in place. With FixInfo.OutputDir set, the fixed content goes to a copy under
// that directory instead (see OutputPaths) and the source is left untouched.
func (h *FixHandler) ApplyChanges(ctx context.Context, resourcesToFix []ResourceFixInfo) (int, []error) {
	updatedFiles := make(map[string]bool)
	errors := make([]error, 0)

	// Resolved in full before the first write, so a destination that cannot be
	// honoured fails the run with nothing written rather than part-way through.
	var outputPaths map[string]string
	var output *outputTree
	if h.fixInfo != nil && h.fixInfo.OutputDir != "" {
		var err error
		if outputPaths, err = h.OutputPaths(resourcesToFix); err != nil {
			return 0, []error{err}
		}
		if output, err = openOutputTree(h.fixInfo.OutputDir); err != nil {
			return 0, []error{err}
		}
		defer output.close()
	}

	fixesByFile := make(map[string][]ResourceFixInfo)
	overlayFixesByDir := make(map[string][]ResourceFixInfo)
	for _, fix := range resourcesToFix {
		if fix.isKustomizeOverlay {
			overlayFixesByDir[fix.kustomizeOverlayDir] = append(overlayFixesByDir[fix.kustomizeOverlayDir], fix)
		} else if !fix.inMemory {
			fixesByFile[fix.FilePath] = append(fixesByFile[fix.FilePath], fix)
		}
	}

	overlayDirs := make([]string, 0, len(overlayFixesByDir))
	for dir := range overlayFixesByDir {
		overlayDirs = append(overlayDirs, dir)
	}
	sort.Strings(overlayDirs)

	type overlayExecution struct {
		dir            string
		fixes          []ResourceFixInfo
		plan           *overlayFixPlan
		destOverlayDir string
	}
	overlayExecutions := make([]overlayExecution, 0, len(overlayDirs))
	for _, dir := range overlayDirs {
		fixes := overlayFixesByDir[dir]
		if err := h.checkOverlayProfileImages(ctx, fixes); err != nil {
			errors = append(errors, fmt.Errorf("failed to plan kustomize overlay fixes in %s: %w", dir, err))
			continue
		}
		plan, err := planOverlayChanges(dir, fixes, h.sourceRoot)
		if err != nil {
			errors = append(errors, fmt.Errorf("failed to plan kustomize overlay fixes in %s: %w", dir, err))
			continue
		}

		var destOverlayDir string
		if output != nil {
			destOverlayDir = h.overlayDestination(output.dir, outputPaths, plan)
		}

		overlayExecutions = append(overlayExecutions, overlayExecution{
			dir:            dir,
			fixes:          fixes,
			plan:           plan,
			destOverlayDir: destOverlayDir,
		})
	}

	if output != nil {
		sources := make([]string, 0, len(resourcesToFix))
		for i := range resourcesToFix {
			if !resourcesToFix[i].inMemory {
				sources = append(sources, resourcesToFix[i].FilePath)
			}
		}
		scanned := h.scannedFiles(sources...)
		for _, exec := range overlayExecutions {
			for _, patch := range exec.plan.patches {
				destPatchPath := filepath.Join(exec.destOverlayDir, "patches", patch.fileName)
				if overwritten, ok := scanned.overwritesScannedManifest(destPatchPath); ok {
					return 0, []error{fmt.Errorf("output directory %q holds scanned manifests: writing overlay patch %q would overwrite %q. Choose a directory outside the scanned ones, or omit --output-dir to fix the manifests in place", h.fixInfo.OutputDir, sanitizeForLog(destPatchPath), sanitizeForLog(overwritten))}
				}
				for origPath, ordinaryDest := range outputPaths {
					destClean := filepath.Clean(destPatchPath)
					ordClean := filepath.Clean(ordinaryDest)
					if ordClean == destClean || isLexicallyWithin(destClean, ordClean) || isLexicallyWithin(ordClean, destClean) {
						return 0, []error{fmt.Errorf("conflict: overlay patch destination %q conflicts with ordinary output destination for %q", sanitizeForLog(destPatchPath), sanitizeForLog(origPath))}
					}
				}
			}
			if exec.plan.updatedKust != exec.plan.originalKust || len(exec.plan.patches) > 0 {
				destKustPath := filepath.Join(exec.destOverlayDir, exec.plan.kustFileName)
				if overwritten, ok := scanned.overwritesScannedManifest(destKustPath); ok {
					return 0, []error{fmt.Errorf("output directory %q holds scanned manifests: writing %s %q would overwrite %q. Choose a directory outside the scanned ones, or omit --output-dir to fix the manifests in place", h.fixInfo.OutputDir, exec.plan.kustFileName, sanitizeForLog(destKustPath), sanitizeForLog(overwritten))}
				}
				for origPath, ordinaryDest := range outputPaths {
					destClean := filepath.Clean(destKustPath)
					ordClean := filepath.Clean(ordinaryDest)
					if origPath != exec.plan.kustFile && (ordClean == destClean || isLexicallyWithin(destClean, ordClean) || isLexicallyWithin(ordClean, destClean)) {
						return 0, []error{fmt.Errorf("conflict: overlay %s destination %q conflicts with ordinary output destination for %q", exec.plan.kustFileName, sanitizeForLog(destKustPath), sanitizeForLog(origPath))}
					}
				}
			}
		}
	}

	for path, fixes := range fixesByFile {
		if err := applyFileChanges(ctx, path, fixes, output, outputPaths[path], h.sourceRoot); err != nil {
			errors = append(errors, fmt.Errorf("failed to fix file %s: %w", path, err))
			continue
		}
		updatedFiles[path] = true
	}

	for _, exec := range overlayExecutions {
		if err := applyKustomizeOverlayChanges(ctx, exec.plan, output, exec.destOverlayDir, h.sourceRoot); err != nil {
			errors = append(errors, fmt.Errorf("failed to apply kustomize overlay fixes in %s: %w", exec.dir, err))
			continue
		}
		if exec.plan.hasModifications(output != nil) {
			for _, fix := range exec.fixes {
				updatedFiles[fix.FilePath] = true
			}
		}
	}

	return len(updatedFiles), errors
}

// overlayDestination is the directory an overlay's files are written to under
// outputDir: next to the overlay's own fixed copy when the kustomization file
// is one of them, otherwise beside the overlay's path under outputDir.
func (h *FixHandler) overlayDestination(outputDir string, outputPaths map[string]string, plan *overlayFixPlan) string {
	if destKustPath, ok := outputPaths[plan.kustFile]; ok {
		return filepath.Dir(destKustPath)
	}
	if sharedRoot, sErr := h.sharedScanRoot(); sErr == nil {
		if rel, rErr := filepath.Rel(sharedRoot, plan.overlayDir); rErr == nil {
			return filepath.Join(outputDir, rel)
		}
	}
	return filepath.Join(outputDir, filepath.Base(plan.overlayDir))
}

// PlannedOverlayPatchFiles returns the files ApplyChanges writes for Kustomize
// overlay fixes under --output-dir: every patch file, and the updated
// kustomization file when it changes. It plans without writing, so a caller can
// refuse a destination that another output of the same run already uses before
// any file is written.
func (h *FixHandler) PlannedOverlayPatchFiles(resourcesToFix []ResourceFixInfo) ([]string, error) {
	if h.fixInfo == nil || h.fixInfo.OutputDir == "" {
		return nil, nil
	}
	outputPaths, err := h.OutputPaths(resourcesToFix)
	if err != nil {
		return nil, err
	}
	overlayFixesByDir := make(map[string][]ResourceFixInfo)
	for _, fix := range resourcesToFix {
		if fix.isKustomizeOverlay {
			overlayFixesByDir[fix.kustomizeOverlayDir] = append(overlayFixesByDir[fix.kustomizeOverlayDir], fix)
		}
	}
	dirs := make([]string, 0, len(overlayFixesByDir))
	for dir := range overlayFixesByDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	outputDir := filepath.Clean(h.fixInfo.OutputDir)
	planned := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		plan, err := planOverlayChanges(dir, overlayFixesByDir[dir], h.sourceRoot)
		if err != nil {
			return nil, fmt.Errorf("failed to plan kustomize overlay fixes in %s: %w", dir, err)
		}
		destOverlayDir := h.overlayDestination(outputDir, outputPaths, plan)
		for _, patch := range plan.patches {
			planned = append(planned, filepath.Join(destOverlayDir, "patches", patch.fileName))
		}
		if plan.updatedKust != plan.originalKust || len(plan.patches) > 0 {
			planned = append(planned, filepath.Join(destOverlayDir, plan.kustFileName))
		}
	}
	return planned, nil
}

func applyFileChanges(ctx context.Context, path string, fixes []ResourceFixInfo, output *outputTree, destination string, sourceRoot *os.Root) (err error) {
	flags := os.O_RDONLY
	if output == nil {
		flags = os.O_RDWR
	}
	cleanPath := filepath.Clean(path)
	reportedPath := cleanPath
	if absPath, absErr := filepath.Abs(cleanPath); absErr == nil {
		reportedPath = absPath
	}
	var preStat os.FileInfo
	var rel string
	if sourceRoot != nil {
		if err := verifyRootPath(sourceRoot); err != nil {
			return fmt.Errorf("error opening manifest: %w", err)
		}
		rel, err = pathRelativeToRoot(sourceRoot, reportedPath)
		if err != nil {
			return fmt.Errorf("error opening manifest: %w", err)
		}
		preStat, err = sourceRoot.Stat(rel)
	} else {
		preStat, err = os.Stat(cleanPath)
	}
	if err != nil {
		return fmt.Errorf("error opening manifest: %w", err)
	}
	if preStat.IsDir() {
		return fmt.Errorf("%q is a directory, not a file: %w", path, ErrManifestNotRegular)
	}
	if !preStat.Mode().IsRegular() {
		return fmt.Errorf("%w: %q", ErrManifestNotRegular, path)
	}

	var file *os.File
	if sourceRoot != nil {
		file, err = sourceRoot.OpenFile(rel, flags|syscall.O_NONBLOCK, 0)
	} else {
		file, err = os.OpenFile(cleanPath, flags|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return fmt.Errorf("error opening manifest: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("error closing manifest: %w", closeErr)
		}
	}()

	snapshot, err := file.Stat()
	if err != nil {
		return fmt.Errorf("error checking manifest: %w", err)
	}
	if snapshot.IsDir() {
		return fmt.Errorf("%q is a directory, not a file: %w", path, ErrManifestNotRegular)
	}
	if !snapshot.Mode().IsRegular() {
		return fmt.Errorf("%w: %q", ErrManifestNotRegular, path)
	}

	limit := getMaxManifestSize()
	if snapshot.Size() > limit {
		return fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, path, limit)
	}

	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return fmt.Errorf("error reading manifest: %w", err)
	}
	if int64(len(content)) > limit {
		return fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, path, limit)
	}

	fixedContent, err := applyFixToManifest(ctx, path, content, fixes)
	if err != nil {
		return err
	}
	if output == nil {
		return writeFixesToFileWithRoot(file, snapshot, fixedContent, sourceRoot, reportedPath)
	}
	if err := verifyManifestSnapshotWithRoot(file, snapshot, sourceRoot, reportedPath); err != nil {
		return err
	}
	return output.write(destination, fixedContent, snapshot.Mode().Perm())
}

// OutputPaths maps every manifest ApplyChanges would rewrite to the path its
// fixed copy is written to under FixInfo.OutputDir. The output tree recreates
// the scanned one, so nested directories survive and a multi-document file
// stays one file:
//   - with a single scan root (a git repository, or a single input) a manifest
//     keeps the path the report recorded for it, relative to that root.
//   - with several roots (a multi-input scan outside git) it keeps its path
//     below the directory the roots share. Each root's recorded paths start
//     afresh, so two inputs that both hold a deploy.yaml would otherwise both
//     claim fixed/deploy.yaml (#4042).
//
// The layout is decided by the scan, through scanRoots, and not by the files
// being written: a later run of the same scan that fixes fewer files, or
// selects fewer controls, writes into the same tree.
//
// It refuses, before anything is written, a plan that could not do what the
// flag promises:
//   - a destination outside the output directory. The relative path is report
//     input, the same field resolveResourceSource containment-checks on the
//     source side.
//   - a destination that is a scanned manifest: its own source, when the
//     output directory is the scanned directory, or any other manifest the
//     scan read, when the output directory overlaps a scanned root. Writing
//     there replaces a manifest, the one outcome --output-dir exists to avoid.
//     The comparison is by file as well as by path, and covers manifests with
//     nothing to fix.
//   - two manifests that map to the same destination, as the inputs of a
//     multi-input scan can when they share file names. One copy would silently
//     replace the other.
func (h *FixHandler) OutputPaths(resourcesToFix []ResourceFixInfo) (map[string]string, error) {
	if h.fixInfo == nil || h.fixInfo.OutputDir == "" {
		return nil, fmt.Errorf("no output directory was given")
	}
	outputDir := filepath.Clean(h.fixInfo.OutputDir)

	sharedRoot, err := h.sharedScanRoot()
	if err != nil {
		return nil, err
	}

	// Every manifest the scan read, not only the ones being fixed: an output
	// directory that overlaps a scanned root can map one manifest's copy onto
	// another manifest, which may have nothing to fix. The sources being fixed
	// are added in case the report does not list them as resources.
	sources := make([]string, 0, len(resourcesToFix))
	for i := range resourcesToFix {
		if !resourcesToFix[i].inMemory {
			sources = append(sources, resourcesToFix[i].FilePath)
		}
	}
	scanned := h.scannedFiles(sources...)

	destinations := make(map[string]string)
	claimedBy := make(map[string]string)
	for i := range resourcesToFix {
		resource := &resourcesToFix[i]
		if resource.inMemory {
			continue
		}
		source := resource.FilePath
		if _, planned := destinations[source]; planned {
			continue
		}

		relativePath, err := manifestRelativePath(resource, sharedRoot)
		if err != nil {
			return nil, err
		}
		destination := filepath.Join(outputDir, relativePath)

		if rel, err := filepath.Rel(outputDir, destination); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("refusing to write %q outside the output directory %q", sanitizeForLog(relativePath), outputDir)
		}
		if overwritten, ok := scanned.overwritesScannedManifest(destination); ok {
			return nil, fmt.Errorf("output directory %q holds scanned manifests: writing the fixed copy of %q there would overwrite %q. Choose a directory outside the scanned ones, or omit --output-dir to fix the manifests in place", outputDir, sanitizeForLog(source), sanitizeForLog(overwritten))
		}
		if other, claimed := claimedBy[destination]; claimed {
			return nil, fmt.Errorf("%q and %q would both be written to %q; fix them in separate runs", sanitizeForLog(other), sanitizeForLog(source), destination)
		}

		destinations[source] = destination
		claimedBy[destination] = source
	}
	return destinations, nil
}

// manifestRelativePath is where a manifest sits in the tree OutputPaths
// recreates, and in an exported patch: below the scan's shared root when it has
// one, otherwise the path the report recorded for it.
func manifestRelativePath(resource *ResourceFixInfo, sharedRoot string) (string, error) {
	source := resource.FilePath
	if sharedRoot != "" {
		rel, err := filepath.Rel(sharedRoot, source)
		if err != nil || !isLexicallyWithin(sharedRoot, source) {
			return "", fmt.Errorf("cannot place %q below the scanned inputs' shared directory %q", sanitizeForLog(source), sharedRoot)
		}
		return rel, nil
	}
	if resource.relativePath == "" {
		return filepath.Base(source), nil
	}
	return resource.relativePath, nil
}

// isPathContained reports whether target resolves to a path inside base,
// preventing a resource path from the (untrusted) scan report from escaping
// the local scan directory. Both operands are resolved with
// filepath.EvalSymlinks before comparing: filepath.Rel alone is purely
// lexical and never touches the filesystem, so a symlink inside base that
// points outside it - or a dangling symlink - would otherwise be reported as
// "contained" even though the file it actually reads/writes lives elsewhere,
// or doesn't resolve at all. Resolution failure (nonexistent path, dangling
// symlink, permission error) is treated as not contained rather than
// silently allowed.
func isPathContained(base, target string) bool {
	return pathcontainment.IsPathContained(base, target)
}

// sanitizeForLog strips ASCII control characters (including \r and \n) from
// report-derived strings before they are interpolated into a log message.
// The default CLI logger prints messages as plain text, so an
// attacker-controlled resource path or resource ID containing "\r\n" could
// otherwise forge additional, spoofed-looking log lines.
func sanitizeForLog(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func (h *FixHandler) getFilePathAndIndex(filePathWithIndex string) (filePath string, documentIndex int, err error) {
	volume := filepath.VolumeName(filePathWithIndex)
	pathWithoutVolume := filePathWithIndex[len(volume):]

	lastColon := strings.LastIndex(pathWithoutVolume, ":")
	if lastColon == -1 {
		return "", 0, fmt.Errorf("expected to find ':' in file path")
	}
	lastColon += len(volume)

	filePath = filePathWithIndex[:lastColon]
	indexStr := filePathWithIndex[lastColon+1:]

	documentIndex, err = strconv.Atoi(indexStr)
	if err != nil {
		return "", 0, err
	}

	return filePath, documentIndex, nil
}

func ApplyFixToContent(ctx context.Context, yamlAsString, yamlExpression string) (fixedString string, err error) {
	return (YAMLTreeEditor{}).Apply(ctx, yamlAsString, yamlExpression)
}

// isFixableSourceType reports whether the scan parsed a file the fix engine can
// rewrite. Helm-rendered resources carry their own type and are handled by
// PrepareHelmSuggestions instead.
func isFixableSourceType(fileType string) bool {
	return fileType == reporthandling.SourceTypeYaml || fileType == reporthandling.SourceTypeJson || fileType == reporthandling.SourceTypeKustomizeDirectory
}

// applyFixToManifest fixes a manifest as read from disk and returns it in the
// encoding it came in. The scan decodes UTF-16 before reading a manifest, so
// the editor has to work on the same text.
func applyFixToManifest(ctx context.Context, filePath string, content []byte, fixes []ResourceFixInfo) (string, error) {
	text, err := textencoding.DecodeUTF16(content)
	if err != nil {
		return "", fmt.Errorf("error decoding manifest %q: %w", filePath, err)
	}
	fixed, err := applyFixToFileContent(ctx, filePath, string(text), fixes)
	if err != nil {
		return "", err
	}
	return textencoding.EncodeLike(fixed, content)
}

// applyFixToFileContent rewrites one file, keeping it in the format it was
// written in. Emitting YAML into a .json manifest would break every tool that
// reads it back. A JSON manifest is edited in place first as well, so what the
// fixes don't touch stays as it was written: re-encoding it rounds an integer
// above 2^53. A field a fix adds is written as JSON. The file is re-encoded
// only when the in-place edit fails or isn't JSON, as when the editor can't
// read the file (a "\/" escape) or a new string needs an escape JSON lacks.
func applyFixToFileContent(ctx context.Context, filePath, content string, fixes []ResourceFixInfo) (string, error) {
	if isJSONSource(filePath) {
		bom, content := cutUTF8BOM(content)
		fixed, err := applyFixToJSONFileContent(ctx, content, fixes)
		if err != nil {
			return "", err
		}
		return bom + fixed, nil
	}
	patched, _, err := (YAMLTreeEditor{}).ApplyFixes(ctx, content, fixes)
	return patched, err
}

// applyFixToJSONFileContent is applyFixToFileContent for a JSON manifest
// without a byte order mark.
func applyFixToJSONFileContent(ctx context.Context, content string, fixes []ResourceFixInfo) (string, error) {
	if patched, _, err := (YAMLTreeEditor{}).ApplyFixes(ctx, content, fixes); err == nil && json.Valid([]byte(patched)) {
		return patched, nil
	}
	expression := strings.Join(fileFixExpressions(fixes), " | ")
	return applyFixToJSONContent(ctx, content, expression, fixes)
}

// utf8BOM is the UTF-8 byte order mark. Windows editors and PowerShell's
// Out-File -Encoding utf8 start a file with it.
const utf8BOM = "\ufeff"

// cutUTF8BOM splits a leading UTF-8 byte order mark from content. The mark is
// not part of the JSON text: the scan skips it (readJsonFile), but the JSON
// validity check and yq's JSON decoder reject it at the first byte, so a fix
// to a JSON manifest saved with one failed. The caller puts the mark back on
// the fixed text, so the file keeps the encoding it was written in.
func cutUTF8BOM(content string) (bom, rest string) {
	if strings.HasPrefix(content, utf8BOM) {
		return utf8BOM, content[len(utf8BOM):]
	}
	return "", content
}

// ApplyFixesInPlace patches content, read from filePath, in memory and returns
// it with the expressions in apply order. The source is edited in place, so
// untouched text stays byte for byte. A JSON manifest stays JSON: a field an
// edit adds is written as JSON, and the document is re-encoded when the edit
// still isn't JSON or the editor cannot read it, as with the \/ escape that YAML
// rejects. An edit the editor refuses, or a canceled one, is an error.
func ApplyFixesInPlace(ctx context.Context, filePath, content string, fixes []ResourceFixInfo) (string, []string, error) {
	if !isJSONSource(filePath) {
		return (YAMLTreeEditor{}).ApplyFixes(ctx, content, fixes)
	}
	bom, content := cutUTF8BOM(content)
	patched, expressions, err := (YAMLTreeEditor{}).ApplyFixes(ctx, content, fixes)
	unreadable := errors.Is(err, errUnreadableYAML)
	if unreadable {
		// The evaluator pads a list up to an index that is not there, so the
		// editor's refusals are asked for first, on a copy it can read.
		err = checkJSONFixes(ctx, content, fixes)
	}
	if (unreadable && err == nil) || (err == nil && !json.Valid([]byte(patched))) {
		// The JSON evaluator does not watch the context.
		if err = ctx.Err(); err == nil {
			patched, err = evaluateJSONFix(ctx, content, strings.Join(expressions, " | "), fixes)
		}
		// It may have been canceled while the evaluator ran.
		if err == nil {
			err = ctx.Err()
		}
	}
	if err != nil {
		return "", expressions, err
	}
	return bom + patched, expressions, nil
}

// checkJSONFixes reports whether the in-place editor refuses fixes on the
// manifest content describes. It edits a copy written without the escapes YAML
// rejects, and discards the result.
func checkJSONFixes(ctx context.Context, content string, fixes []ResourceFixInfo) error {
	decoder := json.NewDecoder(strings.NewReader(content))
	decoder.UseNumber()
	var manifest any
	if err := decoder.Decode(&manifest); err != nil {
		return fmt.Errorf("cannot decode file as JSON: %w", err)
	}
	var readable strings.Builder
	encoder := json.NewEncoder(&readable)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(manifest); err != nil {
		return fmt.Errorf("cannot encode file as JSON: %w", err)
	}
	_, _, err := (YAMLTreeEditor{}).ApplyFixes(ctx, escapeForYAML(readable.String()), fixes)
	return err
}

// escapeForYAML escapes the characters JSON allows raw in a string and the YAML
// decoder does not. JSON text has them nowhere else.
func escapeForYAML(jsonText string) string {
	var escaped strings.Builder
	for _, r := range jsonText {
		if (r >= 0x7f && r <= 0x9f) || r == 0xfffe || r == 0xffff {
			fmt.Fprintf(&escaped, `\u%04x`, r)
			continue
		}
		escaped.WriteRune(r)
	}
	return escaped.String()
}

// evaluateJSONFix is replaced by a test to cancel while it runs.
var evaluateJSONFix = applyFixToJSONContent

// plannedFix is one planned YAML edit's location and the value it writes
// there, kept together so a caller can tell not just that a planned edit
// touches a given path, but whether it writes the value another control's
// check actually expected to find (see controlIsCoveredByPlannedPaths).
type plannedFix struct {
	Path  string
	Value string
	// Remove marks an edit that removes the field at Path and writes nothing.
	Remove bool
}

// plannedPathsFromExpressions returns every non-empty (Path, Value) pair
// from a YamlExpressions map, used by the unfixed-control reconciliation
// pass to test whether a control's failed paths are covered by some planned
// edit. exprs' own keys (the yaml expression strings) are already unique,
// so no further dedup is applied here: two entries can legitimately share a
// Path with different Values (two controls each owning their own concrete
// FixPath at the same location), and collapsing those to one by Path alone
// would silently discard whichever Value the map's (unordered) iteration
// happened to visit second -- now that Value is load-bearing for
// controlIsCoveredByPlannedPaths' coverage decision, that would reintroduce
// the exact class of bug this reconciliation pass exists to avoid, just
// nondeterministically. controlIsCoveredByPlannedPaths' own inner loop
// already checks every entry and only accepts an actual match, so keeping
// duplicates is harmless.
func plannedPathsFromExpressions(exprs map[string]armotypes.FixPath) []plannedFix {
	if len(exprs) == 0 {
		return nil
	}
	out := make([]plannedFix, 0, len(exprs))
	for expr, fp := range exprs {
		if fp.Path == "" {
			continue
		}
		out = append(out, plannedFix{Path: fp.Path, Value: fp.Value, Remove: isRemoval(expr)})
	}
	return out
}

// normalizeFailedPath strips an "=<expected>" suffix that some FailedPath
// values carry to encode the value the check expected (e.g.
// "spec.…runAsNonRoot=true"). The reconciliation pass compares pure YAML
// paths, so the suffix must not participate in the segment-boundary check.
func normalizeFailedPath(p string) string {
	inQuotes := false
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			if inQuotes && i+1 < len(p) {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		case '=':
			if !inQuotes {
				return p[:i]
			}
		}
	}
	return p
}

// expectedValueSuffix extracts the "<expected>" part of a raw path value
// like "spec.…runAsNonRoot=true" -- the same suffix normalizeFailedPath
// discards. ok is false when p carries no "=" at all, meaning the check
// recorded no specific expected value to compare against.
// '=' characters inside quoted path components are not treated as separators.
func expectedValueSuffix(p string) (value string, ok bool) {
	inQuotes := false
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			if inQuotes && i+1 < len(p) {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		case '=':
			if !inQuotes {
				return p[i+1:], true
			}
		}
	}
	return "", false
}

// yamlValuesEqual reports whether two raw fix-value strings represent the
// same YAML value, tolerating formatting differences (quoting, spacing,
// key order) a literal string comparison would wrongly treat as different.
// Either string failing to parse falls back to a literal comparison rather
// than silently treating an unparsable value as a match -- callers only
// reach here to decide whether to REFUSE a promotion, so being unable to
// parse a value must not accidentally make two different-looking strings
// compare equal.
func yamlValuesEqual(a, b string) bool {
	var av, bv any
	if err := yaml.Unmarshal([]byte(a), &av); err != nil {
		return a == b
	}
	if err := yaml.Unmarshal([]byte(b), &bv); err != nil {
		return a == b
	}
	return reflect.DeepEqual(av, bv)
}

// hasConcretePlannedFix reports whether exprs already contains a non-placeholder
// fix targeting path.
func hasConcretePlannedFix(exprs map[string]armotypes.FixPath, path string) bool {
	if path == "" {
		return false
	}
	path = comparableFixPath(path)
	for _, fp := range exprs {
		if comparableFixPath(fp.Path) == path && fp.Value != "" && !needsUserValue(fp.Value) {
			return true
		}
	}
	return false
}

// mergeDropElementWrites folds the element writes that controls planned under
// a capabilities.drop list into the profile's fix for that whole list, and
// returns the profile's fix. Expressions are applied in sorted order, so an
// element write such as "drop[0] |= NET_RAW" (C-0211's drop-capability-netraw
// writes drop[count(drop)]) runs after "drop |= [...]" and overwrites the
// entry at that index of the profile's longer list. When the list drops ALL,
// the element writes add nothing and are removed; otherwise each concrete
// capability they write is added to the list, which then replaces them.
func mergeDropElementWrites(exprs map[string]armotypes.FixPath, profileFix FixSuggestion, documentIndex int) FixSuggestion {
	if !strings.HasSuffix(profileFix.FixPath.Path, ".capabilities.drop") {
		return profileFix
	}
	var drops []string
	if err := json.Unmarshal([]byte(profileFix.FixPath.Value), &drops); err != nil {
		return profileFix
	}
	dropAll := slices.Contains(drops, "ALL")
	added := false
	for expr, fix := range exprs {
		index, ok := strings.CutPrefix(fix.Path, profileFix.FixPath.Path+"[")
		if !ok || !strings.HasSuffix(index, "]") {
			continue
		}
		if _, err := strconv.ParseUint(strings.TrimSuffix(index, "]"), 10, 64); err != nil {
			continue
		}
		if dropAll {
			delete(exprs, expr)
			continue
		}
		if needsUserValue(fix.Value) || !isValidCapability(fix.Value) {
			continue
		}
		if !slices.Contains(drops, fix.Value) {
			drops = append(drops, fix.Value)
			added = true
		}
		delete(exprs, expr)
	}
	if !added {
		return profileFix
	}
	sort.Strings(drops)
	value, err := json.Marshal(drops)
	if err != nil {
		return profileFix
	}
	merged := profileFix
	merged.FixPath.Value = string(value)
	merged.YamlExpression = FixPathToValidYamlExpression(merged.FixPath.Path, merged.FixPath.Value, documentIndex)
	return merged
}

// podSecurityEnforcePath is the namespace label that sets the level Pod Security
// Admission enforces, as comparableFixPath writes it.
const podSecurityEnforcePath = `metadata.labels."pod-security.kubernetes.io/enforce"`

// dropWeakerPodSecurityLevels returns fixPaths with only the strictest level for
// a namespace's Pod Security label. Some controls ask for "baseline" and others
// for "restricted" on the same label. The restricted level includes every check
// of the baseline one, so it passes both, while baseline fails the others. On
// any other kind the label is an ordinary one, and its fixes are kept.
func dropWeakerPodSecurityLevels(kind string, fixPaths []armotypes.FixPath) []armotypes.FixPath {
	if kind != "Namespace" || !slices.ContainsFunc(fixPaths, func(fp armotypes.FixPath) bool { return setsPodSecurityLevel(fp, "restricted") }) {
		return fixPaths
	}
	kept := make([]armotypes.FixPath, 0, len(fixPaths))
	for _, fp := range fixPaths {
		if !setsPodSecurityLevel(fp, "baseline") {
			kept = append(kept, fp)
		}
	}
	return kept
}

func setsPodSecurityLevel(fp armotypes.FixPath, level string) bool {
	return fp.Value == level && comparableFixPath(fp.Path) == podSecurityEnforcePath
}

// dropShadowedPlaceholders removes user-value placeholder fixes (YOUR_...)
// that would break or undo another planned fix for the same resource:
//   - a fix under the placeholder's path: the placeholder is written as a
//     scalar first, so "seccompProfile.type = RuntimeDefault" next to
//     "seccompProfile = YOUR_VALUE" fails with "path requires a mapping" and
//     the whole resource is left unfixed;
//   - a concrete fix at the same path: expressions are applied one after
//     another in sorted order, so the placeholder could overwrite the
//     concrete value.
//
// Either way the other fix sets the path the placeholder asked the user to
// fill in, so dropping the placeholder loses nothing.
func dropShadowedPlaceholders(exprs map[string]armotypes.FixPath) {
	for expr, fp := range exprs {
		if !needsUserValue(fp.Value) {
			continue
		}
		for _, other := range exprs {
			path, otherPath := comparableFixPath(fp.Path), comparableFixPath(other.Path)
			under := otherPath != path && yamlPathCovers(path, otherPath)
			concreteSamePath := otherPath == path && !needsUserValue(other.Value)
			if under || concreteSamePath {
				delete(exprs, expr)
				break
			}
		}
	}
}

// yamlPathCovers reports whether setting `planned` necessarily satisfies a
// check that observed `failed`. Coverage holds when planned == failed, or
// planned is an ancestor of failed on YAML-segment boundaries — segments are
// separated by '.' or '['. String prefix alone is not enough: "spec.host" must
// not be treated as covering "spec.hostNetwork". Callers must pass a
// normalized `failed` (see normalizeFailedPath) since FailedPath values may
// carry "=<expected>" suffixes.
func yamlPathCovers(planned, failed string) bool {
	if planned == "" || failed == "" {
		return false
	}
	if planned == failed {
		return true
	}
	if !strings.HasPrefix(failed, planned) {
		return false
	}
	next := failed[len(planned)]
	return next == '.' || next == '['
}

// actionableLocation returns the normalized YAML location a path entry
// describes, and the raw string it was derived from (which may still carry
// an "=<expected>" suffix normalizeFailedPath stripped from location),
// regardless of which remediation field it was stored in. PosturePaths
// entries carry exactly one of FailedPath / DeletePath / ReviewPath / FixPath
// in practice (see appendPaths in opa-utils), so taking the first non-empty
// one yields the location the check was actually pointing at. Callers that
// need the value the check expected use raw with expectedValueSuffix.
func actionableLocation(p armotypes.PosturePaths) (location, raw string) {
	if p.FailedPath != "" {
		return normalizeFailedPath(p.FailedPath), p.FailedPath
	}
	if p.DeletePath != "" {
		return normalizeFailedPath(p.DeletePath), p.DeletePath
	}
	if p.ReviewPath != "" {
		return normalizeFailedPath(p.ReviewPath), p.ReviewPath
	}
	if p.FixPath.Path != "" {
		return p.FixPath.Path, p.FixPath.Path
	}
	return "", ""
}

// controlIsCoveredByPlannedPaths reports whether every actionable path entry
// on the control's failed rules is covered by some planned FixPath. Every
// entry counts — FailedPath, DeletePath, and ReviewPath alike — so a control
// that requires (for example) deleting `spec.hostNetwork` cannot be promoted
// just because an unrelated FailedPath happens to overlap with a planned
// edit. A control whose rules carry no actionable locations at all is not
// promoted either (nothing concrete to match against).
//
// An exact path match (not merely an ancestor) is further required to write
// the same value the failed check expected, when that check recorded one
// (a FailedPath's "=<expected>" suffix): path overlap alone does not prove
// a different control's fix actually satisfies this check, only that it
// touches the same field. Two controls checking the same field for two
// different concrete values (e.g. one wants capabilities.drop == ["ALL"],
// another wants it == ["SYS_ADMIN","NET_ADMIN"]) must not promote each
// other. An ancestor match (the planned edit replaces a whole subtree the
// failed path lives inside) still counts as covered without a value check:
// verifying a specific leaf's resulting value inside an arbitrarily
// structured subtree write is not attempted here.
func controlIsCoveredByPlannedPaths(ac *resourcesresults.ResourceAssociatedControl, plannedPaths []plannedFix) bool {
	sawActionablePath := false
	for _, rule := range ac.ResourceAssociatedRules {
		if !rule.GetStatus(nil).IsFailed() {
			continue
		}
		ruleHasLocation := false
		for _, p := range rule.Paths {
			loc, raw := actionableLocation(p)
			if loc == "" {
				continue
			}
			sawActionablePath = true
			ruleHasLocation = true
			covered := false
			for _, planned := range plannedPaths {
				if plannedFixCoversPath(planned, p, loc, raw) {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
		}
		// A failed rule with nothing to match against still fails after the
		// planned edits, so it keeps the control out of promotion.
		if !ruleHasLocation {
			return false
		}
	}
	return sawActionablePath
}

// controlIsPartlyCoveredByPlannedPaths reports whether some planned edit covers
// at least one actionable path entry on the control's failed rules, with the
// same value check as controlIsCoveredByPlannedPaths.
func controlIsPartlyCoveredByPlannedPaths(ac *resourcesresults.ResourceAssociatedControl, plannedPaths []plannedFix) bool {
	for _, rule := range ac.ResourceAssociatedRules {
		if !rule.GetStatus(nil).IsFailed() {
			continue
		}
		for _, p := range rule.Paths {
			loc, raw := actionableLocation(p)
			if loc == "" {
				continue
			}
			for _, planned := range plannedPaths {
				if plannedFixCoversPath(planned, p, loc, raw) {
					return true
				}
			}
		}
	}
	return false
}

// plannedFixCoversPath reports whether a planned edit satisfies the failed
// location loc (raw is the same entry before its "=<expected>" suffix was
// stripped): the edit is at loc or above it, and an edit at loc itself writes
// the value the failed check expected, when it recorded one. Same field with a
// different value is overlap, not proof that the check would now pass. A removal
// only satisfies a check that asked for the field to be deleted: one that wants
// a value there, or a review of it, would not pass without the field.
func plannedFixCoversPath(planned plannedFix, entry armotypes.PosturePaths, loc, raw string) bool {
	if planned.Remove {
		return entry.DeletePath == planned.Path
	}
	if !yamlPathCovers(planned.Path, loc) {
		return false
	}
	expected, hasExpected := expectedValueSuffix(raw)
	if planned.Path == loc && hasExpected && !yamlValuesEqual(planned.Value, expected) {
		return false
	}
	return true
}

// plannedFixWritesFailedPath reports whether the planned edit writes exactly one
// of the fields the control's failed rules point at, with the value the check
// expected. An edit above the field is not enough here: it would also rewrite
// everything else under it, which a control the user did not select must not do.
func plannedFixWritesFailedPath(planned plannedFix, ac *resourcesresults.ResourceAssociatedControl) bool {
	for _, rule := range ac.ResourceAssociatedRules {
		if !rule.GetStatus(nil).IsFailed() {
			continue
		}
		for _, p := range rule.Paths {
			loc, raw := actionableLocation(p)
			if loc != "" && planned.Path == loc && plannedFixCoversPath(planned, p, loc, raw) {
				return true
			}
		}
	}
	return false
}

// addYamlExpressionsFromResourceAssociatedControl appends one yaml expression
// for every failed-rule FixPath that produces a concrete remediation. It returns
// per-path counters so callers can distinguish fully-fixable controls from
// partially-fixable controls (some paths fixable, some skipped/unfixable) from
// fully-unfixable ones. skippedReasons describes paths that could not be
// auto-remediated, in classification order.
func (rfi *ResourceFixInfo) addYamlExpressionsFromResourceAssociatedControl(documentIndex int, ac *resourcesresults.ResourceAssociatedControl, skipUserValues bool) (added int, skippedReasons []string) {
	for _, rule := range ac.ResourceAssociatedRules {
		if !rule.GetStatus(nil).IsFailed() {
			continue
		}

		ruleHadFixPath := false
		for _, rulePaths := range rule.Paths {
			if rulePaths.FixPath.Path == "" {
				continue
			}
			ruleHadFixPath = true

			if needsUserValue(rulePaths.FixPath.Value) && skipUserValues {
				skippedReasons = append(skippedReasons, "skipped: auto-fix requires a user-supplied value (--skip-user-values is set)")
				continue
			}

			yamlExpression := FixPathToValidYamlExpression(rulePaths.FixPath.Path, rulePaths.FixPath.Value, documentIndex)
			if yamlExpression == "" {
				logger.L().Debug("skipping fix path that is not a plain yaml path",
					helpers.String("fixPath", sanitizeForLog(rulePaths.FixPath.Path)))
				skippedReasons = append(skippedReasons, "skipped: fix path is not a plain yaml path")
				continue
			}
			rfi.YamlExpressions[yamlExpression] = rulePaths.FixPath
			added++
		}

		// A failed rule with no FixPath at all is a check we don't know how to
		// remediate automatically — still surface it as needing manual work.
		if !ruleHadFixPath {
			skippedReasons = append(skippedReasons, noAutoFixReason)
		}
	}
	return added, skippedReasons
}

func fileFixExpressions(fixes []ResourceFixInfo) []string {
	var expressions []string
	for i := range fixes {
		expressions = append(expressions, sortedYamlExpressions(&fixes[i])...)
	}
	return orderExpressions(expressions)
}

func reduceYamlExpressions(resource *ResourceFixInfo) string {
	return strings.Join(sortedYamlExpressions(resource), " | ")
}

func sortedYamlExpressions(resource *ResourceFixInfo) []string {
	expressions := make([]string, 0, len(resource.YamlExpressions))
	for expr := range resource.YamlExpressions {
		expressions = append(expressions, expr)
	}
	sort.Strings(expressions)
	return orderExpressions(expressions)
}

// safeFixPath matches the subset of yq's expression grammar that a fix path is
// allowed to use: dot-separated keys — bare or double-quoted — each optionally
// followed by list indices. Everything else yq accepts in that position
// (pipes, parentheses, comparison and assignment operators, function calls
// such as strenv() or load_str()) is expression syntax, not a path.
var safeFixPath = regexp.MustCompile(`^(?:[A-Za-z0-9_/-]+|"[^"\\]*")(?:\[(?:\d+|\*)\])*(?:\.(?:[A-Za-z0-9_/-]+|"[^"\\]*")(?:\[(?:\d+|\*)\])*)*$`)

// bracketedMetadataKey matches a label or annotation key written in brackets.
// Unquoted digits are left alone: they are an index.
var bracketedMetadataKey = regexp.MustCompile(`(^|\.)(labels|annotations)\[(?:([0-9]*[A-Za-z_./-][A-Za-z0-9_./-]*)|'([^'"\\]+)'|"([^"\\]+)")\]`)

// normalizeFixPath returns fixPath in the grammar of safeFixPath, or false when
// it is not a plain yaml path.
//
// Rules write a label or annotation key in brackets, as in
// metadata.labels[pod-security.kubernetes.io/enforce], where the grammar takes
// an index. The key is rewritten to its quoted form,
// metadata.labels."pod-security.kubernetes.io/enforce". The whole result is
// checked, so nothing else in a crafted path can pass along with the key.
func normalizeFixPath(fixPath string) (string, bool) {
	if !safeFixPath.MatchString(fixPath) {
		fixPath = bracketedMetadataKey.ReplaceAllString(fixPath, `${1}${2}."${3}${4}${5}"`)
	}
	fixPath = normalizeNumericFixKeys(fixPath)
	return fixPath, safeFixPath.MatchString(fixPath)
}

// numericFixKeyToken matches numeric brackets and quoted path tokens.
// Matching quoted tokens separately prevents rewriting bracket-like text
// inside an already quoted key.
var numericFixKeyToken = regexp.MustCompile(`\[(?:[0-9]+|'[0-9]+'|"[0-9]+")\]|"[^"\\]*"|'[^'\\]*'`)

// normalizeNumericFixKeys converts explicitly quoted numeric map keys,
// and legacy unquoted digit brackets that cannot fit in int, to quoted
// path keys. In-range unquoted indices retain their list semantics.
func normalizeNumericFixKeys(path string) string {
	return numericFixKeyToken.ReplaceAllStringFunc(path, func(token string) string {
		if token[0] != '[' {
			return token
		}

		key := token[1 : len(token)-1]

		if key[0] == '\'' || key[0] == '"' {
			key = key[1 : len(key)-1]
		} else if _, err := strconv.Atoi(key); err == nil {
			return token
		}

		return `."` + key + `"`
	})
}

// needlesslyQuotedKey matches a quoted key that the path grammar also takes
// without quotes.
var needlesslyQuotedKey = regexp.MustCompile(`(^|\.)"([A-Za-z0-9_/-]+)"`)

// comparableFixPath returns fixPath with its keys spelled one way, so that
// labels[team], labels."team" and labels.team compare equal.
func comparableFixPath(fixPath string) string {
	normalized, ok := normalizeFixPath(fixPath)
	if !ok {
		return fixPath
	}
	return needlesslyQuotedKey.ReplaceAllString(normalized, "${1}${2}")
}

// safeSequenceValue matches a flow sequence of plain scalars, which is the
// only shape of value that may be spliced into the expression unquoted.
var safeSequenceValue = regexp.MustCompile(`^\[\s*(?:(?:"[^"\\]*"|-?\d+(?:\.\d+)?|true|false)(?:\s*,\s*(?:"[^"\\]*"|-?\d+(?:\.\d+)?|true|false))*\s*)?\]$`)

// FixPathToValidYamlExpression builds the yq expression that writes value at
// fixPath in document documentIndexInYaml. It returns an empty string when
// fixPath is not a plain yaml path, and callers must skip such paths.
//
// Both operands come from the report file, which `kubescape fix` treats as
// untrusted input (hence --base-path), and both are spliced into an expression
// that yq then evaluates. A path such as
//
//	metadata.annotations.leak |= strenv(KUBESCAPE_ACCESS_KEY) | select(di==0).spec.hostNetwork
//
// parses as valid yq and makes `fix` copy an environment variable — or, via
// load_str(), any local file — into the user's manifest, which is then written
// back to disk. Validating both operands against a path/scalar grammar keeps a
// crafted report from steering the expression.
func FixPathToValidYamlExpression(fixPath, value string, documentIndexInYaml int) string {
	fixPath, ok := normalizeFixPath(fixPath)
	if !ok {
		return ""
	}

	isStringValue := true
	if isYAMLBoolean(value) {
		isStringValue = false
	} else if f, err := strconv.ParseFloat(value, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		isStringValue = false
	} else if _, err := strconv.Atoi(value); err == nil {
		isStringValue = false
	}

	// Strings should be quoted. Escape only `"` — yq's expression lexer
	// (lexer_participle.go stringValue) unescapes \" and nothing else, so any
	// other Go-style escape would be written to the file literally.
	//
	// Do not quote if the value is meant to be a YAML sequence — but only when
	// it really is one. Looking at the brackets alone is not enough: yq reads
	// `[strenv(SECRET)]` as a collect operator around a function call, and
	// `[] | (...) | [1]` as a pipeline, so both would evaluate rather than land
	// as a literal sequence. Anything that is not a sequence of plain scalars
	// is quoted like any other string value.
	if isStringValue && !safeSequenceValue.MatchString(value) {
		// An odd run of trailing backslashes escapes the closing quote.
		// Use a literal decode expression understood by both fix editors.
		if (len(value)-len(strings.TrimRight(value, `\`)))%2 != 0 {
			value = fmt.Sprintf(`("%s" | @base64d)`, base64.StdEncoding.EncodeToString([]byte(value)))
		} else {
			value = `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
		}
	}

	// select document index and add a dot for the root node
	return fmt.Sprintf("select(di==%d).%s |= %s", documentIndexInYaml, fixPath, value)
}

var (
	// ErrManifestNotRegular is returned when a manifest file is not a regular file.
	ErrManifestNotRegular = errors.New("manifest file is not a regular file")
	// ErrManifestTooLarge is returned when a manifest file exceeds the maximum allowed size.
	ErrManifestTooLarge = errors.New("manifest file exceeds maximum size limit")
)

func getMaxManifestSize() int64 {
	return filesizelimit.GetMaxFileSize()
}

// openManifestFile opens path for reading and rejects anything but a regular file.
// A pre-open stat check prevents opening device nodes (e.g. tape or character devices).
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and descriptor-based
// validation ensures a path swapped after stat cannot slip past.
func openManifestFile(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	cleaned := filepath.Clean(path)
	statInfo, err := os.Stat(cleaned)
	if err != nil {
		return nil, err
	}
	if statInfo.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrManifestNotRegular)
	}
	if !statInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrManifestNotRegular, path)
	}

	file, err := os.OpenFile(cleaned, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrManifestNotRegular)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%w: %q", ErrManifestNotRegular, path)
	}
	return file, nil
}

// readManifestFile returns the contents of the manifest file at path, reading at most
// getMaxManifestSize() bytes (configurable via KUBESCAPE_MAX_FILE_SIZE, defaulting to
// cautils.DefaultMaxFileSize) so that reading remains bounded.
func readManifestFile(path string) ([]byte, error) {
	file, err := openManifestFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	limit := getMaxManifestSize()

	info, err := file.Stat()
	if err == nil && info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, path, limit)
	}

	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, path, limit)
	}
	return data, nil
}

func readManifestFileFromRoot(root *os.Root, path string) ([]byte, error) {
	rel, err := pathRelativeToRoot(root, path)
	if err != nil {
		return nil, err
	}
	return readRegularFileFromRoot(root, rel, path)
}

// readRegularFileFromRoot opens rel under root with O_NONBLOCK, verifies the
// opened descriptor refers to a regular file, and reads up to getMaxManifestSize() bytes.
func readRegularFileFromRoot(root *os.Root, rel, displayPath string) ([]byte, error) {
	file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file: %w", displayPath, ErrManifestNotRegular)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrManifestNotRegular, displayPath)
	}
	limit := getMaxManifestSize()
	if info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, displayPath, limit)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, displayPath, limit)
	}
	return data, nil
}

func GetFileString(path string) (string, error) {
	bytes, err := readManifestFile(path)
	if err != nil {
		return "", fmt.Errorf("error reading file %s: %w", path, err)
	}

	return string(bytes), nil
}

// GetFileString reads a manifest through the handler's anchored source root
// when one was provided. Without a root it retains the package-level reader's
// behavior.
func (h *FixHandler) GetFileString(path string) (string, error) {
	var data []byte
	var err error
	if h.sourceRoot == nil {
		data, err = readManifestFile(path)
	} else {
		data, err = readManifestFileFromRoot(h.sourceRoot, path)
	}
	if err != nil {
		return "", fmt.Errorf("error reading file %s: %w", path, err)
	}
	return string(data), nil
}

var errManifestChanged = errors.New("manifest changed while applying fixes; re-scan and use the new report")

func verifyManifestSnapshot(file *os.File, snapshot os.FileInfo) error {
	return verifyManifestSnapshotWithRoot(file, snapshot, nil, "")
}

func verifyManifestSnapshotWithRoot(file *os.File, snapshot os.FileInfo, sourceRoot *os.Root, reportedPath string) error {
	current, err := file.Stat()
	if err != nil {
		return fmt.Errorf("error checking manifest before writing: %w", err)
	}
	if snapshot.Mode() != current.Mode() || snapshot.Size() != current.Size() ||
		!snapshot.ModTime().Equal(current.ModTime()) {
		return errManifestChanged
	}
	return verifyManifestPathWithRoot(file, snapshot, sourceRoot, reportedPath)
}

func verifyManifestPath(file *os.File, snapshot os.FileInfo) error {
	return verifyManifestPathWithRoot(file, snapshot, nil, "")
}

func verifyRootPath(root *os.Root) error {
	rootPath, err := filepath.Abs(root.Name())
	if err != nil {
		return err
	}
	openedInfo, err := root.Stat(".")
	if err != nil {
		return err
	}
	currentInfo, err := os.Stat(rootPath)
	if err != nil {
		return err
	}
	if !os.SameFile(openedInfo, currentInfo) {
		return errManifestChanged
	}
	return nil
}

func verifyManifestPathWithRoot(file *os.File, snapshot os.FileInfo, sourceRoot *os.Root, reportedPath string) error {
	var current os.FileInfo
	var err error
	if sourceRoot != nil {
		if err := verifyRootPath(sourceRoot); err != nil {
			if errors.Is(err, errManifestChanged) {
				return err
			}
			return fmt.Errorf("cannot verify the manifest path: %w; re-scan and use the new report", err)
		}
		current, err = statPathWithRoot(sourceRoot, reportedPath)
	} else {
		current, err = os.Stat(file.Name())
	}
	if err != nil {
		return fmt.Errorf("cannot verify the manifest path: %w; re-scan and use the new report", err)
	}
	if !os.SameFile(snapshot, current) {
		return errManifestChanged
	}
	return nil
}

// Write through the file we read so a rename after the path check cannot
// redirect the write to the replacement. Check the path again after writing
// so a fix written to a detached file does not count as applied.
func writeFixesToFile(file *os.File, snapshot os.FileInfo, content string) error {
	return writeFixesToFileWithRoot(file, snapshot, content, nil, "")
}

func writeFixesToFileWithRoot(file *os.File, snapshot os.FileInfo, content string, sourceRoot *os.Root, reportedPath string) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("error positioning manifest for writing: %w", err)
	}
	if err := verifyManifestSnapshotWithRoot(file, snapshot, sourceRoot, reportedPath); err != nil {
		return err
	}
	if err := file.Truncate(0); err != nil {
		return fmt.Errorf("error truncating manifest: %w", err)
	}
	if _, err := file.WriteString(content); err != nil {
		return fmt.Errorf("error writing fixes to file: %w", err)
	}

	return verifyManifestPathWithRoot(file, snapshot, sourceRoot, reportedPath)
}

// outputTree writes fixed copies under --output-dir.
//
// Every write goes through an os.Root opened on the directory. OutputPaths
// already refuses a relative path that climbs out lexically, but the path is
// report input and the directory may already have content (--no-confirm allows
// that), so a symlink below it could still carry a write somewhere else. The
// root refuses any path that resolves outside the directory, and does so at the
// moment of the operation, which a check made ahead of os.OpenFile cannot.
type outputTree struct {
	dir  string
	root *os.Root
	// written identifies the copies made so far in this run, see write.
	written []os.FileInfo
}

func openOutputTree(dir string) (*outputTree, error) {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create output directory %q: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to open output directory %q: %w", dir, err)
	}
	return &outputTree{dir: dir, root: root}, nil
}

func (o *outputTree) close() {
	_ = o.root.Close()
}

// write writes the fixed content to destination under the output directory,
// creating directories as needed and preserving the source's permissions.
func (o *outputTree) write(destination, content string, perm os.FileMode) error {
	relativePath, err := filepath.Rel(o.dir, filepath.Clean(destination))
	if err != nil {
		return fmt.Errorf("error writing fixes to file: %w", err)
	}
	if parent := filepath.Dir(relativePath); parent != "." {
		if err := o.root.MkdirAll(parent, 0755); err != nil {
			return fmt.Errorf("error creating directory for fixed file: %w", err)
		}
	}

	// OutputPaths keeps two manifests off one destination by comparing paths,
	// which cannot see that two paths are one file: names differing only in
	// case on a case-insensitive filesystem, or a link already in the
	// directory. Opening such a destination would truncate a copy this run
	// has just written.
	if existing, err := o.root.Stat(relativePath); err == nil {
		for _, written := range o.written {
			if os.SameFile(written, existing) {
				return fmt.Errorf("error writing fixes to file: %q is a file this run has already written under another name", destination)
			}
		}
	}

	file, err := o.root.OpenFile(relativePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("error writing fixes to file: %w", err)
	}

	// The mode given to OpenFile only applies to a file it creates. With
	// --no-confirm the destination may already exist, and would otherwise keep
	// whatever mode it had, however much wider than the source's.
	if err := file.Chmod(perm); err != nil {
		_ = file.Close()
		return fmt.Errorf("error setting permissions on fixed file: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("error writing fixes to file: %w", err)
	}

	if err := writeAndClose(file, content); err != nil {
		return err
	}
	o.written = append(o.written, info)
	return nil
}

// writeStringCloser is the subset of *os.File that writeAndClose needs to
// write the fixed manifest and close the file, checking both errors. It
// exists so a fake can simulate a Close-time failure deterministically in
// tests: reproducing that with a real file would require an actually faulty
// filesystem (e.g. NFS, which can accept a Write into its client-side buffer
// and only report ENOSPC when the buffer is flushed at Close), which isn't
// something a portable unit test can arrange.
type writeStringCloser interface {
	WriteString(s string) (int, error)
	Close() error
}

// writeAndClose writes content and closes file, checking both errors instead
// of closing via defer. A write can appear to succeed while the underlying
// filesystem only reports a real failure (e.g. out of space) when the file is
// closed and its buffered data is finally flushed - discarding that error, as
// a deferred Close() would, reports success for a fix that was silently never
// written to disk.
func writeAndClose(file writeStringCloser, content string) error {
	if _, err := file.WriteString(content); err != nil {
		_ = file.Close() // best-effort; the write error is already being reported
		return fmt.Errorf("error writing fixes to file: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("error writing fixes to file: failed to flush: %w", err)
	}

	return nil
}

func determineNewlineSeparator(contents string) string {
	switch {
	case strings.Contains(contents, windowsNewline):
		return windowsNewline
	default:
		return unixNewline
	}
}

// DeclineResources moves the given resources from fixed to unfixed controls.
func (h *FixHandler) DeclineResources(declined []ResourceFixInfo) {
	for _, r := range declined {
		h.fixedControlsCount -= r.fixedCount
		h.withdrawFixedControls(r.fixedControls)
		h.withdrawPartialControls(r.failedControls)
		for _, unfixed := range r.failedControls {
			unfixed.Reason = "skipped: user declined the interactive prompt"
			h.unfixedControls = append(h.unfixedControls, unfixed)
		}
	}
}

// partialReasonPrefix marks the reason of a control that some, but not all, of
// whose failed paths produced an expression.
const partialReasonPrefix = "partial: "

// noAutoFixReason is the reason of a control none of whose failed paths
// produced an expression of its own.
const noAutoFixReason = "no auto-fix available for this control"

// noNameSkipReason is the reason of a resource that has only
// metadata.generateName: nothing in its manifest names it, so no fix can be
// tied to it alone.
const noNameSkipReason = "skipped: resource has no metadata.name (only generateName), so a fix cannot be tied to it"

// partlyCoveredReason is the reason of a control that is not fully covered,
// but some of whose failed paths another control's planned edit covers: that
// edit is applied, so the control is partially remediated.
func partlyCoveredReason(reason string) string {
	const covered = "another control's planned edit covers some failed paths; "
	if reason == noAutoFixReason {
		return partialReasonPrefix + covered + "no auto-fix available for the rest"
	}
	return partialReasonPrefix + covered + reason
}

// withoutReason copies an unfixed-control entry as the fixed record it would
// have been, with no reason.
func withoutReason(u UnfixedControl) UnfixedControl {
	u.Reason = ""
	return u
}

// withdrawFixedControls removes fixed records, mirroring the decrement of
// fixedControlsCount at the call site.
func (h *FixHandler) withdrawFixedControls(withdrawn []UnfixedControl) {
	if len(withdrawn) == 0 {
		return
	}
	gone := make(map[string]int, len(withdrawn))
	for _, u := range withdrawn {
		gone[fixedControlKey(u)]++
	}
	kept := h.fixedControls[:0]
	for _, u := range h.fixedControls {
		if key := fixedControlKey(u); gone[key] > 0 {
			gone[key]--
			continue
		}
		kept = append(kept, u)
	}
	h.fixedControls = kept
}

// withdrawPartialControls drops the provisional partial records of controls
// whose plan was withdrawn. UnfixedControls keeps the first record per control,
// so a stale "partial: ..." entry would otherwise outlive the plan it
// described and shadow the skipped record appended after it.
func (h *FixHandler) withdrawPartialControls(withdrawn []UnfixedControl) {
	if len(withdrawn) == 0 {
		return
	}
	gone := make(map[string]bool, len(withdrawn))
	for _, u := range withdrawn {
		gone[fixedControlKey(u)] = true
	}
	kept := h.unfixedControls[:0]
	for _, u := range h.unfixedControls {
		if strings.HasPrefix(u.Reason, partialReasonPrefix) && gone[fixedControlKey(u)] {
			continue
		}
		kept = append(kept, u)
	}
	h.unfixedControls = kept
}

func fixedControlKey(u UnfixedControl) string {
	return u.ControlID + "|" + u.ResourceID + "|" + fmt.Sprint(u.DocumentIndex) + "|" + u.FilePath
}

// ControlOutcomes returns the fixer's verdict on every failed (resource,
// control) tuple of the most recent PrepareResourcesToFix, fixed and unfixed
// alike, ordered by resource ID, control ID, document index and file path.
//
// It is a read-only view over the same accounting FixedControlsCount and
// UnfixedControls report: the fixed outcomes number FixedControlsCount() and
// the unfixed ones are exactly UnfixedControls(). A control that was filtered
// out by the control selection, or that the report did not mark failed, has no
// outcome.
func (h *FixHandler) ControlOutcomes() []ControlOutcome {
	inMemory := h.isClusterReport()
	toOutcome := func(u UnfixedControl, fixed bool) ControlOutcome {
		path := u.FilePath
		if inMemory {
			path = ""
		}
		return ControlOutcome{
			ControlID:     u.ControlID,
			ControlName:   u.ControlName,
			ResourceID:    u.ResourceID,
			ResourceName:  u.ResourceName,
			ResourceKind:  u.ResourceKind,
			DocumentIndex: u.DocumentIndex,
			FilePath:      path,
			InMemory:      inMemory,
			Fixed:         fixed,
			Partial:       !fixed && strings.HasPrefix(u.Reason, partialReasonPrefix),
			Reason:        u.Reason,
		}
	}

	unfixed := h.UnfixedControls()
	out := make([]ControlOutcome, 0, len(h.fixedControls)+len(unfixed))
	for _, u := range h.fixedControls {
		out = append(out, toOutcome(u, true))
	}
	for _, u := range unfixed {
		out = append(out, toOutcome(u, false))
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ResourceID != b.ResourceID {
			return a.ResourceID < b.ResourceID
		}
		if a.ControlID != b.ControlID {
			return a.ControlID < b.ControlID
		}
		if a.DocumentIndex != b.DocumentIndex {
			return a.DocumentIndex < b.DocumentIndex
		}
		return a.FilePath < b.FilePath
	})
	return out
}
