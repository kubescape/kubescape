package cautils

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/edsrzf/mmap-go"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/helmprovenance"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/olmbundle"
	"github.com/kubescape/kubescape/v4/core/pkg/openshifttemplate"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/kubescape/v4/internal/jsonstream"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/valyala/fastjson"
	"gopkg.in/yaml.v3"
	helmchartutil "helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/strvals"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	sigsyaml "sigs.k8s.io/yaml"
)

var (
	YAML_PREFIX = []string{"yaml", "yml"}
	JSON_PREFIX = []string{"json"}

	// ErrNoManifestFiles lets resource orchestrators defer this specific error
	// while another supported loader examines the same input.
	ErrNoManifestFiles = errors.New("no YAML or JSON manifest files found")

	// ErrManifestsNotLoaded is wrapped by the error for manifest files that were
	// found but could not be read or parsed.
	ErrManifestsNotLoaded = errors.New("failed to load one or more manifests")

	// ErrUnreadableDirectory is wrapped by the error for a folder below the
	// scan root that could not be read; it is skipped and the walk goes on.
	ErrUnreadableDirectory = errors.New("folder could not be read")

	// unrenderedHelmTemplateReason marks a chart template skipped because its chart was not rendered.
	unrenderedHelmTemplateReason = "unrendered Helm template: its chart was not rendered"

	// Reasons for a nested Kustomize configuration left out of a broad scan.
	// The error itself stays in the log: it can hold file names and resource
	// names that report anonymization can't identify.
	kustomizeNotRenderedReason      = "failed to render Kustomize configuration; see scan logs for details"
	kustomizeOutsideWorkspaceReason = "Kustomize configuration references files outside workspace root; see scan logs for details"

	// kustomizeNotInBuildReason marks what sits below a Kustomize directory
	// input but is not part of its build, so it was not scanned.
	kustomizeNotInBuildReason = "not part of the scanned Kustomize build; scan this path on its own to include it"

	// workspaceEscapeReason marks a file or symlink whose resolved target falls outside the workspace root.
	workspaceEscapeReason = "file or symlink target escapes workspace root"

	// ErrHelmLoadFailed is returned when a discovered Helm chart cannot be loaded.
	ErrHelmLoadFailed = errors.New("failed to load Helm chart")

	// ErrHelmRenderFailed is returned when a discovered Helm chart cannot be rendered.
	ErrHelmRenderFailed = errors.New("failed to render Helm chart")

	// ErrFileTooLarge is returned when a manifest file exceeds the configured per-file size limit.
	ErrFileTooLarge = errors.New("file too large")

	// ErrNotRegularFile is returned when a discovered manifest path is a FIFO,
	// device or other non-regular file, which is skipped rather than read.
	ErrNotRegularFile = errors.New("not a regular file")
)

type FileFormat string

const (
	YAML_FILE_FORMAT    FileFormat = "yaml"
	JSON_FILE_FORMAT    FileFormat = "json"
	TerraformFileFormat FileFormat = "tf"

	// DefaultMaxFileSize is the default per-file read cap for the file-scan path.
	// 32 MiB is large enough for any legitimate manifest (the largest chart in the
	// wild is <5 MiB) but stops a single attacker-supplied multi-GB YAML from OOMing
	// a CI runner. Override via KUBESCAPE_MAX_FILE_SIZE env var (bytes).
	DefaultMaxFileSize = filesizelimit.DefaultMaxFileSize

	// MaxFileSizeEnvVar is the env var that overrides DefaultMaxFileSize.
	// Value is parsed as decimal bytes (e.g. "33554432" or "67108864" for 64 MiB).
	MaxFileSizeEnvVar = filesizelimit.MaxFileSizeEnvVar
)

type Chart struct {
	Name string
	Path string
	// Provenance links this rendered source back to its template and the
	// .Values keys that template reads. Zero value when extraction failed
	// or no static refs were found — callers must tolerate empty fields.
	Provenance helmprovenance.Provenance
}

// LoadResourcesFromHelmCharts scans a given path (recursively) for helm charts, renders the templates and returns a map of workloads and a map of chart names.
// Helm value overrides and release identity supplied via valueOpts are merged over the chart defaults before rendering.
// Pass an empty HelmValueOptions{} to render with chart defaults only (preserves prior behavior).
//
// If user-supplied overrides cannot be parsed (bad --set syntax, missing -f file, unreadable
// --set-file path, etc.) the error is returned to the caller. We deliberately do not silently
// fall back to chart defaults — scanning the wrong manifests is worse than failing fast.
func LoadResourcesFromHelmCharts(ctx context.Context, basePath string, valueOpts HelmValueOptions) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, error) {
	return LoadResourcesFromHelmChartsFiltered(ctx, basePath, valueOpts, nil, nil)
}

// LoadResourcesFromHelmChartsExcludingDirectories behaves like LoadResourcesFromHelmCharts,
// but leaves the chart directories in excludedChartDirectories to another renderer that owns them.
// The caller is responsible for including those directories in its plain-file exclusions once
// that renderer succeeds.
func LoadResourcesFromHelmChartsExcludingDirectories(ctx context.Context, basePath string, valueOpts HelmValueOptions, excludedChartDirectories []string) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, error) {
	return LoadResourcesFromHelmChartsFiltered(ctx, basePath, valueOpts, excludedChartDirectories, nil)
}

const helmOutsideWorkspaceReason = "Helm chart references files outside workspace root; see scan logs for details"

// LoadResourcesFromHelmChartsFiltered behaves like LoadResourcesFromHelmChartsExcludingDirectories,
// and never renders a chart filter excludes. When workspace containment is configured via workspaceOpt,
// workspaceOpt[0] constrains user values files and chart paths, while an optional workspaceOpt[1]
// overrides the chart-tree boundary (e.g. a cloned repository root) without restricting user values files.
func LoadResourcesFromHelmChartsFiltered(ctx context.Context, basePath string, valueOpts HelmValueOptions, excludedChartDirectories []string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, error) {
	workloads, charts, rendered, _, err := loadResourcesFromHelmCharts(ctx, basePath, valueOpts, excludedChartDirectories, filter, "", workspaceOpt...)
	return workloads, charts, rendered, err
}

// LoadResourcesFromHelmChartsFilteredWithSkips behaves like LoadResourcesFromHelmChartsFiltered
// and also returns structured skip records for charts rejected by workspace containment.
func LoadResourcesFromHelmChartsFilteredWithSkips(ctx context.Context, basePath string, valueOpts HelmValueOptions, excludedChartDirectories []string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, []SkippedManifest, error) {
	return loadResourcesFromHelmCharts(ctx, basePath, valueOpts, excludedChartDirectories, filter, "", workspaceOpt...)
}

// LoadResourcesFromHelmChartsInClone behaves like LoadResourcesFromHelmChartsFiltered
// for the charts of a repository cloned to cloneDir. A chart of the repository is
// untrusted, so its directory and everything it links to must also stay in the clone.
// The values files are the user's and are held to the workspace only: they are not
// in the clone. With an empty cloneDir it is LoadResourcesFromHelmChartsFiltered.
func LoadResourcesFromHelmChartsInClone(ctx context.Context, basePath, cloneDir string, valueOpts HelmValueOptions, excludedChartDirectories []string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, error) {
	workloads, charts, rendered, _, err := loadResourcesFromHelmCharts(ctx, basePath, valueOpts, excludedChartDirectories, filter, cloneDir, workspaceOpt...)
	return workloads, charts, rendered, err
}

// LoadResourcesFromHelmChartsInCloneWithSkips behaves like LoadResourcesFromHelmChartsInClone
// and also returns structured skip records for charts rejected by workshop containment.
func LoadResourcesFromHelmChartsInCloneWithSkips(ctx context.Context, basePath, cloneDir string, valueOpts HelmValueOptions, excludedChartDirectories []string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, []SkippedManifest, error) {
	return loadResourcesFromHelmCharts(ctx, basePath, valueOpts, excludedChartDirectories, filter, cloneDir, workspaceOpt...)
}

// ProtectHelmPathSeparators escapes backslashes in the value portions of Helm key=value expressions
// (and within brace lists {path1,path2}) that do not precede Helm syntax delimiters
// (',', '{', '}', '[', ']', '=') so that native Windows path separators (e.g. C:\dir\file.txt)
// are preserved across strvals decoding rather than being consumed as escape prefixes.
// Whether `\.` in a value is an escape depends on the platform. On Windows the backslash is a path
// separator (..\dir, dir\.hidden) and is preserved; elsewhere `\.` is a Helm escape that decodes to '.'.
// Backslashes in keys (such as `my\ key` or `my\,key`) are preserved verbatim according to Helm key syntax.
func ProtectHelmPathSeparators(s string) string {
	var sb strings.Builder
	runes := []rune(s)
	n := len(runes)
	inKey := true
	afterEqual := false
	inBraces := false

	for i := 0; i < n; i++ {
		r := runes[i]
		if inKey {
			if r == '\\' {
				// Escape sequence in key (e.g. `\ `, `\,`, `\=`, `\.`, `\[`, `\\`).
				// Preserve the backslash and the escaped rune verbatim without doubling.
				sb.WriteRune(r)
				if i+1 < n {
					sb.WriteRune(runes[i+1])
					i++
				}
				continue
			}
			if r == '=' {
				sb.WriteRune(r)
				inKey = false
				afterEqual = true
				inBraces = false
				continue
			}
			sb.WriteRune(r)
			continue
		}

		// We are in a value portion.
		if afterEqual {
			afterEqual = false
			if r == '{' {
				inBraces = true
				sb.WriteRune(r)
				continue
			}
		}

		if inBraces {
			if r == '}' {
				sb.WriteRune(r)
				inBraces = false
				continue
			}
		} else {
			if r == ',' {
				// Top-level unescaped comma ends the value and begins the next key.
				sb.WriteRune(r)
				inKey = true
				continue
			}
		}

		if r == '\\' {
			if i+1 < n {
				next := runes[i+1]
				switch next {
				case ',', '{', '}', '[', ']', '=':
					sb.WriteRune(r)
					sb.WriteRune(next)
					i++
					continue
				case '.':
					if runtime.GOOS != "windows" {
						sb.WriteRune(r)
						sb.WriteRune(next)
						i++
						continue
					}
				}
			}
			sb.WriteString(`\\`)
			continue
		}

		sb.WriteRune(r)
	}
	return sb.String()
}

// ParseHelmFileValuePaths decodes file paths from a Helm FileValues or --set-file expression,
// preserving native Windows path separators while supporting Helm syntax such as
// comma-separated values, brace lists ({path1,path2}), and escaped commas.
// The callback fn is invoked for each decoded file path.
func ParseHelmFileValuePaths(fv string, fn func(filePath string) error) error {
	var callbackErr error
	var pathsFound int
	dest := map[string]interface{}{}
	protected := ProtectHelmPathSeparators(fv)
	if err := strvals.ParseIntoFile(protected, dest, func(rs []rune) (interface{}, error) {
		pathsFound++
		filePath := string(rs)
		if filePath != "" {
			if err := fn(filePath); err != nil {
				callbackErr = err
				return nil, err
			}
		}
		return "", nil
	}); err != nil {
		if callbackErr != nil {
			return callbackErr
		}
		return fmt.Errorf("failed parsing --set-file data %q: %w", fv, err)
	}
	if pathsFound == 0 {
		parts := strings.SplitN(fv, "=", 2)
		filePath := fv
		if len(parts) == 2 {
			filePath = parts[1]
		}
		if filePath != "" {
			if err := fn(filePath); err != nil {
				return err
			}
		}
	}
	return nil
}

func loadResourcesFromHelmCharts(ctx context.Context, basePath string, valueOpts HelmValueOptions, excludedChartDirectories []string, filter *PathFilter, cloneDir string, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, map[string]Chart, []string, []SkippedManifest, error) {
	var workspaceDir string
	if len(workspaceOpt) > 0 {
		workspaceDir = workspaceOpt[0]
	}
	// chartRoots are the directories a chart and what it links to must stay
	// in: the workspace, and the clone of the repository the chart is from.
	var chartRoots []string
	for _, root := range []string{workspaceDir, cloneDir} {
		if root != "" {
			chartRoots = append(chartRoots, root)
		}
	}

	if workspaceDir != "" {
		for _, vf := range valueOpts.ValueFiles {
			if !pathcontainment.IsPathContained(workspaceDir, vf) {
				return nil, nil, nil, nil, fmt.Errorf("%w: Helm values file %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, vf)
			}
		}
		for _, fv := range valueOpts.FileValues {
			err := ParseHelmFileValuePaths(fv, func(filePath string) error {
				if !pathcontainment.IsPathContained(workspaceDir, filePath) {
					return fmt.Errorf("%w: Helm file-values file %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, filePath)
				}
				return nil
			})
			if err != nil {
				return nil, nil, nil, nil, err
			}
		}
	}

	helmDirectories, discoveryErrs := listHelmChartDirs(basePath, filter, chartRoots...)
	for _, err := range discoveryErrs {
		logger.L().Ctx(ctx).Warning("Skipping path while discovering Helm charts", helpers.Error(err))
	}
	// A Chart.yaml that leads out of chartRoots is not read: the chart is
	// rejected below, like any other file of it that does.
	explicitHelmInput := helmChartFileEscapes(chartRoots, basePath)
	if !explicitHelmInput {
		explicitHelmInput, _ = IsHelmDirectory(basePath)
	}
	if explicitHelmInput && !isPathContainedInAll(chartRoots, basePath) {
		return nil, nil, nil, nil, fmt.Errorf("%w: Helm chart directory %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, basePath)
	}
	if len(excludedChartDirectories) > 0 {
		excludedDirectories := make(map[string]struct{}, len(excludedChartDirectories))
		for _, directory := range normalizePaths(excludedChartDirectories) {
			excludedDirectories[directory] = struct{}{}
		}
		remaining := make([]string, 0, len(helmDirectories))
		for _, directory := range helmDirectories {
			if _, excluded := excludedDirectories[normalizePath(directory)]; !excluded {
				remaining = append(remaining, directory)
			}
		}
		helmDirectories = remaining
	}

	var skips []SkippedManifest
	if len(chartRoots) > 0 {
		containedDirs := make([]string, 0, len(helmDirectories))
		for _, directory := range helmDirectories {
			if isPathContainedInAll(chartRoots, directory) {
				containedDirs = append(containedDirs, directory)
			} else {
				logger.L().Ctx(ctx).Warning("Skipping Helm chart directory outside workspace root", helpers.String("path", directory), helpers.String("workspace", strings.Join(chartRoots, ", ")))
				skips = append(skips, SkippedManifest{Path: directory, Reason: helmOutsideWorkspaceReason})
			}
		}
		helmDirectories = containedDirs
	}

	// Parse user-supplied value overrides once; reuse for every chart we render.
	var userValues map[string]any
	if !valueOpts.IsEmpty() {
		var err error
		userValues, err = valueOpts.MergeValues()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to parse Helm value overrides: %w", err)
		}
	}
	releaseOpts := valueOpts.ReleaseOptions()
	// Like a bad value override, a version that cannot be parsed fails the scan instead of
	// failing every chart's render one warning at a time.
	capOpts := valueOpts.CapabilityOptions()
	if err := ValidateHelmKubeVersion(capOpts.KubeVersion); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to parse Helm capabilities: %w", err)
	}

	// A parent chart owns unpacked dependencies below its charts/ directory. Process
	// parents before their descendants so a successful parent render can suppress a
	// second, standalone render of the same dependency. listHelmChartDirs currently
	// inherits filepath.Walk ordering, but keep the ownership rule independent of that
	// implementation detail.
	sort.Slice(helmDirectories, func(i, j int) bool {
		leftDepth := pathDepth(helmDirectories[i])
		rightDepth := pathDepth(helmDirectories[j])
		if leftDepth != rightDepth {
			return leftDepth < rightDepth
		}
		return helmDirectories[i] < helmDirectories[j]
	})

	sourceToWorkloads := map[string][]workloadinterface.IMetadata{}
	sourceToChart := make(map[string]Chart, 0)
	// renderedCharts holds chart directories covered by a successful Helm render. It includes
	// dependencies rendered through a successful parent, even when the dependency intentionally
	// emitted no resources. Callers use this list to keep those templates out of the plain-YAML
	// fallback. A chart below a failed parent remains eligible for a standalone render.
	renderedCharts := make([]string, 0, len(helmDirectories))
	successfulCharts := make([]*HelmChart, 0, len(helmDirectories))
	explicitChartDir := ""
	if explicitHelmInput {
		explicitChartDir = normalizePath(basePath)
	}
	for _, helmDir := range helmDirectories {
		isExplicitChart := explicitHelmInput && normalizePath(helmDir) == explicitChartDir
		if helmChartOwnedByAny(helmDir, successfulCharts) {
			renderedCharts = append(renderedCharts, helmDir)
			continue
		}

		var escapeErr error
		for _, root := range chartRoots {
			if escapeErr = walkTreeContained(root, helmDir, "Helm chart", helmDir); escapeErr != nil {
				break
			}
		}
		if escapeErr != nil {
			if isExplicitChart {
				return nil, nil, nil, nil, escapeErr
			}
			logger.L().Ctx(ctx).Warning("Skipping Helm chart with references outside workspace root", helpers.String("path", helmDir), helpers.String("workspace", strings.Join(chartRoots, ", ")), helpers.Error(escapeErr))
			skips = append(skips, SkippedManifest{Path: helmDir, Reason: helmOutsideWorkspaceReason})
			continue
		}

		chart, err := NewHelmChart(helmDir)
		if err != nil {
			loadErr := fmt.Errorf("%w at %q: %w", ErrHelmLoadFailed, helmDir, err)
			// As with a render failure below: the chart the user asked to scan fails
			// the scan with the cause, and a chart found inside a broader scan is skipped.
			if isExplicitChart {
				return nil, nil, nil, nil, loadErr
			}
			logger.L().Ctx(ctx).Warning("Skipping Helm chart that failed to load", helpers.Error(loadErr))
			continue
		}
		values := chart.GetDefaultValues()
		if userValues != nil {
			values = mergeMaps(values, userValues)
		}
		if capOpts.KubeVersion == "" {
			logHelmKubeVersion(ctx, chart)
		}
		wls, errs := chart.GetWorkloadsWithCapabilities(values, releaseOpts, capOpts)
		entrySkips, errs := takeSkippedEntries(errs)
		if len(errs) > 0 {
			renderErr := fmt.Errorf("%w %q at %q: %w", ErrHelmRenderFailed, chart.GetName(), helmDir, errors.Join(errs...))
			// The chart the user asked to scan fails the scan, as an explicit Kustomize
			// input does. A chart found inside a broader scan is skipped with a warning
			// so one broken chart does not block the rest of the repository.
			if isExplicitChart {
				return nil, nil, nil, nil, renderErr
			}
			logger.L().Ctx(ctx).Warning("Skipping Helm chart that failed to render", helpers.Error(renderErr))
			continue
		}
		renderedCharts = append(renderedCharts, helmDir)
		successfulCharts = append(successfulCharts, chart)
		for _, skip := range entrySkips {
			if isHelmSourceContainedInAll(chartRoots, skip.Path) {
				skips = append(skips, skip)
			}
		}
		chartName := chart.GetName()
		prov := chart.Provenance()
		for k, v := range wls {
			if !isHelmSourceContainedInAll(chartRoots, k) {
				continue
			}
			sourceToWorkloads[k] = v
			sourceToChart[k] = Chart{
				Name:       chartName,
				Path:       helmDir,
				Provenance: prov[k],
			}
		}
	}
	return sourceToWorkloads, sourceToChart, renderedCharts, skips, nil
}

// isPathContainedInAll reports whether target resolves to a path inside each
// of roots. It is true when there are no roots.
func isPathContainedInAll(roots []string, target string) bool {
	for _, root := range roots {
		if !pathcontainment.IsPathContained(root, target) {
			return false
		}
	}
	return true
}

// isHelmSourceContainedInAll is isPathContainedInAll for a path that need not
// be on disk, such as the source path of a rendered template: Helm reads the
// templates of a packaged dependency (charts/dep-1.0.0.tgz) from the archive
// and names them <chart>/charts/dep/templates/... For such a path, the part
// of it that is on disk must resolve to a path inside each of roots.
func isHelmSourceContainedInAll(roots []string, source string) bool {
	if isPathContainedInAll(roots, source) {
		return true
	}
	onDisk, err := resolveOnDisk(source)
	return err == nil && isPathContainedInAll(roots, onDisk)
}

// maxPathLinks bounds the links followed to resolve one path, as
// filepath.EvalSymlinks and pathcontainment do.
const maxPathLinks = 255

// resolveOnDisk follows path the way the file system does, every link before
// the ".." after it, and returns the last place on disk it reaches. That is
// the file or directory path leads to or, when path names something that is
// not there, the last one on the way to it. A name below a file is not there
// either. Links that never end are syscall.ELOOP. Nothing is opened.
//
// pathcontainment resolves the same way, but stops with an error at a link
// to a missing file and at a name below a file.
func resolveOnDisk(path string) (string, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		// Not filepath.Join, which removes ".." before the links are followed.
		path = wd + string(filepath.Separator) + path
	}
	split := func(p string) []string {
		return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator })
	}
	volume := filepath.VolumeName(path)
	onDisk := volume + string(filepath.Separator)
	names := split(path[len(volume):])
	missing := 0 // names walked below onDisk that are not on disk
	for links := 0; len(names) > 0; {
		name := names[0]
		names = names[1:]
		switch {
		case name == ".":
		case name == ".." && missing > 0:
			missing--
		case name == "..":
			onDisk = filepath.Dir(onDisk)
		case missing > 0:
			missing++
		default:
			next := filepath.Join(onDisk, name)
			if target, err := os.Readlink(next); err == nil {
				if links++; links > maxPathLinks {
					return "", &os.PathError{Op: "readlink", Path: path, Err: syscall.ELOOP}
				}
				if target != "" && (filepath.IsAbs(target) || os.IsPathSeparator(target[0])) {
					// Absolute, or rooted on the volume of the link (\dir on Windows).
					if targetVolume := filepath.VolumeName(target); targetVolume != "" {
						onDisk, target = targetVolume, target[len(targetVolume):]
					}
					onDisk = filepath.VolumeName(onDisk) + string(filepath.Separator)
				}
				names = append(split(target), names...)
				continue
			}
			if _, err := os.Lstat(next); err == nil {
				onDisk = next
			} else if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				missing++
			} else {
				return "", err
			}
		}
	}
	return onDisk, nil
}

// leadsOutOfAny reports whether path leads out of one of roots.
//
// Where path leads is what resolveOnDisk returns for it: the file its links
// lead to or, when they lead to no file, the last place on disk on the way to
// where that file would be. Path leads out when that place is outside a root,
// so a file outside the roots changes nothing by being there or not. Links
// that never end lead nowhere and nothing is read through them: they are no
// escape.
func leadsOutOfAny(roots []string, path string) bool {
	if isPathContainedInAll(roots, path) {
		return false
	}
	onDisk, err := resolveOnDisk(path)
	if err != nil {
		return !errors.Is(err, syscall.ELOOP)
	}
	return !isPathContainedInAll(roots, onDisk)
}

// helmChartFileEscapes reports whether dir has a Chart.yaml that leads out of
// one of roots. Such a file must not be read, so it is not known whether dir
// is a chart: it is taken for one that cannot be rendered. A Chart.yaml whose
// links never end fails to be inspected as it does without roots.
func helmChartFileEscapes(roots []string, dir string) bool {
	if len(roots) == 0 {
		return false
	}
	chartFile := filepath.Join(dir, "Chart.yaml")
	if _, err := os.Lstat(chartFile); err != nil {
		return false
	}
	return leadsOutOfAny(roots, chartFile)
}

// logHelmKubeVersion says which Kubernetes version chart is rendered for when --kube-version is
// not set. The version decides which version-gated templates are rendered, and so scanned.
func logHelmKubeVersion(ctx context.Context, chart *HelmChart) {
	helmDefault := helmchartutil.DefaultCapabilities.KubeVersion.Version
	constraint := chart.kubeVersionConstraint()
	if constraint == "" {
		logger.L().Ctx(ctx).Info("Rendering Helm chart for Kubernetes "+helmDefault+", as it declares no kubeVersion. Use --kube-version to choose another",
			helpers.String("chart", chart.GetName()))
		return
	}
	if kubeVersion := chart.defaultKubeVersion(); kubeVersion != nil {
		logger.L().Ctx(ctx).Info("Rendering Helm chart for "+kubeVersion.Version+", the newest Kubernetes version its kubeVersion allows. Use --kube-version to choose another",
			helpers.String("chart", chart.GetName()), helpers.String("kubeVersion", constraint))
		return
	}
	logger.L().Ctx(ctx).Warning("No supported Kubernetes version satisfies the Helm chart's kubeVersion, rendering for "+helmDefault+". Use --kube-version to choose one",
		helpers.String("chart", chart.GetName()), helpers.String("kubeVersion", constraint))
}

// helmChartOwnedByAny reports whether chartDir is inside the unpacked dependency
// tree of a chart that has already rendered successfully. Merely being nested below
// another chart is not enough: Helm only owns charts below its charts/ directory.
func helmChartOwnedByAny(chartDir string, successfulCharts []*HelmChart) bool {
	for _, chart := range successfulCharts {
		if chart.ownsUnpackedDependency(chartDir) {
			return true
		}
	}
	return false
}

func pathDepth(path string) int {
	depth := 0
	for path = filepath.Clean(path); ; path = filepath.Dir(path) {
		parent := filepath.Dir(path)
		if parent == path {
			return depth
		}
		depth++
	}
}

// listHelmChartDirs scans a given path (recursively) and returns the directories holding a helm chart.
// Subcharts are picked up by the same walk, since each carries its own Chart.yaml.
// A directory whose Chart.yaml leads out of chartRoots is listed with its
// Chart.yaml unread, for the caller to reject.
func listHelmChartDirs(basePath string, filter *PathFilter, chartRoots ...string) ([]string, []error) {
	directories, errs := listDirs(basePath, filter)
	helmDirectories := make([]string, 0)
	for _, dir := range directories {
		if helmChartFileEscapes(chartRoots, dir) {
			helmDirectories = append(helmDirectories, dir)
			continue
		}
		chartFile := filepath.Join(dir, "Chart.yaml")
		if _, err := os.Stat(chartFile); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			errs = append(errs, fmt.Errorf("failed to inspect Helm chart metadata %q: %w", chartFile, err))
			continue
		}
		ok, err := IsHelmDirectory(dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to inspect %q as a Helm chart: %w", dir, err))
			continue
		}
		if ok {
			helmDirectories = append(helmDirectories, dir)
		}
	}
	return helmDirectories, errs
}

// listKustomizeDirs scans a given path (recursively) and returns the directories holding a
// Kustomize configuration (a kustomization.yaml/kustomization.yml/Kustomization file). Each
// carries its own Kustomization file, so an overlay nested below basePath is found on its own
// even when basePath itself is not a Kustomize directory.
func listKustomizeDirs(basePath string, filter *PathFilter) ([]string, []error) {
	directories, errs := listDirs(basePath, filter)
	kustomizeDirectories := make([]string, 0)
	for _, dir := range directories {
		if isKustomizeDirectory(dir) {
			kustomizeDirectories = append(kustomizeDirectories, dir)
		}
	}
	return kustomizeDirectories, errs
}

// listTerraformDirs scans a given path (recursively) and returns the directories holding
// Terraform (.tf, .tofu or their .json variants) files. A module nested below basePath (e.g. modules/<name>/) is found on
// its own the same way an overlay nested below a Kustomize root is, even when basePath itself
// has no such files directly in it.
func listTerraformDirs(basePath string, filter *PathFilter) ([]string, []error) {
	directories, errs := listDirs(basePath, filter)
	terraformDirectories := make([]string, 0)
	for _, dir := range directories {
		if isTerraformDirectory(dir) {
			terraformDirectories = append(terraformDirectories, dir)
		}
	}
	return terraformDirectories, errs
}

// excludeHelmTemplateFiles drops the files living under the templates/ directory of a helm chart.
// LoadResourcesFromHelmCharts renders those templates, so passing them to the plain-YAML loader
// as well duplicates the workloads it already renders, and warns on every raw template whose
// "{{ ... }}" actions are not valid YAML. Only templates/ is excluded: helm renders nothing else,
// so the rest of the chart (crds/ in particular, which helm does apply) stays plainly scanned.
//
// renderedCharts must be the chart directories covered by successful renders, including unpacked
// dependencies covered through a parent. A chart that failed and was not covered by a parent must
// NOT be included — otherwise its resources reach neither loader and vanish from the scan silently.
func excludeHelmTemplateFiles(files, renderedCharts []string) []string {
	if len(renderedCharts) == 0 {
		return files
	}

	templateDirs := make([]string, 0, len(renderedCharts))
	for _, helmDir := range renderedCharts {
		templateDirs = append(templateDirs, filepath.Join(helmDir, "templates"))
	}
	templates := newDirSet(pathAliasesForPaths(templateDirs))

	remaining := make([]string, 0, len(files))
	for _, file := range files {
		if !templates.containsAnyAlias(file) {
			remaining = append(remaining, file)
		}
	}
	return remaining
}

// excludeHelmChartMetadataFiles removes the fixed Helm chart-metadata files
// (Chart.yaml, Chart.lock) from a plain-manifest glob. Chart.yaml always
// declares a top-level apiVersion per Helm's own schema but is not a
// Kubernetes manifest, so without this exclusion it would be flagged as a
// skipped manifest on every directory scan that contains a chart. The files
// are identified by their well-known name, the same way templates/ is
// excluded by location.
func excludeHelmChartMetadataFiles(files []string) []string {
	remaining := make([]string, 0, len(files))
	for _, file := range files {
		switch filepath.Base(file) {
		case "Chart.yaml", "Chart.lock":
			continue
		}
		remaining = append(remaining, file)
	}
	return remaining
}

// IsUnderAnyDir reports whether path is inside one of dirs after normalizing
// relative paths and resolving symlinks where the path already exists.
func IsUnderAnyDir(path string, dirs []string) bool {
	return newDirSet(pathAliasesForPaths(dirs)).containsAnyAlias(path)
}

// dirSet decides containment by walking a path's ancestors, so a lookup costs
// path depth instead of one filepath.Rel per directory. Callers scanning many
// paths against the same directories must build it once and reuse it.
// Members must already be normalized, as must the paths passed to contains.
type dirSet map[string]struct{}

// newDirSet indexes dirs for lookup. Members are cleaned because the ancestor
// walk compares exact strings, where the filepath.Rel comparison it replaces
// cleaned its arguments itself: without this a trailing separator or a "."
// segment would stop a directory matching the paths below it.
func newDirSet(normalizedDirs []string) dirSet {
	set := make(dirSet, len(normalizedDirs))
	for _, dir := range normalizedDirs {
		set[filepath.Clean(dir)] = struct{}{}
	}
	return set
}

// contains reports whether path is the set's member directory or lives below
// it. A sibling merely sharing a prefix ("templates-docs" next to "templates")
// is not an ancestor, so it stays outside.
func (s dirSet) contains(path string) bool {
	if len(s) == 0 {
		return false
	}
	for dir := path; ; {
		if _, ok := s[dir]; ok {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// containsAny reports whether any of the already-normalized paths is contained.
func (s dirSet) containsAny(paths []string) bool {
	for _, path := range paths {
		if s.contains(path) {
			return true
		}
	}
	return false
}

// containsAnyAlias resolves path's aliases and reports whether any is contained.
func (s dirSet) containsAnyAlias(path string) bool {
	if len(s) == 0 {
		return false
	}
	return s.containsAny(pathAliases(path))
}

func normalizePaths(paths []string) []string {
	normalized := make([]string, 0, len(paths))
	for _, path := range paths {
		normalized = append(normalized, normalizePath(path))
	}
	return normalized
}

func pathAliasesForPaths(paths []string) []string {
	aliases := make([]string, 0, len(paths)*2)
	for _, path := range paths {
		aliases = append(aliases, pathAliases(path)...)
	}
	return aliases
}

// pathAliases returns both the absolute lexical path and, when different, its
// physical path. Keeping both matters for a symlinked template file: Helm owns
// it by its lexical location below templates/, even if the link target is outside
// the chart. The physical form still matches scans reached through a symlinked
// parent directory.
func pathAliases(path string) []string {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return []string{filepath.Clean(path)}
	}
	absPath = filepath.Clean(absPath)
	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err != nil || resolvedPath == absPath {
		return []string{absPath}
	}
	return []string{absPath, resolvedPath}
}

func normalizePath(path string) string {
	normalized, err := canonicalPath(path)
	if err != nil {
		if absPath, absErr := filepath.Abs(path); absErr == nil {
			return filepath.Clean(absPath)
		}
		return filepath.Clean(path)
	}
	return normalized
}

// lexicalAbsPath returns path made absolute and cleaned, deliberately without
// resolving symlinks the way normalizePath/canonicalPath do. Callers that go on
// to compute a repo-relative source path (filepath.Rel against repoRoot, as
// filesloader.go does) need the path the caller actually selected, not its
// physical target: resolving a repo-local symlink here would silently swap a
// path inside the repository for whatever it points at outside it, which then
// escapes filepath.Rel's containment and gets the resource dropped by printers
// that refuse an out-of-repo location (e.g. GitLab SAST). Opening the file
// still works either way - the OS follows the symlink itself - so nothing here
// depends on the physical path being resolved up front.
func lexicalAbsPath(path string) string {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return filepath.Clean(absPath)
}

// RelativeToRoot returns path relative to root, the repository root reported
// paths are anchored on. The repository root comes from go-git, which resolves
// symlinks, while path keeps the form the scan was given. When the scan reached
// the repository through a symlink (on macOS, anything under /tmp or /var), the
// two differ in their leading components and the plain relation climbs out of
// the root. Only then is the outermost ancestor of path that is the root's own
// directory looked for, and path is taken relative to it: a repository-local
// link back to the root (reenter -> .) is another such ancestor, below the one
// the scan crossed, and keeps its name. Only that prefix is resolved:
// every name below it, a repository-local symlink included, stays the one the
// caller selected, as lexicalAbsPath requires, and path itself need not exist
// (a template inside a packaged Helm dependency does not). If no ancestor is
// the root, the plain relation is returned as before.
func RelativeToRoot(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err == nil && !escapesRoot(rel) {
		return rel, nil
	}
	rootInfo, statErr := os.Stat(root)
	if statErr != nil {
		return rel, err
	}
	outermost := ""
	for ancestor := filepath.Clean(path); ; {
		if info, statErr := os.Stat(ancestor); statErr == nil && os.SameFile(rootInfo, info) {
			outermost = ancestor
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			break
		}
		ancestor = parent
	}
	if outermost == "" {
		return rel, err
	}
	if ancestorRel, relErr := filepath.Rel(outermost, path); relErr == nil {
		return ancestorRel, nil
	}
	return rel, err
}

// escapesRoot reports whether a filepath.Rel result leaves the directory it was
// computed against.
func escapesRoot(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func canonicalPath(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		return resolvedPath, nil
	}
	// Missing paths are valid for remote charts that Kustomize has not pulled yet.
	// The absolute lexical form is still sufficient because generic discovery cannot
	// return a matching path until it exists.
	if errors.Is(err, os.ErrNotExist) {
		return filepath.Clean(absPath), nil
	}
	return "", err
}

// mergeMaps performs a deep merge of override into a copy of base, with override winning on conflicts.
// This mirrors helm.sh/helm/v3 internal `chartutil.CoalesceTables` semantics for values overlay
// and is used to layer user --set/-f values over a chart's defaults before rendering.
func mergeMaps(base, override map[string]any) map[string]any {
	out := make(map[string]any, len(base))
	maps.Copy(out, base)
	for k, v := range override {
		if vMap, ok := v.(map[string]any); ok {
			if baseMap, ok := out[k].(map[string]any); ok {
				out[k] = mergeMaps(baseMap, vMap)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// If the contents at given path is a Kustomize Directory, LoadResourcesFromKustomizeDirectory will
// generate yaml files using "Kustomize" & renders a map of workloads from those yaml files
func LoadResourcesFromKustomizeDirectory(ctx context.Context, basePath string) (map[string][]workloadinterface.IMetadata, string, error) {
	workloads, directoryName, _, _, err := loadKustomizeDirectory(ctx, basePath)
	return workloads, directoryName, err
}

// loadKustomizeDirectory is LoadResourcesFromKustomizeDirectory that also
// returns, keyed by workload ID, the local file each rendered workload came from
// where Kustomize could tell, and the entries that were left out.
func loadKustomizeDirectory(ctx context.Context, basePath string) (map[string][]workloadinterface.IMetadata, string, map[string]string, []SkippedManifest, error) {
	isKustomizeDirectory := isKustomizeDirectory(basePath)
	isKustomizeFile := IsKustomizeFile(basePath)
	if ok := isKustomizeDirectory || isKustomizeFile; !ok {
		return nil, "", nil, nil, nil
	}

	sourceToWorkloads := map[string][]workloadinterface.IMetadata{}
	kustomizeDirectory := NewKustomizeDirectory(basePath)
	kustomizeDirectory.onDependency, _ = ctx.Value(kustomizeDependencyObserverKey{}).(func(string, bool))
	kustomizeDirectory.allowRemote = kustomizeRemoteResourcesAllowed(ctx)

	var newBasePath string

	if isKustomizeFile {
		newBasePath = filepath.Dir(basePath)
		logger.L().Info("Kustomize File Detected, Scanning the rendered Kubernetes Objects...")
	} else {
		newBasePath = basePath
		logger.L().Info("Kustomize Directory Detected, Scanning the rendered Kubernetes Objects...")
	}

	wls, errs := kustomizeDirectory.GetWorkloads(newBasePath)
	kustomizeDirectoryName := getKustomizeDirectoryName(newBasePath)

	skips, errs := takeSkippedEntries(errs)
	if len(errs) > 0 {
		cause := errors.Join(errs...)
		// Input edits can repair a build, but not the Helm installation.
		if !errors.Is(cause, ErrKustomizeHelmSetup) {
			cause = fmt.Errorf("%w: %w", ErrManifestsNotLoaded, cause)
		}
		err := fmt.Errorf("failed to render Kustomize resources from %q: %w", newBasePath, cause)
		logger.L().Ctx(ctx).Error("Rendering yaml from Kustomize failed", helpers.Error(err))
		return nil, kustomizeDirectoryName, nil, nil, err
	}

	maps.Copy(sourceToWorkloads, wls)
	return sourceToWorkloads, kustomizeDirectoryName, kustomizeDirectory.OriginFiles(), skips, nil
}

// KustomizeRenderResult records the successful Kustomize renders and the input
// paths they own. Ownership is claimed only after a build succeeds, so a broken
// nested configuration remains available to the plain-manifest fallback.
type KustomizeRenderResult struct {
	SourceToWorkloads map[string][]workloadinterface.IMetadata
	// OriginFiles maps a rendered workload's ID to the local file Kustomize read
	// it from, for the workloads where that is known. A workload that is not
	// listed, such as one from a remote base, is attributed to its Kustomize
	// directory.
	OriginFiles               map[string]string
	OwnedSourcePaths          []string
	OwnedHelmChartDirectories []string
	OwnedHelmCRDDirectories   []string
	ownedSourcePathSet        dirSet
	ownedHelmChartSet         dirSet
	ownedHelmCRDSet           dirSet
	// Skipped lists the nested Kustomize configurations that were left out of
	// a broad scan, so they count against scan coverage instead of only
	// showing up in the log. Their files stay in the plain-manifest fallback.
	Skipped []SkippedManifest
	// renderedContexts records each rendered Kustomization file with its
	// lexical loader directory, so a refusal is cleared only when the same
	// loader context was actually rendered.
	renderedContexts []kustomizationContext
}

func (result KustomizeRenderResult) renderedContext(context kustomizationContext) bool {
	return slices.Contains(result.renderedContexts, context)
}

// OwnsPlainFile reports whether a successfully rendered Kustomize input already
// covers path. Chart trees are handled specially: templates are removed by the
// Helm-template exclusion, while raw CRDs are removed here only when the owning
// helmCharts entry requested includeCRDs.
func (result KustomizeRenderResult) OwnsPlainFile(path string) bool {
	// Resolve once: every alias resolution walks the path's symlinks.
	aliases := pathAliases(path)
	if result.ownedHelmChartSet.containsAny(aliases) {
		return result.ownedHelmCRDSet.containsAny(aliases) ||
			result.ownedSourcePathSet.containsAny(aliases)
	}
	return result.ownedSourcePathSet.containsAny(aliases)
}

// ReadsFile reports whether a successful build names path itself as an input.
// OwnsPlainFile also covers what lies below an owned directory, such as one of
// generators, where a file that no build reads must still be reported.
func (result KustomizeRenderResult) ReadsFile(path string) bool {
	return slices.ContainsFunc(pathAliases(path), func(alias string) bool {
		_, ok := result.ownedSourcePathSet[alias]
		return ok
	})
}

// LoadResourcesFromKustomizeDirectories renders the Kustomize configuration at
// basePath, or discovers and renders Kustomize configurations below basePath when
// the input itself is not one. A broad scan treats invalid nested configurations
// as best-effort misses; an explicitly selected Kustomize input remains a hard
// error, preserving its existing behavior.
func LoadResourcesFromKustomizeDirectories(ctx context.Context, basePath string) (KustomizeRenderResult, error) {
	return LoadResourcesFromKustomizeDirectoriesFiltered(ctx, basePath, nil)
}

// walkTreeContained recursively traverses rootDir, following symlinked directories that remain
// within workspaceDir and checking every regular file and symlink target against workspaceDir.
// A symlink that leads to no file, and would not lead out, is passed over: nothing can be read
// through it, and whether it matters is for the renderer to say, which may ignore it.
// It tracks resolved directories to prevent infinite loops from symlink cycles.
func walkTreeContained(workspaceDir, rootDir, entityName, input string) error {
	visitedDirs := make(map[string]bool)

	var walkDir func(currentDir string) error
	walkDir = func(currentDir string) error {
		resolvedCur, err := filepath.EvalSymlinks(currentDir)
		if err != nil {
			return fmt.Errorf("evaluating symlink %q: %w", currentDir, err)
		}
		if visitedDirs[resolvedCur] {
			return nil
		}
		visitedDirs[resolvedCur] = true

		entries, err := os.ReadDir(currentDir)
		if err != nil {
			return err
		}

		for _, entry := range entries {
			entryPath := filepath.Join(currentDir, entry.Name())
			if leadsOutOfAny([]string{workspaceDir}, entryPath) {
				return fmt.Errorf("%w: %s %q references file %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, entityName, input, entryPath)
			}

			isDir := entry.IsDir()
			if entry.Type()&os.ModeSymlink != 0 {
				fi, err := os.Stat(entryPath)
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
					continue
				}
				if err != nil {
					return fmt.Errorf("%w: %s %q has unresolvable symlink %q: %v", pathcontainment.ErrPathEscapesWorkspace, entityName, input, entryPath, err)
				}
				isDir = fi.IsDir()
			}

			if isDir {
				if err := walkDir(entryPath); err != nil {
					return err
				}
			}
		}
		return nil
	}

	return walkDir(rootDir)
}

func validateChartTreeContained(workspaceDir, chartDir, input string) error {
	// If the chart directory does not exist yet (e.g. a remote chart not yet pulled by Kustomize),
	// verify that its planned path and existing ancestors resolve within the workspace.
	if _, err := os.Stat(chartDir); errors.Is(err, os.ErrNotExist) {
		if _, err := pathcontainment.ResolveContainedPath(workspaceDir, chartDir); err != nil {
			return fmt.Errorf("%w: Kustomize configuration %q references Helm chart %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, input, chartDir)
		}
		return nil
	}

	if !pathcontainment.IsPathContained(workspaceDir, chartDir) {
		return fmt.Errorf("%w: Kustomize configuration %q references Helm chart %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, input, chartDir)
	}

	return walkTreeContained(workspaceDir, chartDir, "Helm chart", input)
}

func validateCRDTreeContained(workspaceDir, crdDir, input string) error {
	if _, err := os.Stat(crdDir); errors.Is(err, os.ErrNotExist) {
		if _, err := pathcontainment.ResolveContainedPath(workspaceDir, crdDir); err != nil {
			return fmt.Errorf("%w: Kustomize configuration %q references Helm CRD directory %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, input, crdDir)
		}
		return nil
	}

	if !pathcontainment.IsPathContained(workspaceDir, crdDir) {
		return fmt.Errorf("%w: Kustomize configuration %q references Helm CRD directory %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, input, crdDir)
	}

	return walkTreeContained(workspaceDir, crdDir, "Helm CRD directory", input)
}

// LoadResourcesFromKustomizeDirectoriesFiltered behaves like LoadResourcesFromKustomizeDirectories,
// leaving out the configurations filter excludes. When workspace containment is configured via workspaceOpt,
// every file Kustomize can load through resource references is verified to remain within the workspace before building.
func LoadResourcesFromKustomizeDirectoriesFiltered(ctx context.Context, basePath string, filter *PathFilter, workspaceOpt ...string) (KustomizeRenderResult, error) {
	var workspaceDir string
	if len(workspaceOpt) > 0 {
		workspaceDir = workspaceOpt[0]
	}

	kustomizeInputs, discoveryErrs := listKustomizeInputs(basePath, filter)
	explicitKustomizeInput := IsKustomizeFile(basePath) || isKustomizeDirectory(basePath)
	for _, err := range discoveryErrs {
		logger.L().Ctx(ctx).Warning("Skipping path while discovering Kustomize configurations", helpers.Error(err))
	}

	result := KustomizeRenderResult{SourceToWorkloads: map[string][]workloadinterface.IMetadata{}, OriginFiles: map[string]string{}}
	seenOwnedSourcePaths := map[string]struct{}{}
	seenRenderedContexts := map[kustomizationContext]struct{}{}
	seenOwnedCharts := map[string]struct{}{}
	seenOwnedCRDs := map[string]struct{}{}
	var skippedEntries []SkippedManifest
	for _, input := range kustomizeInputs {
		directory := input
		if IsKustomizeFile(input) {
			directory = filepath.Dir(input)
		}

		if workspaceDir != "" {
			ownership, err := KustomizeInputOwnershipForPath(ctx, input, workspaceDir)
			if err != nil {
				if explicitKustomizeInput {
					return KustomizeRenderResult{}, fmt.Errorf("failed to inspect Kustomization references in %q: %w", input, err)
				}
				logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration with unresolvable references", helpers.String("path", directory), helpers.Error(err))
				result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeNotRenderedReason})
				continue
			}
			escaped := false
			for _, src := range ownership.SourcePaths {
				if !pathcontainment.IsPathContained(workspaceDir, src) {
					containErr := fmt.Errorf("%w: Kustomize configuration %q references file %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, input, src)
					if explicitKustomizeInput {
						return KustomizeRenderResult{}, containErr
					}
					logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration referencing files outside workspace", helpers.String("path", directory), helpers.Error(containErr))
					result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeOutsideWorkspaceReason})
					escaped = true
					break
				}
			}
			if escaped {
				continue
			}
			for _, chartDir := range ownership.HelmChartDirectories {
				if err := validateChartTreeContained(workspaceDir, chartDir, input); err != nil {
					if explicitKustomizeInput {
						return KustomizeRenderResult{}, err
					}
					logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration referencing Helm chart outside workspace", helpers.String("path", directory), helpers.Error(err))
					result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeOutsideWorkspaceReason})
					escaped = true
					break
				}
			}
			if escaped {
				continue
			}
			for _, crdDir := range ownership.HelmCRDDirectories {
				if err := validateCRDTreeContained(workspaceDir, crdDir, input); err != nil {
					if explicitKustomizeInput {
						return KustomizeRenderResult{}, err
					}
					logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration referencing Helm CRD outside workspace", helpers.String("path", directory), helpers.Error(err))
					result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeOutsideWorkspaceReason})
					escaped = true
					break
				}
			}
			if escaped {
				continue
			}
		}

		workloads, _, originFiles, entrySkips, err := loadKustomizeDirectory(ctx, input)
		if err != nil {
			if explicitKustomizeInput {
				return KustomizeRenderResult{}, err
			}
			logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration that failed to render", helpers.String("path", directory), helpers.Error(err))
			result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeNotRenderedReason})
			continue
		}

		// Inspect ownership after the build so a remotely pulled chart and its
		// nested chart tree are present before generic Helm discovery begins.
		ownership, err := KustomizeInputOwnershipForPath(ctx, input)
		if err != nil {
			if explicitKustomizeInput {
				return KustomizeRenderResult{}, err
			}
			logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration with unresolved inputs", helpers.String("path", directory), helpers.Error(err))
			result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeNotRenderedReason})
			continue
		}

		if workspaceDir != "" {
			escaped := false
			for _, chartDir := range ownership.HelmChartDirectories {
				if err := validateChartTreeContained(workspaceDir, chartDir, input); err != nil {
					if explicitKustomizeInput {
						return KustomizeRenderResult{}, err
					}
					logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration with Helm chart outside workspace", helpers.String("path", directory), helpers.Error(err))
					result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeOutsideWorkspaceReason})
					escaped = true
					break
				}
			}
			if escaped {
				continue
			}
			for _, crdDir := range ownership.HelmCRDDirectories {
				if err := validateCRDTreeContained(workspaceDir, crdDir, input); err != nil {
					if explicitKustomizeInput {
						return KustomizeRenderResult{}, err
					}
					logger.L().Ctx(ctx).Warning("Skipping nested Kustomize configuration with Helm CRD outside workspace", helpers.String("path", directory), helpers.Error(err))
					result.Skipped = append(result.Skipped, SkippedManifest{Path: directory, Reason: kustomizeOutsideWorkspaceReason})
					escaped = true
					break
				}
			}
			if escaped {
				continue
			}
			for wPath := range workloads {
				if !pathcontainment.IsPathContained(workspaceDir, wPath) {
					delete(workloads, wPath)
				}
			}
		}

		maps.Copy(result.SourceToWorkloads, workloads)
		maps.Copy(result.OriginFiles, originFiles)
		skippedEntries = append(skippedEntries, entrySkips...)
		appendUniquePaths(&result.OwnedSourcePaths, seenOwnedSourcePaths, ownership.SourcePaths...)
		for _, context := range ownership.renderedContexts {
			if _, seen := seenRenderedContexts[context]; seen {
				continue
			}
			seenRenderedContexts[context] = struct{}{}
			result.renderedContexts = append(result.renderedContexts, context)
		}
		appendUniquePaths(&result.OwnedHelmChartDirectories, seenOwnedCharts, ownership.HelmChartDirectories...)
		appendUniquePaths(&result.OwnedHelmCRDDirectories, seenOwnedCRDs, ownership.HelmCRDDirectories...)
	}
	result.ownedSourcePathSet = newDirSet(pathAliasesForPaths(result.OwnedSourcePaths))
	result.ownedHelmChartSet = newDirSet(pathAliasesForPaths(result.OwnedHelmChartDirectories))
	result.ownedHelmCRDSet = newDirSet(pathAliasesForPaths(result.OwnedHelmCRDDirectories))

	// A configuration can fail on its own and still be scanned as part of a
	// build that includes it, e.g. a Component whose patches target the
	// overlay's base. Only report the ones no successful build covers. A build
	// covers a configuration only when it renders it: one that merely reads the
	// file as generator data does not.
	result.Skipped = slices.DeleteFunc(result.Skipped, func(skip SkippedManifest) bool {
		kustomization := selectedKustomizationFile(skip.Path)
		if kustomization == "" {
			return false
		}
		context, err := kustomizationContextFor(kustomization)
		return err == nil && result.renderedContext(kustomizationContext{canonical: context.canonical, loaderDir: context.loaderDir})
	})
	// Entries are missing from builds that succeeded.
	result.Skipped = append(result.Skipped, skippedEntries...)

	return result, nil
}

func appendUniquePaths(destination *[]string, seen map[string]struct{}, paths ...string) {
	for _, path := range paths {
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		*destination = append(*destination, path)
	}
}

// listKustomizeInputs preserves exact selection for a Kustomize file or
// directory. For a broader input it discovers child configurations recursively,
// matching repository-wide Helm and manifest discovery.
func listKustomizeInputs(basePath string, filter *PathFilter) ([]string, []error) {
	if IsKustomizeFile(basePath) || isKustomizeDirectory(basePath) {
		if filter.Excluded(basePath, isKustomizeDirectory(basePath)) {
			return nil, nil
		}
		return []string{basePath}, nil
	}
	// A concrete non-Kustomize file is an exact scan target. listDirs interprets
	// a file path as a parent-directory pattern, which could otherwise discover
	// an unrelated Kustomize directory sharing the file's basename.
	if isFile(basePath) {
		return nil, nil
	}

	directories, errs := listDirs(basePath, filter)
	kustomizeDirectories := make([]string, 0)
	for _, directory := range directories {
		if isKustomizeDirectory(directory) {
			kustomizeDirectories = append(kustomizeDirectories, directory)
		}
	}
	return kustomizeDirectories, errs
}

// NotInBuildSkips lists what sits below a Kustomize directory input but is not
// part of its build: other Kustomize configurations, once per folder, and
// manifest files the build did not read. The input renders only its own build
// and the plain-manifest pass does not run for it, so without this they would
// be left out of the scan without a trace. scannedCharts are the chart
// directories already covered by the Helm pass. Other inputs return nil.
func (result KustomizeRenderResult) NotInBuildSkips(input string, scannedCharts []string, filter *PathFilter, workspaceOpt ...string) []SkippedManifest {
	if !isKustomizeDirectory(input) {
		return nil
	}
	var workspaceDir string
	if len(workspaceOpt) > 0 {
		workspaceDir = workspaceOpt[0]
	}
	charts := newDirSet(pathAliasesForPaths(scannedCharts))

	var skips []SkippedManifest
	var leftOutDirs []string
	directories, dirErrs := listKustomizeDirs(input, filter)
	for _, directory := range directories {
		if charts.containsAnyAlias(directory) || IsUnderAnyDir(directory, leftOutDirs) {
			continue
		}
		if kustomization := selectedKustomizationFile(directory); kustomization == "" || result.OwnsPlainFile(kustomization) {
			continue
		}
		leftOutDirs = append(leftOutDirs, directory)
		skips = append(skips, SkippedManifest{Path: directory, Reason: kustomizeNotInBuildReason})
	}

	files, fileErrs := listFiles(input, filter)
	dirSkips, _ := unreadableDirectorySkips(append(dirErrs, fileErrs...))
	skips = append(skips, dirSkips...)
	files = excludeHelmChartMetadataFiles(excludeHelmTemplateFiles(files, scannedCharts))
	leftOut := newDirSet(pathAliasesForPaths(leftOutDirs))
	candidates := make([]string, 0, len(files))
	for _, file := range files {
		if result.OwnsPlainFile(file) || leftOut.containsAnyAlias(file) {
			continue
		}
		if workspaceDir != "" && !pathcontainment.IsPathContained(workspaceDir, file) {
			skips = append(skips, SkippedManifest{Path: file, Reason: workspaceEscapeReason})
			continue
		}
		candidates = append(candidates, file)
	}
	// Only files that hold Kubernetes resources would have been scanned. Files
	// that can't be read or parsed are reported as the plain-manifest pass would.
	workloads, loadSkips, _ := loadFiles(input, candidates)
	skips = append(skips, loadSkips...)
	reported := make(map[string]struct{}, len(loadSkips))
	for _, skip := range loadSkips {
		reported[skip.Path] = struct{}{}
	}
	for _, file := range candidates {
		if _, ok := reported[file]; ok {
			continue
		}
		if len(workloads[file]) > 0 {
			skips = append(skips, SkippedManifest{Path: file, Reason: kustomizeNotInBuildReason})
		}
	}
	return DeduplicateSkippedManifests(skips)
}

// DeduplicateSkippedManifests returns skips with duplicate Path+Reason entries removed, preserving order.
func DeduplicateSkippedManifests(skips []SkippedManifest) []SkippedManifest {
	if len(skips) < 2 {
		return skips
	}
	type skipKey struct {
		path   string
		reason string
	}
	seen := make(map[skipKey]struct{}, len(skips))
	deduped := make([]SkippedManifest, 0, len(skips))
	for _, s := range skips {
		key := skipKey{path: s.Path, reason: s.Reason}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, s)
	}
	return deduped
}

// LoadResourcesFromNestedKustomizeDirectories preserves the existing nested-rendering API.
// New callers that also need precise source and Helm ownership should use
// LoadResourcesFromKustomizeDirectories.
func LoadResourcesFromNestedKustomizeDirectories(ctx context.Context, basePath string) (map[string][]workloadinterface.IMetadata, []string) {
	if isKustomizeDirectory(basePath) || IsKustomizeFile(basePath) {
		return nil, nil
	}

	kustomizeDirs, discoveryErrs := listKustomizeDirs(basePath, nil)
	for _, err := range discoveryErrs {
		logger.L().Ctx(ctx).Warning("Skipping path while discovering Kustomize directories", helpers.Error(err))
	}

	sourceToWorkloads := map[string][]workloadinterface.IMetadata{}
	renderedDirs := make([]string, 0, len(kustomizeDirs))
	for _, dir := range kustomizeDirs {
		wls, _, err := LoadResourcesFromKustomizeDirectory(ctx, dir)
		if err != nil {
			logger.L().Ctx(ctx).Warning("Skipping Kustomize directory that failed to render; its files remain available to the plain-manifest loader",
				helpers.String("path", dir), helpers.Error(err))
			continue
		}
		maps.Copy(sourceToWorkloads, wls)
		renderedDirs = append(renderedDirs, dir)
	}

	return sourceToWorkloads, renderedDirs
}

// LoadResourcesFromTerraform loads Kubernetes resources embedded in Terraform files under
// basePath. Unlike the Helm and Kustomize loaders, an explicit .tf file is scanned with the
// rest of its directory and the local modules that directory calls (Terraform files are not
// self-contained the way a chart or kustomization is), but a directory
// input is discovered recursively: every directory under basePath that contains .tf files is
// scanned, so a module nested below the scan root (e.g. modules/<name>/) is not silently skipped.
// A directory that another one calls through a module block with a local source is scanned
// through each call, with the values the call passes, as Terraform would create it.
func LoadResourcesFromTerraform(ctx context.Context, basePath string) (map[string][]workloadinterface.IMetadata, error) {
	return LoadResourcesFromTerraformFiltered(ctx, basePath, nil)
}

// LoadResourcesFromTerraformFiltered behaves like LoadResourcesFromTerraform, leaving out
// the files and directories filter excludes. When workspace containment is configured via workspaceOpt,
// files and directories resolving outside the workspace are contained or skipped.
func LoadResourcesFromTerraformFiltered(ctx context.Context, basePath string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, error) {
	workloads, _, err := LoadResourcesFromTerraformFilteredWithSkips(ctx, basePath, filter, workspaceOpt...)
	return workloads, err
}

// LoadResourcesFromTerraformFilteredWithSkips also reports nested modules that
// failed to render, so best-effort repository scans can mark coverage incomplete.
func LoadResourcesFromTerraformFilteredWithSkips(ctx context.Context, basePath string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, error) {
	workloads, skips, _, err := LoadResourcesFromTerraformWithLocations(ctx, basePath, filter, workspaceOpt...)
	return workloads, skips, err
}

// terraformScanInput returns the absolute folder a Terraform input covers: the
// folder of a file, or for a glob the folder file discovery walks. Module
// calls to folders outside it are reported instead of being left out silently.
func terraformScanInput(basePath string) (string, error) {
	input, _ := GlobInputRoot(basePath)
	if isFile(input) {
		input = filepath.Dir(input)
	}
	return filepath.Abs(input)
}

// terraformFileInputExists reports whether a Terraform file input is on disk,
// or for a glob whether it matches anything.
func terraformFileInputExists(input string) bool {
	if _, err := os.Stat(input); err == nil {
		return true
	}
	if !hasGlobMeta(input) {
		return false
	}
	matches, _ := ScanGlobCollisionPaths(input, nil)
	return len(matches) > 0
}

// LoadResourcesFromTerraformWithLocations behaves like
// LoadResourcesFromTerraformFilteredWithSkips, and also returns the start of
// the resource block each workload was converted from, keyed by the
// workload's path ("<file>:<index>"). The locations belong to this load only.
func LoadResourcesFromTerraformWithLocations(ctx context.Context, basePath string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, map[string]SourceLocation, error) {
	locations := map[string]SourceLocation{}
	var workspaceDir string
	if len(workspaceOpt) > 0 {
		workspaceDir = workspaceOpt[0]
	}

	if IsTerraformFile(basePath) {
		if filter.Excluded(basePath, false) {
			return nil, nil, nil, nil
		}
		if workspaceDir != "" && !pathcontainment.IsPathContained(workspaceDir, basePath) {
			return nil, nil, nil, fmt.Errorf("%w: Terraform file %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, basePath)
		}
		// Rendering the directory of an input that selects no file would pass off
		// its other files as the scan of a mistyped or deleted one.
		if !terraformFileInputExists(basePath) {
			return nil, nil, nil, nil
		}
		// The file is rendered with the rest of its directory, and the local
		// modules it calls are rendered through those calls, the same as when
		// the directory is the input. Directories it doesn't call are left out.
		// The directories found are absolute, so the root must be too for
		// module calls to match them.
		dir, err := filepath.Abs(filepath.Dir(basePath))
		if err != nil {
			return nil, nil, nil, err
		}
		dirs, discoveryErrs := listTerraformDirs(dir, filter)
		for _, err := range discoveryErrs {
			logger.L().Ctx(ctx).Warning("Skipping path while discovering Terraform directories", helpers.Error(err))
		}
		input, err := terraformScanInput(basePath)
		if err != nil {
			return nil, nil, nil, err
		}
		load := newTerraformModuleLoad(ctx, dirs, dir, workspaceDir, locations)
		load.input = input
		load.filter = filter
		err = load.renderRoot(dir, true)
		return load.workloads, load.skips, locations, err
	}

	dirs, discoveryErrs := listTerraformDirs(basePath, filter)
	for _, err := range discoveryErrs {
		logger.L().Ctx(ctx).Warning("Skipping path while discovering Terraform directories", helpers.Error(err))
	}
	if len(dirs) == 0 {
		return nil, nil, nil, nil
	}

	input, err := terraformScanInput(basePath)
	if err != nil {
		return nil, nil, nil, err
	}
	root := ""
	if isTerraformDirectory(basePath) {
		// Absolute, like the directories found, so a relative input such as
		// "." still matches its own entry.
		abs, err := filepath.Abs(basePath)
		if err != nil {
			return nil, nil, nil, err
		}
		root = abs
	}
	load := newTerraformModuleLoad(ctx, dirs, root, workspaceDir, locations)
	load.input = input
	load.filter = filter
	if err := load.run(dirs); err != nil {
		if errors.Is(err, pathcontainment.ErrPathEscapesWorkspace) {
			return nil, load.skips, nil, err
		}
		return load.workloads, load.skips, locations, err
	}
	return load.workloads, load.skips, locations, nil
}

// LoadResourcesFromFiles globs input for plain YAML/JSON manifests and loads them. renderedCharts
// are the chart directories LoadResourcesFromHelmCharts already rendered; their templates are left
// to that render and skipped here. Pass nil to scan everything (e.g. when no charts were rendered).
func LoadResourcesFromFiles(ctx context.Context, input, rootPath string, renderedCharts []string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, error) {
	return LoadResourcesFromFilesFiltered(ctx, input, rootPath, renderedCharts, nil)
}

// LoadResourcesFromFilesFiltered behaves like LoadResourcesFromFiles, leaving out the
// manifests filter excludes. When workspace containment is configured via workspaceOpt,
// files whose symlink targets resolve outside the workspace are skipped while preserving
// processing for contained files.
func LoadResourcesFromFilesFiltered(ctx context.Context, input, rootPath string, renderedCharts []string, filter *PathFilter, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, error) {
	return ManifestDigests(nil).LoadResourcesFromFilesFiltered(ctx, input, rootPath, renderedCharts, filter, nil, workspaceOpt...)
}

// LoadResourcesFromFilesFiltered records the bytes used to assign workload indices
// as digests before releasing the file mappings. Files that covered reports as read
// by another loader are left out; a nil covered leaves out none.
func (digests ManifestDigests) LoadResourcesFromFilesFiltered(ctx context.Context, input, rootPath string, renderedCharts []string, filter *PathFilter, covered func(path string) bool, workspaceOpt ...string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, error) {
	// Kustomize renders these manifests. Walk the directory to report discovery errors.
	if isKustomizeDirectory(input) {
		files, errs := listFiles(input, filter)
		dirSkips, onlyDirs := unreadableDirectorySkips(errs)
		if !onlyDirs {
			discoveryErr := fmt.Errorf("failed to discover all manifest files for %q: %w", input, errors.Join(errs...))
			if len(files) == 0 {
				return nil, dirSkips, discoveryErr
			}
			logger.L().Ctx(ctx).Warning("Continuing without the paths that could not be read", helpers.Error(discoveryErr))
		}
		return nil, dirSkips, nil
	}

	var workspaceDir string
	if len(workspaceOpt) > 0 {
		workspaceDir = workspaceOpt[0]
	}

	files, errs := listFiles(input, filter)
	// Folders that could not be read were skipped by the walk. They are reported
	// so they count against scan coverage instead of only showing up in the log.
	dirSkips, onlyDirs := unreadableDirectorySkips(errs)
	if len(errs) > 0 {
		discoveryErr := fmt.Errorf("failed to discover all manifest files for %q: %w", input, errors.Join(errs...))
		// With no manifest files in the rest of the tree, the other loaders
		// (Helm, Terraform, ...) still get to look at it.
		if len(files) == 0 && !onlyDirs {
			return nil, nil, discoveryErr
		}
		logger.L().Ctx(ctx).Warning("Continuing without the paths that could not be read", helpers.Error(discoveryErr))
	}
	if len(files) == 0 {
		if filter != nil {
			return nil, dirSkips, fmt.Errorf("%w for input %q; path exclusions are in effect", ErrNoManifestFiles, input)
		}
		return nil, dirSkips, fmt.Errorf("%w for input %q", ErrNoManifestFiles, input)
	}

	// skip the plain-YAML glob for the templates of charts the helm render already covered.
	files = excludeHelmTemplateFiles(files, renderedCharts)

	// chart metadata files (Chart.yaml, Chart.lock) are not manifests and carry
	// a top-level apiVersion per Helm's own schema; drop them so they are never
	// flagged as skipped manifests.
	files = excludeHelmChartMetadataFiles(files)

	skips := dirSkips
	if workspaceDir != "" {
		containedFiles := make([]string, 0, len(files))
		for _, f := range files {
			if !pathcontainment.IsPathContained(workspaceDir, f) {
				logger.L().Ctx(ctx).Warning("Skipping file outside workspace root", helpers.String("path", f), helpers.String("workspace", workspaceDir))
				skips = append(skips, SkippedManifest{Path: f, Reason: workspaceEscapeReason})
				continue
			}
			containedFiles = append(containedFiles, f)
		}
		files = containedFiles
	}

	// excludeHelmTemplateFiles already dropped the templates of every rendered chart, so a
	// template still here belongs to a chart that was not rendered. Scanning it as plain YAML
	// would report it without its values or chart context. Symlink targets are checked too,
	// as excludeHelmTemplateFiles does. A template named as the input is still scanned.
	if !isFile(input) {
		var chartRoots []string
		if workspaceDir != "" {
			chartRoots = []string{workspaceDir}
		}
		isUnrendered := func(path string) bool { return isUnrenderedHelmTemplate(path, chartRoots...) }
		manifestFiles := files[:0]
		for _, f := range files {
			if slices.ContainsFunc(pathAliases(f), isUnrendered) {
				skips = append(skips, SkippedManifest{Path: f, Reason: unrenderedHelmTemplateReason})
				continue
			}
			manifestFiles = append(manifestFiles, f)
		}
		files = manifestFiles
	}

	// A covered file need not be a manifest, such as the data of a Kustomize
	// generator, so parsing it here could report it as skipped.
	if covered != nil {
		files = slices.DeleteFunc(files, covered)
	}

	workloads, loadSkips, loadErrs := digests.loadFiles(rootPath, files)
	skips = append(skips, loadSkips...)
	if len(loadErrs) > 0 {
		loadErr := fmt.Errorf("%w from %q: %w", ErrManifestsNotLoaded, input, errors.Join(loadErrs...))
		// Directory and glob scans have historically been best effort. Keep the
		// valid resources from mixed inputs, but make the skipped files visible.
		// An explicitly requested file, or an input with no usable resources,
		// remains a hard failure because returning success would scan nothing or
		// conceal corruption in the exact file the user requested.
		if isFile(input) || len(workloads) == 0 {
			return workloads, skips, loadErr
		}
		logger.L().Ctx(ctx).Warning("Skipping invalid manifest files", helpers.Error(loadErr))
	}

	return workloads, skips, nil
}

func loadFiles(rootPath string, filePaths []string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, []error) {
	return ManifestDigests(nil).loadFiles(rootPath, filePaths)
}

func (digests ManifestDigests) loadFiles(rootPath string, filePaths []string) (map[string][]workloadinterface.IMetadata, []SkippedManifest, []error) {
	workloads := make(map[string][]workloadinterface.IMetadata, 0)
	errs := []error{}
	skips := []SkippedManifest{}
	for i := range filePaths {
		f, mapped, err := loadManifestFile(filePaths[i], digests != nil)
		if err != nil {
			// Oversized files are recorded as skipped manifests rather than aborting the
			// entire scan - a single attacker-supplied huge file in a repo must not
			// deny service to the rest of the manifests.
			if errors.Is(err, ErrFileTooLarge) {
				skips = append(skips, SkippedManifest{Path: filePaths[i], Reason: err.Error()})
				// Still append to errs so LoadResourcesFromFilesFiltered's best-effort
				// vs hard-failure logic is preserved: directory scans warn, single-file
				// inputs return the error to the caller.
				errs = append(errs, err)
				continue
			}
			errs = append(errs, err)
			skips = append(skips, SkippedManifest{Path: filePaths[i], Reason: "read error: " + err.Error()})
			continue
		}
		if len(f) == 0 {
			continue // empty file
		}

		path := filePaths[i]
		relPath, relErr := RelativeToRoot(rootPath, path)
		if relErr != nil {
			relPath = path
		}

		w, e := ReadFile(f, getFileFormat(path))
		if mapped {
			m := mmap.MMap(f)
			if errUnmap := m.Unmap(); errUnmap != nil {
				logger.L().Warning("failed to unmap file", helpers.String("path", filePaths[i]), helpers.Error(errUnmap))
			}
		}

		if onlySchemaErrors(e) {
			// Every object of the file was loaded, so it is not a skipped
			// manifest and its document indices are complete.
			logger.L().Warning("manifest does not match the Kubernetes schema", helpers.String("path", filePaths[i]), helpers.Error(e))
			e = nil
		}
		if OnlySkippedEntries(e) {
			// Not in errs, which fail the scan of a file that is given by name.
			skips = append(skips, ReportSkippedEntries(filePaths[i], e)...)
		} else if e != nil {
			errs = append(errs, fmt.Errorf("failed to parse %q: %w", filePaths[i], e))
			skips = append(skips, SkippedManifest{Path: filePaths[i], Reason: "parse error: " + e.Error()})
		}
		if len(w) != 0 {
			if digests != nil {
				// Match the path reconstructed from the report source, including
				// when the repository root was reached through a symlink.
				sourcePath := filepath.Join(rootPath, relPath)
				if e != nil {
					digests.markUnreliable(sourcePath)
				} else {
					digests.record(sourcePath, f)
				}
			}

			if _, ok := workloads[path]; !ok {
				workloads[path] = []workloadinterface.IMetadata{}
			}
			wSlice := workloads[path]
			for j := range w {
				lw := localworkload.NewLocalWorkload(w[j].GetObject())
				lw.SetPath(fmt.Sprintf("%s:%d", relPath, j))
				wSlice = append(wSlice, lw)
			}
			workloads[path] = wSlice
		}
	}
	return workloads, skips, errs
}

// isUnrenderedHelmTemplate reports whether path lives below the templates/
// directory of a Helm chart, detected with the same chart-directory check
// chart discovery uses. Like it, a Chart.yaml that leads out of chartRoots is
// not read, and its directory is taken for a chart. A directory that is not in
// chartRoots is not in the scan, and no chart: the search ends there.
func isUnrenderedHelmTemplate(path string, chartRoots ...string) bool {
	if !strings.Contains(filepath.ToSlash(path), "/templates/") {
		return false
	}
	dir := filepath.Dir(path)
	for {
		if filepath.Base(dir) == "templates" {
			chartDir := filepath.Dir(dir)
			if !isPathContainedInAll(chartRoots, chartDir) {
				return false
			}
			if helmChartFileEscapes(chartRoots, chartDir) {
				return true
			}
			if isChart, err := IsHelmDirectory(chartDir); err == nil && isChart {
				return true
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// GetMaxFileSize returns the configured per-file size limit in bytes.
// It reads MaxFileSizeEnvVar as decimal bytes when set, otherwise defaults to
// DefaultMaxFileSize. Non-positive, unparsable, or math.MaxInt64 values fall
// back to the default so the scan stays bounded and limit+1 does not overflow.
func GetMaxFileSize() int64 {
	return filesizelimit.GetMaxFileSize()
}

func getMaxFileSize() int64 {
	return filesizelimit.GetMaxFileSize()
}

// loadFile returns the contents of filePath. mapped reports whether data is a
// memory mapping, which the caller must release with mmap.MMap(data).Unmap().
func loadFile(filePath string) (data []byte, mapped bool, err error) {
	return loadManifestFile(filePath, false)
}

// A shared mapping may change between hashing and parsing. For a scan that
// records digests, read one bounded, private snapshot for both operations.
func loadManifestFile(filePath string, snapshot bool) (data []byte, mapped bool, err error) {
	cleaned := filepath.Clean(filePath)
	// O_NONBLOCK so opening a FIFO does not wait for a writer to appear; it
	// has no effect on reading a regular file, and Windows ignores it.
	f, err := os.OpenFile(cleaned, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	limit := getMaxFileSize()

	fi, statErr := f.Stat()
	if statErr != nil {
		return nil, false, statErr
	}

	// A FIFO or device reports no size and delivers its content on another
	// process's schedule: reading one waits until the writer closes, however
	// little it sent, and would stall the sequential scan behind it. Stat the
	// opened descriptor so a path swapped after discovery cannot slip past.
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %q (%s)", ErrNotRegularFile, filePath, fi.Mode().Type())
	}

	if fi.Size() > limit {
		return nil, false, fmt.Errorf("%w: %q size %d exceeds limit %d bytes", ErrFileTooLarge, filePath, fi.Size(), limit)
	}

	// /proc-style files report 0 whatever they hold, so a regular file with no
	// known size is read rather than mapped, through a LimitReader at limit+1
	// that still detects an oversized file; getMaxFileSize never returns
	// math.MaxInt64.
	if snapshot || fi.Size() == 0 {
		data, err = io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, false, err
		}
		if int64(len(data)) > limit {
			return nil, false, fmt.Errorf("%w: %q size exceeds limit %d bytes", ErrFileTooLarge, filePath, limit)
		}
		return data, false, nil
	}

	// Use mmap to map the file into memory
	mmapData, err := mmap.Map(f, mmap.RDONLY, 0)
	if err != nil {
		return nil, false, fmt.Errorf("failed to mmap file %q: %w", filePath, err)
	}

	return mmapData, true, nil
}
func ReadFile(fileContent []byte, fileFormat FileFormat) ([]workloadinterface.IMetadata, error) {

	switch fileFormat {
	case YAML_FILE_FORMAT:
		return readYamlFile(fileContent)
	case JSON_FILE_FORMAT:
		return readJsonFile(fileContent)
	default:
		return nil, nil
	}
}

// unreadableDirectoryError is the read error of a folder the walk skipped.
type unreadableDirectoryError struct {
	path string
	err  error
}

func (e unreadableDirectoryError) Error() string {
	return ErrUnreadableDirectory.Error() + ": " + e.err.Error()
}
func (e unreadableDirectoryError) Unwrap() error        { return e.err }
func (e unreadableDirectoryError) Is(target error) bool { return target == ErrUnreadableDirectory }

// unreadableDirectorySkips returns a SkippedManifest for each skipped
// unreadable folder in errs, including the errors joined inside it, and
// whether those were the only errors.
func unreadableDirectorySkips(errs []error) ([]SkippedManifest, bool) {
	var skips []SkippedManifest
	only := true
	for _, err := range errs {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			inner, innerOnly := unreadableDirectorySkips(joined.Unwrap())
			skips = append(skips, inner...)
			only = only && innerOnly
			continue
		}
		var dirErr unreadableDirectoryError
		if !errors.As(err, &dirErr) {
			only = false
			continue
		}
		// The reason leaves out the path: it is already in Path, which --hide
		// anonymizes, and a *fs.PathError would repeat it.
		reason := dirErr.err
		var pathErr *os.PathError
		if errors.As(reason, &pathErr) {
			reason = pathErr.Err
		}
		skips = append(skips, SkippedManifest{Path: dirErr.path, Reason: ErrUnreadableDirectory.Error() + ": " + reason.Error()})
	}
	return skips, only
}

// listFiles returns the absolute file paths and discovery errors for a scan input.
func listFiles(pattern string, filter *PathFilter) ([]string, []error) {
	return listFilesOrDirectories(pattern, globManifestFiles, filter)
}

// listDirs returns the list of absolute paths, full directories path and list of errors. The list of abs paths and full path have the same length
func listDirs(pattern string, filter *PathFilter) ([]string, []error) {
	return listFilesOrDirectories(pattern, globDirectories, filter)
}

// ScanGlobPaths lists files and renderer directories selected by a scan glob.
func ScanGlobPaths(pattern string, filter *PathFilter) ([]string, []error) {
	files, fileErrs := listFiles(pattern, filter)
	dirs, dirErrs := listDirs(pattern, filter)
	for _, dir := range dirs {
		if isScanRendererDirectory(dir) {
			files = append(files, dir)
		}
	}
	return files, append(fileErrs, dirErrs...)
}

// ScanGlobCollisionPaths lists matched manifest candidates and renderer
// directories for report destination validation.
func ScanGlobCollisionPaths(pattern string, filter *PathFilter) ([]string, []error) {
	return listFilesOrDirectories(pattern, globOutputPaths, filter)
}

func isScanRendererDirectory(dir string) bool {
	isHelm, _ := IsHelmDirectory(dir)
	return isHelm || isKustomizeDirectory(dir) || isTerraformDirectory(dir)
}

type globPathKind uint8

const (
	globManifestFiles globPathKind = iota
	globDirectories
	globOutputPaths
)

func listFilesOrDirectories(pattern string, kind globPathKind, filter *PathFilter) ([]string, []error) {
	var paths []string
	errs := []error{}

	pattern = getAbsPath(pattern)

	if kind != globDirectories && isFile(pattern) {
		if !filter.Excluded(pattern, false) {
			paths = append(paths, pattern)
		}
		return paths, errs
	}
	// A concrete path is an exact scan target. Do not reinterpret a missing
	// file as a recursive basename pattern and silently scan a nested namesake.
	if !isDir(pattern) && !hasGlobMeta(pattern) {
		return paths, errs
	}

	root, shouldMatch := pattern, "*"
	if !isDir(pattern) {
		root = literalDir(pattern)
		relativePattern, err := filepath.Rel(root, pattern)
		if err != nil {
			return paths, append(errs, err)
		}
		shouldMatch = relativePattern
	}

	f, err := glob(root, shouldMatch, kind, filter)
	paths = append(paths, f...)
	if err != nil {
		errs = append(errs, err)
	}

	return paths, errs
}

// hasGlobMeta mirrors the set of magic characters recognized by filepath.Match.
func hasGlobMeta(path string) bool {
	magicChars := `*?[`
	if runtime.GOOS != "windows" {
		magicChars = `*?[\`
	}
	return strings.ContainsAny(path, magicChars)
}

// WorkloadDocument is where a workload read from a file is: the position of
// its document, and in a List, a YAML list or a ClusterServiceVersion the path
// of its item. It is the
// type locationresolver.WorkloadDocument names, which this package can't
// import, and is described there.
type WorkloadDocument = struct {
	Document int
	Items    []int
}

// WorkloadDocuments maps the workloads read from a YAML file, by the index the
// loader gives them ("<path>:<n>"), to the documents they come from, numbered
// as gopkg.in/yaml.v3 decodes the file. The two differ once a document yields
// no workload, such as an empty or comment-only one or one that isn't a
// Kubernetes object, or yields several, as a List or a YAML list does. A
// workload that came out of either also gets the path of its item there. If
// the items can't be matched up with the workloads, the workloads of that
// document map to document -1: they have no location.
func WorkloadDocuments(data []byte) ([]WorkloadDocument, error) {
	var documents []WorkloadDocument
	add := func(i int, doc []byte) {
		// The loader keeps the workloads of a document that also reports an
		// error, so they are counted here too.
		workloads, _ := readYamlFile(doc)
		var items [][]int
		if len(workloads) > 0 && isListEnvelope(doc) {
			if items = listItemPaths(doc); len(items) != len(workloads) {
				i, items = -1, nil
			}
		}
		for k := range workloads {
			document := WorkloadDocument{Document: i}
			if items != nil {
				document.Items = items[k]
			}
			documents = append(documents, document)
		}
	}
	// The loader reads several JSON objects in a row as one document each, and
	// so does the location resolver.
	if objects, _ := jsonObjectStream(data); len(objects) > 1 {
		for i, object := range objects {
			add(i, object)
		}
	} else {
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		for i := 0; ; i++ {
			var node yaml.Node
			if err := decoder.Decode(&node); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, fmt.Errorf("document %d: %w", i, err)
			}
			doc, err := yaml.Marshal(&node)
			if err != nil {
				return nil, fmt.Errorf("document %d: %w", i, err)
			}
			add(i, doc)
		}
	}
	// The loader splits the file into documents on its own, by lines. Where it
	// doesn't split as the decoder does, as with lone CR line breaks, it reads
	// other workloads than the documents hold, and they can't be matched up.
	if loaded, _ := readYamlFile(data); len(loaded) != len(documents) {
		return nil, fmt.Errorf("the loader reads %d workloads from the file and its documents hold %d", len(loaded), len(documents))
	}
	return documents, nil
}

// listItemPaths returns the path of each item of a document that is a List or
// a YAML list, in the order readYamlFile reads their workloads, as
// WorkloadDocument.Items describes it.
func listItemPaths(doc []byte) [][]int {
	var t any
	if err := unmarshalWholeDocument(doc, &t); err != nil && t == nil {
		return nil
	}
	j, err := convertYamlToJson(t)
	if err != nil {
		return nil
	}
	// objectPaths returns the item paths of the workloads that
	// manifestObjectToWorkloads reads from obj, in its order, or false if
	// they can't all be told apart. A List it rejects yields no workload and
	// so no path.
	var objectPaths func(obj map[string]any, path []int) ([][]int, bool)
	objectPaths = func(obj map[string]any, path []int) ([][]int, bool) {
		// A Template or ClusterServiceVersion can hold workloads and also report
		// an error.
		workloads, _ := manifestObjectToWorkloads(obj)
		if len(workloads) == 0 {
			return nil, true
		}
		if olmbundle.Is(obj) {
			objects, _ := olmbundle.Objects(obj)
			paths := [][]int{path}
			for _, object := range objects {
				paths = append(paths, append(slices.Clone(path), object.Position[:]...))
			}
			return paths, len(paths) == len(workloads)
		}
		kind, isList, _ := listEnvelopeKind(obj)
		if !isList {
			return [][]int{path}, len(workloads) == 1
		}
		items, err := listEnvelopeItems(obj, kind)
		if err != nil {
			return nil, false
		}
		var paths [][]int
		for k, item := range items {
			itemPaths, ok := objectPaths(item, append(slices.Clone(path), k))
			if !ok {
				return nil, false
			}
			paths = append(paths, itemPaths...)
		}
		return paths, len(paths) == len(workloads)
	}
	// The objects readYamlFile reads of a sequence are the ones
	// sequenceObjects returns.
	var sequencePaths func(items []any, path []int) ([][]int, bool)
	sequencePaths = func(items []any, path []int) ([][]int, bool) {
		var paths [][]int
		for k, item := range items {
			var itemPaths [][]int
			ok := true
			switch v := item.(type) {
			case map[string]any:
				if _, hasAPIVersion := v["apiVersion"]; hasAPIVersion {
					itemPaths, ok = objectPaths(v, append(slices.Clone(path), k))
				}
			case []any:
				itemPaths, ok = sequencePaths(v, append(slices.Clone(path), k))
			}
			if !ok {
				return nil, false
			}
			paths = append(paths, itemPaths...)
		}
		return paths, true
	}
	var paths [][]int
	ok := false
	switch v := j.(type) {
	case map[string]any:
		paths, ok = objectPaths(v, nil)
	case []any:
		paths, ok = sequencePaths(v, nil)
	}
	if !ok {
		return nil
	}
	return paths
}

func readYamlFile(yamlFile []byte) (yamlObjs []workloadinterface.IMetadata, err error) {
	yamlObjs = []workloadinterface.IMetadata{}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic during YAML parsing: %v", r)
		}
	}()

	// The documents are split by looking for "---" lines in the raw bytes, which
	// UTF-16 text doesn't contain: without decoding it first, everything after
	// the first document would be dropped with no error.
	yamlFile, err = textencoding.DecodeUTF16(yamlFile)
	if err != nil {
		return yamlObjs, err
	}

	docs, splitErr := splitYAMLDocuments(yamlFile)
	if objects, streamErr := jsonObjectStream(yamlFile); len(objects) > 1 {
		docs, splitErr = objects, streamErr
	}

	var parseErrs []error
	if splitErr != nil {
		// The scanner stopped before reaching the end of input. Any documents
		// already split out are still reported below, but the caller must be
		// told the file was not read in full rather than silently receiving
		// what looks like a complete document list.
		parseErrs = append(parseErrs, splitErr)
	}
	for i, doc := range docs {
		var t any
		if unmarshalErr := unmarshalWholeDocument(doc, &t); unmarshalErr != nil {
			parseErrs = append(parseErrs, fmt.Errorf("document %d: %w", i+1, unmarshalErr))
			if t == nil {
				continue
			}
		}
		j, conversionErr := convertYamlToJson(t)
		if conversionErr != nil {
			parseErrs = append(parseErrs, fmt.Errorf("document %d: %w", i+1, conversionErr))
			continue
		}
		if j == nil {
			continue
		}
		var objs []map[string]any
		var reparse func() ([]map[string]any, bool)
		var isSequence bool
		switch v := j.(type) {
		case map[string]any:
			objs = []map[string]any{v}
			reparse = func() ([]map[string]any, bool) {
				obj, ok := reparseAsYAML11(doc)
				return []map[string]any{obj}, ok
			}
		case []any:
			// A list of manifests is read the way the JSON reader reads an
			// array, so a JSON array piped to stdin (always stdin.yaml) gives
			// the same objects as the same bytes in a .json file. Items are
			// numbered in that order in errors, nested lists included.
			objs, isSequence = sequenceObjects(v), true
			reparse = func() ([]map[string]any, bool) { return reparseSequenceAsYAML11(doc) }
		}
		var reparsed []map[string]any
		var reparsedOK, reparsedTried bool
		for k, obj := range objs {
			where := fmt.Sprintf("document %d", i+1)
			if isSequence {
				where = fmt.Sprintf("document %d, item %d", i+1, k+1)
			}
			validationErr := validateManifestAgainstScheme(obj)
			if validationErr != nil {
				// yaml.v3 reads YAML 1.2, kubectl reads YAML 1.1, so a bare
				// yes/no/on/off is a string here and a boolean for the cluster.
				// Only a document that is already broken gets a second look.
				if !reparsedTried {
					reparsed, reparsedOK = reparse()
					reparsedTried = true
				}
				if reparsedOK && len(reparsed) == len(objs) && validateManifestAgainstScheme(reparsed[k]) == nil {
					obj, validationErr = reparsed[k], nil
				}
			}
			if validationErr != nil {
				parseErrs = append(parseErrs, fmt.Errorf("%s: %w", where, validationErr))
			}
			objects, objectErr := manifestObjectToWorkloads(obj)
			yamlObjs = append(yamlObjs, objects...)
			if objectErr != nil {
				parseErrs = append(parseErrs, fmt.Errorf("%s: %w", where, objectErr))
			}
		}
	}

	return yamlObjs, errors.Join(parseErrs...)
}

// jsonObjectStream returns the objects of input that holds several JSON objects
// one after another, as jsonstream.Objects finds them, or nil for other input.
func jsonObjectStream(input []byte) ([][]byte, error) {
	objects, err := jsonstream.Objects(input)
	var values [][]byte
	for _, object := range objects {
		values = append(values, object.Data)
	}
	return values, err
}

// reparseAsYAML11 reads one document the way kubectl does (sigs.k8s.io/yaml,
// YAML 1.1 booleans). It reports false if the document does not parse into a
// mapping. Numbers are decoded as json.Number and then given the types the
// primary reading gives them, because decoding them as float64 would round an
// integer above 2^53.
func reparseAsYAML11(doc []byte) (map[string]any, bool) {
	var obj map[string]any
	err := sigsyaml.Unmarshal(doc, &obj, func(d *json.Decoder) *json.Decoder {
		d.UseNumber()
		return d
	})
	if err != nil || obj == nil {
		return nil, false
	}
	for k, v := range obj {
		obj[k] = numbersToGoTypes(v)
	}
	return obj, true
}

// sequenceObjects returns the mappings of a YAML sequence in order, going into
// nested sequences, as convertFastjsonToWorkloads does for a JSON array. Other
// items, such as strings, are not objects and are left out, and so is a
// mapping without apiVersion: a list of such mappings is usually other YAML,
// so it's ignored instead of failing the file. The fix handler's YAML editor
// (sequenceHoldsManifest) uses the same rule.
func sequenceObjects(items []any) []map[string]any {
	var objs []map[string]any
	for _, item := range items {
		switch v := item.(type) {
		case map[string]any:
			if _, hasAPIVersion := v["apiVersion"]; hasAPIVersion {
				objs = append(objs, v)
			}
		case []any:
			objs = append(objs, sequenceObjects(v)...)
		}
	}
	return objs
}

// reparseSequenceAsYAML11 is reparseAsYAML11 for a document that is a
// sequence. It returns the sequence's mappings in the order sequenceObjects
// gives them.
func reparseSequenceAsYAML11(doc []byte) ([]map[string]any, bool) {
	var items []any
	err := sigsyaml.Unmarshal(doc, &items, func(d *json.Decoder) *json.Decoder {
		d.UseNumber()
		return d
	})
	if err != nil || items == nil {
		return nil, false
	}
	numbersToGoTypes(items)
	return sequenceObjects(items), true
}

// unmarshalWholeDocument decodes one document like yaml.Unmarshal, which reads
// the first value and ignores whatever follows it. A JSON object followed by
// the start of another, as in a cut-off stream, is then read as that object
// alone. Anything after the value is reported here instead; out still gets the
// value, so its workloads are scanned and the rest is reported as not read.
func unmarshalWholeDocument(doc []byte, out *any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(doc))
	var value any
	if err := decoder.Decode(&value); err != nil {
		if errors.Is(err, io.EOF) {
			// An empty or comment-only document, which yaml.Unmarshal reads as nil.
			return nil
		}
		return err
	}
	*out = value
	var rest yaml.Node
	if err := decoder.Decode(&rest); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected document")
		}
		return fmt.Errorf("content after the first value was not read: %w", err)
	}
	return nil
}

// numbersToGoTypes replaces every json.Number below v with an int, a uint64
// or a float64, as yaml.v3 decodes them, without passing an integer through
// float64. Integers up to the uint64 range keep every digit. Beyond it the YAML
// library has already rounded the value, and it becomes a float64 as it does in
// the primary reading.
func numbersToGoTypes(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = numbersToGoTypes(e)
		}
	case []any:
		for i, e := range x {
			x[i] = numbersToGoTypes(e)
		}
	case json.Number:
		if i, err := strconv.ParseInt(string(x), 10, 0); err == nil {
			return int(i)
		}
		if u, err := strconv.ParseUint(string(x), 10, 64); err == nil {
			return u
		}
		if f, err := strconv.ParseFloat(string(x), 64); err == nil {
			return f
		}
	}
	return v
}

// splitYAMLDocuments splits a YAML stream while retaining inline content and directive headers.
func splitYAMLDocuments(data []byte) ([][]byte, error) {
	return scanYAMLDocuments(bytes.NewReader(data), len(data)+1)
}

// scanYAMLDocuments is the reader-based core of splitYAMLDocuments, split out
// so a scan failure mid-stream can be exercised directly in tests: with a
// bytes.Reader the underlying Read never fails, so there is no way to observe
// this error path through splitYAMLDocuments alone.
func scanYAMLDocuments(r io.Reader, bufMax int) ([][]byte, error) {
	var docs [][]byte
	var current bytes.Buffer
	flushCurrent := func() {
		if doc := bytes.TrimSpace(current.Bytes()); len(doc) > 0 {
			docs = append(docs, append([]byte{}, doc...))
		}
		current.Reset()
	}
	var hasDocumentContent, documentEnded, directiveHeader bool

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, bufio.MaxScanTokenSize), bufMax)
	for scanner.Scan() {
		line := scanner.Bytes()
		// Directives belong to the next document. After an explicit end marker,
		// publish the complete document before buffering its successor's header.
		if len(line) > 0 && line[0] == '%' && (!hasDocumentContent || documentEnded) {
			if documentEnded {
				flushCurrent()
				hasDocumentContent, documentEnded = false, false
			}
			directiveHeader = true
		}
		if isYAMLDocumentSeparator(line) {
			keepMarker := directiveHeader
			if !directiveHeader {
				flushCurrent()
			}
			directiveHeader = false
			hasDocumentContent, documentEnded = true, false
			// A document may start on the marker's line. Preserve that line
			// for the YAML decoder instead of discarding its inline content.
			if !keepMarker {
				if rest := bytes.TrimSpace(line[3:]); len(rest) == 0 || rest[0] == '#' {
					continue
				}
			}
		} else if !directiveHeader {
			if content := bytes.TrimSpace(line); len(content) > 0 && content[0] != '#' {
				hasDocumentContent = true
				documentEnded = isYAMLDocumentEnd(line)
			}
		}
		current.Write(line)
		current.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		// The scan stopped before reaching the end of input, so any bytes
		// still buffered in current belong to a document that was never
		// fully read; discard them rather than treat a truncated document as
		// complete. Documents already appended to docs were each terminated
		// by a real "---" separator or an explicit "..." before a directive
		// header and remain valid, but the caller must still be told the read
		// did not finish.
		return docs, fmt.Errorf("scanning YAML input: %w", err)
	}
	flushCurrent()
	return docs, nil
}

// isYAMLDocumentSeparator recognizes column-zero document-start markers, including CRLF input.
func isYAMLDocumentSeparator(line []byte) bool {
	line = bytes.TrimRight(line, "\r")
	if !bytes.HasPrefix(line, []byte("---")) {
		return false
	}
	return len(line) == 3 || line[3] == ' ' || line[3] == '\t'
}

// isYAMLDocumentEnd recognizes explicit document ends before a new directive header.
func isYAMLDocumentEnd(line []byte) bool {
	line = bytes.TrimRight(line, "\r")
	return bytes.HasPrefix(line, []byte("...")) &&
		(len(line) == 3 || line[3] == ' ' || line[3] == '\t')
}

func readJsonFile(jsonFile []byte) (workloads []workloadinterface.IMetadata, err error) {
	workloads = []workloadinterface.IMetadata{}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic during JSON parsing: %v", r)
		}
	}()

	// fastjson reads UTF-8 only.
	jsonFile, err = textencoding.DecodeUTF16(jsonFile)
	if err != nil {
		return workloads, err
	}

	// A UTF-8 byte order mark is not part of the JSON text. Windows editors and
	// PowerShell's Out-File -Encoding utf8 write one, the YAML reader skips it,
	// and fastjson would reject the whole file at the first byte.
	jsonFile = bytes.TrimPrefix(jsonFile, []byte("\xef\xbb\xbf"))

	var p fastjson.Parser
	v, err := p.ParseBytes(jsonFile)
	if err != nil {
		if strings.Contains(err.Error(), "unexpected tail") {
			return workloads, errors.New("multiple top-level JSON values are not supported; use a JSON array or Kubernetes List")
		}
		return workloads, err
	}

	if convertErr := convertFastjsonToWorkloads(v, &workloads); convertErr != nil {
		return workloads, convertErr
	}

	return workloads, nil
}

// convertFastjsonToWorkloads recurses so a manifest nested inside arrays is
// still collected. Anything that is neither object nor array is skipped rather
// than failing the file, the way readYamlFile skips a document that is a
// scalar.
func convertFastjsonToWorkloads(v *fastjson.Value, workloads *[]workloadinterface.IMetadata) error {
	switch v.Type() {
	case fastjson.TypeObject:
		obj := convertFastjsonToMap(v)
		// As in readYamlFile, an invalid manifest is reported but still loaded.
		var validationErr error
		if err := validateManifestAgainstScheme(obj); err != nil {
			validationErr = &manifestSchemaError{err: err}
		}
		objects, objectErr := manifestObjectToWorkloads(obj)
		*workloads = append(*workloads, objects...)
		return errors.Join(objectErr, validationErr)
	case fastjson.TypeArray:
		var itemErrs []error
		for i, val := range v.GetArray() {
			if err := convertFastjsonToWorkloads(val, workloads); err != nil {
				itemErrs = append(itemErrs, fmt.Errorf("array item %d: %w", i, err))
			}
		}
		return errors.Join(itemErrs...)
	}
	return nil
}

func convertFastjsonToMap(v *fastjson.Value) map[string]any {
	if v == nil || v.Type() != fastjson.TypeObject {
		return nil
	}

	m := make(map[string]any)
	v.GetObject().Visit(func(key []byte, val *fastjson.Value) {
		m[string(key)] = convertFastjsonValue(val)
	})
	return m
}

func convertFastjsonValue(v *fastjson.Value) any {
	switch v.Type() {
	case fastjson.TypeObject:
		return convertFastjsonToMap(v)
	case fastjson.TypeArray:
		arr := v.GetArray()
		res := make([]any, len(arr))
		for i, val := range arr {
			res[i] = convertFastjsonValue(val)
		}
		return res
	case fastjson.TypeString:
		b, _ := v.StringBytes()
		return string(b)
	case fastjson.TypeNumber:
		b := v.MarshalTo(nil)
		return json.Number(string(b))
	case fastjson.TypeTrue:
		return true
	case fastjson.TypeFalse:
		return false
	case fastjson.TypeNull:
		return nil
	default:
		return nil
	}
}

// manifestObjectToWorkloads normalizes Kubernetes list envelopes before object
// envelopes are created. Both YAML and JSON readers use it so the accepted
// manifest shapes do not depend on the input format.
func manifestObjectToWorkloads(obj map[string]any) ([]workloadinterface.IMetadata, error) {
	kind, isList, err := listEnvelopeKind(obj)
	if err != nil {
		return nil, err
	}
	if isList {
		return expandListEnvelope(obj, kind)
	}

	trimManifestNamespace(obj)
	setGeneratedManifestName(obj)
	if o := objectsenvelopes.NewObject(obj); !isNilEnvelope(o) {
		// Rules are evaluated on all resources together, encoded as JSON. One
		// object that can't be encoded would fail every rule that reads its
		// kind, and the findings of all other resources would be lost.
		if path, found := nonFiniteNumberPath(obj); found {
			return nil, fmt.Errorf("%s is not a finite number, which a Kubernetes object can't hold", path)
		}
		workloads := []workloadinterface.IMetadata{o}
		if olmbundle.Is(obj) {
			installed, err := operatorWorkloads(obj)
			return append(workloads, installed...), err
		}
		return workloads, nil
	}

	// Only surface as skipped when the document looks like an attempted
	// Kubernetes manifest (has apiVersion). Files without apiVersion —
	// values.yaml, CI configs, docker-compose.yaml — are silently ignored
	// as before. The known Helm chart-metadata files (Chart.yaml,
	// Chart.lock) are removed earlier by filename in LoadResourcesFromFiles,
	// so they are never flagged here.
	if _, hasAPIVersion := obj["apiVersion"]; hasAPIVersion {
		return nil, fmt.Errorf("not a valid Kubernetes object")
	}
	return nil, nil
}

// operatorWorkloads reads the objects that a ClusterServiceVersion installs. An
// entry that can't be read doesn't keep the others from being scanned.
func operatorWorkloads(csv map[string]any) ([]workloadinterface.IMetadata, error) {
	objects, err := olmbundle.Objects(csv)
	if err != nil {
		err = &skippedEntryError{err: err}
	}
	var workloads []workloadinterface.IMetadata
	for _, object := range objects {
		trimManifestNamespace(object.Object)
		if o := objectsenvelopes.NewObject(object.Object); !isNilEnvelope(o) {
			workloads = append(workloads, o)
		}
	}
	return workloads, err
}

// nonFiniteNumberPath returns the path of the first number in v, in key order,
// that is NaN, infinite or beyond the float64 range. YAML can express the first
// two (.nan, .inf), JSON the last (1e999). The Kubernetes API accepts none of
// them, so kubectl rejects such a manifest too.
func nonFiniteNumberPath(v any) (path string, found bool) {
	switch x := v.(type) {
	case float64:
		return "", math.IsNaN(x) || math.IsInf(x, 0)
	case json.Number:
		_, err := x.Float64()
		return "", errors.Is(err, strconv.ErrRange)
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(x)) {
			if rest, found := nonFiniteNumberPath(x[key]); found {
				return joinManifestPath(key, rest), true
			}
		}
	case []any:
		for i, item := range x {
			if rest, found := nonFiniteNumberPath(item); found {
				return joinManifestPath(fmt.Sprintf("[%d]", i), rest), true
			}
		}
	}
	return "", false
}

func joinManifestPath(first, rest string) string {
	if rest == "" || strings.HasPrefix(rest, "[") {
		return first + rest
	}
	return first + "." + rest
}

// trimManifestNamespace trims metadata.namespace once at ingestion so resource
// IDs, namespace filters, summaries and printers all see the same value. Real
// namespaces are DNS-1123 labels, so only hand-edited manifests change.
func trimManifestNamespace(obj map[string]any) {
	metadata, _ := obj["metadata"].(map[string]any)
	if ns, ok := metadata["namespace"].(string); ok {
		metadata["namespace"] = strings.TrimSpace(ns)
	}
}

// setGeneratedManifestName gives an object that only has metadata.generateName an
// empty metadata.name. The API server fills the name in on creation, so rules
// expect one and most put it in their alert message. Rego drops a finding whose
// message reads an undefined field, and the control would then pass.
func setGeneratedManifestName(obj map[string]any) {
	metadata, _ := obj["metadata"].(map[string]any)
	if generateName, _ := metadata["generateName"].(string); generateName == "" {
		return
	}
	if _, ok := metadata["name"]; !ok {
		metadata["name"] = ""
	}
}

// isNilEnvelope reports whether NewObject returned a nil pointer held in a
// non-nil interface. The host sensor and cloud provider describe constructors
// do that when a document carries their apiVersion but does not decode into
// their struct, and both dereference the receiver in GetObject.
func isNilEnvelope(o workloadinterface.IMetadata) bool {
	if o == nil {
		return true
	}
	switch v := reflect.ValueOf(o); v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// listEnvelopeKind recognizes the canonical List kind, typed list envelopes
// such as PodList, and the OpenShift Template, whose objects are its items. A
// typed list has no resource identity of its own; requiring that property
// prevents a normal named CR such as AllowList from being classified as a list
// merely because its kind ends in "List".
func listEnvelopeKind(obj map[string]any) (kind string, isList bool, err error) {
	kindValue, hasKind := obj["kind"]
	if !hasKind {
		return "", false, nil
	}
	kind, ok := kindValue.(string)
	if !ok {
		return "", false, fmt.Errorf("kind must be a string")
	}
	if kind == string(workloadinterface.TypeListWorkloads) || openshifttemplate.Is(obj) {
		return kind, true, nil
	}
	if !strings.HasSuffix(kind, string(workloadinterface.TypeListWorkloads)) || manifestHasIdentity(obj) {
		return kind, false, nil
	}
	return kind, true, nil
}

func manifestHasIdentity(obj map[string]any) bool {
	metadata, ok := obj["metadata"].(map[string]any)
	if !ok {
		return false
	}
	for _, field := range []string{"name", "generateName"} {
		if value, ok := metadata[field].(string); ok && value != "" {
			return true
		}
	}
	return false
}

// expandListEnvelope reads the items of a List. One that can't be read fails the
// List. One that is read in part, such as a Template or ClusterServiceVersion,
// is only reported.
func expandListEnvelope(obj map[string]any, listKind string) ([]workloadinterface.IMetadata, error) {
	if openshifttemplate.Is(obj) {
		return expandOpenShiftTemplate(obj)
	}
	items, err := listEnvelopeItems(obj, listKind)
	if err != nil {
		return nil, err
	}

	workloads := make([]workloadinterface.IMetadata, 0, len(items))
	var errs []error
	for i, item := range items {
		normalized, normalizeErr := manifestObjectToWorkloads(item)
		if normalizeErr != nil {
			normalizeErr = fmt.Errorf("%s.items[%d]: %w", listKind, i, normalizeErr)
			if !OnlySkippedEntries(normalizeErr) {
				return nil, normalizeErr
			}
			errs = append(errs, normalizeErr)
		} else if len(normalized) == 0 && !openshifttemplate.Is(item) {
			return nil, fmt.Errorf("%s.items[%d] is not a Kubernetes object", listKind, i)
		}
		workloads = append(workloads, normalized...)
	}

	return workloads, errors.Join(errs...)
}

// OpenShiftTemplateObjects returns the objects that a scan reads from an
// OpenShift Template, in the same order. The template is decoded YAML, in which
// it turns the keys into strings.
func OpenShiftTemplateObjects(template map[string]any) []map[string]any {
	converted, err := convertYamlToJson(template)
	if err != nil {
		return nil
	}
	workloads, _ := expandOpenShiftTemplate(converted.(map[string]any))
	objects := make([]map[string]any, len(workloads))
	for i, workload := range workloads {
		objects[i] = workload.GetObject()
	}
	return objects
}

// expandOpenShiftTemplate reads the objects of an OpenShift Template. Unlike in
// a List, one that can't be read doesn't keep the others from being scanned.
func expandOpenShiftTemplate(obj map[string]any) ([]workloadinterface.IMetadata, error) {
	objects, err := openshifttemplate.Objects(obj)
	if err != nil {
		return nil, err
	}
	var workloads []workloadinterface.IMetadata
	var errs []error
	for i, object := range objects {
		if object.Object == nil {
			errs = append(errs, &skippedEntryError{err: object.Err})
			continue
		}
		if object.Err != nil {
			// The object is scanned, so this is no more than a warning.
			errs = append(errs, &manifestSchemaError{err: object.Err})
		}
		read, err := manifestObjectToWorkloads(object.Object)
		if err == nil && len(read) == 0 && !isEmptyEnvelope(object.Object) {
			err = errors.New("not a Kubernetes object")
		}
		if err != nil {
			if !onlySchemaErrors(err) {
				err = &skippedEntryError{err: err}
			}
			errs = append(errs, fmt.Errorf("%s.%s[%d]: %w", openshifttemplate.Kind, openshifttemplate.ObjectsField, i, err))
		}
		workloads = append(workloads, read...)
	}
	return workloads, errors.Join(errs...)
}

// isEmptyEnvelope reports whether obj wraps other objects, and so may hold none.
func isEmptyEnvelope(obj map[string]any) bool {
	_, isList, err := listEnvelopeKind(obj)
	return isList && err == nil
}

// listEnvelopeItems decodes the items of a List or typed list, in order, with
// the kind and apiVersion a typed list's items inherit filled in.
func listEnvelopeItems(obj map[string]any, listKind string) ([]map[string]any, error) {
	if openshifttemplate.Is(obj) {
		objects, err := openshifttemplate.Objects(obj)
		items := make([]map[string]any, len(objects))
		for i, object := range objects {
			items[i] = object.Object
		}
		return items, err
	}
	if _, ok := obj["items"].([]any); !ok {
		return nil, fmt.Errorf("%s.items must be an array", listKind)
	}

	if path, found := nonFiniteNumberPath(obj); found {
		return nil, fmt.Errorf("invalid %s: %s is not a finite number, which a Kubernetes object can't hold", listKind, path)
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", listKind, err)
	}
	decoded, _, err := unstructured.UnstructuredJSONScheme.Decode(data, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", listKind, err)
	}
	list, ok := decoded.(*unstructured.UnstructuredList)
	if !ok {
		return nil, fmt.Errorf("%s.items must be an array", listKind)
	}
	restoreTypedListItemTypeMeta(list, listKind)

	items := make([]map[string]any, len(list.Items))
	for i := range list.Items {
		items[i] = list.Items[i].Object
	}
	return items, nil
}

// restoreTypedListItemTypeMeta fills each missing field independently. The
// Kubernetes unstructured decoder only inherits the parent type metadata when
// both fields are absent, so an item that supplies just one of kind or
// apiVersion would otherwise remain only partially identified. Explicit item
// values remain authoritative.
func restoreTypedListItemTypeMeta(list *unstructured.UnstructuredList, listKind string) {
	if listKind == string(workloadinterface.TypeListWorkloads) {
		return
	}

	itemKind := strings.TrimSuffix(listKind, string(workloadinterface.TypeListWorkloads))
	listAPIVersion := list.GetAPIVersion()
	for i := range list.Items {
		if list.Items[i].GetKind() == "" {
			list.Items[i].SetKind(itemKind)
		}
		if list.Items[i].GetAPIVersion() == "" {
			list.Items[i].SetAPIVersion(listAPIVersion)
		}
	}
}

// listItemWithTypeMeta returns an item of list with the fields that
// restoreTypedListItemTypeMeta fills in.
func listItemWithTypeMeta(list, item map[string]any) map[string]any {
	listKind, _ := list["kind"].(string)
	if listKind == string(workloadinterface.TypeListWorkloads) {
		return item
	}
	item = maps.Clone(item)
	if kind, _ := item["kind"].(string); kind == "" {
		item["kind"] = strings.TrimSuffix(listKind, string(workloadinterface.TypeListWorkloads))
	}
	if apiVersion, _ := item["apiVersion"].(string); apiVersion == "" {
		item["apiVersion"] = list["apiVersion"]
	}
	return item
}

func convertYamlToJson(i any) (any, error) {
	switch x := i.(type) {
	case map[any]any:
		m2 := make(map[string]any, len(x))
		for k, v := range x {
			var keyStr string
			switch s := k.(type) {
			case string:
				keyStr = s
			case nil:
				keyStr = "null"
			default:
				keyStr = fmt.Sprintf("%v", k)
			}
			if _, exists := m2[keyStr]; exists {
				return nil, fmt.Errorf("YAML keys collide after conversion to JSON key %q", keyStr)
			}
			converted, err := convertYamlToJson(v)
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", keyStr, err)
			}
			m2[keyStr] = converted
		}
		return m2, nil
	case map[string]any:
		// Recurse into values: yaml.v3 decodes a nested mapping with a
		// non-string key (e.g. `1:` or an unquoted YAML 1.1 `on:`) as
		// map[interface{}]interface{} even under a string-keyed parent; it
		// would otherwise survive and break json.Marshal when OPA builds its
		// input (issue #2833).
		for k, v := range x {
			converted, err := convertYamlToJson(v)
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", k, err)
			}
			x[k] = converted
		}
		return x, nil
	case []any:
		for i, v := range x {
			converted, err := convertYamlToJson(v)
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			x[i] = converted
		}
		return x, nil
	}
	return i, nil
}

// removedButRealKinds are built-in Kubernetes kinds the bundled client-go scheme
// no longer registers because the API itself was removed — not renamed, not
// mistyped. A manifest still carrying one of these is legitimate historical
// input (PodSecurityPolicy YAMLs are still common in older Helm charts), so it
// must not be reported as a typo.
var removedButRealKinds = map[schema.GroupKind]struct{}{
	{Group: "policy", Kind: "PodSecurityPolicy"}:               {}, // removed in Kubernetes 1.25
	{Group: "policy", Kind: "PodSecurityPolicyList"}:           {},
	{Group: "auditregistration.k8s.io", Kind: "AuditSink"}:     {}, // removed in Kubernetes 1.19
	{Group: "auditregistration.k8s.io", Kind: "AuditSinkList"}: {},
}

// validateManifestAgainstScheme checks a parsed YAML document against the
// Kubernetes type scheme bundled with client-go. It is intentionally narrow:
//
//   - Documents without an apiVersion (values.yaml, Chart.yaml, CI configs)
//     are ignored, matching the existing non-manifest handling.
//   - Documents whose group is not registered in the client-go scheme are
//     custom resources (CRDs) and are ignored — a CRD is not a typo.
//   - A kind that no version of a built-in group registers is reported:
//     Kubernetes forbids CRDs in built-in groups, so such a kind is reliably
//     a typo (e.g. apps/v1 kind Deplyment) — unless the kind is a known
//     removal (see removedButRealKinds), which is left alone.
//   - A known kind in an unknown version (e.g. a future apiVersion) is left
//     alone, since kubescape deliberately scans resources newer than the
//     bundled scheme.
//   - A registered kind that fails to decode (for example a string where a
//     number is expected) is reported as structurally invalid.
//
// List envelopes are recursed into so a bad built-in resource nested inside a
// List or typed list is surfaced too. The document is still loaded and scanned
// by the caller; this only surfaces the missing diagnostic through the existing
// error path.
func validateManifestAgainstScheme(obj map[string]any) error {
	var errs []error
	if openshifttemplate.Is(obj) {
		// The objects are checked as they are instantiated. What keeps one from
		// being read is reported where it is expanded. One that is read is
		// scanned, whatever this finds.
		objects, _ := openshifttemplate.Objects(obj)
		for i, object := range objects {
			if object.Object == nil || object.Err != nil {
				continue
			}
			if err := validateManifestAgainstScheme(object.Object); err != nil {
				errs = append(errs, &manifestSchemaError{err: fmt.Errorf("object %d: %w", i, err)})
			}
		}
		return errors.Join(errs...)
	}
	if err := validateSingleManifest(obj); err != nil {
		errs = append(errs, err)
	}
	// An items field is application data unless the object is a list envelope.
	// Use the loader's classification so named custom resources such as AllowList
	// are not treated as lists merely because of their kind's suffix.
	if olmbundle.Is(obj) {
		// An entry that can't be read is reported where its object is created.
		// One that is read is scanned, whatever this finds.
		objects, _ := olmbundle.Objects(obj)
		for _, object := range objects {
			if err := validateSingleManifest(object.Object); err != nil {
				errs = append(errs, &manifestSchemaError{err: fmt.Errorf("%s[%d]: %w", strings.Join(olmbundle.SectionPath(object.Position[0]), "."), object.Position[1], err)})
			}
		}
	}
	if _, isList, _ := listEnvelopeKind(obj); !isList {
		return errors.Join(errs...)
	}
	if items, ok := obj["items"].([]any); ok {
		for i, item := range items {
			if itemObj, ok := item.(map[string]any); ok {
				if err := validateManifestAgainstScheme(itemObj); err != nil {
					errs = append(errs, fmt.Errorf("item %d: %w", i, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// manifestSchemaError is what validateManifestAgainstScheme found in a JSON
// manifest, in an object of an OpenShift Template or in an entry of a
// ClusterServiceVersion, or a value in a Template that isn't known. It leaves
// nothing out of the scan, unlike a conversion error.
type manifestSchemaError struct{ err error }

func (e *manifestSchemaError) Error() string { return e.err.Error() }
func (e *manifestSchemaError) Unwrap() error { return e.err }

// onlySchemaErrors reports whether err holds manifestSchemaErrors and nothing
// else. errors.As would also accept one joined with a conversion error.
func onlySchemaErrors(err error) bool {
	return everyError(err, func(err error) bool {
		_, ok := err.(*manifestSchemaError)
		return ok
	})
}

// validateSingleManifest validates one document's own type metadata and
// structure, without descending into a list envelope.
func validateSingleManifest(obj map[string]any) error {
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	if apiVersion == "" || kind == "" {
		// Not a Kubernetes manifest (or missing type metadata); nothing to
		// validate against the scheme.
		return nil
	}

	gvk := schema.FromAPIVersionAndKind(apiVersion, kind)

	if !scheme.Scheme.IsGroupRegistered(gvk.Group) {
		// Unregistered group: a custom resource that is not part of the
		// client-go scheme by design. Skip silently to avoid false positives.
		return nil
	}

	if len(scheme.Scheme.VersionsForGroupKind(gvk.GroupKind())) == 0 {
		if _, removed := removedButRealKinds[gvk.GroupKind()]; removed {
			// A real kind dropped from the bundled scheme, not a typo.
			return nil
		}
		// The group is built-in but no version of it registers this kind, so
		// the kind itself is a typo rather than a future apiVersion.
		return fmt.Errorf("%s %q is not a valid Kubernetes kind", apiVersion, kind)
	}

	if !scheme.Scheme.Recognizes(gvk) {
		// A known kind in a version the bundled scheme does not register yet
		// (e.g. autoscaling/v99): there is no concrete type to decode into, so
		// structural validation is not possible. This is not a typo.
		return nil
	}

	if _, found := nonFiniteNumberPath(obj); found {
		// manifestObjectToWorkloads rejects the object and names the field.
		return nil
	}

	data, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("failed to re-encode %s %q for validation: %w", apiVersion, kind, err)
	}
	if _, _, err := scheme.Codecs.UniversalDeserializer().Decode(data, nil, nil); err != nil {
		return fmt.Errorf("%s %q is structurally invalid: %w", apiVersion, kind, err)
	}
	return nil
}

func IsYaml(filePath string) bool {
	return slices.Contains(YAML_PREFIX, strings.ToLower(strings.TrimPrefix(filepath.Ext(filePath), ".")))
}

func IsJson(filePath string) bool {
	return slices.Contains(JSON_PREFIX, strings.ToLower(strings.TrimPrefix(filepath.Ext(filePath), ".")))
}

// OutputCollisionFileFormat identifies files that could be scan inputs for collision checks.
func OutputCollisionFileFormat(filePath string) FileFormat {
	ext := strings.ToLower(filepath.Ext(filePath))
	switch {
	case IsTerraformFile(strings.ToLower(filepath.Base(filePath))):
		return TerraformFileFormat
	case ext == ".json" || IsJson(filePath):
		return JSON_FILE_FORMAT
	case ext == ".yaml" || ext == ".yml" || IsYaml(filePath):
		return YAML_FILE_FORMAT
	default:
		return ""
	}
}

func isCollisionProtectedInput(path string) bool {
	return OutputCollisionFileFormat(path) != "" || filepath.Base(path) == ".helmignore"
}

func glob(root, pattern string, kind globPathKind, filter *PathFilter) ([]string, error) {
	var matches, rendererDirs []string
	// Basename-only patterns have historically matched at every depth.
	separator := string(filepath.Separator)
	patternSeparators := strings.Count(pattern, separator)
	matchRelativePath := patternSeparators > 0
	fixedDepth := matchRelativePath && !strings.Contains(pattern, "**")

	match := filepath.Match
	matchPattern := pattern
	if matchRelativePath {
		match = doublestar.PathMatch
		if !doublestar.ValidatePathPattern(matchPattern) {
			matchPattern = literalizeUnmatchedGlobBraces(pattern)
			if !doublestar.ValidatePathPattern(matchPattern) {
				return nil, filepath.ErrBadPattern
			}
		}
	} else if _, err := filepath.Match(strings.ReplaceAll(pattern, "*", "?"), ""); err != nil {
		// Validate in a single filepath.Match chunk. A star can otherwise make
		// Match stop before checking a later malformed character class.
		return nil, err
	}

	// filepath.WalkDir does not follow symlinks, the root included, so a scan of a
	// directory given as a symlink (a linked checkout, say) would list nothing.
	// Walk its target and report each path under the root as given, which is
	// the form the rest of the scan keeps.
	walkRoot := root
	if info, err := os.Lstat(root); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			walkRoot = resolved
		}
	}

	// A folder below root that can't be read is skipped and the walk goes on,
	// so one unreadable folder doesn't hide everything after it. Its error is
	// still returned for the caller to report.
	var readErrs []error
	err := filepath.WalkDir(walkRoot, func(path string, entry os.DirEntry, err error) error {
		if walkRoot != root {
			if rel, relErr := filepath.Rel(walkRoot, path); relErr == nil {
				path = filepath.Join(root, rel)
			}
		}
		if err != nil {
			if entry != nil && entry.IsDir() && filepath.Clean(path) != filepath.Clean(root) {
				readErrs = append(readErrs, unreadableDirectoryError{path: path, err: err})
				return filepath.SkipDir
			}
			return err
		}

		isDirectory := entry.IsDir()
		checkSymlink := kind == globOutputPaths && matchRelativePath && entry.Type()&os.ModeSymlink != 0
		excluded := filter.Excluded(path, isDirectory)
		if excluded && !checkSymlink {
			if isDirectory {
				return filepath.SkipDir
			}
			return nil
		}

		name := filepath.Base(path)
		var next error
		if matchRelativePath {
			name, err = filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if fixedDepth && isDirectory && strings.Count(name, separator) >= patternSeparators {
				next = filepath.SkipDir
			}
		}
		if kind == globOutputPaths {
			if checkSymlink {
				matches = append(matches, globFilesThroughSymlink(path, name, pattern, filter)...)
			}
			if excluded || (!isDirectory && !isCollisionProtectedInput(path)) {
				return next
			}
		} else if isDirectory != (kind == globDirectories) || (!isDirectory && !IsYaml(path) && !IsJson(path)) {
			return next
		}
		matched, err := match(matchPattern, name)
		if err != nil {
			return err
		}
		if !matched && kind == globOutputPaths && matchRelativePath && !isDirectory {
			// Legacy direct file matches can use syntax with different meanings in doublestar.
			matched, _ = filepath.Match(pattern, name)
		}
		if !matched {
			return next
		}
		if kind == globOutputPaths && isDirectory {
			if isScanRendererDirectory(path) {
				rendererDirs = append(rendererDirs, path)
			}
		} else if kind != globOutputPaths || isGlobRegularFile(path, entry) {
			matches = append(matches, path)
		}
		return next
	})
	return append(matches, rendererDirs...), errors.Join(append(readErrs, err)...)
}

// literalizeUnmatchedGlobBraces quotes unmatched braces without changing
// brace alternatives. A character class quotes the brace on every platform.
func literalizeUnmatchedGlobBraces(pattern string) string {
	var opens, unmatched []int
	inClass := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && filepath.Separator != '\\' {
			i++
			continue
		}
		if inClass {
			inClass = ch != ']'
			continue
		}
		switch ch {
		case '[':
			inClass = true
		case '{':
			opens = append(opens, i)
		case '}':
			if len(opens) == 0 {
				unmatched = append(unmatched, i)
				continue
			}
			opens = opens[:len(opens)-1]
		}
	}
	unmatched = append(unmatched, opens...)
	if len(unmatched) == 0 {
		return pattern
	}

	var quoted strings.Builder
	start := 0
	for _, i := range unmatched {
		quoted.WriteString(pattern[start:i])
		quoted.WriteByte('[')
		quoted.WriteByte(pattern[i])
		quoted.WriteByte(']')
		start = i + 1
	}
	quoted.WriteString(pattern[start:])
	return quoted.String()
}

// globFilesThroughSymlink keeps the bounded directory-symlink matches of filepath.Glob.
func globFilesThroughSymlink(link, relativePath, pattern string, filter *PathFilter) []string {
	separator := string(filepath.Separator)
	depth := strings.Count(relativePath, separator) + 1
	parts := strings.SplitN(pattern, separator, depth+1)
	if len(parts) <= depth {
		return nil
	}
	matched, _ := filepath.Match(strings.Join(parts[:depth], separator), relativePath)
	if !matched || filter.Excluded(link, true) || !isDir(link) {
		return nil
	}
	return globFilesAtFixedDepth(link, parts[depth], filter)
}

func globFilesAtFixedDepth(dir, pattern string, filter *PathFilter) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		// filepath.Glob skips directories it cannot read.
		return nil
	}

	component, remaining, nested := strings.Cut(pattern, string(filepath.Separator))
	var matches []string
	for _, entry := range entries {
		matched, _ := filepath.Match(component, entry.Name())
		if !matched {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if nested {
			if !filter.Excluded(path, true) && (entry.IsDir() || entry.Type()&os.ModeSymlink != 0 && isDir(path)) {
				matches = append(matches, globFilesAtFixedDepth(path, remaining, filter)...)
			}
		} else if isCollisionProtectedInput(path) && !filter.Excluded(path, false) && isGlobRegularFile(path, entry) {
			matches = append(matches, path)
		}
	}
	return matches
}

func isGlobRegularFile(path string, entry os.DirEntry) bool {
	return entry.Type().IsRegular() || entry.Type()&os.ModeSymlink != 0 && isFile(path)
}

// isFile checks if a given path is a file
func isFile(name string) bool {
	if fi, err := os.Stat(name); err == nil {
		if fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// isDir checks if a given path is a directory
func isDir(name string) bool {
	if info, err := os.Stat(name); err == nil {
		if info.IsDir() {
			return true
		}
	}
	return false
}

func getFileFormat(filePath string) FileFormat {
	if IsYaml(filePath) {
		return YAML_FILE_FORMAT
	} else if IsJson(filePath) {
		return JSON_FILE_FORMAT
	} else {
		return FileFormat(filePath)
	}
}

// logTerraformResourcesLeftOut warns that resources of the Terraform
// configuration in dir were left out, naming them and the reasons. module is
// the name of the module call that rendered dir, empty for a root module.
func logTerraformResourcesLeftOut(ctx context.Context, message, dir, module string, resources []string, errs []error) {
	details := []helpers.IDetails{helpers.String("path", dir)}
	if module != "" {
		details = append(details, helpers.String("module", module))
	}
	details = append(details, helpers.String("resources", strings.Join(resources, ", ")), helpers.Error(errors.Join(errs...)))
	logger.L().Ctx(ctx).Warning(message, details...)
}
