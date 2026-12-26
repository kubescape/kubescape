package core

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
)

// Diff writes the diff between the two scan reports and returns the number of new or incomparable failures at or above the severity threshold; the caller decides whether to exit 1.
func (ks *Kubescape) Diff(diffInfo *metav1.DiffInfo) (newFailures int, err error) {
	if diffInfo == nil {
		return 0, errors.New("uninitialized diff parameters")
	}

	diffInfo.Format = strings.ToLower(strings.TrimSpace(diffInfo.Format))
	if diffInfo.Format == "" {
		diffInfo.Format = printer.PrettyFormat
	}

	if outputFile, explicit := diffOutputPath(diffInfo.Format, diffInfo.Output); explicit {
		if err := validateDiffOutputSafety(outputFile, diffInfo.BaseFile, diffInfo.HeadFile); err != nil {
			return 0, err
		}
	}

	kind, cs, vulnerabilityChangeSet, err := diff.CompareReports(diffInfo.BaseFile, diffInfo.HeadFile, diff.Options{
		Granularity:   diff.Granularity(diffInfo.Granularity),
		MaxReportSize: diffInfo.MaxReportSize,
	})
	if err != nil {
		if errors.Is(err, diff.ErrReportTooLarge) {
			return 0, fmt.Errorf("%w; raise --max-report-size to compare larger reports or omit raw resources with --omit-raw-resources", err)
		}
		return 0, err
	}
	if kind == diff.VulnerabilityReport {
		return writeVulnerabilityDiff(diffInfo, vulnerabilityChangeSet)
	}
	if diffInfo.Format == printer.GitLabContainerScanningFormat {
		return 0, fmt.Errorf("format %q is only supported for image vulnerability reports", diffInfo.Format)
	}

	// A normalized stdout sink writes through the descriptor the process
	// already has; only a file this function opens itself is closed here.
	var w io.Writer = os.Stdout
	if diffInfo.Writer != nil {
		w = diffInfo.Writer
	}
	if outputFile, explicit := diffOutputPath(diffInfo.Format, diffInfo.Output); explicit {
		f, fileErr := printer.GetWriterNoFallback(outputFile)
		if fileErr != nil {
			return 0, fmt.Errorf("opening diff output: %w", fileErr)
		}
		w = f
		defer func() {
			err = closeDiffOutput(f, err)
		}()
	}

	switch diffInfo.Format {
	case diff.SummaryJSONFormat:
		if err := diff.PrintSummaryJSON(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing summary JSON diff: %w", err)
		}
	case diff.SummaryYAMLFormat:
		if err := diff.PrintSummaryYAML(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing summary YAML diff: %w", err)
		}
	case diff.SummaryCSVFormat:
		if err := diff.PrintSummaryCSV(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing summary CSV diff: %w", err)
		}
	case printer.JsonFormat:
		if err := diff.PrintJSON(w, cs); err != nil {
			return 0, fmt.Errorf("writing JSON diff: %w", err)
		}
	case printer.YamlFormat:
		if err := diff.PrintYAML(w, cs); err != nil {
			return 0, fmt.Errorf("writing YAML diff: %w", err)
		}
	case printer.SARIFFormat:
		if err := diff.PrintSARIF(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing SARIF diff: %w", err)
		}
	case printer.JunitResultFormat:
		if err := diff.PrintJUnit(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing JUnit diff: %w", err)
		}
	case printer.GitLabSASTFormat:
		if err := diff.PrintGitLabSAST(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing GitLab SAST diff: %w", err)
		}
	case printer.GitLabCodeQualityFormat:
		if err := diff.PrintGitLabCodeQuality(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing GitLab Code Quality diff: %w", err)
		}
	case printer.MarkdownFormat:
		if err := diff.PrintMarkdown(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing Markdown diff: %w", err)
		}
	case printer.GitHubActionsFormat:
		if err := diff.PrintGitHubActions(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing GitHub Actions diff: %w", err)
		}
	case printer.CsvFormat:
		if err := diff.PrintCSV(w, cs, diffInfo.SeverityThreshold); err != nil {
			return 0, fmt.Errorf("writing CSV diff: %w", err)
		}
	default:
		if err := diff.PrintPretty(w, cs); err != nil {
			return 0, fmt.Errorf("writing pretty diff: %w", err)
		}
	}

	return len(diff.FilterBySeverity(cs.New, diffInfo.SeverityThreshold)) + len(diff.FilterBySeverity(cs.Incomparable, diffInfo.SeverityThreshold)), nil
}

func writeVulnerabilityDiff(diffInfo *metav1.DiffInfo, cs *diff.VulnerabilityChangeSet) (newVulnerabilities int, err error) {
	var write func(io.Writer) error
	switch diffInfo.Format {
	case printer.PrettyFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilityPretty(w, cs) }
	case printer.JsonFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilityJSON(w, cs) }
	case printer.YamlFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilityYAML(w, cs) }
	case printer.MarkdownFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilityMarkdown(w, cs, diffInfo.SeverityThreshold) }
	case printer.JunitResultFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilityJUnit(w, cs, diffInfo.SeverityThreshold) }
	case printer.SARIFFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilitySARIF(w, cs, diffInfo.SeverityThreshold) }
	case diff.SummaryJSONFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilitySummaryJSON(w, cs, diffInfo.SeverityThreshold) }
	case diff.SummaryYAMLFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilitySummaryYAML(w, cs, diffInfo.SeverityThreshold) }
	case diff.SummaryCSVFormat:
		write = func(w io.Writer) error { return diff.PrintVulnerabilitySummaryCSV(w, cs, diffInfo.SeverityThreshold) }
	case printer.GitHubActionsFormat:
		write = func(w io.Writer) error {
			return diff.PrintVulnerabilityGitHubActions(w, cs, diffInfo.SeverityThreshold)
		}
	case printer.CsvFormat:
		write = func(w io.Writer) error {
			return diff.PrintVulnerabilityCSV(w, cs, diffInfo.SeverityThreshold)
		}
	case printer.GitLabContainerScanningFormat:
		write = func(w io.Writer) error {
			return diff.PrintVulnerabilityGitLabContainerScanning(w, cs, diffInfo.SeverityThreshold)
		}
	default:
		return 0, fmt.Errorf("format %q is not supported for image vulnerability reports, supported formats: %s",
			diffInfo.Format, strings.Join([]string{printer.PrettyFormat, printer.JsonFormat, printer.YamlFormat, printer.MarkdownFormat, printer.JunitResultFormat, printer.SARIFFormat, diff.SummaryJSONFormat, diff.SummaryYAMLFormat, diff.SummaryCSVFormat, printer.GitHubActionsFormat, printer.CsvFormat, printer.GitLabContainerScanningFormat}, ", "))
	}

	var w io.Writer = os.Stdout
	if diffInfo.Writer != nil {
		w = diffInfo.Writer
	}
	if outputFile, explicit := diffOutputPath(diffInfo.Format, diffInfo.Output); explicit {
		f, fileErr := printer.GetWriterNoFallback(outputFile)
		if fileErr != nil {
			return 0, fmt.Errorf("opening diff output: %w", fileErr)
		}
		w = f
		defer func() {
			err = closeDiffOutput(f, err)
		}()
	}

	if err := write(w); err != nil {
		return 0, fmt.Errorf("writing vulnerability diff: %w", err)
	}
	return diff.NewVulnerabilitiesAtOrAbove(cs, diffInfo.SeverityThreshold), nil
}

func closeDiffOutput(closer io.Closer, err error) error {
	if closeErr := closer.Close(); closeErr != nil {
		return errors.Join(err, fmt.Errorf("closing diff output: %w", closeErr))
	}
	return err
}

// diffOutputPath applies the diff output-path rules to an --output value and
// reports whether the result must be opened as a file. It mirrors
// printer.ResolveOutputFile: the well-known sinks skip extension handling, and
// stdout resolves to no file at all so the caller writes through the existing
// os.Stdout descriptor. Reopening the stdout path with os.Create
// (O_RDWR|O_CREATE|O_TRUNC) is not the same thing: it fails with ENXIO when
// stdout is a socket and truncates a regular file stdout was redirected to.
// /dev/null stays a real open, so failing to open it still surfaces as an
// error instead of silently falling back to stdout.
// diffOutputBaseName is the file name used when --output names a directory.
const diffOutputBaseName = "diff"

func diffOutputPath(format, outputFile string) (string, bool) {
	if outputFile == "" {
		return "", false
	}
	outputFile = strings.TrimSpace(outputFile)
	if outputFile == "" {
		// An explicitly requested but blank path stays explicit, so opening
		// it reports the failure rather than writing to stdout.
		return "", true
	}
	if outputFile == os.Stdout.Name() {
		return "", false
	}
	if outputFile == os.DevNull {
		return outputFile, true
	}
	// A trailing separator or existing directory names a directory: write a "diff" file inside it
	// rather than a hidden file such as "out/.json" (or failing to open "out/").
	// Append instead of filepath.Join, which would clean "link/../" lexically
	// and pick a different directory than the filesystem does through a symlink.
	if outputFile == filepath.VolumeName(outputFile) && strings.HasSuffix(outputFile, ":") {
		// A bare Windows drive is relative to that drive's current directory.
		outputFile += diffOutputBaseName
	} else if os.IsPathSeparator(outputFile[len(outputFile)-1]) {
		outputFile += diffOutputBaseName
	} else if fi, err := os.Stat(outputFile); err == nil && fi.IsDir() {
		outputFile += string(filepath.Separator) + diffOutputBaseName
	}
	if format == printer.PrettyFormat {
		return outputFile, true
	}
	switch format {
	case diff.SummaryJSONFormat:
		if printer.HasOutputExt(outputFile, printer.JsonOutputExt) {
			return outputFile, true
		}
		return outputFile + printer.JsonOutputExt, true
	case diff.SummaryYAMLFormat:
		if printer.HasOutputExt(outputFile, printer.YamlOutputExt) || printer.HasOutputExt(outputFile, ".yml") {
			return outputFile, true
		}
		return outputFile + printer.YamlOutputExt, true
	case diff.SummaryCSVFormat:
		if printer.HasOutputExt(outputFile, printer.CsvOutputExt) {
			return outputFile, true
		}
		return outputFile + printer.CsvOutputExt, true
	}
	ext, ok := printer.FormatOutputExt[format]
	if !ok || ext == "" {
		return outputFile, true
	}
	if printer.HasFormatOutputExt(format, outputFile) {
		return outputFile, true
	}
	return outputFile + ext, true
}

const maxDiffSymlinkHops = 255

var errDiffOutputSymlinkLoop = errors.New("too many levels of symbolic links")

func validateDiffOutputSafety(outputFile, baseFile, headFile string) error {
	if outputFile == "" {
		return nil
	}
	destInfo, err := statDiffOutputDestination(outputFile)
	if err != nil {
		if isDiffSymlinkLoopError(err) {
			return fmt.Errorf("diff output %q cannot be resolved safely: %w", outputFile, err)
		}
		// If the destination file does not exist (or cannot be stat-ed as an existing file),
		// it cannot overwrite the input reports. Any path or creation errors are left to
		// printer.GetWriterNoFallback to report.
		return nil
	}
	for _, source := range []struct {
		role string
		path string
	}{
		{"base report", baseFile},
		{"head report", headFile},
	} {
		if strings.TrimSpace(source.path) == "" {
			continue
		}
		sourceInfo, err := os.Stat(source.path)
		if err != nil {
			continue
		}
		if os.SameFile(destInfo, sourceInfo) {
			return fmt.Errorf("diff output %q would overwrite %s %q; choose a different output file", outputFile, source.role, source.path)
		}
	}
	return nil
}

// statDiffOutputDestination inspects the file that printer.GetWriterNoFallback
// will actually open after creating missing parent directories. When an
// intermediate segment does not exist yet and is followed by "..", or when a
// symlink target only becomes valid after MkdirAll creates missing directories,
// direct os.Stat returns ENOENT even though MkdirAll + OpenFile will resolve
// the traversal onto an existing report file.
func statDiffOutputDestination(outputFile string) (os.FileInfo, error) {
	info, err := os.Stat(outputFile)
	if err == nil {
		return info, nil
	}
	if isDiffSymlinkLoopError(err) || !isDiffNotExistError(err) {
		return nil, err
	}
	resolved, resolveErr := resolveEffectiveDiffOutputPath(outputFile)
	if resolveErr != nil {
		return nil, resolveErr
	}
	return os.Stat(resolved)
}

// resolveEffectiveDiffOutputPath resolves outputFile segment-by-segment using
// filesystem semantics for existing components (including symlinks whose
// targets only become valid after MkdirAll creates missing directories) while
// collapsing ".." across nonexistent virtual parent segments. Symlink expansion
// is bounded by maxDiffSymlinkHops to reject symlink loops without hanging.
func resolveEffectiveDiffOutputPath(outputFile string) (string, error) {
	realPath, rest, err := resolveDiffBaseAnchor(outputFile)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(realPath); err == nil {
		realPath = resolved
	} else if !isDiffNotExistError(err) {
		return "", err
	}

	segments := strings.FieldsFunc(rest, isDiffPathSeparatorRune)
	virtual := make([]string, 0)
	hopsRemaining := maxDiffSymlinkHops

	for i := 0; i < len(segments); i++ {
		seg := segments[i]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(virtual) > 0 {
				virtual = virtual[:len(virtual)-1]
				continue
			}
			parent := filepath.Join(realPath, "..")
			if resolved, err := filepath.EvalSymlinks(parent); err == nil {
				realPath = resolved
			} else if isDiffNotExistError(err) {
				realPath = parent
			} else {
				return "", err
			}
			continue
		}
		if len(virtual) > 0 {
			virtual = append(virtual, seg)
			continue
		}
		candidate := filepath.Join(realPath, seg)
		linfo, err := os.Lstat(candidate)
		if err != nil {
			if isDiffNotExistError(err) {
				virtual = append(virtual, seg)
				continue
			}
			return "", err
		}
		if linfo.Mode()&os.ModeSymlink == 0 {
			realPath = candidate
			continue
		}
		if hopsRemaining == 0 {
			return "", errDiffOutputSymlinkLoop
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		hopsRemaining--

		remaining := segments[i+1:]
		var targetRest string
		if isAnchoredDiffPath(target) {
			nextBase, restTarget, err := resolveDiffBaseAnchor(target)
			if err != nil {
				return "", err
			}
			if resolved, err := filepath.EvalSymlinks(nextBase); err == nil {
				realPath = resolved
			} else if isDiffNotExistError(err) {
				realPath = nextBase
			} else {
				return "", err
			}
			targetRest = restTarget
		} else {
			targetRest = target
		}

		targetSegs := strings.FieldsFunc(targetRest, isDiffPathSeparatorRune)
		nextSegments := make([]string, 0, len(targetSegs)+len(remaining))
		nextSegments = append(nextSegments, targetSegs...)
		nextSegments = append(nextSegments, remaining...)
		segments = nextSegments
		i = -1
	}
	return filepath.Join(append([]string{realPath}, virtual...)...), nil
}

func isAnchoredDiffPath(path string) bool {
	if filepath.VolumeName(path) != "" || filepath.IsAbs(path) {
		return true
	}
	return len(path) > 0 && isDiffPathSeparatorRune(rune(path[0]))
}

func isDiffSymlinkLoopError(err error) bool {
	if err == nil {
		return false
	}
	// Match the error, never its text: an *os.PathError's message includes
	// the path, so a name such as "too many links.json" must not read as a loop.
	return errors.Is(err, errDiffOutputSymlinkLoop) || isOSSymlinkLoop(err)
}

func resolveDiffBaseAnchor(outputFile string) (string, string, error) {
	vol := filepath.VolumeName(outputFile)
	rest := outputFile[len(vol):]
	if vol != "" {
		if len(rest) > 0 && os.IsPathSeparator(rest[0]) {
			return vol + string(filepath.Separator), strings.TrimLeftFunc(rest, isDiffPathSeparatorRune), nil
		}
		base, err := filepath.Abs(vol + ".")
		if err != nil {
			return "", "", err
		}
		return base, rest, nil
	}
	if len(rest) > 0 && os.IsPathSeparator(rest[0]) {
		base, err := filepath.Abs(string(filepath.Separator))
		if err != nil {
			return "", "", err
		}
		return base, strings.TrimLeftFunc(rest, isDiffPathSeparatorRune), nil
	}
	base, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	return base, rest, nil
}

func isDiffNotExistError(err error) bool {
	return err != nil && (os.IsNotExist(err) || errors.Is(err, fs.ErrNotExist))
}

func isDiffPathSeparatorRune(r rune) bool {
	return r == '/' || r == os.PathSeparator
}
