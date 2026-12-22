package webhook

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/jwalton/gchalk"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/kubescape/kubescape/v4/internal/termcolor"
)

const (
	outputFilePerm os.FileMode = 0o600
	outputDirPerm  os.FileMode = 0o750
)

var webhookFormats = []string{"pretty-printer", "table", "json", "markdown", "junit", "sarif"}

var webhookLimitations = []string{
	"Each result answers whether a synthetic CREATE request for the workload satisfies the webhook's matching criteria (rules, namespaceSelector, objectSelector, matchPolicy).",
	"Matched does not prove the webhook is healthy, reachable, or enforces a policy.",
	"NotMatched does not prove the workload is unprotected (other webhooks, ValidatingAdmissionPolicies, or built-in plugins may apply).",
	"Indeterminate means available information could not decide the match (for example matchConditions, unknown namespace labels, or matchPolicy Equivalent).",
}

func writeWebhookOutput(report *analysisReport, format, outputFile string, verbose bool, inputFiles []string, stdinFile *os.File, fallbackOut io.Writer) (retErr error) {
	if report == nil || report.Analysis == nil {
		return errors.New("webhook coverage analysis is empty")
	}

	var buf bytes.Buffer
	var renderErr error
	// Render in memory before opening any output file so formatting errors
	// never create or truncate the destination.
	switch format {
	case "pretty-printer":
		out := fallbackOut
		if out == nil {
			out = os.Stdout
		}
		useColor := outputFile == "" && termcolor.Enabled(out)
		renderErr = renderPretty(&buf, report.Analysis, verbose, termcolor.BuilderFor(out, useColor))
	case "table":
		renderErr = writeTable(&buf, report.Analysis, verbose)
	case "json":
		renderErr = writeJSON(&buf, report.Analysis)
	case "markdown":
		renderErr = writeMarkdown(&buf, report.Analysis, verbose)
	case "junit":
		renderErr = writeJUnit(&buf, report.Analysis)
	case "sarif":
		renderErr = writeSARIF(&buf, report)
	default:
		return fmt.Errorf("unsupported format %q; supported: %s", format, strings.Join(webhookFormats, ", "))
	}
	if renderErr != nil {
		return renderErr
	}

	outputFile = strings.TrimSpace(outputFile)
	if outputFile == "" {
		w := fallbackOut
		if w == nil {
			w = os.Stdout
		}
		_, err := w.Write(buf.Bytes())
		return err
	}

	if err := ensureOutputNotInputManifest(outputFile, inputFiles, stdinFile); err != nil {
		return err
	}
	if dir, _ := filepath.Split(outputFile); dir != "" {
		if err := os.MkdirAll(dir, outputDirPerm); err != nil {
			return fmt.Errorf("cannot create output directory %q: %w", dir, err)
		}
	}
	f, err := openSafeOutputFile(outputFile)
	if err != nil {
		return err
	}
	defer func() {
		if f != nil {
			if cerr := f.Close(); cerr != nil && retErr == nil {
				retErr = cerr
			}
		}
	}()
	if _, err := f.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("failed writing output file %q: %w", outputFile, err)
	}
	fileToClose := f
	f = nil
	return fileToClose.Close()
}

func ensureOutputNotInputManifest(outputFile string, inputFiles []string, stdinFile *os.File) error {
	outInfo, outStatErr := statWebhookOutputDestination(outputFile)

	if outStatErr == nil && stdinFile != nil {
		if stdinInfo, err := stdinFile.Stat(); err == nil && stdinInfo.Mode().IsRegular() && os.SameFile(outInfo, stdinInfo) {
			return fmt.Errorf("refusing to overwrite input file read from stdin (%q)", outputFile)
		}
	}

	outResolved, resolveErr := resolveEffectiveWebhookOutputPath(outputFile)
	if errors.Is(resolveErr, errUnresolvedOutputSymlink) {
		// Refuse before writeWebhookOutput creates any directory.
		return resolveErr
	}
	var outAbs, outReal string
	if resolveErr == nil {
		if abs, err := filepath.Abs(outResolved); err == nil {
			outAbs = abs
		} else {
			outAbs = outResolved
		}
		outReal = canonicalPath(outAbs)
	}

	for _, in := range inputFiles {
		if outStatErr == nil {
			if inInfo, err := os.Stat(in); err == nil && os.SameFile(outInfo, inInfo) {
				return fmt.Errorf("refusing to overwrite input manifest %q", outputFile)
			}
		}
		if resolveErr == nil {
			inReal := canonicalFileKey(in)
			if outAbs == inReal || outReal == inReal {
				return fmt.Errorf("refusing to overwrite input manifest %q", outputFile)
			}
		}
	}
	return nil
}

// statWebhookOutputDestination inspects the path openSafeOutputFile will open
// after writeWebhookOutput creates missing parent directories. When an
// intermediate directory does not exist yet and is followed by "..", direct
// os.Stat returns ENOENT even though MkdirAll + open resolves onto an existing file.
func statWebhookOutputDestination(outputFile string) (os.FileInfo, error) {
	info, err := os.Stat(outputFile)
	if !isNotExistError(err) {
		return info, err
	}
	resolved, resolveErr := resolveEffectiveWebhookOutputPath(outputFile)
	if resolveErr != nil {
		return nil, resolveErr
	}
	return os.Stat(resolved)
}

func resolveEffectiveWebhookOutputPath(outputFile string) (string, error) {
	outputFile = normalizePathForOS(outputFile)
	realPath, rest, err := resolveWebhookBaseAnchor(outputFile)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(realPath); err == nil {
		realPath = resolved
	} else if !isNotExistError(err) {
		return "", err
	}

	segments := strings.FieldsFunc(rest, isPathSeparatorRune)
	virtual := make([]string, 0)
	for i, seg := range segments {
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
			} else if isNotExistError(err) {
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
		if _, err := os.Lstat(candidate); err != nil {
			if isNotExistError(err) {
				virtual = append(virtual, seg)
				continue
			}
			return "", err
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err == nil {
			realPath = resolved
			continue
		}
		if isNotExistError(err) {
			if i < len(segments)-1 || endsWithPathSeparator(rest) {
				// A dangling symlink with more path after it: where the output
				// lands depends on directories MkdirAll would create through it,
				// so the destination cannot be checked before writing (#7062).
				// A trailing "." or separator counts too: MkdirAll still walks
				// through the link for "link/" and "link/." (#7082).
				return "", fmt.Errorf("%w: %q goes through %q", errUnresolvedOutputSymlink, outputFile, candidate)
			}
			return candidate, nil
		}
		return "", err
	}
	return filepath.Join(append([]string{realPath}, virtual...)...), nil
}

// errUnresolvedOutputSymlink is returned for an output path that continues
// through a symlink whose target does not exist yet.
var errUnresolvedOutputSymlink = errors.New("output path continues through a symlink whose target does not exist")

func endsWithPathSeparator(path string) bool {
	return path != "" && isPathSeparatorRune(rune(path[len(path)-1]))
}

func resolveWebhookBaseAnchor(outputFile string) (string, string, error) {
	vol := filepath.VolumeName(outputFile)
	rest := outputFile[len(vol):]
	if vol != "" {
		if len(rest) > 0 && os.IsPathSeparator(rest[0]) {
			return vol + string(filepath.Separator), strings.TrimLeftFunc(rest, isPathSeparatorRune), nil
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
		return base, strings.TrimLeftFunc(rest, isPathSeparatorRune), nil
	}
	base, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	return base, rest, nil
}

func isNotExistError(err error) bool {
	return err != nil && (os.IsNotExist(err) || errors.Is(err, fs.ErrNotExist))
}

func isPathSeparatorRune(r rune) bool {
	return r == '/' || r == os.PathSeparator
}

func canonicalPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(normalizePathForOS(p)); err == nil {
		return resolved
	}
	return p
}

func openSafeOutputFile(outputFile string) (*os.File, error) {
	if strings.HasSuffix(outputFile, string(os.PathSeparator)) || strings.HasSuffix(outputFile, "/") {
		return nil, fmt.Errorf("output path %q is a directory", outputFile)
	}
	info, err := os.Lstat(outputFile)
	if errors.Is(err, os.ErrNotExist) {
		f, createErr := os.OpenFile(outputFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, outputFilePerm)
		if createErr != nil {
			return nil, fmt.Errorf("cannot create output file %q: %w", outputFile, createErr)
		}
		return f, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot inspect output path %q: %w", outputFile, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to write through symlink %q", outputFile)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("output path %q is a directory", outputFile)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to write to non-regular file %q", outputFile)
	}

	f, err := openExistingOutputNonBlocking(outputFile)
	if err != nil {
		return nil, fmt.Errorf("cannot open output file %q: %w", outputFile, err)
	}
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("cannot stat opened output file %q: %w", outputFile, err)
		}
		return nil, fmt.Errorf("output path %q changed while opening", outputFile)
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cannot truncate output file %q: %w", outputFile, err)
	}
	return f, nil
}

// --- Pretty Printer ---

func writePretty(w io.Writer, a *webhookcoverage.Analysis, verbose, color bool) error {
	return renderPretty(w, a, verbose, termcolor.BuilderFor(w, color))
}

func renderPretty(w io.Writer, a *webhookcoverage.Analysis, verbose bool, chalk *gchalk.Builder) error {
	bold := chalk.Bold
	green := chalk.Green
	red := chalk.Red
	yellow := chalk.Yellow

	fmt.Fprintln(w, bold("Admission Webhook Coverage Analysis"))
	fmt.Fprintf(w, "Operation:      %s\n", a.Operation)
	fmt.Fprintf(w, "Complete:       %t\n", a.Complete())
	fmt.Fprintf(w, "Configurations: %d Validating, %d Mutating\n", a.ValidatingConfigurations, a.MutatingConfigurations)
	fmt.Fprintf(w, "Workloads:      %d\n", len(a.Workloads))
	matched, notMatched, indeterminate := countVerdicts(a)
	fmt.Fprintf(w, "Verdicts:       %s, %s, %s\n",
		green(fmt.Sprintf("%d matched", matched)),
		red(fmt.Sprintf("%d not_matched", notMatched)),
		yellow(fmt.Sprintf("%d indeterminate", indeterminate)),
	)

	if reasons := incompleteReasons(a); len(reasons) > 0 {
		fmt.Fprintln(w, "\n"+yellow("Incomplete Analysis:"))
		for _, reason := range reasons {
			fmt.Fprintf(w, "  - %s\n", sanitizeOutputText(reason))
		}
	}

	if len(a.ConfigurationIssues) > 0 {
		fmt.Fprintln(w, "\n"+yellow("Configuration Issues:"))
		for _, issue := range a.ConfigurationIssues {
			fmt.Fprintf(w, "  - %s\n", sanitizeOutputText(issue))
		}
	}

	if len(a.Webhooks) > 0 {
		fmt.Fprintln(w, "\n"+bold("Webhook Summary:"))
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "TYPE\tCONFIGURATION\tWEBHOOK\tMATCHED\tNOT_MATCHED\tINDETERMINATE")
		for _, wh := range a.Webhooks {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\n",
				sanitizeOutputText(string(wh.Type)), sanitizeOutputText(wh.Configuration), sanitizeOutputText(wh.Webhook), wh.Matched, wh.NotMatched, wh.Indeterminate)
		}
		_ = tw.Flush()
	}

	if len(a.Workloads) > 0 {
		fmt.Fprintln(w, "\n"+bold("Workload Verdicts:"))
		for _, wl := range a.Workloads {
			ns := wl.Namespace
			if ns == "" {
				ns = "<none>"
			}
			fmt.Fprintf(w, "  %s/%s (namespace: %s)\n", sanitizeOutputText(wl.Kind), sanitizeOutputText(wl.Name), sanitizeOutputText(ns))
			if len(wl.Results) == 0 {
				fmt.Fprintln(w, "    (no webhook results)")
				continue
			}
			for _, r := range wl.Results {
				verdictStr := sanitizeOutputText(string(r.Verdict))
				switch r.Verdict {
				case webhookcoverage.Matched:
					verdictStr = green(verdictStr)
				case webhookcoverage.NotMatched:
					verdictStr = red(verdictStr)
				case webhookcoverage.Indeterminate:
					verdictStr = yellow(verdictStr)
				}
				fmt.Fprintf(w, "    - [%s] %s/%s: %s", sanitizeOutputText(string(r.Type)), sanitizeOutputText(r.Configuration), sanitizeOutputText(r.Webhook), verdictStr)
				if len(r.Reasons) > 0 && (verbose || r.Verdict != webhookcoverage.Matched) {
					fmt.Fprintf(w, " (%s)", sanitizeOutputText(joinReasons(r.Reasons)))
				}
				fmt.Fprintln(w)
			}
		}
	}

	if verbose && len(a.Skipped) > 0 {
		fmt.Fprintln(w, "\n"+bold("Skipped Kinds:"))
		for _, sk := range a.Skipped {
			fmt.Fprintf(w, "  - %s %s (%s): %d\n", sanitizeOutputText(sk.APIVersion), sanitizeOutputText(sk.Kind), sanitizeOutputText(sk.Reason), sk.Count)
		}
	}

	return nil
}

// --- Table Printer ---

func writeTable(w io.Writer, a *webhookcoverage.Analysis, verbose bool) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "WORKLOAD\tNAMESPACE\tTYPE\tCONFIGURATION\tWEBHOOK\tVERDICT\tREASONS")
	for _, wl := range a.Workloads {
		ns := wl.Namespace
		if ns == "" {
			ns = "-"
		}
		wlLabel := sanitizeOutputText(wl.Kind + "/" + wl.Name)
		ns = sanitizeOutputText(ns)
		if len(wl.Results) == 0 {
			fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t-\t-\n", wlLabel, ns)
			continue
		}
		for _, r := range wl.Results {
			reasons := "-"
			if len(r.Reasons) > 0 && (verbose || r.Verdict != webhookcoverage.Matched) {
				reasons = sanitizeOutputText(joinReasons(r.Reasons))
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				wlLabel, ns, sanitizeOutputText(string(r.Type)), sanitizeOutputText(r.Configuration),
				sanitizeOutputText(r.Webhook), sanitizeOutputText(string(r.Verdict)), reasons)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if reasons := incompleteReasons(a); len(reasons) > 0 {
		fmt.Fprintf(w, "\nWARNING: incomplete analysis: %s\n", sanitizeOutputText(strings.Join(reasons, "; ")))
	}
	return nil
}

// --- JSON Printer ---

type jsonReport struct {
	Operation           string                 `json:"operation"`
	Complete            bool                   `json:"complete"`
	SubjectsComplete    bool                   `json:"subjects_complete"`
	Sources             jsonSources            `json:"sources"`
	ConfigurationIssues []string               `json:"configuration_issues,omitempty"`
	Summary             []jsonWebhookSummary   `json:"summary"`
	Workloads           []jsonWorkloadAnalysis `json:"workloads"`
	Skipped             []jsonSkippedKind      `json:"skipped,omitempty"`
	Limitations         []string               `json:"limitations"`
}

type jsonSources struct {
	Validating jsonSourceStatus `json:"validating"`
	Mutating   jsonSourceStatus `json:"mutating"`
}

type jsonSourceStatus struct {
	Available      bool     `json:"available"`
	Complete       bool     `json:"complete"`
	Configurations int      `json:"configurations"`
	Error          string   `json:"error,omitempty"`
	DecodeErrors   []string `json:"decode_errors,omitempty"`
}

type jsonWebhookSummary struct {
	Type          string `json:"type"`
	Configuration string `json:"configuration"`
	Webhook       string `json:"webhook"`
	Matched       int    `json:"matched"`
	NotMatched    int    `json:"not_matched"`
	Indeterminate int    `json:"indeterminate"`
}

type jsonWorkloadAnalysis struct {
	APIVersion           string       `json:"api_version"`
	Kind                 string       `json:"kind"`
	Namespace            string       `json:"namespace,omitempty"`
	Name                 string       `json:"name"`
	NamespaceLabelsKnown bool         `json:"namespace_labels_known"`
	Results              []jsonResult `json:"results"`
}

type jsonResult struct {
	Type          string   `json:"type"`
	Configuration string   `json:"configuration"`
	Webhook       string   `json:"webhook"`
	Verdict       string   `json:"verdict"`
	Reasons       []string `json:"reasons"`
}

type jsonSkippedKind struct {
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Reason     string `json:"reason"`
	Count      int    `json:"count"`
}

func sourceToJSON(src webhookcoverage.Source, count int) jsonSourceStatus {
	st := jsonSourceStatus{
		Available:      src.Available,
		Complete:       src.Complete(),
		Configurations: count,
	}
	if src.Err != nil {
		st.Error = src.Err.Error()
	}
	for _, derr := range src.DecodeErrs {
		st.DecodeErrors = append(st.DecodeErrors, derr.Error())
	}
	return st
}

func writeJSON(w io.Writer, a *webhookcoverage.Analysis) error {
	out := jsonReport{
		Operation:        string(a.Operation),
		Complete:         a.Complete(),
		SubjectsComplete: a.SubjectsComplete,
		Sources: jsonSources{
			Validating: sourceToJSON(a.ValidatingSource, a.ValidatingConfigurations),
			Mutating:   sourceToJSON(a.MutatingSource, a.MutatingConfigurations),
		},
		ConfigurationIssues: a.ConfigurationIssues,
		Summary:             make([]jsonWebhookSummary, 0, len(a.Webhooks)),
		Workloads:           make([]jsonWorkloadAnalysis, 0, len(a.Workloads)),
		Limitations:         webhookLimitations,
	}
	for _, s := range a.Webhooks {
		out.Summary = append(out.Summary, jsonWebhookSummary{
			Type:          string(s.Type),
			Configuration: s.Configuration,
			Webhook:       s.Webhook,
			Matched:       s.Matched,
			NotMatched:    s.NotMatched,
			Indeterminate: s.Indeterminate,
		})
	}
	for _, wl := range a.Workloads {
		jwl := jsonWorkloadAnalysis{
			APIVersion:           wl.APIVersion,
			Kind:                 wl.Kind,
			Namespace:            wl.Namespace,
			Name:                 wl.Name,
			NamespaceLabelsKnown: wl.NamespaceLabelsKnown,
			Results:              make([]jsonResult, 0, len(wl.Results)),
		}
		for _, r := range wl.Results {
			reasons := make([]string, 0, len(r.Reasons))
			for _, rs := range r.Reasons {
				reasons = append(reasons, string(rs))
			}
			jwl.Results = append(jwl.Results, jsonResult{
				Type:          string(r.Type),
				Configuration: r.Configuration,
				Webhook:       r.Webhook,
				Verdict:       string(r.Verdict),
				Reasons:       reasons,
			})
		}
		out.Workloads = append(out.Workloads, jwl)
	}
	for _, sk := range a.Skipped {
		out.Skipped = append(out.Skipped, jsonSkippedKind{
			APIVersion: sk.APIVersion,
			Kind:       sk.Kind,
			Reason:     sk.Reason,
			Count:      sk.Count,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// --- Markdown Printer ---

func writeMarkdown(w io.Writer, a *webhookcoverage.Analysis, verbose bool) error {
	matched, notMatched, indeterminate := countVerdicts(a)
	fmt.Fprintln(w, "## Admission Webhook Coverage")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- **Operation:** `%s`\n", a.Operation)
	fmt.Fprintf(w, "- **Complete:** `%t`\n", a.Complete())
	fmt.Fprintf(w, "- **Configurations:** %d Validating, %d Mutating\n", a.ValidatingConfigurations, a.MutatingConfigurations)
	fmt.Fprintf(w, "- **Workloads:** %d\n", len(a.Workloads))
	fmt.Fprintf(w, "- **Verdicts:** %d matched, %d not_matched, %d indeterminate\n\n", matched, notMatched, indeterminate)

	if reasons := incompleteReasons(a); len(reasons) > 0 {
		fmt.Fprintln(w, "### Incomplete Analysis")
		fmt.Fprintln(w)
		for _, reason := range reasons {
			// Bullets are plain Markdown, not a code span: wrapping the
			// sanitized text in one keeps a manifest-controlled name from
			// turning into an active link. escapeMD has already replaced any
			// backticks, so a single fence cannot be terminated early.
			fmt.Fprintf(w, "- `%s`\n", escapeMD(reason))
		}
		fmt.Fprintln(w)
	}

	if len(a.Webhooks) > 0 {
		fmt.Fprintln(w, "### Webhook Summary")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Type | Configuration | Webhook | Matched | Not Matched | Indeterminate |")
		fmt.Fprintln(w, "| --- | --- | --- | ---: | ---: | ---: |")
		for _, wh := range a.Webhooks {
			fmt.Fprintf(w, "| %s | `%s` | `%s` | %d | %d | %d |\n",
				escapeMD(string(wh.Type)), escapeMD(wh.Configuration), escapeMD(wh.Webhook), wh.Matched, wh.NotMatched, wh.Indeterminate)
		}
		fmt.Fprintln(w)
	}

	if len(a.Workloads) > 0 {
		fmt.Fprintln(w, "### Workload Verdicts")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Workload | Namespace | Webhook | Verdict | Reasons |")
		fmt.Fprintln(w, "| --- | --- | --- | --- | --- |")
		for _, wl := range a.Workloads {
			ns := wl.Namespace
			if ns == "" {
				ns = "-"
			}
			for _, r := range wl.Results {
				reasons := "-"
				if len(r.Reasons) > 0 && (verbose || r.Verdict != webhookcoverage.Matched) {
					// The reasons column is plain Markdown too; a code span
					// keeps reason text from becoming an active link. Pipes
					// must still be escaped for the table row to stay intact.
					reasons = "`" + escapeMD(joinReasons(r.Reasons)) + "`"
				}
				fmt.Fprintf(w, "| `%s/%s` | `%s` | `%s/%s` | `%s` | %s |\n",
					escapeMD(wl.Kind), escapeMD(wl.Name), escapeMD(ns),
					escapeMD(r.Configuration), escapeMD(r.Webhook),
					escapeMD(string(r.Verdict)), reasons)
			}
		}
	}
	return nil
}

func escapeMD(s string) string {
	s = sanitizeOutputText(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}

// sanitizeOutputText collapses line breaks to spaces and strips control
// characters (C0, C1, and DEL) so manifest-controlled strings - kind, name,
// namespace, webhook names, and reasons - cannot inject terminal escape
// sequences, extra table columns, or new lines into any webhook output format
// (CWE-150). Tabs are folded to spaces so they cannot shift tabwriter columns.
func sanitizeOutputText(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// --- JUnit Printer ---

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkip    `xml:"skipped,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

type junitSkip struct {
	Message string `xml:"message,attr"`
}

func writeJUnit(w io.Writer, a *webhookcoverage.Analysis) error {
	suite := junitSuite{Name: "kubescape-webhook-coverage"}
	for _, wl := range a.Workloads {
		cls := wl.Kind + "/" + wl.Name
		if wl.Namespace != "" {
			cls = wl.Namespace + "/" + cls
		}
		for _, r := range wl.Results {
			tc := junitCase{
				Name:      fmt.Sprintf("[%s] %s/%s", r.Type, r.Configuration, r.Webhook),
				ClassName: cls,
			}
			suite.Tests++
			switch r.Verdict {
			case webhookcoverage.NotMatched:
				suite.Failures++
				msg := joinReasons(r.Reasons)
				if msg == "" {
					msg = "webhook did not match workload"
				}
				tc.Failure = &junitFailure{
					Message: msg,
					Type:    "NotMatched",
					Text:    msg,
				}
			case webhookcoverage.Indeterminate:
				suite.Skipped++
				msg := joinReasons(r.Reasons)
				if msg == "" {
					msg = "webhook match is indeterminate"
				}
				tc.Skipped = &junitSkip{Message: msg}
			}
			suite.Cases = append(suite.Cases, tc)
		}
	}
	if reasons := incompleteReasons(a); len(reasons) > 0 {
		msg := strings.Join(reasons, "; ")
		suite.Tests++
		suite.Failures++
		suite.Cases = append(suite.Cases, junitCase{
			Name:      "analysis/completeness",
			ClassName: "kubescape-webhook-coverage",
			Failure: &junitFailure{
				Message: msg,
				Type:    "IncompleteAnalysis",
				Text:    msg,
			},
		})
	}
	suites := junitSuites{
		Tests:    suite.Tests,
		Failures: suite.Failures,
		Skipped:  suite.Skipped,
		Suites:   []junitSuite{suite},
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	return enc.Encode(suites)
}

// --- SARIF Printer ---

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func writeSARIF(w io.Writer, report *analysisReport) error {
	a := report.Analysis
	rules := make([]sarifRule, 0, len(a.Webhooks))
	seenRules := make(map[string]struct{})
	for _, wh := range a.Webhooks {
		id := fmt.Sprintf("webhook/%s/%s/%s", wh.Type, wh.Configuration, wh.Webhook)
		if _, dup := seenRules[id]; dup {
			continue
		}
		seenRules[id] = struct{}{}
		rules = append(rules, sarifRule{
			ID:               id,
			ShortDescription: sarifMessage{Text: fmt.Sprintf("%s webhook %s/%s", wh.Type, wh.Configuration, wh.Webhook)},
		})
	}

	results := make([]sarifResult, 0)
	for _, wl := range a.Workloads {
		src, hasSrc := report.Sources[subjectKey(wl.APIVersion, wl.Kind, wl.Namespace, wl.Name)]
		for _, r := range wl.Results {
			if r.Verdict == webhookcoverage.Matched {
				continue
			}
			level := "warning"
			if r.Verdict == webhookcoverage.NotMatched {
				level = "error"
			}
			ruleID := fmt.Sprintf("webhook/%s/%s/%s", r.Type, r.Configuration, r.Webhook)
			target := wl.Kind + "/" + wl.Name
			if wl.Namespace != "" {
				target = wl.Namespace + "/" + target
			}
			msg := fmt.Sprintf("%s (%s) -> %s", target, r.Verdict, joinReasons(r.Reasons))
			res := sarifResult{
				RuleID:  ruleID,
				Level:   level,
				Message: sarifMessage{Text: msg},
			}
			if hasSrc && src.File != "" {
				line := src.Line
				if line <= 0 {
					line = 1
				}
				res.Locations = []sarifLocation{{
					PhysicalLocation: &sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: sarifURI(src.File)},
						Region:           &sarifRegion{StartLine: line},
					},
				}}
			}
			results = append(results, res)
		}
	}

	if reasons := incompleteReasons(a); len(reasons) > 0 {
		const incompleteRuleID = "webhook/analysis/incomplete"
		rules = append(rules, sarifRule{
			ID:               incompleteRuleID,
			ShortDescription: sarifMessage{Text: "Incomplete webhook coverage analysis"},
		})
		results = append(results, sarifResult{
			RuleID:  incompleteRuleID,
			Level:   "error",
			Message: sarifMessage{Text: "incomplete webhook coverage analysis: " + strings.Join(reasons, "; ")},
		})
	}

	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "kubescape", Rules: rules}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func incompleteReasons(a *webhookcoverage.Analysis) []string {
	if a == nil {
		return []string{"analysis is nil"}
	}
	if a.Complete() {
		return nil
	}
	var reasons []string
	appendSourceReasons := func(label string, src webhookcoverage.Source) {
		if src.Err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", label, src.Err))
		} else if !src.Available {
			reasons = append(reasons, fmt.Sprintf("%s: unavailable", label))
		}
		for _, derr := range src.DecodeErrs {
			reasons = append(reasons, fmt.Sprintf("%s decode error: %v", label, derr))
		}
	}
	appendSourceReasons("validating webhooks", a.ValidatingSource)
	appendSourceReasons("mutating webhooks", a.MutatingSource)
	if !a.SubjectsComplete {
		reasons = append(reasons, "workloads: incomplete collection")
	}
	return reasons
}

func joinReasons(reasons []webhookcoverage.Reason) string {
	if len(reasons) == 0 {
		return ""
	}
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		parts = append(parts, string(r))
	}
	return strings.Join(parts, "; ")
}

func sarifURI(path string) string {
	clean := filepath.Clean(resolveActualPathForOS(path))
	if abs, err := filepath.Abs(clean); err == nil {
		if root, err := cautils.GetGitRootDir(filepath.Dir(abs)); err == nil {
			if rel, ok := localRelativePath(root, abs); ok {
				clean = rel
			}
		} else if wd, err := os.Getwd(); err == nil {
			if rel, ok := localRelativePath(wd, abs); ok {
				clean = rel
			}
		}
	}
	u := url.URL{Path: filepath.ToSlash(clean)}
	return u.String()
}

func localRelativePath(base, target string) (string, bool) {
	if rel, err := filepath.Rel(base, target); err == nil && filepath.IsLocal(rel) {
		return rel, true
	}
	resolvedBase := canonicalPath(base)
	if resolvedBase != base {
		if rel, err := filepath.Rel(resolvedBase, target); err == nil && filepath.IsLocal(rel) {
			return rel, true
		}
	}
	return "", false
}
