package predict

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
)

const (
	outputDirPerm  = 0o750
	outputFilePerm = 0o600
)

var (
	beforeExistingPredictOutputOpen func(string)
	writeAndClosePredictTempFile    = func(f *os.File, data []byte) error {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
)

func openExistingPredictOutputForWrite(outputFile string, target predictOutputTarget) (*os.File, error) {
	if beforeExistingPredictOutputOpen != nil {
		beforeExistingPredictOutputOpen(outputFile)
	}
	f, err := openExistingPredictOutputNoFollow(outputFile)
	if err != nil {
		return nil, fmt.Errorf("cannot open output file %q: %w", outputFile, err)
	}
	if err := verifyOpenedPredictOutputTarget(f, outputFile, target); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := restrictPredictOutputFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cannot set permissions on output file %q: %w", outputFile, err)
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cannot truncate output file %q: %w", outputFile, err)
	}
	return f, nil
}

// openPredictOutputFile opens outputFile for writing without following a symlink
// at the final path component and ensures owner-only 0600 permissions before writing.
func openPredictOutputFile(outputFile string) (*os.File, error) {
	target, existed, err := capturePredictOutputTarget(outputFile)
	if err != nil {
		return nil, err
	}
	if !existed {
		f, createErr := openNewPredictOutputFile(outputFile)
		if createErr == nil {
			return f, nil
		}
		if !errors.Is(createErr, os.ErrExist) {
			return nil, fmt.Errorf("cannot create output file %q: %w", outputFile, createErr)
		}
		target, existed, err = capturePredictOutputTarget(outputFile)
		if err != nil {
			return nil, err
		}
		if !existed {
			return nil, fmt.Errorf("cannot create output file %q: %w", outputFile, createErr)
		}
	}
	return openExistingPredictOutputForWrite(outputFile, target)
}

// writeOutput dispatches to the appropriate formatter based on format string.
func writeOutput(result pss.NamespaceResult, format, outputFile string, verbose bool, out ...io.Writer) error {
	return writeOutputWithPreflight(result, format, outputFile, predictOutputPreflight{}, verbose, out...)
}

func writeOutputWithPreflight(result pss.NamespaceResult, format, outputFile string, preflight predictOutputPreflight, verbose bool, out ...io.Writer) error {
	var codeQualityIssues []pssCodeQualityIssue
	if format == "gitlab-codequality" {
		var err error
		codeQualityIssues, err = buildGitLabCodeQualityIssues(result)
		if err != nil {
			return err
		}
	}

	outputFile = strings.TrimSpace(outputFile)
	if outputFile == "" {
		var w io.Writer
		if len(out) > 0 && out[0] != nil {
			w = out[0]
		} else {
			w = os.Stdout
		}
		return formatOutputToWriter(w, result, format, verbose, codeQualityIssues)
	}

	// Format in memory before touching the filesystem so formatting/validation
	// errors never create or truncate the destination file.
	var buf bytes.Buffer
	if err := formatOutputToWriter(&buf, result, format, verbose, codeQualityIssues); err != nil {
		return err
	}

	if err := publishPredictOutputFile(outputFile, buf.Bytes(), preflight); err != nil {
		return err
	}
	printer.LogOutputFile(outputFile)
	return nil
}

func formatOutputToWriter(w io.Writer, result pss.NamespaceResult, format string, verbose bool, codeQualityIssues []pssCodeQualityIssue) error {
	switch format {
	case "json":
		return writeJSON(w, result)
	case "table":
		return writeTable(w, result, verbose)
	case "sarif":
		return writeSARIF(w, result)
	case "junit":
		return writeJUnit(w, result)
	case "markdown":
		return writeMarkdown(w, result, verbose)
	case "github-actions":
		return writeGitHubActions(w, result)
	case "gitlab-codequality":
		return encodeGitLabCodeQualityIssues(w, codeQualityIssues)
	case "pretty-printer":
		return writePretty(w, result, verbose)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func publishPredictOutputFile(outputFile string, data []byte, preflight predictOutputPreflight) error {
	dir, _ := filepath.Split(outputFile)
	if dir != "" {
		if err := os.MkdirAll(dir, outputDirPerm); err != nil {
			return fmt.Errorf("cannot create output directory %q: %w", dir, err)
		}
	}

	target, existed, err := capturePredictOutputTarget(outputFile)
	if err != nil {
		return err
	}
	if err := verifyPredictOutputPreflight(outputFile, preflight, target, existed); err != nil {
		return err
	}

	tmpDir := dir
	if tmpDir == "" {
		tmpDir = "."
	}
	tmpFile, err := os.CreateTemp(tmpDir, ".kubescape-predict-*")
	if err != nil {
		return fmt.Errorf("cannot create temporary output file for %q: %w", outputFile, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := restrictPredictOutputFile(tmpFile); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("cannot set permissions on output file %q: %w", outputFile, err)
	}
	if err := writeAndClosePredictTempFile(tmpFile, data); err != nil {
		return fmt.Errorf("cannot write output file %q: %w", outputFile, err)
	}

	if existed {
		if beforeExistingPredictOutputOpen != nil {
			beforeExistingPredictOutputOpen(outputFile)
		}
		existingFile, openErr := openExistingPredictOutputNoFollow(outputFile)
		if openErr != nil {
			return fmt.Errorf("cannot open output file %q: %w", outputFile, openErr)
		}
		verifyErr := verifyOpenedPredictOutputTarget(existingFile, outputFile, target)
		_ = existingFile.Close()
		if verifyErr != nil {
			return verifyErr
		}
		if err := os.Rename(tmpPath, outputFile); err != nil {
			return fmt.Errorf("cannot publish output file %q: %w", outputFile, err)
		}
		cleanupTmp = false
		return nil
	}

	if err := os.Link(tmpPath, outputFile); err == nil {
		return nil
	} else if os.IsExist(err) {
		return fmt.Errorf("refusing to overwrite output path %q created concurrently: %w", outputFile, err)
	}

	latestTarget, latestExisted, err := capturePredictOutputTarget(outputFile)
	if err != nil {
		return err
	}
	if err := verifyPredictOutputPreflight(outputFile, preflight, latestTarget, latestExisted); err != nil {
		return err
	}
	if latestExisted {
		return fmt.Errorf("refusing to overwrite output path %q created concurrently", outputFile)
	}
	if err := os.Rename(tmpPath, outputFile); err != nil {
		return fmt.Errorf("cannot publish output file %q: %w", outputFile, err)
	}
	cleanupTmp = false
	return nil
}

// --- JSON formatter ---

type jsonOutput struct {
	Namespace       string          `json:"namespace"`
	AllNamespaces   bool            `json:"all_namespaces,omitempty"`
	TargetLevel     string          `json:"target_level"`
	Summary         jsonSummary     `json:"summary"`
	Namespaces      []jsonNamespace `json:"namespaces,omitempty"`
	FailingWorkload []jsonWorkload  `json:"failing_workloads"`
	DecodeWarnings  []string        `json:"decode_warnings,omitempty"`
}

type jsonNamespace struct {
	Namespace        string `json:"namespace"`
	EnforceLevel     string `json:"enforce_level,omitempty"`
	CurrentEffective string `json:"current_effective_level,omitempty"`
	ReadyForTarget   bool   `json:"ready_for_target_level"`
	TotalWorkloads   int    `json:"total_workloads"`
	Passing          int    `json:"passing"`
	Failing          int    `json:"failing"`
	Unevaluated      int    `json:"unevaluated,omitempty"`
}

type jsonSummary struct {
	TotalWorkloads         int    `json:"total_workloads"`
	Passing                int    `json:"passing"`
	Failing                int    `json:"failing"`
	CurrentEffective       string `json:"current_effective_level"`
	Unevaluated            int    `json:"unevaluated,omitempty"`
	EffectiveLevelComplete *bool  `json:"current_effective_level_complete,omitempty"`
}

type jsonWorkload struct {
	Namespace  string          `json:"namespace,omitempty"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	Violations []jsonViolation `json:"violations"`
	PassesAt   string          `json:"passes_at"`
}

type jsonViolation struct {
	Check       string `json:"check"`
	Container   string `json:"container"`
	Level       string `json:"level"`
	Description string `json:"description"`
}

// writeJSON formats the prediction results as JSON.
func writeJSON(w io.Writer, result pss.NamespaceResult) error {
	out := jsonOutput{
		Namespace:     result.Namespace,
		AllNamespaces: result.AllNamespaces,
		TargetLevel:   result.TargetLevel.String(),
		Summary: jsonSummary{
			TotalWorkloads:   result.TotalWorkloads,
			Passing:          result.PassingWorkloads,
			Failing:          result.FailingWorkloads,
			CurrentEffective: result.CurrentEffectiveLevel.String(),
		},
		FailingWorkload: make([]jsonWorkload, 0),
		DecodeWarnings:  result.DecodeWarnings,
	}

	if result.UnevaluatedWorkloads > 0 {
		out.Summary.Unevaluated = result.UnevaluatedWorkloads
		complete := false
		out.Summary.EffectiveLevelComplete = &complete
	}

	if showNamespaceBreakdown(result) {
		for _, ns := range result.Namespaces {
			out.Namespaces = append(out.Namespaces, jsonNamespace{
				Namespace:        ns.Namespace,
				EnforceLevel:     enforceLevelName(ns, ""),
				CurrentEffective: effectiveLevelName(ns, ""),
				ReadyForTarget:   ns.ReadyForTarget(),
				TotalWorkloads:   ns.TotalWorkloads,
				Passing:          ns.PassingWorkloads,
				Failing:          ns.FailingWorkloads,
				Unevaluated:      ns.UnevaluatedWorkloads,
			})
		}
	}

	for _, r := range result.FailingResults() {
		jw := jsonWorkload{
			Namespace:  resultWorkloadNamespace(result, r),
			Kind:       r.Kind,
			Name:       r.Name,
			Violations: make([]jsonViolation, 0, len(r.Violations)),
			PassesAt:   r.PassesAt.String(),
		}
		for _, v := range r.Violations {
			jw.Violations = append(jw.Violations, jsonViolation{
				Check:       v.Check,
				Container:   v.Container,
				Level:       v.Level.String(),
				Description: v.Description,
			})
		}
		out.FailingWorkload = append(out.FailingWorkload, jw)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// writeTable formats the prediction results as a summary table.
func writeTable(w io.Writer, result pss.NamespaceResult, verbose bool) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "NAMESPACE\tKIND\tNAME\tPASSES_AT\tVIOLATIONS"); err != nil {
		return err
	}

	for _, r := range result.Results {
		if len(r.Violations) == 0 && !verbose {
			continue
		}
		violations := "-"
		if len(r.Violations) > 0 {
			var parts []string
			for _, v := range r.Violations {
				label := v.Check
				if v.Container != "" {
					label += ":" + v.Container
				}
				parts = append(parts, label)
			}
			violations = strings.Join(parts, ", ")
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", resultWorkloadNamespace(result, r), r.Kind, r.Name, r.PassesAt.String(), violations); err != nil {
			return err
		}
	}

	if err := tw.Flush(); err != nil {
		return err
	}

	if result.AllNamespaces && showNamespaceBreakdown(result) {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if err := writeNamespaceTable(w, result, ""); err != nil {
			return err
		}
	}

	if len(result.DecodeWarnings) > 0 {
		if _, err := fmt.Fprintf(w, "\nWarnings (%d unevaluated):\n", result.UnevaluatedWorkloads); err != nil {
			return err
		}
		for _, warning := range result.DecodeWarnings {
			if _, err := fmt.Fprintf(w, "  ⚠ %s\n", warning); err != nil {
				return err
			}
		}
	}

	// Summary line
	if _, err := fmt.Fprintf(w, "\nSummary: %d/%d workloads pass at %s (current effective level: %s)\n",
		result.PassingWorkloads, result.TotalWorkloads,
		result.TargetLevel.String(), result.CurrentEffectiveLevel.String()); err != nil {
		return err
	}

	return nil
}

// escapeMarkdownCell escapes characters that could break Markdown table cells or inject HTML.
func escapeMarkdownCell(s string) string {
	s = printer.StripWorkflowControls(s)
	r := strings.NewReplacer(
		`\`, `\\`,
		`|`, `\|`,
		`<`, `&lt;`,
		`>`, `&gt;`,
		"`", "\\`",
		"\r\n", " ",
		"\n", " ",
		"\r", " ",
	)
	return r.Replace(s)
}

// writeMarkdown formats the prediction results as a GitHub-flavored Markdown report.
func writeMarkdown(w io.Writer, result pss.NamespaceResult, verbose bool) error {
	ew := &errorWriter{w: w}
	ns := resultScope(result)

	effectiveLevel := result.CurrentEffectiveLevel.String()
	if result.UnevaluatedWorkloads > 0 {
		effectiveLevel += " (incomplete; see decode warnings)"
	}

	ew.println("# Kubescape PSS Prediction Report")
	ew.println("")
	ew.println("| Metric | Value |")
	ew.println("|---|---|")
	ew.printf("| Namespace | %s |\n", escapeMarkdownCell(ns))
	ew.printf("| Target Level | %s |\n", escapeMarkdownCell(result.TargetLevel.String()))
	ew.printf("| Current Effective Level | %s |\n", escapeMarkdownCell(effectiveLevel))
	ew.printf("| Total Workloads | %d |\n", result.TotalWorkloads)
	ew.printf("| Passing | %d |\n", result.PassingWorkloads)
	ew.printf("| Failing | %d |\n", result.FailingWorkloads)
	if result.UnevaluatedWorkloads > 0 {
		ew.printf("| Unevaluated | %d |\n", result.UnevaluatedWorkloads)
	}

	if showNamespaceBreakdown(result) {
		ew.println("")
		ew.println("## Namespace Readiness")
		ew.println("")
		writeMarkdownNamespaceTable(ew, result)
	}

	if len(result.DecodeWarnings) > 0 {
		ew.println("")
		ew.println("## Decode Warnings")
		ew.println("")
		for _, warning := range result.DecodeWarnings {
			ew.printf("- %s\n", escapeMarkdownCell(warning))
		}
	}

	if result.TotalWorkloads == 0 && result.UnevaluatedWorkloads == 0 {
		ew.println("")
		ew.println("No workloads found.")
		return ew.err
	}

	var shown []pss.WorkloadResult
	for _, r := range result.Results {
		if len(r.Violations) > 0 || verbose {
			shown = append(shown, r)
		}
	}

	if len(shown) == 0 {
		ew.println("")
		if result.UnevaluatedWorkloads > 0 {
			if result.PassingWorkloads > 0 {
				ew.printf("Evaluation incomplete: %d evaluated workload(s) pass at **%s**, but %d workload(s) could not be evaluated.\n",
					result.PassingWorkloads, escapeMarkdownCell(result.TargetLevel.String()), result.UnevaluatedWorkloads)
			} else {
				ew.printf("Evaluation incomplete: %d workload(s) could not be evaluated; no workloads passed.\n",
					result.UnevaluatedWorkloads)
			}
			return ew.err
		}
		ew.printf("All %d workload(s) pass at **%s**.\n", result.PassingWorkloads, escapeMarkdownCell(result.TargetLevel.String()))
		return ew.err
	}

	ew.println("")
	ew.println("## Workloads")
	ew.println("")
	ew.println("| Namespace | Workload | Status | Passes At | Violations |")
	ew.println("|---|---|---|---|---:|")
	for _, r := range shown {
		status := "PASS"
		if len(r.Violations) > 0 {
			status = "FAIL"
		}
		ew.printf("| %s | %s/%s | %s | %s | %d |\n",
			escapeMarkdownCell(resultWorkloadNamespace(result, r)),
			escapeMarkdownCell(r.Kind),
			escapeMarkdownCell(r.Name),
			status,
			escapeMarkdownCell(r.PassesAt.String()),
			len(r.Violations),
		)
	}

	failing := result.FailingResults()
	if len(failing) > 0 {
		ew.println("")
		ew.println("## Violation Details")
		ew.println("")
		ew.println("| Workload | Check | Container | Level | Description |")
		ew.println("|---|---|---|---|---|")
		for _, r := range failing {
			workloadName := resultWorkloadIdentity(result, r)
			for _, v := range r.Violations {
				container := v.Container
				if container == "" {
					container = "-"
				}
				ew.printf("| %s | %s | %s | %s | %s |\n",
					escapeMarkdownCell(workloadName),
					escapeMarkdownCell(v.Check),
					escapeMarkdownCell(container),
					escapeMarkdownCell(v.Level.String()),
					escapeMarkdownCell(v.Description),
				)
			}
		}
	}

	return ew.err
}

// --- Pretty printer ---

type errorWriter struct {
	w   io.Writer
	err error
}

func (ew *errorWriter) printf(format string, a ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintf(ew.w, format, a...)
}

func (ew *errorWriter) println(a ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintln(ew.w, a...)
}

// writePretty formats the prediction results in a human-readable format.
func writePretty(w io.Writer, result pss.NamespaceResult, verbose bool) error {
	ew := &errorWriter{w: w}
	ns := resultScope(result)

	ew.printf("\n")
	ew.printf("PSS Compliance Prediction\n")
	ew.printf("  Namespace:    %s\n", ns)
	ew.printf("  Target Level: %s\n", result.TargetLevel.String())
	ew.printf("\n")

	if result.TotalWorkloads == 0 {
		ew.println("  No workloads found.")
		return ew.err
	}

	// Print failing workloads
	failing := result.FailingResults()
	if len(failing) > 0 {
		ew.printf("Failing Workloads (%d):\n\n", len(failing))
		for _, r := range failing {
			ew.printf("  ✗ %s  (passes at: %s)\n", resultDisplayIdentity(result, r), r.PassesAt.String())
			for _, v := range r.Violations {
				container := ""
				if v.Container != "" {
					container = fmt.Sprintf(" [%s]", v.Container)
				}
				ew.printf("    • %s%s (%s): %s\n", v.Check, container, v.Level.String(), v.Description)
			}
			ew.println()
		}
	}

	// Print passing workloads if verbose
	if verbose {
		passing := result.PassingResults()
		if len(passing) > 0 {
			ew.printf("Passing Workloads (%d):\n\n", len(passing))
			for _, r := range passing {
				ew.printf("  ✓ %s\n", resultDisplayIdentity(result, r))
			}
			ew.println()
		}
	}

	if showNamespaceBreakdown(result) {
		ew.printf("Namespace Readiness (%d):\n\n", len(result.Namespaces))
		if ew.err == nil {
			ew.err = writeNamespaceTable(w, result, "  ")
		}
		ew.println()
	}

	// Decode warnings
	if len(result.DecodeWarnings) > 0 {
		ew.printf("Warnings (%d unevaluated):\n", result.UnevaluatedWorkloads)
		for _, warning := range result.DecodeWarnings {
			ew.printf("  ⚠ %s\n", warning)
		}
		ew.println()
	}

	// Summary
	ew.printf("Summary: %d/%d workloads pass at %s\n",
		result.PassingWorkloads, result.TotalWorkloads, result.TargetLevel.String())
	if result.AllNamespaces {
		ew.printf("Current effective level across namespaces: %s\n", result.CurrentEffectiveLevel.String())
	} else {
		ew.printf("Current effective namespace level: %s\n", result.CurrentEffectiveLevel.String())
	}
	ew.println()

	return ew.err
}

// --- SARIF formatter ---

type sarifReport struct {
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
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string             `json:"id"`
	ShortDescription sarifMessage       `json:"shortDescription"`
	HelpURI          string             `json:"helpUri"`
	DefaultConfig    sarifDefaultConfig `json:"defaultConfiguration"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// writeSARIF formats the prediction results as a SARIF report.
func writeSARIF(w io.Writer, result pss.NamespaceResult) error {
	// Collect unique rule IDs
	ruleMap := make(map[string]pss.Level)
	for _, r := range result.FailingResults() {
		for _, v := range r.Violations {
			ruleID := "PSS/" + v.Check
			if existing, ok := ruleMap[ruleID]; !ok || v.Level < existing {
				ruleMap[ruleID] = v.Level
			}
		}
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for ruleID := range ruleMap {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)

	ruleIndexMap := make(map[string]int, len(ruleIDs))
	rules := make([]sarifRule, 0, len(ruleIDs))
	for i, ruleID := range ruleIDs {
		ruleIndexMap[ruleID] = i
		level := ruleMap[ruleID]
		sarifLevel := "warning"
		if level <= pss.Baseline {
			sarifLevel = "error"
		}
		rules = append(rules, sarifRule{
			ID:               ruleID,
			ShortDescription: sarifMessage{Text: fmt.Sprintf("PSS %s check", strings.TrimPrefix(ruleID, "PSS/"))},
			HelpURI:          "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
			DefaultConfig:    sarifDefaultConfig{Level: sarifLevel},
		})
	}

	results := make([]sarifResult, 0)
	// Several workloads often share a file, and each URI looks up the file's
	// git worktree, so a file's URI is computed once.
	artifactURIs := make(map[string]string)
	for _, r := range result.FailingResults() {
		// GitHub Code Scanning rejects a result without a physical location,
		// so a workload read from a manifest file is located in that file too.
		var physicalLocation *sarifPhysicalLocation
		if r.Source != nil {
			uri, ok := artifactURIs[r.Source.File]
			if !ok {
				uri = sarifArtifactURI(r.Source.File)
				artifactURIs[r.Source.File] = uri
			}
			physicalLocation = &sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
				Region:           sarifRegion{StartLine: r.Source.Line, StartColumn: r.Source.Column},
			}
		}
		for _, v := range r.Violations {
			ruleID := "PSS/" + v.Check
			level := "warning"
			if v.Level <= pss.Baseline {
				level = "error"
			}
			fqn := resultWorkloadIdentity(result, r)
			if v.Container != "" {
				fqn += "/" + v.Container
			}
			results = append(results, sarifResult{
				RuleID:    ruleID,
				RuleIndex: ruleIndexMap[ruleID],
				Level:     level,
				Message:   sarifMessage{Text: v.Description},
				Locations: []sarifLocation{{
					PhysicalLocation: physicalLocation,
					LogicalLocations: []sarifLogicalLocation{{
						Name:               r.Name,
						FullyQualifiedName: fqn,
						Kind:               r.Kind,
					}},
				}},
			})
		}
	}

	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "kubescape",
					InformationURI: "https://kubescape.io",
					// The running kubescape version, "dev" for a local build.
					// It is optional in SARIF, so it is left out when unset.
					Version: versioncheck.BuildNumber,
					Rules:   rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// sarifArtifactURI converts a manifest path to a SARIF artifact URI. Code
// Scanning resolves a relative URI against the repository root, so a manifest
// inside a git worktree is made relative to that worktree's root, whichever
// directory the command runs from. A manifest outside any worktree is made
// relative to the working directory when it is under it. Any other path
// becomes a file URI.
func sarifArtifactURI(path string) string {
	path = repoRelativePath(path)
	uri := url.URL{Path: filepath.ToSlash(path)}
	if filepath.IsAbs(path) {
		uri.Scheme = "file"
		if !strings.HasPrefix(uri.Path, "/") {
			// A Windows drive path, such as C:/manifests/pod.yaml.
			uri.Path = "/" + uri.Path
		}
	}
	return uri.String()
}

// repoRelativePath normalizes path and makes it relative to the git worktree
// root (or working directory) when possible.
func repoRelativePath(path string) string {
	path = filepath.Clean(path)
	if abs, err := filepath.Abs(path); err == nil {
		if rel, err := filepath.Rel(sarifBaseDir(abs), abs); err == nil && filepath.IsLocal(rel) {
			path = rel
		} else {
			path = abs
		}
	}
	return path
}

// sarifBaseDir returns the directory the artifact URI of the manifest at the
// absolute path abs is relative to: the root of the git worktree holding it,
// or else the working directory.
func sarifBaseDir(abs string) string {
	if root, err := cautils.GetGitRootDir(filepath.Dir(abs)); err == nil {
		return root
	}
	wd, _ := os.Getwd()
	return wd
}

// --- JUnit formatter ---

type junitTestSuites struct {
	XMLName   xml.Name         `xml:"testsuites"`
	Tests     int              `xml:"tests,attr"`
	Failures  int              `xml:"failures,attr"`
	Skipped   int              `xml:"skipped,attr"`
	TestSuite []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	XMLName   xml.Name        `xml:"testsuite"`
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Timestamp string          `xml:"timestamp,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	XMLName   xml.Name      `xml:"testcase"`
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
}

type junitSkipped struct {
	Message string `xml:"message,attr"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

// writeJUnit formats the prediction results as a JUnit XML report.
func writeJUnit(w io.Writer, result pss.NamespaceResult) error {
	ns := result.Namespace
	switch {
	case result.AllNamespaces:
		ns = "all-namespaces"
	case ns == "":
		ns = "local"
	}
	suiteName := fmt.Sprintf("PSS Compliance: %s @ %s", ns, result.TargetLevel.String())

	var testCases []junitTestCase
	for _, r := range result.Results {
		workloadNS := resultWorkloadNamespace(result, r)
		if workloadNS == "" {
			workloadNS = "local"
		}
		tc := junitTestCase{
			Name:      fmt.Sprintf("%s/%s", r.Kind, r.Name),
			ClassName: fmt.Sprintf("pss.%s.%s", workloadNS, r.Kind),
		}
		if len(r.Violations) > 0 {
			var lines []string
			for _, v := range r.Violations {
				line := fmt.Sprintf("[%s] %s", v.Check, v.Description)
				if v.Container != "" {
					line = fmt.Sprintf("[%s] container=%s: %s", v.Check, v.Container, v.Description)
				}
				lines = append(lines, line)
			}
			tc.Failure = &junitFailure{
				Message: fmt.Sprintf("%d PSS violation(s) at %s; passes at %s",
					len(r.Violations), result.TargetLevel.String(), r.PassesAt.String()),
				Type: "PSS Violation",
				Text: strings.Join(lines, "\n"),
			}
		}
		testCases = append(testCases, tc)
	}

	for _, warning := range result.DecodeWarnings {
		testCases = append(testCases, junitTestCase{
			Name:      warning,
			ClassName: fmt.Sprintf("pss.%s.unevaluated", ns),
			Skipped:   &junitSkipped{Message: warning},
		})
	}

	suites := junitTestSuites{
		Tests:    result.TotalWorkloads,
		Failures: result.FailingWorkloads,
		Skipped:  result.UnevaluatedWorkloads,
		TestSuite: []junitTestSuite{{
			Name:      suiteName,
			Tests:     result.TotalWorkloads,
			Failures:  result.FailingWorkloads,
			Skipped:   result.UnevaluatedWorkloads,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			TestCases: testCases,
		}},
	}

	if _, err := fmt.Fprint(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(suites); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w)
	return err
}

// The scan's namespace is only a fallback for objects without one (and for
// callers constructing results themselves). A local report can span namespaces.
func resultWorkloadNamespace(result pss.NamespaceResult, workload pss.WorkloadResult) string {
	if workload.Namespace != "" {
		return workload.Namespace
	}
	return result.Namespace
}

func resultWorkloadIdentity(result pss.NamespaceResult, workload pss.WorkloadResult) string {
	identity := workload.Kind + "/" + workload.Name
	if namespace := resultWorkloadNamespace(result, workload); namespace != "" {
		return namespace + "/" + identity
	}
	return identity
}

func resultDisplayIdentity(result pss.NamespaceResult, workload pss.WorkloadResult) string {
	if resultWorkloadNamespace(result, workload) == result.Namespace {
		return workload.Kind + "/" + workload.Name
	}
	return resultWorkloadIdentity(result, workload)
}

func resultScope(result pss.NamespaceResult) string {
	switch {
	case result.AllNamespaces:
		return "(all namespaces)"
	case result.Namespace != "":
		return printer.StripWorkflowControls(result.Namespace)
	default:
		return "(local files)"
	}
}

func showNamespaceBreakdown(result pss.NamespaceResult) bool {
	return len(result.Namespaces) > 0 && (result.AllNamespaces || len(result.Namespaces) > 1)
}

func namespaceDisplayName(ns pss.NamespaceSummary) string {
	if ns.Namespace == "" {
		return "(none)"
	}
	return ns.Namespace
}

func enforceLevelName(ns pss.NamespaceSummary, unset string) string {
	if ns.EnforceLevel == nil {
		return unset
	}
	return ns.EnforceLevel.String()
}

func effectiveLevelName(ns pss.NamespaceSummary, unknown string) string {
	if ns.PassingWorkloads+ns.FailingWorkloads == 0 {
		return unknown
	}
	return ns.EffectiveLevel.String()
}

func readinessLabel(ns pss.NamespaceSummary) string {
	switch {
	case ns.ReadyForTarget():
		return "READY"
	case ns.FailingWorkloads > 0:
		return "NOT READY"
	default:
		return "INCOMPLETE"
	}
}

func writeNamespaceTable(w io.Writer, result pss.NamespaceResult, indent string) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintf(tw, "%sNAMESPACE\tENFORCED\tEFFECTIVE\tSTATUS\tPASSING\tFAILING\tUNEVALUATED\n", indent); err != nil {
		return err
	}
	for _, ns := range result.Namespaces {
		if _, err := fmt.Fprintf(tw, "%s%s\t%s\t%s\t%s\t%d\t%d\t%d\n",
			indent, namespaceDisplayName(ns), enforceLevelName(ns, "-"), effectiveLevelName(ns, "-"), readinessLabel(ns),
			ns.PassingWorkloads, ns.FailingWorkloads, ns.UnevaluatedWorkloads); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func writeMarkdownNamespaceTable(ew *errorWriter, result pss.NamespaceResult) {
	ew.println("| Namespace | Enforced | Effective Level | Status | Passing | Failing | Unevaluated |")
	ew.println("|---|---|---|---|---:|---:|---:|")
	for _, ns := range result.Namespaces {
		ew.printf("| %s | %s | %s | %s | %d | %d | %d |\n",
			escapeMarkdownCell(namespaceDisplayName(ns)),
			escapeMarkdownCell(enforceLevelName(ns, "-")),
			escapeMarkdownCell(effectiveLevelName(ns, "-")),
			readinessLabel(ns),
			ns.PassingWorkloads, ns.FailingWorkloads, ns.UnevaluatedWorkloads)
	}
}
