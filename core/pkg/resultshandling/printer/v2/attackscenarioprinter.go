package printer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	printerbase "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
)

const (
	maxAttackScenarioPrettyResults = 100
	maxAttackScenarioBindingBytes  = 1024
)

var _ printerbase.IPrinter = &AttackScenarioPrinter{}

// AttackScenarioPrinter presents a ScenarioReport computed by ResultsHandler.
// It deliberately performs neither collection nor evaluation, so every output
// format observes exactly the same report.
type AttackScenarioPrinter struct {
	writer  *os.File
	format  string
	verbose bool
	redact  bool
	report  *attackscenario.Report
}

func NewAttackScenarioPrinter(format string, scanInfo *cautils.ScanInfo) *AttackScenarioPrinter {
	p := &AttackScenarioPrinter{format: format}
	if scanInfo != nil {
		p.verbose = scanInfo.VerboseMode
		p.redact = scanInfo.Hide || scanInfo.EncryptionEnabled
	}
	return p
}

// SetAttackScenarioReport supplies the single report evaluated before any
// output-only filtering. A value copy prevents renderers from replacing each
// other's top-level report fields.
func (p *AttackScenarioPrinter) SetAttackScenarioReport(report attackscenario.Report) {
	if p == nil {
		return
	}
	copy := report
	p.report = &copy
}

func (p *AttackScenarioPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if p == nil {
		return fmt.Errorf("failed to set writer: attack-scenario printer is nil")
	}
	if outputFile == os.Stdout.Name() {
		p.writer = printerbase.GetWriter(ctx, "")
		return nil
	}
	if outputFile == os.DevNull {
		writer, err := printerbase.GetPrinterWriterNoFallback(outputFile)
		if err != nil {
			return err
		}
		p.writer = writer
		return nil
	}

	var format string
	switch p.format {
	case printerbase.PrettyFormat:
		format = printerbase.PrettyFormat
	case printerbase.JsonFormat:
		format = printerbase.JsonFormat
	default:
		return fmt.Errorf("attack-scenario output format %q is not supported", p.format)
	}

	resolved, explicit := printerbase.ResolveAttackScenarioOutputFile(format, outputFile)
	if explicit {
		writer, err := printerbase.GetPrinterWriterNoFallback(resolved)
		if err != nil {
			return err
		}
		p.writer = writer
		return nil
	}
	p.writer = printerbase.GetWriter(ctx, resolved)
	return nil
}

func (p *AttackScenarioPrinter) ActionPrint(_ context.Context, _ *cautils.OPASessionObj, _ []cautils.ImageScanData) error {
	if p == nil {
		return fmt.Errorf("failed to print attack scenarios: printer is nil")
	}
	if p.report == nil {
		return fmt.Errorf("failed to print attack scenarios: evaluated ScenarioReport is unavailable")
	}
	report := *p.report
	if p.redact {
		report = redactAttackScenarioReport(report)
	}
	if err := printerbase.PrepareOutput(p.writer); err != nil {
		return err
	}

	var err error
	switch p.format {
	case printerbase.PrettyFormat:
		err = WriteAttackScenarioPretty(p.writer, report, p.verbose)
	case printerbase.JsonFormat:
		err = WriteAttackScenarioJSON(p.writer, report)
	default:
		err = fmt.Errorf("attack-scenario output format %q is not supported", p.format)
	}
	if err != nil {
		return err
	}
	printerbase.LogOutputFile(p.writer.Name())
	return nil
}

func (p *AttackScenarioPrinter) PrintNextSteps() {}
func (p *AttackScenarioPrinter) Score(float32)   {}

func (p *AttackScenarioPrinter) CloseWriter() error {
	if p != nil && p.writer != nil && p.writer != os.Stdout {
		return printerbase.CloseOutput(p.writer)
	}
	return nil
}

// WriteAttackScenarioJSON preserves the evaluator's versioned report contract.
// Pretty output is only a view over this same object.
func WriteAttackScenarioJSON(w io.Writer, report attackscenario.Report) error {
	if w == nil {
		return fmt.Errorf("attack-scenario output writer is nil")
	}
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// WriteAttackScenarioPretty renders a bounded terminal summary. Verbose mode
// expands authored steps and stable reason codes but never prints raw evidence
// values; JSON remains the lossless machine-readable form.
func WriteAttackScenarioPretty(w io.Writer, report attackscenario.Report, verbose bool) error {
	if w == nil {
		return fmt.Errorf("attack-scenario output writer is nil")
	}

	ew := &mdErrWriter{w: w}
	fmt.Fprintln(ew)
	fmt.Fprintln(ew, "Declarative attack scenarios")
	fmt.Fprintf(ew, "Static evidence composition; execution verified: %t\n\n", report.ExecutionVerified)

	summaries := attackScenarioPresentationSummaries(report)
	table := tabwriter.NewWriter(ew, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "SCENARIO\tSTATE\tTRUE\tUNKNOWN\tFALSE\tGAPS\tOMITTED\tTOTAL")
	for _, summary := range summaries {
		fmt.Fprintf(table, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\n", summary.Scenario, summary.State, summary.True, summary.Unknown, summary.False, summary.Gaps, summary.Omitted, summary.Total)
	}
	if err := table.Flush(); err != nil {
		return err
	}

	states := attackScenarioStateCounts(summaries)
	fmt.Fprintf(ew, "\nScenario states: TRUE %d | UNKNOWN %d | FALSE %d | TOTAL %d\n", states.True, states.Unknown, states.False, states.Total)
	fmt.Fprintf(ew, "Binding results: TRUE %d | UNKNOWN %d | FALSE %d | TOTAL %d\n", report.Summary.True, report.Summary.Unknown, report.Summary.False, report.Summary.Total)
	if !report.Complete || report.Summary.Unknown > 0 {
		fmt.Fprintf(ew, "Coverage: incomplete (%d unknown result(s), %d gap(s), %d omitted scenario(s))\n", report.Summary.Unknown, len(report.CoverageGaps), len(report.OmittedScenarios))
	}
	if !verbose {
		fmt.Fprintln(ew, "Use --verbose to show scenario bindings and step reasons.")
		return ew.err
	}

	visible := min(len(report.Results), maxAttackScenarioPrettyResults)
	for _, result := range report.Results[:visible] {
		fmt.Fprintf(ew, "\nScenario: %s\n", result.Scenario)
		fmt.Fprintf(ew, "Verdict:  %s\n", result.Verdict)
		fmt.Fprintf(ew, "Reason:   %s\n", printableReason(result.Reason))
		fmt.Fprintf(ew, "Bindings: %s\n", formatScenarioBindings(result.Bindings))
		fmt.Fprintln(ew, "Evidence path:")
		for i, step := range result.Steps {
			missing := "-"
			if len(step.Missing) > 0 {
				missing = strings.Join(step.Missing, ", ")
			}
			branch := "├─"
			if i == len(result.Steps)-1 {
				branch = "└─"
			}
			fmt.Fprintf(ew, "  %s %-28s %-7s reason=%s missing=%s evidence=%d\n", branch, step.ID, step.Verdict, printableReason(step.Reason), missing, len(step.Evidence))
		}
	}
	if visible < len(report.Results) {
		fmt.Fprintf(ew, "\nVerbose output limited to the first %d of %d result(s); use --format=json for the complete bounded report.\n", visible, len(report.Results))
	}
	return ew.err
}

type attackScenarioPresentationSummary struct {
	attackscenario.ScenarioSummary
	State   string
	Gaps    int
	Omitted int
}

type attackScenarioPresentationStateCounts struct {
	True    int
	Unknown int
	False   int
	Total   int
}

func attackScenarioStateCounts(summaries []attackScenarioPresentationSummary) attackScenarioPresentationStateCounts {
	counts := attackScenarioPresentationStateCounts{Total: len(summaries)}
	for _, summary := range summaries {
		switch summary.State {
		case attackscenario.True.String():
			counts.True++
		case attackscenario.False.String():
			counts.False++
		default:
			counts.Unknown++
		}
	}
	return counts
}

func attackScenarioPresentationSummaries(report attackscenario.Report) []attackScenarioPresentationSummary {
	byScenario := make(map[string]*attackScenarioPresentationSummary)
	for _, summary := range report.SummariesByScenario() {
		copy := &attackScenarioPresentationSummary{ScenarioSummary: summary}
		byScenario[summary.Scenario] = copy
	}
	globalGaps := 0
	for _, gap := range report.CoverageGaps {
		name := gap.Scenario
		if name == "" {
			// An unscoped collection gap can affect every scenario. Apply it to
			// each real row below instead of inventing an unattributed scenario.
			globalGaps++
			continue
		}
		summary := byScenario[name]
		if summary == nil {
			summary = &attackScenarioPresentationSummary{ScenarioSummary: attackscenario.ScenarioSummary{Scenario: name}}
			byScenario[name] = summary
		}
		summary.Gaps++
	}
	for _, name := range report.OmittedScenarios {
		if name == "" {
			name = "<unattributed>"
		}
		summary := byScenario[name]
		if summary == nil {
			summary = &attackScenarioPresentationSummary{ScenarioSummary: attackscenario.ScenarioSummary{Scenario: name}}
			byScenario[name] = summary
		}
		summary.Omitted++
	}
	if globalGaps > 0 {
		for _, summary := range byScenario {
			summary.Gaps += globalGaps
		}
	}

	out := make([]attackScenarioPresentationSummary, 0, len(byScenario))
	for _, summary := range byScenario {
		summary.State = attackScenarioPresentationState(*summary)
		out = append(out, *summary)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scenario < out[j].Scenario })
	return out
}

// A scenario is TRUE when any bounded binding path is true. It is FALSE only
// when all evaluated paths are false and coverage is complete; every gap,
// omission, truncation, unknown, or empty result fails closed to UNKNOWN.
func attackScenarioPresentationState(summary attackScenarioPresentationSummary) string {
	if summary.True > 0 {
		return attackscenario.True.String()
	}
	if summary.Unknown > 0 || summary.Truncated > 0 || summary.Gaps > 0 || summary.Omitted > 0 || summary.Total == 0 {
		return attackscenario.Unknown.String()
	}
	return attackscenario.False.String()
}

func printableReason(reason string) string {
	if reason == "" {
		return "-"
	}
	return reason
}

func formatScenarioBindings(bindings map[string]any) string {
	if len(bindings) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(bindings))
	for key := range bindings {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		encoded, err := json.Marshal(bindings[key])
		if err != nil {
			encoded = []byte("<unavailable>")
		}
		parts = append(parts, key+"="+string(encoded))
	}
	return truncateUTF8(strings.Join(parts, ", "), maxAttackScenarioBindingBytes)
}

func truncateUTF8(value string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	const suffix = "…"
	limit := maxBytes - len(suffix)
	if limit <= 0 {
		// A 1- or 2-byte budget cannot fit the suffix, and slicing a
		// multi-byte rune must not leave invalid UTF-8 behind.
		return strings.ToValidUTF8(value[:maxBytes], "")
	}
	for limit > 0 && !utf8.RuneStart(value[limit]) {
		limit--
	}
	return value[:limit] + suffix
}

// redactAttackScenarioReport returns a redacted copy and never mutates the
// evaluator report shared with other output formats.
func redactAttackScenarioReport(report attackscenario.Report) attackscenario.Report {
	out := report
	// Digests can correlate a redacted report with sensitive source material.
	// They are presentation metadata, so omit them only from the render copy.
	out.InputDigest = ""
	out.ContextDigest = ""
	out.Results = append([]attackscenario.Result(nil), report.Results...)
	for i := range out.Results {
		result := out.Results[i]
		if len(result.Bindings) > 0 {
			result.Bindings = make(map[string]any, len(result.Bindings))
			for key := range out.Results[i].Bindings {
				result.Bindings[key] = "<redacted>"
			}
		}
		result.Steps = append([]attackscenario.StepResult(nil), result.Steps...)
		for j := range result.Steps {
			if len(result.Steps[j].Evidence) > 0 {
				result.Steps[j].Evidence = []any{"<redacted>"}
			}
			if len(result.Steps[j].Details) > 0 {
				result.Steps[j].Details = map[string]any{"redacted": true}
			}
		}
		out.Results[i] = result
	}
	out.CoverageGaps = append([]attackscenario.CoverageGap(nil), report.CoverageGaps...)
	for i := range out.CoverageGaps {
		if len(out.CoverageGaps[i].Details) > 0 {
			out.CoverageGaps[i].Details = map[string]any{"redacted": true}
		}
	}
	return out
}
