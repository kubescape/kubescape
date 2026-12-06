package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/jwalton/gchalk"
	tableprinterutils "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/utils"
	"github.com/kubescape/kubescape/v4/internal/termcolor"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"sigs.k8s.io/yaml"
)

// PrintPretty writes a human-readable diff summary to w.
func PrintPretty(w io.Writer, cs *ChangeSet) error {
	colored := termcolor.Enabled(w)
	chalk := termcolor.Builder(colored)
	for _, warning := range cs.Warnings {
		warnLabel := "WARNING:"
		if colored {
			warnLabel = chalk.WithBrightYellow().Bold("WARNING:")
		}
		if _, err := fmt.Fprintf(w, "%s %s\n", warnLabel, warning); err != nil {
			return err
		}
	}
	if err := printSection(w, "New failures", cs.New, "+", colored); err != nil {
		return err
	}
	if err := printSection(w, "Resolved", cs.Resolved, "-", colored); err != nil {
		return err
	}
	if len(cs.Unchanged) > 0 {
		if err := printSection(w, "Still failing (unchanged)", cs.Unchanged, " ", colored); err != nil {
			return err
		}
	}
	if len(cs.Incomparable) > 0 {
		if err := printSection(w, "Incomparable", cs.Incomparable, "?", colored); err != nil {
			return err
		}
	}

	_, err := fmt.Fprintf(w, "\nSummary: %s new, %s resolved, %s unchanged, %s incomparable\n",
		formatSummaryCount(len(cs.New), "+", colored),
		formatSummaryCount(len(cs.Resolved), "-", colored),
		formatSummaryCount(len(cs.Unchanged), " ", colored),
		formatSummaryCount(len(cs.Incomparable), "?", colored),
	)
	return err
}

func formatSummaryCount(count int, prefix string, colored bool) string {
	chalk := termcolor.Builder(colored)
	formatted := fmt.Sprintf("%d", count)
	if !colored {
		return formatted
	}
	switch prefix {
	case "+":
		return chalk.WithBrightRed().Bold(formatted)
	case "-":
		return chalk.WithBrightGreen().Bold(formatted)
	case "?":
		return chalk.WithBrightYellow().Bold(formatted)
	default:
		return chalk.Bold(formatted)
	}
}

func formatSeverity(severity string, colored bool) string {
	if severity == "" {
		return ""
	}
	if !colored {
		return severity
	}
	colorFn := severityColor(termcolor.Builder(colored), severity)
	return colorFn(severity)
}

func severityColor(chalk *gchalk.Builder, severity string) func(...string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, apis.SeverityCriticalString)
	case "high":
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, apis.SeverityHighString)
	case "medium":
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, apis.SeverityMediumString)
	case "low":
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, apis.SeverityLowString)
	case "negligible":
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, apis.SeverityNegligibleString)
	case "unknown":
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, apis.SeverityUnknownString)
	default:
		return tableprinterutils.GetColorForVulnerabilitySeverityWith(chalk, severity)
	}
}

func printSection(w io.Writer, title string, changes []ControlChange, prefix string, colored bool) error {
	chalk := termcolor.Builder(colored)
	if len(changes) == 0 {
		return nil
	}
	header := fmt.Sprintf("%s (%d)", title, len(changes))
	underline := strings.Repeat("-", len(title)+10)
	styledHeader := header
	styledPrefix := prefix
	if colored {
		switch prefix {
		case "+":
			styledHeader = chalk.WithBrightRed().Bold(header)
			styledPrefix = chalk.WithBrightRed().Bold("+")
		case "-":
			styledHeader = chalk.WithBrightGreen().Bold(header)
			styledPrefix = chalk.WithBrightGreen().Bold("-")
		case "?":
			styledHeader = chalk.WithBrightYellow().Bold(header)
			styledPrefix = chalk.WithBrightYellow().Bold("?")
		}
	}

	if _, err := fmt.Fprintf(w, "\n%s\n%s\n", styledHeader, underline); err != nil {
		return err
	}
	for _, c := range changes {
		if _, err := fmt.Fprintf(w, "%s [%s] %s (%s)\n    Resource: %s\n",
			styledPrefix, formatSeverity(c.Severity, colored), c.ControlName, c.ControlID, c.ResourceID); err != nil {
			return err
		}
		if c.RuleName != "" {
			if _, err := fmt.Fprintf(w, "    Rule: %s\n", c.RuleName); err != nil {
				return err
			}
		}
		if c.EvidenceType != "" && c.EvidenceType != evidenceTypeControl {
			if _, err := fmt.Fprintf(w, "    Evidence: %s", c.EvidenceType); err != nil {
				return err
			}
			if c.Path != "" {
				if _, err := fmt.Fprintf(w, " %s", c.Path); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		if c.EvidenceResourceID != "" && c.EvidenceResourceID != c.ResourceID {
			if _, err := fmt.Fprintf(w, "    Evidence resource: %s\n", c.EvidenceResourceID); err != nil {
				return err
			}
		}
		if c.Reason != "" {
			if _, err := fmt.Fprintf(w, "    Reason: %s\n", c.Reason); err != nil {
				return err
			}
		}
	}
	return nil
}

// PrintJSON writes the ChangeSet as JSON to w.
func PrintJSON(w io.Writer, cs *ChangeSet) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(cs)
}

// PrintYAML writes the ChangeSet as YAML to w.
func PrintYAML(w io.Writer, cs *ChangeSet) error {
	b, err := yaml.Marshal(cs)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
