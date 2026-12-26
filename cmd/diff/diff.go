package diff

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	resultsdiff "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/spf13/cobra"
)

var diffCmdExamples = fmt.Sprintf(`
  Diff command compares two Kubescape scan JSON reports and shows what changed.

  # Scan base branch, then the PR branch, then compare
  1) %[1]s scan --format json --output base.json .
  2) (make your changes)
  3) %[1]s scan --format json --output head.json .
  4) %[1]s diff base.json head.json

  # Fail CI when new high-severity or above failures are introduced
  %[1]s diff base.json head.json --fail-on-new --severity-threshold high

  # Compare resource-and-control aggregates while keeping safety checks
  %[1]s diff base.json head.json --granularity control

  # Output only new and incomparable regressions as SARIF for GitHub Code Scanning
  %[1]s diff base.json head.json --format sarif --output kubescape-diff

  # Output diff as JSON
  %[1]s diff base.json head.json --format json --output diff.json

  # Output aggregate diff counts for dashboards and CI annotations
  %[1]s diff base.json head.json --format summary-json --output diff-summary.json

  # Output aggregate diff counts as CSV for spreadsheet-friendly artifacts
  %[1]s diff base.json head.json --format summary-csv --output diff-summary.csv

  # Compare two image scans and fail when an upgrade introduces high or critical CVEs
  1) %[1]s scan image nginx:1.26 --format json --output base-image.json
  2) %[1]s scan image nginx:1.27 --format json --output head-image.json
  3) %[1]s diff base-image.json head-image.json --fail-on-new --severity-threshold high
`, cautils.ExecName())

func GetDiffCmd(ks meta.IKubescape) *cobra.Command {
	var diffInfo metav1.DiffInfo

	diffCmd := &cobra.Command{
		Use:   "diff <base-report.json> <head-report.json>",
		Short: "Compare two Kubescape scan JSON reports and show what changed",
		Long: `Compare a base scan report against a head scan report to surface new failures, resolved issues, unchanged evidence, and results that cannot be compared safely. By default, failed rules and paths are compared so regressions inside an already-failing control are detected.

Image scan reports ("scan image --format json") are compared by vulnerability instead: a CVE is identified by its ID, package and package type, so upgrading a package that still carries the same CVE counts as unchanged. Findings from a multi-image report are pooled across all its images, so --fail-on-new does not flag a CVE that spreads to another image when any base image already had it. Image reports support the pretty-printer, json, yaml, markdown, junit, sarif, summary-json, summary-yaml and summary-csv formats; markdown, junit and sarif list the new vulnerabilities that meet --severity-threshold, the summary formats count new, resolved and unchanged vulnerabilities by severity and package, and both reports must be of the same kind.`,
		Example: diffCmdExamples,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 2 {
				return fmt.Errorf("accepts 2 arg(s), received %d", len(args))
			}
			if strings.TrimSpace(args[0]) == "" {
				return errors.New("base report file path cannot be empty")
			}
			if strings.TrimSpace(args[1]) == "" {
				return errors.New("head report file path cannot be empty")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}
			if len(args) < 2 || strings.TrimSpace(args[0]) == "" {
				return errors.New("base report file path cannot be empty")
			}
			if strings.TrimSpace(args[1]) == "" {
				return errors.New("head report file path cannot be empty")
			}
			diffInfo.BaseFile = args[0]
			diffInfo.HeadFile = args[1]
			diffInfo.Writer = cmd.OutOrStdout()

			// diff honors a single output format, so validate against the exact value rather than scan's comma-separated multi-format set.
			supportedFormats := diffFormats()
			trimmedFormat := strings.ToLower(strings.TrimSpace(diffInfo.Format))
			if trimmedFormat == "" {
				return fmt.Errorf("format cannot be empty, supported formats: %s", strings.Join(supportedFormats, ", "))
			}
			if !slices.Contains(supportedFormats, trimmedFormat) {
				return fmt.Errorf("invalid format %q, supported formats: %s", diffInfo.Format, strings.Join(supportedFormats, ", "))
			}
			diffInfo.Format = trimmedFormat

			if diffInfo.SeverityThreshold != "" {
				if err := shared.ValidateSeverity(diffInfo.SeverityThreshold); err != nil {
					return err
				}
				diffInfo.SeverityThreshold = strings.ToLower(strings.TrimSpace(diffInfo.SeverityThreshold))
			}
			if err := resultsdiff.ValidateGranularity(diffInfo.Granularity); err != nil {
				return err
			}
			if (cmd.Flags().Changed("max-report-size") && diffInfo.MaxReportSize <= 0) || diffInfo.MaxReportSize < 0 {
				return fmt.Errorf("invalid --max-report-size %d: must be a positive number of bytes", diffInfo.MaxReportSize)
			}

			if cmd.Flags().Changed("output") {
				trimmedOutput := strings.TrimSpace(diffInfo.Output)
				if trimmedOutput == "" {
					return errors.New("output file path cannot be empty")
				}
				diffInfo.Output = trimmedOutput
			}

			// The invocation is valid from this point on. Runtime and result-gate
			// failures should not print command usage.
			cmd.SilenceUsage = true

			newFailures, err := ks.Diff(&diffInfo)
			if err != nil {
				return err
			}

			if diffInfo.FailOnNew && newFailures > 0 {
				findings := "new or incomparable failure(s)"
				if isVulnerabilityDiff(diffInfo.BaseFile, diffInfo.HeadFile, diffInfo.MaxReportSize) {
					findings = "new vulnerability(ies)"
				}
				return fmt.Errorf("found %d %s at or above severity threshold %q",
					newFailures, findings, severityLabel(diffInfo.SeverityThreshold))
			}

			return nil
		},
	}

	diffCmd.Flags().BoolVar(&diffInfo.FailOnNew, "fail-on-new", false, "Exit with code 1 when new or incomparable failures, or new vulnerabilities for image reports, are found (combine with --severity-threshold to limit the gate)")
	diffCmd.Flags().StringVar(&diffInfo.SeverityThreshold, "severity-threshold", "", "Only count new and incomparable failures at or above this severity when using --fail-on-new (low, medium, high, critical)")
	diffCmd.Flags().StringVarP(&diffInfo.Format, "format", "f", "pretty-printer", fmt.Sprintf(`Output format: "%s"`, strings.Join(diffFormats(), `", "`)))
	diffCmd.Flags().StringVarP(&diffInfo.Output, "output", "o", "", "Output file; defaults to stdout")
	diffCmd.Flags().StringVar(&diffInfo.Granularity, "granularity", string(resultsdiff.GranularityEvidence), `Comparison unit for posture reports: "evidence" or "control"`)
	diffCmd.Flags().Int64Var(&diffInfo.MaxReportSize, "max-report-size", resultsdiff.MaxReportSize, "Maximum size in bytes to read for each input report")

	registerDiffFlagCompletions(diffCmd)

	return diffCmd
}

func registerDiffFlagCompletions(cmd *cobra.Command) {
	completions := map[string][]string{
		"format":             diffFormats(),
		"severity-threshold": shared.SeverityLevels,
		"granularity": {
			string(resultsdiff.GranularityEvidence),
			string(resultsdiff.GranularityControl),
		},
	}

	for flagName, values := range completions {
		if err := cmd.RegisterFlagCompletionFunc(flagName, shared.CompleteValues(values)); err != nil {
			panic(err)
		}
	}
}

func isVulnerabilityDiff(base, head string, maxReportSize int64) bool {
	return resultsdiff.ReportKindOfWithLimit(base, maxReportSize) == resultsdiff.VulnerabilityReport ||
		resultsdiff.ReportKindOfWithLimit(head, maxReportSize) == resultsdiff.VulnerabilityReport
}

func severityLabel(s string) string {
	if s == "" {
		return "all"
	}
	return s
}

func diffFormats() []string {
	return []string{
		printer.PrettyFormat,
		resultsdiff.SummaryJSONFormat,
		resultsdiff.SummaryYAMLFormat,
		resultsdiff.SummaryCSVFormat,
		printer.JsonFormat,
		printer.YamlFormat,
		printer.SARIFFormat,
		printer.JunitResultFormat,
		printer.GitLabSASTFormat,
		printer.MarkdownFormat,
		printer.GitHubActionsFormat,
		printer.GitLabCodeQualityFormat,
		printer.CsvFormat,
		printer.GitLabContainerScanningFormat,
	}
}
