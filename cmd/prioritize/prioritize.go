// Package prioritize implements the "kubescape prioritize" command, which ranks
// the vulnerabilities Kubescape has already stored by what makes them urgent.
package prioritize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kubescape/kubescape/v4/cmd/lsp"
	"github.com/kubescape/kubescape/v4/cmd/mcpserver"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/spf13/cobra"
)

const (
	formatTable = "table"
	formatJSON  = "json"
	formatSARIF = "sarif"
)

var prioritizeExample = fmt.Sprintf(`
  # Rank the workloads of the cluster by their most urgent vulnerability
  %[1]s prioritize

  # Narrow the question rather than raising --limit
  %[1]s prioritize --namespace shop --min-severity Critical

  # Only findings whose package is loaded at runtime and that have a fix
  %[1]s prioritize --loaded-only --fixable-only

  # Save workloads reachable from outside the cluster as JSON
  %[1]s prioritize --exposure external --format json --output report.json

  # In a CI pipeline: exit with code 1 if any workload scores 100 or more
  %[1]s prioritize --fail-on-score 100

  # For GitHub Code Scanning or another SARIF reader
  %[1]s prioritize --format sarif --output prioritize.sarif
`, cautils.ExecName())

// options are the command's flags.
type options struct {
	namespace   string
	minSeverity string
	exposure    []string
	loadedOnly  bool
	fixableOnly bool
	limit       int
	topFindings int
	format      string
	output      string
	// failOnScore makes the command fail when a workload scores this much
	// or more; 0 turns it off.
	failOnScore int
	// limitSet and topFindingsSet say whether the flag was given, so that an
	// unset flag leaves the tool's default and a value of 0 is still passed.
	limitSet, topFindingsSet bool
	includeControls          bool
	// sarifCategory is a name added to the SARIF report's category.
	sarifCategory string
}

// ranker produces the JSON answer for the given what_to_fix_first arguments.
// It is a variable so tests can run the command without a cluster.
var ranker = mcpserver.WhatToFixFirst

// everyFindingRanker is ranker with every workload and finding in the answer,
// for the SARIF report.
var everyFindingRanker = mcpserver.WhatToFixFirstEveryFinding

// GetPrioritizeCmd returns the prioritize command.
func GetPrioritizeCmd() *cobra.Command {
	var opts options
	cmd := &cobra.Command{
		Use:   "prioritize",
		Short: "Rank the stored vulnerabilities by what makes them urgent",
		Long: `Rank workloads by their most urgent vulnerability or, with --include-controls, failing configuration control, using reports Kubescape has already stored. It is read-only and never starts a scan.

Each finding is scored on severity, whether its package is loaded at runtime, how exposed the workload is, how much its ServiceAccount can do, and whether a fix exists. A signal that cannot be determined is reported as unknown, never as safe. The ranking is a prioritisation aid, not proof that a vulnerability is exploitable.

It gives the same answer as the what_to_fix_first tool of the Kubescape MCP server.`,
		Example: prioritizeExample,
		Args:    usageOnError(cobra.NoArgs),
		// Usage is for a mistake in the command line. Anything that fails
		// later, including the root command's own setup, is not one.
		SilenceUsage: true,
		// Standard output carries the answer, so the root command keeps its
		// startup logging off it, as it does for the MCP server.
		Annotations: map[string]string{lsp.StdoutAnnotation: "true"},
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			opts.format = strings.ToLower(strings.TrimSpace(opts.format))
			if opts.format != formatTable && opts.format != formatJSON && opts.format != formatSARIF {
				err := fmt.Errorf("unsupported format %q: use %s, %s or %s", opts.format, formatTable, formatJSON, formatSARIF)
				return cmd.FlagErrorFunc()(cmd, err)
			}
			if cmd.Flags().Changed("output") && strings.TrimSpace(opts.output) == "" {
				return cmd.FlagErrorFunc()(cmd, errors.New("output file path cannot be empty"))
			}
			if max := maxScore(prioritize.DefaultWeights()); opts.failOnScore < 0 || opts.failOnScore > max {
				err := fmt.Errorf("--fail-on-score must be between 1 and %d, the highest score a finding can get, or 0 to turn it off (got %d)", max, opts.failOnScore)
				return cmd.FlagErrorFunc()(cmd, err)
			}
			opts.limitSet = cmd.Flags().Changed("limit")
			opts.topFindingsSet = cmd.Flags().Changed("top-findings")
			if opts.format == formatSARIF && (opts.limitSet || opts.topFindingsSet) {
				// Code Scanning closes an alert that is missing from the next
				// upload, so the report always holds the whole scope.
				err := errors.New("--format sarif reports every finding in scope, so --limit and --top-findings do not apply; narrow it with --namespace, --min-severity, --exposure, --loaded-only or --fixable-only")
				return cmd.FlagErrorFunc()(cmd, err)
			}
			if cmd.Flags().Changed("sarif-category") {
				opts.sarifCategory = strings.TrimSpace(opts.sarifCategory)
				switch {
				case opts.format != formatSARIF:
					return cmd.FlagErrorFunc()(cmd, errors.New("--sarif-category only applies to --format sarif"))
				case opts.sarifCategory == "" || strings.Contains(opts.sarifCategory, "/"):
					return cmd.FlagErrorFunc()(cmd, fmt.Errorf("--sarif-category must be a name without a slash, such as the cluster's (got %q)", opts.sarifCategory))
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			errOut := cmd.ErrOrStderr()
			if opts.output != "" {
				// Render first so a ranking or formatting error leaves the file untouched.
				// A --fail-on-score failure still writes the report, so a
				// pipeline that fails has the ranking that made it fail.
				var report bytes.Buffer
				runErr := run(ctx, &report, errOut, opts)
				var scoreErr *shared.ExitError
				if runErr != nil && !errors.As(runErr, &scoreErr) {
					return runErr
				}
				target, err := validateOutputDestination(opts.output)
				if err != nil {
					return fmt.Errorf("write ranking report %q: %w", opts.output, err)
				}
				if err := cautils.WriteFileAtomically(target, report.Bytes(), 0o600); err != nil {
					return fmt.Errorf("write ranking report %q: %w", opts.output, err)
				}
				return runErr
			}
			out := cmd.OutOrStdout()
			if out == os.Stdout {
				// The root command pointed os.Stdout at standard error; the
				// answer goes to the real standard output.
				out = lsp.ProtocolOut()
			}
			return run(ctx, out, errOut, opts)
		},
	}
	cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		c.Println(c.UsageString())
		return err
	})
	cmd.Flags().StringVarP(&opts.namespace, "namespace", "n", "", "Only rank workloads in this namespace (default: the whole cluster)")
	cmd.Flags().StringVar(&opts.minSeverity, "min-severity", "", "Lowest finding severity to consider: Critical, High, Medium, Low, Negligible (default High)")
	cmd.Flags().StringSliceVar(&opts.exposure, "exposure", nil, "Only rank workloads with these exposure values: external, open, unknown, isolated (comma-separated)")
	cmd.Flags().BoolVar(&opts.loadedOnly, "loaded-only", false, "Only count findings whose package is loaded at runtime (a package whose state is unknown is kept)")
	cmd.Flags().BoolVar(&opts.fixableOnly, "fixable-only", false, "Only count findings with a fixed version")
	cmd.Flags().BoolVar(&opts.includeControls, "include-controls", false, "Also rank failing configuration controls, scored as loaded and fixable")
	cmd.Flags().IntVar(&opts.limit, "limit", 0, "How many workloads to show, 1 to 50 (default 10)")
	cmd.Flags().IntVar(&opts.topFindings, "top-findings", 0, "How many findings to list per workload, 0 to 20 (default 3)")
	cmd.Flags().StringVarP(&opts.format, "format", "f", formatTable, "Output format: table, json or sarif")
	cmd.Flags().StringVarP(&opts.output, "output", "o", "", "Output file (default: stdout)")
	cmd.Flags().StringVar(&opts.sarifCategory, "sarif-category", "", "With --format sarif: a name added to the report's category, such as the cluster's, so that reports of several clusters uploaded to one repository keep their own alerts")
	cmd.Flags().IntVar(&opts.failOnScore, "fail-on-score", 0, fmt.Sprintf("Exit with code 1 if the ranking is incomplete or a workload scores at least this much (1 to %d, 0 disables the check)", maxScore(prioritize.DefaultWeights())))
	return cmd
}

// validateOutputDestination resolves a final symlink to its target and keeps
// the existing error contract for invalid output paths before the atomic writer
// runs. WriteFileAtomically creates missing parent directories, while
// prioritize requires the parent directory to already exist and reports an
// invalid destination as a PathError on the output path itself.
//
// The symlink itself is left in place and its target is atomically replaced,
// matching how writing to the output path behaved before atomic replacement.
func validateOutputDestination(path string) (string, error) {
	target, err := resolveFinalSymlinkTarget(path)
	if err != nil {
		return "", err
	}

	info, err := os.Lstat(target)
	switch {
	case err == nil:
		if info.IsDir() {
			return "", &os.PathError{Op: "open", Path: path, Err: syscall.EISDIR}
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to write to non-regular file %q", path)
		}
	case !errors.Is(err, os.ErrNotExist):
		return "", outputPathError(path, err)
	}

	// filepath.Split preserves symlink/.. components, matching the atomic
	// writer's parent resolution. filepath.Dir would clean them first.
	parent, _ := filepath.Split(target)
	if parent == "" {
		parent = "."
	}
	parentInfo, parentErr := os.Stat(parent)
	if parentErr != nil {
		return "", outputPathError(path, parentErr)
	}
	if !parentInfo.IsDir() {
		return "", &os.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
	}
	return target, nil
}

// resolveFinalSymlinkTarget follows symlinks at the final path component,
// including dangling links, so the atomic writer replaces the target while
// leaving the link in place. Intermediate components are resolved by the OS.
func resolveFinalSymlinkTarget(path string) (string, error) {
	const maxSymlinkDepth = 40
	current := path
	seen := map[string]struct{}{}
	followed := 0
	for {
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return current, nil
			}
			return "", outputPathError(path, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return current, nil
		}
		if _, repeated := seen[current]; repeated {
			return "", outputPathError(path, syscall.ELOOP)
		}
		if followed >= maxSymlinkDepth {
			return "", outputPathError(path, syscall.ELOOP)
		}
		seen[current] = struct{}{}
		followed++

		link, readErr := os.Readlink(current)
		if readErr != nil {
			return "", outputPathError(path, readErr)
		}
		if filepath.IsAbs(link) {
			current = link
			continue
		}
		parent, _ := filepath.Split(current)
		if parent == "" {
			parent = "." + string(os.PathSeparator)
		}
		current = parent + link
	}
}

func outputPathError(path string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return &os.PathError{Op: "open", Path: path, Err: pathErr.Err}
	}
	return &os.PathError{Op: "open", Path: path, Err: err}
}

// arguments are the what_to_fix_first arguments for the flags that were set;
// the tool applies its own defaults and bounds to the rest.
func (o options) arguments() map[string]any {
	args := map[string]any{}
	if o.namespace != "" {
		args["namespace"] = o.namespace
	}
	if o.minSeverity != "" {
		args["min_severity"] = o.minSeverity
	}
	if len(o.exposure) > 0 {
		args["exposure"] = strings.Join(o.exposure, ",")
	}
	if o.loadedOnly {
		args["loaded_only"] = true
	}
	if o.fixableOnly {
		args["fixable_only"] = true
	}
	if o.includeControls {
		args["include_controls"] = true
	}
	if o.limitSet {
		args["limit"] = o.limit
	}
	if o.topFindingsSet {
		args["top_findings"] = o.topFindings
	}
	return args
}

func run(ctx context.Context, out, errOut io.Writer, opts options) error {
	rank := ranker
	if opts.format == formatSARIF {
		rank = everyFindingRanker
	}
	answer, err := rank(ctx, opts.arguments())
	if err != nil {
		return err
	}
	if err := write(answer, out, errOut, opts.format, opts.sarifCategory); err != nil {
		return err
	}
	return checkScore(answer, opts.failOnScore)
}

// write prints the answer in the chosen format.
func write(answer []byte, out, errOut io.Writer, format, sarifName string) error {
	if format == formatJSON {
		var indented json.RawMessage
		if err := json.Unmarshal(answer, &indented); err != nil {
			return fmt.Errorf("could not read the ranking: %w", err)
		}
		pretty, err := json.MarshalIndent(indented, "", "  ")
		if err != nil {
			return err
		}
		// The warnings stay in the JSON, which matches the tool's answer, and
		// are also written to errOut as the table format does.
		var warned struct {
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal(answer, &warned); err == nil {
			writeWarnings(errOut, warned.Warnings)
		}
		_, err = fmt.Fprintln(out, string(pretty))
		return err
	}
	var result ranking
	if err := json.Unmarshal(answer, &result); err != nil {
		return fmt.Errorf("could not read the ranking: %w", err)
	}
	if format == formatSARIF {
		// As with JSON, the warnings are in the report and on errOut.
		writeWarnings(errOut, result.Warnings)
		result.sarifName = sarifName
		return result.writeSARIF(out)
	}
	return result.writeTable(out, errOut)
}

// checkScore fails when the ranking's top workload scores failOnScore or
// more. Workloads are ranked by score, so the first item has the highest
// score of every ranked workload, also those --limit leaves out.
func checkScore(answer []byte, failOnScore int) error {
	if failOnScore == 0 {
		return nil
	}
	var result ranking
	if err := json.Unmarshal(answer, &result); err != nil {
		return fmt.Errorf("could not read the ranking: %w", err)
	}
	// A known breach is conclusive even if other workloads are missing.
	if len(result.Items) == 0 || result.Items[0].Score < failOnScore {
		if result.Incomplete {
			return &shared.ExitError{Code: 1, Err: fmt.Errorf("--fail-on-score %d is inconclusive because the ranking is incomplete", failOnScore)}
		}
		return nil
	}
	over := 0
	for _, item := range result.Items {
		if item.Score >= failOnScore {
			over++
		}
	}
	count := fmt.Sprintf("%d workload(s)", over)
	if over == len(result.Items) && result.Total > len(result.Items) {
		// Every workload shown is over; some not shown may be too.
		count = fmt.Sprintf("at least %d of %d workloads", over, result.Total)
	}
	top := result.Items[0]
	return &shared.ExitError{Code: 1, Err: fmt.Errorf("%s score %d or more (--fail-on-score); the highest is %s/%s/%s with %d",
		count, failOnScore, top.Workload.Namespace, top.Workload.Kind, top.Workload.Name, top.Score)}
}

// maxScore is the highest score a finding can get with the given points.
func maxScore(w prioritize.Weights) int {
	return highest(w.Severity) + highest(w.Loaded) + highest(w.Exposure) + highest(w.BlastRadius) + w.Fixable
}

// highest is the largest number of points in a signal's table.
func highest[K comparable](points map[K]int) int {
	m := 0
	for _, p := range points {
		m = max(m, p)
	}
	return m
}

// usageOnError prints the usage when the arguments are refused, which
// SilenceUsage would otherwise hide.
func usageOnError(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		err := validate(cmd, args)
		if err != nil {
			cmd.Println(cmd.UsageString())
		}
		return err
	}
}
