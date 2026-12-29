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

	"github.com/kubescape/kubescape/v4/cmd/lsp"
	"github.com/kubescape/kubescape/v4/cmd/mcpserver"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/spf13/cobra"
)

const (
	formatTable = "table"
	formatJSON  = "json"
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
	// limitSet and topFindingsSet say whether the flag was given, so that an
	// unset flag leaves the tool's default and a value of 0 is still passed.
	limitSet, topFindingsSet bool
}

// ranker produces the JSON answer for the given what_to_fix_first arguments.
// It is a variable so tests can run the command without a cluster.
var ranker = mcpserver.WhatToFixFirst

// GetPrioritizeCmd returns the prioritize command.
func GetPrioritizeCmd() *cobra.Command {
	var opts options
	cmd := &cobra.Command{
		Use:   "prioritize",
		Short: "Rank the stored vulnerabilities by what makes them urgent",
		Long: `Rank the workloads of the cluster by their most urgent vulnerability, using the vulnerability reports Kubescape has already stored. It is read-only and never starts a scan.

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
			if opts.format != formatTable && opts.format != formatJSON {
				err := fmt.Errorf("unsupported format %q: use %s or %s", opts.format, formatTable, formatJSON)
				return cmd.FlagErrorFunc()(cmd, err)
			}
			if cmd.Flags().Changed("output") && strings.TrimSpace(opts.output) == "" {
				return cmd.FlagErrorFunc()(cmd, errors.New("output file path cannot be empty"))
			}
			opts.limitSet = cmd.Flags().Changed("limit")
			opts.topFindingsSet = cmd.Flags().Changed("top-findings")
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
				var report bytes.Buffer
				if err := run(ctx, &report, errOut, opts); err != nil {
					return err
				}
				if err := writeOutputFile(opts.output, report.Bytes()); err != nil {
					return fmt.Errorf("write ranking report %q: %w", opts.output, err)
				}
				return nil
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
	cmd.Flags().StringVar(&opts.minSeverity, "min-severity", "", "Lowest vulnerability severity to consider: Critical, High, Medium, Low, Negligible (default High)")
	cmd.Flags().StringSliceVar(&opts.exposure, "exposure", nil, "Only rank workloads with these exposure values: external, open, unknown, isolated (comma-separated)")
	cmd.Flags().BoolVar(&opts.loadedOnly, "loaded-only", false, "Only count findings whose package is loaded at runtime (a package whose state is unknown is kept)")
	cmd.Flags().BoolVar(&opts.fixableOnly, "fixable-only", false, "Only count findings with a fixed version")
	cmd.Flags().IntVar(&opts.limit, "limit", 0, "How many workloads to show, 1 to 50 (default 10)")
	cmd.Flags().IntVar(&opts.topFindings, "top-findings", 0, "How many findings to list per workload, 0 to 20 (default 3)")
	cmd.Flags().StringVarP(&opts.format, "format", "f", formatTable, "Output format: table or json")
	cmd.Flags().StringVarP(&opts.output, "output", "o", "", "Output file (default: stdout)")
	return cmd
}

// writeOutputFile replaces path atomically so a failed write cannot truncate
// an existing ranking report. Invalid destinations are rejected before the
// atomic writer would create missing parent directories or replace a directory.
func writeOutputFile(path string, data []byte) error {
	if err := validateOutputParent(path, path); err != nil {
		return err
	}
	target, err := resolveOutputDestination(path)
	if err != nil {
		return outputPathError(path, err)
	}
	if target != path {
		if err := validateOutputParent(target, path); err != nil {
			return err
		}
	}
	info, err := os.Stat(target)
	switch {
	case err == nil:
		if info.IsDir() {
			return &os.PathError{Op: "open", Path: path, Err: errors.New("is a directory")}
		}
		if !info.Mode().IsRegular() {
			return &os.PathError{Op: "open", Path: path, Err: errors.New("not a regular file")}
		}
		file, err := os.OpenFile(target, os.O_WRONLY, 0)
		if err != nil {
			return outputPathError(path, err)
		}
		if err := file.Close(); err != nil {
			return outputPathError(path, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return outputPathError(path, err)
	}
	return cautils.WriteFileAtomically(target, data, 0o600)
}

func validateOutputParent(targetPath, displayPath string) error {
	parent := rawParentDir(targetPath)
	info, err := os.Stat(parent)
	if err != nil {
		return outputPathError(displayPath, err)
	}
	if !info.IsDir() {
		return &os.PathError{Op: "open", Path: displayPath, Err: errors.New("parent path is not a directory")}
	}
	return nil
}

func outputPathError(path string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return &os.PathError{Op: pathErr.Op, Path: path, Err: pathErr.Err}
	}
	return &os.PathError{Op: "open", Path: path, Err: err}
}

// rawParentDir removes the final path component without cleaning the parent,
// so a symlink followed by ".." keeps the filesystem's resolution order.
func rawParentDir(path string) string {
	volume := filepath.VolumeName(path)
	rest := path[len(volume):]
	index := -1
	for i := len(rest) - 1; i >= 0; i-- {
		if os.IsPathSeparator(rest[i]) {
			index = i
			break
		}
	}
	switch {
	case index < 0:
		if volume != "" {
			return volume + "."
		}
		return "."
	case index == 0:
		return volume + rest[:1]
	default:
		return volume + rest[:index]
	}
}

// resolveOutputDestination follows destination symlinks so the report updates
// their target, as os.WriteFile did, rather than replacing the link itself.
func resolveOutputDestination(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	current := path
	for hops := 0; hops < 64; hops++ {
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return current, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return current, nil
		}
		link, err := os.Readlink(current)
		if err != nil {
			return "", err
		}
		switch {
		case filepath.IsAbs(link), filepath.VolumeName(link) != "":
			current = link
		case len(link) > 0 && os.IsPathSeparator(link[0]):
			if volume := filepath.VolumeName(current); volume != "" {
				current = volume + link
			} else {
				current = link
			}
		default:
			current = rawJoinPath(rawParentDir(current), link)
		}
	}
	return "", errors.New("too many levels of symbolic links")
}

func rawJoinPath(parent, child string) string {
	if parent == "" || parent == "." {
		return child
	}
	if os.IsPathSeparator(parent[len(parent)-1]) {
		return parent + child
	}
	return parent + string(os.PathSeparator) + child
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
	if o.limitSet {
		args["limit"] = o.limit
	}
	if o.topFindingsSet {
		args["top_findings"] = o.topFindings
	}
	return args
}

func run(ctx context.Context, out, errOut io.Writer, opts options) error {
	answer, err := ranker(ctx, opts.arguments())
	if err != nil {
		return err
	}
	if opts.format == formatJSON {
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
	return result.writeTable(out, errOut)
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
