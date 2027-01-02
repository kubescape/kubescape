// Package webhook implements the `kubescape webhook` commands.
package webhook

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/spf13/cobra"
)

type coverageFlags struct {
	format              string
	output              string
	webhooks            []string
	cluster             bool
	namespace           string
	workload            string
	webhook             string
	verdict             string
	failOnNotMatched    bool
	failOnIndeterminate bool
	verbose             bool
	stdin               io.Reader
	stdout              io.Writer
}

var coverageExamples = fmt.Sprintf(`
  # Analyze local manifests and webhook configurations together
  %[1]s webhook coverage ./manifests/

  # Analyze local workloads against webhook configurations from a separate file or directory
  %[1]s webhook coverage ./apps/ --webhooks ./cluster-webhooks/

  # Output JSON or SARIF for CI pipelines
  %[1]s webhook coverage ./manifests/ --format json --output webhook-coverage.json
  %[1]s webhook coverage ./manifests/ --format sarif --output webhook-coverage.sarif

  # Analyze workloads and webhooks from the active Kubernetes cluster
  %[1]s webhook coverage --cluster --namespace prod

  # Gate CI when any workload does not match a webhook
  %[1]s webhook coverage ./manifests/ --fail-on-not-matched
`, cautils.ExecName())

// GetWebhookCmd returns the parent `kubescape webhook` command.
func GetWebhookCmd() *cobra.Command {
	webhookCmd := &cobra.Command{
		Use:   "webhook",
		Short: "Analyze Kubernetes admission webhook configurations",
		Long:  `Inspect and evaluate Kubernetes ValidatingWebhookConfiguration and MutatingWebhookConfiguration matching against workloads.`,
	}
	webhookCmd.AddCommand(newCoverageCmd())
	return webhookCmd
}

func newCoverageCmd() *cobra.Command {
	flags := &coverageFlags{}

	cmd := &cobra.Command{
		Use:          "coverage [<path>...|-]",
		Short:        "Analyze admission webhook matching coverage for workloads",
		Long:         `Evaluate whether Kubernetes workloads satisfy ValidatingWebhookConfiguration and MutatingWebhookConfiguration matching criteria (rules, namespaceSelector, objectSelector, matchPolicy) offline from local manifests or against a live cluster.`,
		Example:      coverageExamples,
		SilenceUsage: true,
		Args: func(cmd *cobra.Command, args []string) error {
			if flags.cluster && len(args) > 0 {
				return errors.New("cannot combine --cluster with local manifest paths")
			}
			if !flags.cluster && len(args) == 0 {
				return errors.New("provide one or more manifest paths (or '-' for stdin), or pass --cluster")
			}
			for _, a := range args {
				if strings.TrimSpace(a) == "" {
					return errors.New("input path cannot be empty")
				}
			}
			if len(args) > 1 && slices.Contains(args, "-") {
				return errors.New("stdin '-' cannot be combined with other input paths")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if flags.stdin == nil {
				flags.stdin = cmd.InOrStdin()
			}
			if flags.stdout == nil {
				flags.stdout = cmd.OutOrStdout()
			}
			return runCoverage(cmd.Context(), flags, args, cmd.Flags().Changed("output"))
		},
	}

	cmd.Flags().StringVarP(&flags.format, "format", "f", "pretty-printer", fmt.Sprintf("Output format: %s", strings.Join(webhookFormats, ", ")))
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "Write output to a file path")
	cmd.Flags().StringSliceVarP(&flags.webhooks, "webhooks", "w", nil, "Additional YAML/JSON files or directories containing webhook configurations and Namespace manifests")
	cmd.Flags().BoolVar(&flags.cluster, "cluster", false, "Collect webhook configurations, namespaces, and workloads from the active Kubernetes cluster")
	cmd.Flags().StringVarP(&flags.namespace, "namespace", "n", "", "Filter workloads to a specific namespace")
	cmd.Flags().StringVar(&flags.workload, "workload", "", "Filter workloads by name, kind/name, kind.group/name, or kind.version.group/name (e.g. Deployment/web, deployment.apps/web, deployments.v1.apps/web)")
	cmd.Flags().StringVar(&flags.webhook, "webhook", "", "Filter results by configuration name, webhook name, or config/webhook")
	cmd.Flags().StringVar(&flags.verdict, "verdict", "", fmt.Sprintf("Filter displayed results by verdict: %s (does not suppress --fail-on-* gates)", strings.Join(validVerdicts, ", ")))
	cmd.Flags().BoolVar(&flags.failOnNotMatched, "fail-on-not-matched", false, "Exit non-zero if any result in scope has verdict not_matched (evaluated before --verdict display filtering)")
	cmd.Flags().BoolVar(&flags.failOnIndeterminate, "fail-on-indeterminate", false, "Exit non-zero if any result in scope has verdict indeterminate (evaluated before --verdict display filtering)")
	cmd.Flags().BoolVarP(&flags.verbose, "verbose", "v", false, "Include reasons for matched results and skipped resource kinds")

	_ = cmd.RegisterFlagCompletionFunc("format", func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return completePrefix(webhookFormats, toComplete), cobra.ShellCompDirectiveNoFileComp
	})
	_ = cmd.RegisterFlagCompletionFunc("verdict", func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return completePrefix(validVerdicts, toComplete), cobra.ShellCompDirectiveNoFileComp
	})

	return cmd
}

func completePrefix(options []string, prefix string) []string {
	lower := strings.ToLower(prefix)
	var out []string
	for _, opt := range options {
		if strings.HasPrefix(strings.ToLower(opt), lower) {
			out = append(out, opt)
		}
	}
	return out
}

func runCoverage(ctx context.Context, flags *coverageFlags, args []string, outputSet bool) error {
	if ctx == nil {
		ctx = context.Background()
	}

	formatLower := strings.ToLower(strings.TrimSpace(flags.format))
	if !slices.Contains(webhookFormats, formatLower) {
		return fmt.Errorf("unsupported format %q; supported: %s", flags.format, strings.Join(webhookFormats, ", "))
	}
	if outputSet || flags.output != "" {
		trimmed := strings.TrimSpace(flags.output)
		if trimmed == "" {
			return errors.New("--output requires a file path")
		}
		flags.output = trimmed
	}
	if flags.cluster && len(flags.webhooks) > 0 {
		return errors.New("cannot combine --cluster with --webhooks")
	}
	_, hasVerdict, err := normalizeVerdictFilter(flags.verdict)
	if err != nil {
		return err
	}

	var (
		report     *analysisReport
		inputFiles []string
	)
	if flags.cluster {
		report, err = clusterAnalyzeFn(ctx, strings.TrimSpace(flags.namespace))
	} else {
		report, inputFiles, err = analyzeLocalInputs(flags.stdin, args, flags.webhooks)
	}
	if err != nil {
		return err
	}

	// Apply scope filters (namespace, workload, webhook) before CI gates so a
	// display-only --verdict filter cannot suppress --fail-on-* gates.
	scoped, err := filterAnalysis(report.Analysis, filterOptions{
		namespace: flags.namespace,
		workload:  flags.workload,
		webhook:   flags.webhook,
	})
	if err != nil {
		return err
	}

	displayed := scoped
	if hasVerdict {
		displayed, err = filterAnalysis(scoped, filterOptions{
			verdict: flags.verdict,
		})
		if err != nil {
			return err
		}
	}
	report.Analysis = displayed

	var stdinInputFile *os.File
	if !flags.cluster && len(args) == 1 && args[0] == "-" {
		if f, ok := flags.stdin.(*os.File); ok {
			stdinInputFile = f
		}
	}

	if err := writeWebhookOutput(report, formatLower, flags.output, flags.verbose, inputFiles, stdinInputFile, flags.stdout); err != nil {
		return err
	}

	if !scoped.Complete() {
		return &shared.ExitError{
			Code: 1,
			Err:  fmt.Errorf("webhook coverage analysis incomplete: %s", strings.Join(incompleteReasons(scoped), "; ")),
		}
	}

	// A gate with no webhook to check against must not pass: nothing was verified.
	if (flags.failOnNotMatched || flags.failOnIndeterminate) && len(scoped.Workloads) > 0 && len(scoped.Webhooks) == 0 {
		return &shared.ExitError{Code: 1, Err: errors.New("webhook coverage check failed: no webhook configurations to check against")}
	}

	_, notMatched, indeterminate := countVerdicts(scoped)
	if flags.failOnNotMatched && notMatched > 0 {
		return &shared.ExitError{Code: 1, Err: fmt.Errorf("webhook coverage check failed: %d not_matched result(s)", notMatched)}
	}
	if flags.failOnIndeterminate && indeterminate > 0 {
		return &shared.ExitError{Code: 1, Err: fmt.Errorf("webhook coverage check failed: %d indeterminate result(s)", indeterminate)}
	}
	return nil
}
