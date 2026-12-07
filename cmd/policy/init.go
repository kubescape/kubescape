package policy

import (
	"context"
	"fmt"
	"strings"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/pkg/policytest"
	"github.com/kubescape/kubescape/v4/internal/termcolor"
	"github.com/spf13/cobra"
)

func getPolicyInitCmd() *cobra.Command {
	var opts policytest.ScaffoldOptions

	cmd := &cobra.Command{
		Use:   "init <path>",
		Short: "Scaffold a Rego or CEL rule with runnable test fixtures",
		Long: fmt.Sprintf(`Creates a rule directory at <path> with a Rego or CEL rule and two test cases (%s and %s), then records each case's evaluator output in its expected.json so 'policy test' passes straight away.

Rego is the default and writes raw.rego and rule.metadata.json. Use --language cel
to write a standalone ValidatingAdmissionPolicy in policy.yaml. Pass that file
to 'scan --custom-rules' to use the CEL policy in a scan.`,
			"flagged", "clean"),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// The invocation is valid from this point on. Scaffold's errors,
			// such as an existing rule without --force, say what is wrong and
			// should not print command usage.
			cmd.SilenceUsage = true
			return runPolicyInit(cmd, args[0], opts)
		},
	}

	cmd.Flags().StringVar(&opts.Language, "language", "rego", "Rule language (rego or cel)")
	cmd.Flags().StringVar(&opts.Kind, "kind", "Deployment", fmt.Sprintf("Kubernetes kind the generated rule matches. Supported: %s", strings.Join(policytest.SupportedKinds(), ", ")))
	cmd.Flags().StringVar(&opts.Description, "description", "", "Rule description recorded in rule metadata")
	cmd.Flags().StringVar(&opts.Remediation, "remediation", "", "Remediation text recorded in rule metadata")
	cmd.Flags().BoolVar(&opts.Force, "force", false, "Overwrite an existing rule directory")

	registerPolicyInitFlagCompletions(cmd)

	return cmd
}

func registerPolicyInitFlagCompletions(cmd *cobra.Command) {
	completions := map[string][]string{
		"language": {"rego", "cel"},
		"kind":     policytest.SupportedKinds(),
	}

	for flagName, values := range completions {
		if err := cmd.RegisterFlagCompletionFunc(flagName, shared.CompleteValues(values)); err != nil {
			panic(err)
		}
	}
}

func runPolicyInit(cmd *cobra.Command, path string, opts policytest.ScaffoldOptions) error {
	files, err := policytest.Scaffold(context.Background(), path, opts)

	out := cmd.OutOrStdout()
	colored := termcolor.Enabled(out)
	chalk := termcolor.Builder(colored)

	for _, file := range files {
		if colored {
			fmt.Fprintf(out, "%s %s\n", chalk.WithBrightGreen().Bold("wrote"), chalk.BrightCyan(file))
		} else {
			fmt.Fprintf(out, "wrote %s\n", file)
		}
	}
	if err != nil {
		return err
	}

	if colored {
		cmdStr := chalk.WithBrightWhite().Bold(fmt.Sprintf("%s policy test %s", cmd.Root().Name(), path))
		fmt.Fprintf(out, "\nRun '%s' to verify.\n", cmdStr)
	} else {
		fmt.Fprintf(out, "\nRun '%s policy test %s' to verify.\n", cmd.Root().Name(), path)
	}

	return nil
}
