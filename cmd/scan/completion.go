package scan

import (
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/spf13/cobra"
)

// completeValues matches valid values against the typed prefix.
func completeValues(values []string) cobra.CompletionFunc {
	return shared.CompleteValues(values)
}

// completeCommaSeparated completes comma-separated values without
// suggesting values that have already been selected.
func completeCommaSeparated(values []string) cobra.CompletionFunc {
	return shared.CompleteCommaSeparated(values)
}

// registerScanFlagCompletions registers value completion
// for supported scan flags.
func registerScanFlagCompletions(cmd *cobra.Command) {
	completions := map[string][]string{
		"view":                        shared.SupportedViews,
		"severity-threshold":          shared.SeverityLevels,
		"baseline-severity-threshold": shared.SeverityLevels,
		"min-severity":                shared.SeverityLevels,
		"max-severity":                shared.SeverityLevels,
		"whole-cluster-policy": {
			string(cautils.WholeClusterPolicyProjected),
			string(cautils.WholeClusterPolicyFallback),
			string(cautils.WholeClusterPolicySkip),
			string(cautils.WholeClusterPolicyVerify),
		},
	}

	for flagName, values := range completions {
		if cmd.Flags().Lookup(flagName) == nil &&
			cmd.PersistentFlags().Lookup(flagName) == nil {
			continue
		}

		if err := cmd.RegisterFlagCompletionFunc(
			flagName,
			completeValues(values),
		); err != nil {
			panic(err)
		}

	}

	completeScanFormat := completeCommaSeparated(shared.ScanFormats)
	completeImageFormat := completeCommaSeparated(shared.ImageScanFormats)

	if err := cmd.RegisterFlagCompletionFunc(
		"format",
		func(currentCmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if currentCmd.Name() == "image" {
				return completeImageFormat(currentCmd, args, toComplete)
			}

			return completeScanFormat(currentCmd, args, toComplete)
		},
	); err != nil {
		panic(err)
	}
}
