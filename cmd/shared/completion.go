package shared

import (
	"strings"

	"github.com/spf13/cobra"
)

// SeverityLevels lists the severity threshold values accepted by scan and diff flags.
var SeverityLevels = []string{
	"low",
	"medium",
	"high",
	"critical",
}

// CompleteValues returns a Cobra completion function that matches valid values
// case-insensitively against the typed prefix while preserving the typed casing.
func CompleteValues(values []string) cobra.CompletionFunc {
	return func(
		cmd *cobra.Command,
		args []string,
		toComplete string,
	) ([]string, cobra.ShellCompDirective) {
		var matches []string

		for _, value := range values {
			if strings.HasPrefix(
				strings.ToLower(value),
				strings.ToLower(toComplete),
			) {
				if len(toComplete) <= len(value) {
					matches = append(matches, toComplete+value[len(toComplete):])
				}
			}
		}

		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

// CompleteCommaSeparated returns a Cobra completion function that completes
// comma-separated values without suggesting values that have already been selected.
func CompleteCommaSeparated(values []string) cobra.CompletionFunc {
	return func(
		cmd *cobra.Command,
		args []string,
		toComplete string,
	) ([]string, cobra.ShellCompDirective) {
		parts := strings.Split(toComplete, ",")
		prefix := strings.Join(parts[:len(parts)-1], ",")
		current := parts[len(parts)-1]

		selected := make(map[string]bool)

		for _, part := range parts[:len(parts)-1] {
			selected[strings.ToLower(strings.TrimSpace(part))] = true
		}

		var results []string

		for _, value := range values {
			if selected[strings.ToLower(value)] {
				continue
			}

			if !strings.HasPrefix(
				strings.ToLower(value),
				strings.ToLower(current),
			) {
				continue
			}

			if len(current) > len(value) {
				continue
			}

			candidate := current + value[len(current):]

			if len(parts) == 1 {
				results = append(results, candidate)
			} else {
				results = append(results, prefix+","+candidate)
			}
		}

		return results, cobra.ShellCompDirectiveNoSpace |
			cobra.ShellCompDirectiveNoFileComp
	}
}
