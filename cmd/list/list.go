package list

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/meta"
	v1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/spf13/cobra"
)

var (
	listExample = fmt.Sprintf(`
  # List default supported frameworks names
  %[1]s list frameworks
  
  # List all supported frameworks names
  %[1]s list frameworks --account <account id>
	
  # List all supported controls names with ids
  %[1]s list controls

  # List controls in a framework, optionally narrowed by text
  %[1]s list controls --framework NSA --search container

  # List controls from a downloaded artifact directory
  %[1]s list controls --use-artifacts-from ./artifacts --framework NSA

  # Show the configurable inputs a scan evaluates controls against
  %[1]s list controls-config

  # Show the inputs a scan would use with a local controls-config override
  %[1]s list controls-config --controls-config ./controls-inputs.json
  
  Control documentation:
  https://kubescape.io/docs/controls/
`, cautils.ExecName())
)

// normalizeListTarget maps singular forms, aliases, and case variations to canonical list targets.
func normalizeListTarget(target string) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "controls", "control":
		return "controls"
	case "frameworks", "framework":
		return "frameworks"
	case "controls-config", "controls-inputs", "controls-input", "control-inputs", "control-input", "control-config":
		return "controls-config"
	case "exceptions", "exception":
		return "exceptions"
	default:
		return target
	}
}

// completeWithCasePrefix filters candidates matching toComplete case-insensitively,
// preserving the typed prefix in returned suggestions so that shells with
// case-sensitive completion (such as Bash) retain the matches.
func completeWithCasePrefix(candidates []string, toComplete string) []string {
	var suggestions []string
	lowerToComplete := strings.ToLower(toComplete)
	for _, candidate := range candidates {
		if strings.HasPrefix(strings.ToLower(candidate), lowerToComplete) {
			if len(toComplete) <= len(candidate) {
				suggestions = append(suggestions, toComplete+candidate[len(toComplete):])
			} else {
				suggestions = append(suggestions, candidate)
			}
		}
	}
	return suggestions
}

func GetListCmd(ks meta.IKubescape) *cobra.Command {
	var listPolicies = v1.ListPolicies{}

	listCmd := &cobra.Command{
		Use:     "list <policy> [flags]",
		Short:   "List the supported frameworks, controls and control configuration",
		Long:    ``,
		Example: listExample,
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}

			return completeWithCasePrefix(core.ListSupportActions(), toComplete), cobra.ShellCompDirectiveNoFileComp
		},
		Args: func(cmd *cobra.Command, args []string) error {
			supported := strings.Join(core.ListSupportActions(), ",")

			if len(args) < 1 {
				return fmt.Errorf("policy type required, supported: %s", supported)
			}
			if len(args) > 1 {
				return fmt.Errorf("unknown command %q for %q", args[1], cmd.CommandPath())
			}
			target := normalizeListTarget(args[0])
			if !slices.Contains(core.ListSupportActions(), target) {
				return fmt.Errorf("invalid parameter '%s'. Supported parameters: %s", args[0], supported)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}

			listPolicies.Target = normalizeListTarget(args[0])
			if cmd.Flags().Changed("use-artifacts-from") {
				if err := validateArtifactsFlag(cmd, &listPolicies); err != nil {
					return err
				}
			}
			if err := flagValidationList(&listPolicies); err != nil {
				return err
			}

			if err := validateControlListFilters(listPolicies.Target, listPolicies.ControlFilters); err != nil {
				return err
			}
			if err := validateControlsConfigFlag(listPolicies.Target, listPolicies.ControlsInputs); err != nil {
				return err
			}

			result, err := ks.List(&listPolicies)
			if err != nil {
				return err
			}
			if err := core.PrintListResult(ks.Context(), result, listPolicies.Target, listPolicies.Format, cmd.OutOrStdout()); err != nil {
				return err
			}
			return nil
		},
	}
	listCmd.PersistentFlags().StringVarP(&listPolicies.AccountID, "account", "", "", "Kubescape SaaS account ID. Default will load account ID from cache")
	listCmd.PersistentFlags().StringVarP(&listPolicies.AccessKey, "access-key", "", "", "Kubescape SaaS access key. Default will load access key from cache")
	listCmd.PersistentFlags().StringVarP(&listPolicies.Format, "format", "f", "pretty-print", "output format. supported: 'pretty-print'/'json'/'yaml'/'csv'")

	_ = listCmd.RegisterFlagCompletionFunc("format",
		func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			return completeWithCasePrefix(core.ListSupportFormats(), toComplete), cobra.ShellCompDirectiveNoFileComp
		},
	)
	listCmd.PersistentFlags().StringVar(&listPolicies.UseArtifactsFrom, "use-artifacts-from", "", "List frameworks or controls from this local artifact directory")
	_ = listCmd.MarkFlagDirname("use-artifacts-from")
	listCmd.PersistentFlags().StringVar(&listPolicies.ControlsInputs, "controls-config", "", "Path to a controls-config file, to show the inputs a scan would use with it. Only applies to 'controls-config'")
	listCmd.PersistentFlags().StringVar(&listPolicies.ControlFilters.Framework, "framework", "", "Only applies to 'controls'. Return controls that belong to this framework")
	listCmd.PersistentFlags().StringVar(&listPolicies.ControlFilters.Search, "search", "", "Only applies to 'controls'. Case-insensitive match against control ID, name, or framework")

	// Deprecated flags
	var dummyID bool
	listCmd.PersistentFlags().BoolVar(&dummyID, "id", false, "Control ID's are included in list outputs")
	_ = listCmd.PersistentFlags().MarkHidden("id")
	_ = listCmd.PersistentFlags().MarkDeprecated("id", "Control ID's are included in list outputs")

	return listCmd
}

const listSupportedFormatsDisplay = "'pretty-print'/'json'/'yaml'/'csv'"

// Check if the flag entered are valid
func flagValidationList(listPolicies *v1.ListPolicies) error {
	listPolicies.AccountID = strings.TrimSpace(listPolicies.AccountID)
	if err := cautils.ValidateAccountID(listPolicies.AccountID); err != nil {
		return err
	}

	trimmedFormat := strings.ToLower(strings.TrimSpace(listPolicies.Format))
	if trimmedFormat == "" {
		return fmt.Errorf("format cannot be empty, supported formats: %s", listSupportedFormatsDisplay)
	}
	if !slices.Contains(core.ListSupportFormats(), trimmedFormat) {
		return fmt.Errorf("invalid format %q, supported formats: %s", listPolicies.Format, listSupportedFormatsDisplay)
	}
	listPolicies.Format = trimmedFormat

	return nil
}

func validateControlListFilters(target string, filters v1.ControlListFilters) error {
	hasFramework := strings.TrimSpace(filters.Framework) != ""
	hasSearch := strings.TrimSpace(filters.Search) != ""

	if !hasFramework && !hasSearch {
		return nil
	}
	if target != "controls" {
		if hasFramework && hasSearch {
			return fmt.Errorf("--framework and --search can only be used with 'list controls'")
		}
		if hasFramework {
			return fmt.Errorf("--framework can only be used with 'list controls'")
		}
		return fmt.Errorf("--search can only be used with 'list controls'")
	}
	return nil
}

func validateControlsConfigFlag(target string, controlsInputs string) error {
	if strings.TrimSpace(controlsInputs) != "" && target != "controls-config" {
		return fmt.Errorf("--controls-config can only be used with 'list controls-config'")
	}
	return nil
}

func validateArtifactsFlag(cmd *cobra.Command, listPolicies *v1.ListPolicies) error {
	listPolicies.UseArtifactsFrom = strings.TrimSpace(listPolicies.UseArtifactsFrom)
	if listPolicies.UseArtifactsFrom == "" {
		return errors.New("--use-artifacts-from needs a directory path")
	}
	if listPolicies.Target != "controls" && listPolicies.Target != "frameworks" {
		return errors.New("--use-artifacts-from can only be used with 'list frameworks' or 'list controls'")
	}
	if cmd.Flags().Changed("controls-config") {
		return errors.New("--controls-config can only be used with 'list controls-config'")
	}
	for _, flag := range []string{"account", "access-key"} {
		if cmd.Flags().Changed(flag) {
			return fmt.Errorf("--use-artifacts-from cannot be used with --%s", flag)
		}
	}
	return nil
}
