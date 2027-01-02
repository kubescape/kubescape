package download

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/meta"
	v1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/spf13/cobra"
)

var (
	downloadExample = fmt.Sprintf(`
  # Download all artifacts and save them in the default path (~/.kubescape)
  %[1]s download artifacts
  
  # Download all artifacts and save them in /tmp path
  %[1]s download artifacts --output /tmp
  
  # Download the NSA framework. Run '%[1]s list frameworks' for all frameworks names
  %[1]s download framework nsa

  # Download the "C-0001" control. Run '%[1]s list controls' for all controls ids
  %[1]s download control C-0001

  # Download the configured exceptions
  %[1]s download exceptions 

  # Download the configured controls-inputs 
  %[1]s download controls-inputs 
`, cautils.ExecName())
)

// normalizeDownloadTarget maps plurals and common aliases to canonical download targets.
func normalizeDownloadTarget(target string) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "controls", "control":
		return core.TargetControl
	case "frameworks", "framework":
		return core.TargetFramework
	case "controls-inputs", "controls-input", "control-inputs", "control-input", "controls-config", "control-config":
		return core.TargetControlsInputs
	case "exceptions", "exception":
		return core.TargetExceptions
	case "artifacts", "artifact":
		return core.TargetArtifacts
	case "attack-tracks", "attack-track", "attacktracks", "attacktrack":
		return core.TargetAttackTracks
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

// GetDownloadCmd returns the Cobra command for downloading Kubescape policies, frameworks, controls, and artifacts.
func GetDownloadCmd(ks meta.IKubescape) *cobra.Command {
	var downloadInfo = v1.DownloadInfo{}

	downloadCmd := &cobra.Command{
		Use:     "download <policy> <policy name>",
		Short:   fmt.Sprintf("Download %s", strings.Join(core.DownloadSupportCommands(), ", ")),
		Long:    ``,
		Example: downloadExample,
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) == 1 && normalizeDownloadTarget(args[0]) == core.TargetControlsInputs {
				return nil, cobra.ShellCompDirectiveDefault
			}

			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}

			return completeWithCasePrefix(core.DownloadSupportCommands(), toComplete), cobra.ShellCompDirectiveNoFileComp
		},
		Args: func(cmd *cobra.Command, args []string) error {
			supported := strings.Join(core.DownloadSupportCommands(), ",")
			if len(args) < 1 {
				return fmt.Errorf("policy type required, supported: %v", supported)
			}
			target := normalizeDownloadTarget(args[0])
			if !slices.Contains(core.DownloadSupportCommands(), target) {
				return fmt.Errorf("invalid parameter '%s'. Supported parameters: %s", args[0], supported)
			}
			switch target {
			case core.TargetFramework, core.TargetControl, core.TargetControlsInputs:
				if len(args) > 2 {
					return fmt.Errorf("accepts at most 2 arg(s), received %d", len(args))
				}
				if len(args) == 2 && strings.TrimSpace(args[1]) == "" && (target == core.TargetFramework || target == core.TargetControl) {
					return fmt.Errorf("name cannot be empty for %s download", target)
				}
			default:
				if len(args) > 1 {
					return fmt.Errorf("accepts at most 1 arg(s) for %s, received %d", args[0], len(args))
				}
			}
			var identifier string
			if len(args) == 2 {
				identifier = strings.TrimSpace(args[1])
			}
			return core.ValidateDownloadControlsVersion(downloadInfo.ControlsVersion, target, identifier)
		},
		RunE: func(cmd *cobra.Command, args []string) error {

			if err := flagValidationDownload(&downloadInfo); err != nil {
				return err
			}

			downloadInfo.Target = normalizeDownloadTarget(args[0])
			if downloadInfo.Target != core.TargetArtifacts && strings.EqualFold(filepath.Ext(downloadInfo.Path), ".json") {
				downloadInfo.Path, downloadInfo.FileName = filepath.Split(downloadInfo.Path)
			}

			if len(args) >= 2 {
				identifier := strings.TrimSpace(args[1])
				if identifier == "" && (downloadInfo.Target == core.TargetFramework || downloadInfo.Target == core.TargetControl) {
					return fmt.Errorf("name cannot be empty for %s download", downloadInfo.Target)
				}
				downloadInfo.Identifier = identifier
			}
			downloadInfo.ControlsVersion = strings.TrimSpace(downloadInfo.ControlsVersion)
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}
			_, err := ks.Download(&downloadInfo)
			if err != nil {
				return err
			}
			return nil
		},
	}

	downloadCmd.PersistentFlags().StringVarP(&downloadInfo.AccountID, "account", "", "", "Kubescape SaaS account ID. Default will load account ID from cache")
	downloadCmd.PersistentFlags().StringVarP(&downloadInfo.AccessKey, "access-key", "", "", "Kubescape SaaS access key. Default will load access key from cache")
	downloadCmd.Flags().StringVarP(&downloadInfo.Path, "output", "o", "", "Output path. Defaults to the cache directory, or its releases/<tag> subdirectory for pinned downloads")
	downloadCmd.Flags().StringVar(&downloadInfo.ControlsVersion, "controls-version", "", "Pin the regolibrary release tag for release-backed artifacts (default: latest release). Cloud-backed downloads use the configured account")

	return downloadCmd
}

// Check if the flag entered are valid
func flagValidationDownload(downloadInfo *v1.DownloadInfo) error {
	downloadInfo.AccountID = strings.TrimSpace(downloadInfo.AccountID)
	downloadInfo.AccessKey = strings.TrimSpace(downloadInfo.AccessKey)

	// Validate the user's credentials
	return cautils.ValidateAccountID(downloadInfo.AccountID)
}
