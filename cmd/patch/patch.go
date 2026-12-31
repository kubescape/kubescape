package patch

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/spf13/cobra"
)

var validPatchTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

var patchCmdExamples = fmt.Sprintf(`
  # Patch the nginx:1.22 image
  1) sudo buildkitd        # start buildkitd service, run in separate terminal
  2) sudo %[1]s patch --image docker.io/library/nginx:1.22   # patch the image

  # The patch command can also be run without sudo privileges
  # Documentation: https://github.com/kubescape/kubescape/tree/master/cmd/patch
`, cautils.ExecName())

func GetPatchCmd(ks meta.IKubescape) *cobra.Command {
	var patchInfo metav1.PatchInfo
	var scanInfo cautils.ScanInfo
	var useDefaultMatchers bool

	patchCmd := &cobra.Command{
		Use:     "patch --image <image>:<tag> [flags]",
		Short:   "Patch container images to fix known OS-level vulnerabilities",
		Long:    `Automatically patch container images to remediate known OS-level vulnerabilities using Copa and BuildKit.`,
		Example: patchCmdExamples,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}

			applyRegistryCredentialsFromEnv(cmd, &patchInfo)

			if cmd.Flags().Changed("tag") {
				trimmed := strings.TrimSpace(patchInfo.PatchedImageTag)
				if trimmed == "" {
					return errors.New("--tag cannot be empty or whitespace")
				}
				if !validPatchTag.MatchString(trimmed) {
					return fmt.Errorf("--tag %q is not a valid image tag", trimmed)
				}
				patchInfo.PatchedImageTag = trimmed
			}

			if f := cmd.Flags().Lookup("format"); f != nil && f.Changed && strings.TrimSpace(scanInfo.Format) == "" {
				return fmt.Errorf("format cannot be empty, supported formats: %s", strings.Join(shared.ImageScanFormats, ", "))
			}
			if scanInfo.Format != "" {
				if err := shared.ValidateScanFormat(scanInfo.Format, shared.ImageScanFormats); err != nil {
					return err
				}
				scanInfo.Format = shared.NormalizeScanFormats(scanInfo.Format)
			}
			if cmd.Flags().Changed("output") {
				trimmedOutput := strings.TrimSpace(scanInfo.Output)
				if trimmedOutput == "" {
					return errors.New("output file path cannot be empty")
				}
				scanInfo.Output = trimmedOutput
			}
			if err := shared.ValidateImageScanInfo(&scanInfo); err != nil {
				return err
			}

			if err := validateImagePatchInfo(&patchInfo); err != nil {
				return err
			}

			// Set the UseDefaultMatchers field in scanInfo
			scanInfo.UseDefaultMatchers = useDefaultMatchers

			// The invocation is valid from this point on. Runtime and result-gate
			// failures should not print command usage.
			cmd.SilenceUsage = true

			exceedsSeverityThreshold, err := ks.Patch(&patchInfo, &scanInfo)
			if err != nil {
				return err
			}

			if exceedsSeverityThreshold {
				return fmt.Errorf("result exceeds severity threshold: %s", scanInfo.FailThresholdSeverity)
			}

			return nil
		},
	}

	patchCmd.PersistentFlags().StringVarP(&patchInfo.Image, "image", "i", "", "Application image name and tag to patch")
	patchCmd.PersistentFlags().StringVarP(&patchInfo.PatchedImageTag, "tag", "t", "", "Tag for the patched image. Defaults to '<image-tag>-patched' for tagged images and 'patched' for digest-only images")
	patchCmd.PersistentFlags().StringVarP(&patchInfo.BuildkitAddress, "address", "a", "", "Address of buildkitd service, defaults to the local docker daemon with fallback to "+buildkit.DefaultAddr)
	patchCmd.PersistentFlags().DurationVar(&patchInfo.Timeout, "timeout", 5*time.Minute, "Timeout for the operation, defaults to '5m'")
	patchCmd.PersistentFlags().BoolVar(&patchInfo.Push, "push", false, "Push the patched image to the source registry. Default to false (the patched image is only loaded into the local image store). If set, this overrides output-mode to 'image'.")
	patchCmd.PersistentFlags().StringVar(&patchInfo.OutputMode, "output-mode", "docker", "Output mode for the patched image (docker, image, oci, local)")
	patchCmd.PersistentFlags().StringVar(&patchInfo.OutputPath, "output-path", "", "Destination path for oci or local output mode")

	patchCmd.PersistentFlags().StringVarP(&patchInfo.Username, "username", "u", "", "Username for registry login [$"+shared.RegistryUsernameEnvVar+"]")
	// Note: no backticks in the usage string - pflag reads a backquoted word as the flag's value placeholder.
	patchCmd.PersistentFlags().StringVarP(&patchInfo.Password, "password", "p", "", "Password for registry login. Prefer the environment variable: a flag value is visible in ps and shell history [$"+shared.RegistryPasswordEnvVar+"]")

	patchCmd.PersistentFlags().StringVarP(&scanInfo.Format, "format", "f", "",
		fmt.Sprintf("Output file format. Supported formats: %s", strings.Join(shared.ImageScanFormats, ", ")))
	patchCmd.PersistentFlags().StringVarP(&scanInfo.Output, "output", "o", "", "Output file. Print output to file and not stdout")
	patchCmd.PersistentFlags().BoolVarP(&scanInfo.VerboseMode, "verbose", "v", false, "Display full report. Default to false")

	patchCmd.PersistentFlags().StringVarP(&scanInfo.FailThresholdSeverity, "severity-threshold", "s", "", "Severity threshold is the severity of a vulnerability at which the command fails and returns exit code 1. Vulnerabilities whose severity cannot be determined are counted as exceeding any threshold")
	patchCmd.PersistentFlags().BoolVarP(&useDefaultMatchers, "use-default-matchers", "", true, "Use default matchers (true) or CPE matchers (false) for image scanning")
	patchCmd.PersistentFlags().StringVar(&scanInfo.ListingURL, "grype-db-url", "", "Grype vulnerability database URL")

	registerPatchFlagCompletions(patchCmd)

	return patchCmd
}

func registerPatchFlagCompletions(cmd *cobra.Command) {
	completions := map[string]cobra.CompletionFunc{
		"format":             shared.CompleteCommaSeparated(shared.ImageScanFormats),
		"severity-threshold": shared.CompleteValues(shared.SeverityLevels),
		"output-mode": func(currentCmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if push, err := currentCmd.Flags().GetBool("push"); err == nil && push {
				return shared.CompleteValues([]string{"docker", "image"})(currentCmd, args, toComplete)
			}
			return shared.CompleteValues([]string{"docker", "image", "oci", "local"})(currentCmd, args, toComplete)
		},
	}

	for flagName, fn := range completions {
		if err := cmd.RegisterFlagCompletionFunc(flagName, fn); err != nil {
			panic(err)
		}
	}
}

// applyRegistryCredentialsFromEnv fills the registry credentials from
// KUBESCAPE_REGISTRY_USERNAME/KUBESCAPE_REGISTRY_PASSWORD when the corresponding flag
// was not given on the command line, so a registry password never has to be typed as a
// `--password` argument - where it is visible in `ps`, /proc/<pid>/cmdline and shell
// history. `kubescape scan image` already honours these variables (see
// applyRegistryCredentialsFromEnv in cmd/scan/scan.go); `patch` authenticates against
// the same registries with the same -u/-p flags, so it accepts them too.
//
// An explicitly set flag always wins, including when it is set to an empty value: that
// is an explicit request for no credential and must not be overridden by the
// environment. `patch` has no token flag, so only the username/password pair is
// resolved here.
func applyRegistryCredentialsFromEnv(cmd *cobra.Command, patchInfo *metav1.PatchInfo) {
	if patchInfo == nil {
		return
	}

	if !shared.RegistryCredentialFlagChanged(cmd, "username") && patchInfo.Username == "" {
		patchInfo.Username = os.Getenv(shared.RegistryUsernameEnvVar)
	}
	if !shared.RegistryCredentialFlagChanged(cmd, "password") && patchInfo.Password == "" {
		patchInfo.Password = os.Getenv(shared.RegistryPasswordEnvVar)
	}
}

// validateImagePatchInfo validates the image patch info for the `patch` command
func validateImagePatchInfo(patchInfo *metav1.PatchInfo) error {
	if patchInfo == nil {
		return errors.New("nil patch info")
	}

	patchInfo.Image = strings.TrimSpace(patchInfo.Image)
	if patchInfo.Image == "" {
		return errors.New("image tag is required")
	}

	// copaPatch derives its context from this value with context.WithTimeout, so a
	// zero or negative duration would only fail after the full image scan has run.
	if patchInfo.Timeout <= 0 {
		return fmt.Errorf("invalid --timeout %v: must be greater than 0", patchInfo.Timeout)
	}
	if patchInfo.Username != "" && strings.TrimSpace(patchInfo.Username) == "" {
		return fmt.Errorf("registry username cannot be whitespace-only: %w", shared.ErrRegistryUsernamePassword)
	}
	if patchInfo.Password != "" && strings.TrimSpace(patchInfo.Password) == "" {
		return fmt.Errorf("registry password cannot be whitespace-only: %w", shared.ErrRegistryUsernamePassword)
	}
	if err := shared.ValidateRegistryCredentials(patchInfo.Username, patchInfo.Password, "", ""); err != nil {
		return err
	}

	patchInfo.OutputMode = strings.ToLower(strings.TrimSpace(patchInfo.OutputMode))

	if patchInfo.Push {
		if patchInfo.OutputMode != "" && patchInfo.OutputMode != "docker" && patchInfo.OutputMode != "image" {
			return fmt.Errorf("--push and --output-mode %q are mutually exclusive; --push always pushes to the registry (output-mode=image)", patchInfo.OutputMode)
		}
		patchInfo.OutputMode = "image"
	}

	supportedModes := []string{"docker", "image", "oci", "local"}
	if !slices.Contains(supportedModes, patchInfo.OutputMode) {
		return fmt.Errorf("invalid output mode %q, supported modes: docker, image, oci, local", patchInfo.OutputMode)
	}

	patchInfo.OutputPath = strings.TrimSpace(patchInfo.OutputPath)
	if (patchInfo.OutputMode == "oci" || patchInfo.OutputMode == "local") && patchInfo.OutputPath == "" {
		return fmt.Errorf("output-path is required when output-mode is %s", patchInfo.OutputMode)
	}
	if patchInfo.OutputMode == "oci" && patchInfo.OutputPath != "" {
		if fi, err := os.Stat(patchInfo.OutputPath); err == nil && fi.IsDir() {
			return fmt.Errorf("output path %q is a directory, not a file", patchInfo.OutputPath)
		}
	}

	// Convert image to canonical format (required by copacetic for patching images)
	patchInfoImage, err := cautils.NormalizeImageName(patchInfo.Image)
	if err != nil {
		return err
	}

	// Parse the image full name to get image name and tag
	named, err := reference.ParseNamed(patchInfoImage)
	if err != nil {
		return err
	}

	// If no tag or digest is provided, default to 'latest'
	if reference.IsNameOnly(named) {
		logger.L().Warning("Image name has no tag or digest, using latest as tag")
		named = reference.TagNameOnly(named)
	}
	patchInfo.Image = named.String()

	// Capture the source tag whenever the reference has one, independent of
	// the patched-tag defaulting below. A digest-pinned reference carries no
	// tag; that must not be treated as an error here.
	if taggedName, ok := named.(reference.Tagged); ok {
		patchInfo.ImageTag = taggedName.Tag()
	}

	generatedTag := false
	if patchInfo.PatchedImageTag != "" {
		trimmed := strings.TrimSpace(patchInfo.PatchedImageTag)
		if trimmed == "" {
			return errors.New("tag cannot be empty or whitespace")
		}
		if !validPatchTag.MatchString(trimmed) {
			return fmt.Errorf("tag %q is not a valid image tag", trimmed)
		}
		patchInfo.PatchedImageTag = trimmed
	}

	// If no patched image tag is provided, default to '<image-tag>-patched'
	if patchInfo.PatchedImageTag == "" {
		generatedTag = true
		if taggedName, ok := named.(reference.Tagged); ok {
			patchInfo.ImageTag = taggedName.Tag()
			if patchInfo.ImageTag == "" {
				logger.L().Warning("No tag provided, defaulting to 'patched'")
				patchInfo.PatchedImageTag = "patched"
			} else {
				patchInfo.PatchedImageTag = fmt.Sprintf("%s-%s", patchInfo.ImageTag, "patched")
			}
		} else if _, ok := named.(reference.Digested); ok {
			logger.L().Warning("No tag provided, defaulting to 'patched'")
			patchInfo.PatchedImageTag = "patched"
		} else {
			return errors.New("unexpected error while parsing image tag")
		}
	}

	// Named exports (docker, image, oci) pass the canonical "<name>:<tag>" to
	// BuildKit, which rejects tags longer than 128 characters. Local filesystem
	// exports only write to OutputPath and skip the image rescan, so an overlong
	// generated default tag does not block them.
	if generatedTag && patchInfo.OutputMode != "local" {
		if _, err := reference.WithTag(reference.TrimNamed(named), patchInfo.PatchedImageTag); err != nil {
			return fmt.Errorf("generated output tag %q is not a valid image tag (max 128 characters): supply a valid explicit --tag", patchInfo.PatchedImageTag)
		}
	}

	// Extract the "image" name from the canonical Image URL
	// If it's an official docker image, we store just the "image-name". Else if a docker repo then we store as "repo/image". Else complete URL
	ref, _ := reference.ParseNormalizedNamed(patchInfo.Image)
	imageName := named.Name()
	if strings.HasPrefix(imageName, "docker.io/library/") {
		imageName = reference.Path(ref)
		imageName = imageName[strings.LastIndex(imageName, "/")+1:]
	} else if strings.HasPrefix(imageName, "docker.io/") {
		imageName = reference.Path(ref)
	}
	patchInfo.ImageName = imageName

	return nil
}
