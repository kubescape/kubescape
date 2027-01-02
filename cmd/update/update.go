package update

//This update command updates to the latest kubescape release.
//Example:-
//          kubescape update

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/kubescape/kubescape/v4/internal/termcolor"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/spf13/cobra"
	"golang.org/x/mod/semver"
)

const (
	installationLink string = "https://kubescape.io/docs/install-cli/"
)

var updateCmdExamples = fmt.Sprintf(`
  # Update to the latest kubescape release
  %[1]s update
`, cautils.ExecName())

type UpdateInfo struct {
	LatestVersion    string `json:"latestVersion,omitempty"`
	InstallationLink string `json:"installationLink,omitempty"`
	Message          string `json:"message,omitempty"`
}

// newVersionCheckHandler is the seam used by GetUpdateCmd so unit tests can
// substitute a mock without changing runtime behaviour. The update command
// intentionally does NOT use versioncheck.NewIVersionCheckHandler: that
// constructor returns a no-op mock when KS_SKIP_UPDATE_CHECK is set, which is a
// scan/deploy knob ("don't phone home during scans") and must not disable the
// one command whose purpose is checking for a release.
var newVersionCheckHandler = func() versioncheck.IVersionCheckHandler {
	return versioncheck.NewVersionCheckHandler()
}

func GetUpdateCmd(ks meta.IKubescape) *cobra.Command {
	var updateFormat string
	updateCmd := &cobra.Command{
		Use:     "update",
		Short:   "Update to latest release version",
		Long:    ``,
		Example: updateCmdExamples,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}
			normalizedFormat := strings.ToLower(strings.TrimSpace(updateFormat))
			if normalizedFormat == "" {
				return fmt.Errorf("format cannot be empty, supported formats: text, json")
			}
			if normalizedFormat != "text" && normalizedFormat != "json" {
				return fmt.Errorf("unsupported format %q, supported formats: text, json", updateFormat)
			}

			ctx := cmd.Context()
			if ks.Context() != nil {
				ctx = ks.Context()
			}

			v := newVersionCheckHandler()
			versionCheckRequest := versioncheck.NewVersionCheckRequest("", versioncheck.BuildNumber, "", "", "update", nil)
			if err := v.CheckLatestVersion(ctx, versionCheckRequest); err != nil {
				return err
			}

			if normalizedFormat == "json" {
				info := UpdateInfo{}
				if isDevelopmentBuild(versioncheck.BuildNumber) {
					info.Message = "Nothing to update: you are running the development version"
				} else if isLatestVersion(versioncheck.BuildNumber, versioncheck.LatestReleaseVersion) {
					info.Message = "Nothing to update: you are running the latest version"
				} else {
					info.LatestVersion = versioncheck.LatestReleaseVersion
					info.InstallationLink = installationLink
				}
				b, err := json.Marshal(info)
				if err != nil {
					return fmt.Errorf("failed to marshal update info: %w", err)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return err
			}

			// Checking the user's version of kubescape to the latest release
			out := cmd.OutOrStdout()
			useColor := termcolor.Enabled(out)
			chalk := termcolor.Builder(useColor)

			if isDevelopmentBuild(versioncheck.BuildNumber) {
				msg := "Nothing to update: you are running the development version"
				if useColor {
					msg = fmt.Sprintf("%s: you are running the development version", chalk.BrightYellow("Nothing to update"))
				}
				_, err := fmt.Fprintln(out, msg)
				return err
			} else if isLatestVersion(versioncheck.BuildNumber, versioncheck.LatestReleaseVersion) {
				msg := "Nothing to update: you are running the latest version"
				if useColor {
					msg = fmt.Sprintf("%s: you are running the latest version", chalk.BrightYellow("Nothing to update"))
				}
				_, err := fmt.Fprintln(out, msg)
				return err
			} else {
				verStr := versioncheck.LatestReleaseVersion
				linkStr := installationLink
				if useColor {
					verStr = chalk.WithBrightGreen().Bold(versioncheck.LatestReleaseVersion)
					linkStr = chalk.BrightCyan(installationLink)
				}
				_, err := fmt.Fprintf(out, "Version %s is available. Please refer to our installation documentation: %s\n", verStr, linkStr)
				return err
			}
		},
	}
	updateCmd.Flags().StringVarP(&updateFormat, "format", "f", "text", "Output format. Supported formats: text, json")
	return updateCmd
}

// isDevelopmentBuild reports whether buildNumber names no release: unset, the
// "dev" version of a build from source, any other version that is not semver,
// or a release candidate.
func isDevelopmentBuild(buildNumber string) bool {
	version := normalizeVersion(buildNumber)
	if !semver.IsValid(version) {
		return true
	}
	prerelease := strings.TrimPrefix(semver.Prerelease(version), "-")
	return prerelease == "rc" || strings.HasPrefix(prerelease, "rc.")
}

// isLatestVersion reports whether a successful version check found no newer
// release. CheckLatestVersion fails when the version service cannot be
// reached, and the service only names a latest release when it is newer than
// the running version, so no latest release means this one is up to date.
func isLatestVersion(buildNumber, latest string) bool {
	if latest == "" || buildNumber == latest {
		return true
	}

	current := semver.Canonical(normalizeVersion(buildNumber))
	latestCanonical := semver.Canonical(normalizeVersion(latest))
	return current != "" && latestCanonical != "" && semver.Compare(current, latestCanonical) >= 0
}

func normalizeVersion(version string) string {
	if version != "" && !strings.HasPrefix(version, "v") {
		return "v" + version
	}
	return version
}
