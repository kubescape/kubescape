package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	v1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/spf13/cobra"
)

var (
	workloadExample = fmt.Sprintf(`
  Scan a workload for misconfigurations and image vulnerabilities.

  # Scan a workload
  %[1]s scan workload <kind>[.<version>[.<group>]]/<name>
	
  # Scan a specific kind, version, and group
  %[1]s scan workload Deployment.v1.apps/nginx

  # Scan an workload from a file path
  %[1]s scan workload <kind>/<name> --file-path <file path>

  # Scan a workload from local manifests
  %[1]s scan workload <kind>[.<version>[.<group>]]/<name> ./manifests

  # Scan a workload from a specific file path
  %[1]s scan workload <kind>[.<version>[.<group>]]/<name> --file-path <file path>
  # Scan an workload with a specific API version
  %[1]s scan workload <kind>/<name> --api-version <api version>
  
  # Scan a workload from a helm-chart template
  %[1]s scan workload <kind>[.<version>[.<group>]]/<name> --chart-path <chart path> --file-path <file path>


`, cautils.ExecName())
)

// The workload identifier grammar is shared with the MCP server, which cannot
// import cmd/scan without pulling in cobra and the whole command tree, so it
// lives in core/cautils/workloadidentifier.go. These aliases keep the call
// sites below unchanged.
//
// ErrInvalidWorkloadIdentifier is aliased rather than redeclared on purpose:
// callers compare against it by identity, which a second errors.New carrying
// the same message would not satisfy.
var (
	ErrInvalidWorkloadIdentifier  = cautils.ErrInvalidWorkloadIdentifier
	parseWorkloadIdentifierString = cautils.ParseWorkloadIdentifierString
	validateWorkloadIdentifier    = cautils.ValidateWorkloadIdentifier
)

const cliNamespaceDefaultedHint = "namespace defaulted to 'default'; pass -n '*' to search cluster-wide"

// controlCmd represents the control command
func getWorkloadCmd(ks meta.IKubescape, scanInfo *cautils.ScanInfo) *cobra.Command {
	var apiVersion string

	workloadCmd := &cobra.Command{
		Use:     "workload <kind>[.<version>[.<group>]]/<name> [`<glob pattern>`/`-`] [flags]",
		Short:   "Scan a workload for misconfigurations and image vulnerabilities",
		Example: workloadExample,
		Args: func(cmd *cobra.Command, args []string) error {
			return validateWorkloadArgs(args, scanInfo)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}
			if err := validateWorkloadArgs(args, scanInfo); err != nil {
				return err
			}
			// Workload scans always include images, even without --scan-images.
			// Establish that mode before validation or local-input preparation.
			scanInfo.SetScanType(cautils.ScanTypeWorkload)
			scanInfo.ScanImages = true
			if err := shared.ValidateCommonScanFlags(cmd, scanInfo, shared.ScanFormats); err != nil {
				return err
			}
			if err := validateThresholdsOnly(scanInfo); err != nil {
				return err
			}
			if scanInfo.IncludeNamespaces != "" || commandFlagChanged(cmd, "include-namespaces") {
				return fmt.Errorf("--include-namespaces is not supported for workload scans: the named workload specifies its namespace explicitly, not through namespace inclusion lists")
			}
			if scanInfo.ExcludedNamespaces != "" || commandFlagChanged(cmd, "exclude-namespaces") {
				return fmt.Errorf("--exclude-namespaces is not supported for workload scans: the named workload specifies its namespace explicitly, not through namespace exclusion lists")
			}
			if scanInfo.IncludeKinds != "" || commandFlagChanged(cmd, "include-kinds") {
				return fmt.Errorf("--include-kinds is not supported for workload scans: the named workload specifies its resource kind explicitly, not through kind inclusion lists")
			}
			if scanInfo.ExcludeKinds != "" || commandFlagChanged(cmd, "exclude-kinds") {
				return fmt.Errorf("--exclude-kinds is not supported for workload scans: the named workload specifies its resource kind explicitly, not through kind exclusion lists")
			}
			if scanInfo.LabelSelector != "" || commandFlagChanged(cmd, "label-selector") {
				return fmt.Errorf("--label-selector is not supported for workload scans: the named resource is fetched by identity, not by label")
			}
			identNamespace, kind, name, workloadAPIVersion, err := parseWorkloadIdentifierString(args[0])
			if err != nil {
				return fmt.Errorf("invalid input: %w", err)
			}

			isClusterScan := len(args) == 1 && len(scanInfo.InputPatterns) == 0 && scanInfo.FilePath == ""
			targetNamespace, namespaceDefaulted, err := cautils.ResolveWorkloadNamespace(identNamespace, scanInfo.Namespace, isClusterScan)
			if err != nil {
				return err
			}
			scanInfo.Namespace = targetNamespace
			scanInfo.NamespaceDefaulted = namespaceDefaulted

			cleanup, err := prepareWorkloadInput(cmd.InOrStdin(), args, scanInfo)
			if err != nil {
				return err
			}
			defer cleanup()

			if apiVersion == "" {
				apiVersion = workloadAPIVersion
			} else if apiVersion != workloadAPIVersion {
				if err := cautils.ValidateWorkloadName(name, kind, apiVersion); err != nil {
					return fmt.Errorf("invalid input: %w", err)
				}
			}

			policyIdentifiers := setWorkloadScanInfo(scanInfo, kind, name, apiVersion)
			if err := validateCombinedImageScanFlags(scanInfo); err != nil {
				return err
			}

			if len(scanInfo.KubeContexts) > 0 {
				if _, err := validateFleetScanInvocation(scanInfo); err != nil {
					return err
				}
			}

			// The invocation is valid from this point on. Runtime and result-gate
			// failures should not print command usage.
			cmd.SilenceUsage = true

			if len(scanInfo.KubeContexts) > 0 {
				return fleetScan(*scanInfo, ks, policyIdentifiers, runWorkloadScan)
			}

			ctx, cancel := deriveTimeoutContext(scanInfo, ks)
			defer cancel()
			_, err = runWorkloadScan(ctx, scanInfo, ks, policyIdentifiers)
			return err
		},
	}

	workloadCmd.PersistentFlags().StringVarP(&scanInfo.Namespace, "namespace", "n", "", "Namespace of the workload (defaults to 'default' for live-cluster scans, pass '*' for cluster-wide search; cluster-wide search requires cluster-level list permissions). Must not conflict with namespace prefix in workload argument.")
	workloadCmd.PersistentFlags().StringVar(&scanInfo.FilePath, "file-path", "", "Path to the workload file.")
	workloadCmd.PersistentFlags().StringVar(&scanInfo.ChartPath, "chart-path", "", "Path to the helm chart the workload is part of. Must be used with --file-path.")
	workloadCmd.PersistentFlags().StringVar(&apiVersion, "api-version", "", "API version of the workload (e.g. apps/v1). Default will be empty.")

	return workloadCmd
}

// runWorkloadScan runs one cluster's workload scan to completion: Scan,
// HandleResults, then every threshold/drift enforcement the workload
// command performs for the single-context path. Factored out so fleetScan
// can run the exact same per-cluster behavior once per --kube-contexts
// entry, instead of a parallel, divergent copy of this logic.
func runWorkloadScan(ctx context.Context, scanInfo *cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	results, err := ks.ScanContext(ctx, scanInfo, policyIdentifiers)
	if err != nil {
		if errors.Is(err, resourcehandler.ErrResourceNotFound) && scanInfo.NamespaceDefaulted {
			return nil, fmt.Errorf("%w (%s)", err, cliNamespaceDefaultedHint)
		}
		return nil, err
	}
	if scanInfo.DryRun {
		// The preflight verdict is already printed and nothing was evaluated:
		// there is no report to write or submit and no threshold to enforce.
		return results, nil
	}

	if err = results.HandleResults(ctx, scanInfo); err != nil {
		return results, err
	}

	if err := joinGateErrors(
		enforceComplianceThreshold(results.GetComplianceScore(), scanInfo),
		enforceSeverityThresholds(&results.GetData().Report.SummaryDetails, results.GetData().ScanCoverage, scanInfo),
		enforceCombinedImageGates(results, scanInfo),
	); err != nil {
		return results, err
	}
	if err := enforceCoverageThreshold(results.GetData().ScanCoverage, len(results.GetData().Report.SummaryDetails.Controls), scanInfo); err != nil {
		return results, err
	}
	if err := enforcePolicyDegradation(results.GetData().ScanCoverage, scanInfo); err != nil {
		return results, err
	}

	return results, enforceBaselineDrift(ctx, results, scanInfo)
}

func validateWorkloadArgs(args []string, scanInfo *cautils.ScanInfo) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: <kind>[.<version>[.<group>]]/<name> [`<glob pattern>`/`-`] [flags]")
	}

	chartPath := strings.TrimSpace(scanInfo.ChartPath)
	filePath := strings.TrimSpace(scanInfo.FilePath)
	if chartPath != "" && filePath == "" {
		return fmt.Errorf("usage: --chart-path <chart path> --file-path <file path>")
	}

	if filePath != "" && len(args) > 1 {
		return fmt.Errorf("usage: use either --file-path or positional input paths, not both")
	}

	for _, arg := range args[1:] {
		if arg == "-" && len(args) > 2 {
			return fmt.Errorf("usage: stdin input '-' cannot be combined with other input paths")
		}
	}

	return validateWorkloadIdentifier(args[0])
}

func prepareWorkloadInput(stdin io.Reader, args []string, scanInfo *cautils.ScanInfo) (func(), error) {
	return prepareScanLocalInput(stdin, args, scanInfo, scanLocalInputOptions{
		FirstInputArg:    1,
		FilePath:         scanInfo.FilePath,
		RejectMixedStdin: true,
	})
}

func setWorkloadScanInfo(scanInfo *cautils.ScanInfo, kind string, name string, apiVersion string) []cautils.PolicyIdentifier {
	scanInfo.SetScanType(cautils.ScanTypeWorkload)
	scanInfo.ScanImages = true

	scanInfo.ScanObject = &objectsenvelopes.ScanObject{}
	scanInfo.ScanObject.SetNamespace(scanInfo.Namespace)
	if apiVersion != "" {
		scanInfo.ScanObject.SetApiVersion(apiVersion)
	}
	scanInfo.ScanObject.SetKind(kind)
	scanInfo.ScanObject.SetName(name)

	policyIdentifiers := cautils.BuildPolicyIdentifiers([]string{"workloadscan", "allcontrols"}, v1.KindFramework)

	if scanInfo.FilePath != "" && len(scanInfo.InputPatterns) == 0 {
		scanInfo.InputPatterns = []string{scanInfo.FilePath}
	}

	return policyIdentifiers
}
