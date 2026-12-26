package operator

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/spf13/cobra"
)

var operatorScanConfigExamples = fmt.Sprintf(`
  
  # Run a configuration scan
  %[1]s operator scan configurations

`, cautils.ExecName())

func getOperatorScanConfigCmd(ks meta.IKubescape, operatorInfo *cautils.OperatorInfo) *cobra.Command {
	if operatorInfo == nil {
		operatorInfo = &cautils.OperatorInfo{}
	}
	configScanInfo := &cautils.ConfigScanInfo{}

	configCmd := &cobra.Command{
		Use:     "configurations",
		Short:   "Trigger configuration scanning from the Kubescape Operator microservice",
		Long:    ``,
		Example: operatorScanConfigExamples,
		Args: func(cmd *cobra.Command, args []string) error {
			operatorInfo.Subcommands = append(operatorInfo.Subcommands, cautils.ScanConfigCommand)
			return cobra.NoArgs(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateConfigScanNamespaceFlags(cmd, configScanInfo); err != nil {
				return err
			}
			operatorAdapter, err := newOperatorAdapter(configScanInfo, operatorInfo.Namespace, cmd.Context())
			if err != nil {
				return err
			}
			logger.L().Start("Kubescape Operator Triggering for configuration scanning")
			_, err = operatorAdapter.OperatorScan(cmd.Context())
			if err != nil {
				logger.L().StopError("Failed to triggering Kubescape Operator for configuration scanning", helpers.Error(err))
				return err
			}
			logger.L().StopSuccess("Triggered Kubescape Operator for configuration scanning")
			return nil
		},
	}

	configCmd.PersistentFlags().StringSliceVar(&configScanInfo.IncludedNamespaces, "include-namespaces", nil, "scan specific namespaces. e.g: --include-namespaces ns-a,ns-b")
	configCmd.PersistentFlags().StringSliceVar(&configScanInfo.ExcludedNamespaces, "exclude-namespaces", nil, "Namespaces to exclude from scanning. e.g: --exclude-namespaces ns-a,ns-b. Notice, when running with --exclude-namespaces kubescape does not scan cluster-scoped objects.")
	configCmd.PersistentFlags().StringSliceVar(&configScanInfo.Frameworks, "frameworks", []string{"all"}, "Load frameworks for configuration scanning (default: all)")
	configCmd.PersistentFlags().BoolVarP(&configScanInfo.HostScanner, "enable-host-scan", "", false, "Deploy Kubescape host-sensor daemonset in the scanned cluster. Deleting it right after we collecting the data. Required to collect valuable data from cluster nodes for certain controls. Yaml file: https://github.com/kubescape/kubescape/blob/master/core/pkg/hostsensorutils/hostsensor.yaml")

	return configCmd
}

type namespaceFlagCheck struct {
	flagName string
	flag     string
	values   []string
}

// validateChangedNamespaceFlags rejects explicitly passed namespace filter flags that
// contain no non-empty namespace names.
func validateChangedNamespaceFlags(cmd *cobra.Command, checks ...namespaceFlagCheck) error {
	if cmd == nil {
		return nil
	}
	for _, check := range checks {
		if cmd.Flags().Changed(check.flagName) && !slices.ContainsFunc(check.values, func(ns string) bool { return strings.TrimSpace(ns) != "" }) {
			return fmt.Errorf("%s value %q contains no valid namespace names", check.flag, strings.Join(check.values, ","))
		}
	}
	return nil
}

// validateConfigScanNamespaceFlags rejects mutually exclusive or empty/whitespace-only
// namespace filter flags before contacting the cluster or operator.
func validateConfigScanNamespaceFlags(cmd *cobra.Command, configScanInfo *cautils.ConfigScanInfo) error {
	if err := validateChangedNamespaceFlags(cmd,
		namespaceFlagCheck{"include-namespaces", "--include-namespaces", configScanInfo.IncludedNamespaces},
		namespaceFlagCheck{"exclude-namespaces", "--exclude-namespaces", configScanInfo.ExcludedNamespaces},
	); err != nil {
		return err
	}
	return configScanInfo.ValidatePayload(nil)
}
