package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/go-logger/zaplogger"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/cmd/attest"
	"github.com/kubescape/kubescape/v4/cmd/completion"
	"github.com/kubescape/kubescape/v4/cmd/config"
	"github.com/kubescape/kubescape/v4/cmd/decrypt"
	"github.com/kubescape/kubescape/v4/cmd/diff"
	"github.com/kubescape/kubescape/v4/cmd/download"
	"github.com/kubescape/kubescape/v4/cmd/fix"
	"github.com/kubescape/kubescape/v4/cmd/list"
	"github.com/kubescape/kubescape/v4/cmd/lsp"
	"github.com/kubescape/kubescape/v4/cmd/mcpserver"
	"github.com/kubescape/kubescape/v4/cmd/operator"
	"github.com/kubescape/kubescape/v4/cmd/patch"
	"github.com/kubescape/kubescape/v4/cmd/policy"
	"github.com/kubescape/kubescape/v4/cmd/predict"
	"github.com/kubescape/kubescape/v4/cmd/prerequisites"
	"github.com/kubescape/kubescape/v4/cmd/prioritize"
	"github.com/kubescape/kubescape/v4/cmd/scan"
	"github.com/kubescape/kubescape/v4/cmd/update"
	"github.com/kubescape/kubescape/v4/cmd/vap"
	"github.com/kubescape/kubescape/v4/cmd/version"
	"github.com/kubescape/kubescape/v4/cmd/webhook"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/spf13/cobra"
)

var rootInfo cautils.RootInfo

func init() {
	// root.go and scan/scan.go both define PersistentPreRun(E) hooks. Cobra's default
	// behavior only runs the closest one in the command chain, silently skipping root's
	// (logger/cache-dir/kube-context init and --server service discovery) for any
	// `kubescape scan ...` invocation. Enable full root-to-leaf traversal so both run.
	cobra.EnableTraverseRunHooks = true
}

var ksExamples = fmt.Sprintf(`
  # Scan a Kubernetes cluster or YAML files for image vulnerabilities and misconfigurations
  %[1]s scan

  # List supported controls
  %[1]s list controls

  # Download artifacts (air-gapped environment support)
  %[1]s download artifacts

  # View cached configurations
  %[1]s config view
`, cautils.ExecName())

func NewDefaultKubescapeCommand(ctx context.Context, ksVersion, ksCommit, ksDate string) *cobra.Command {
	ks := core.NewKubescape(ctx)
	return getRootCmd(ks, ksVersion, ksCommit, ksDate)
}

func getRootCmd(ks meta.IKubescape, ksVersion, ksCommit, ksDate string) *cobra.Command {

	rootCmd := &cobra.Command{
		Use:     "kubescape",
		Short:   "Kubescape is a tool for testing Kubernetes security posture. Docs: https://kubescape.io/docs/",
		Example: ksExamples,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// First: a command that speaks a protocol on standard output must not
			// have anything else written there, and the logger is made below.
			// Registry discovery writes only image references to stdout.
			// Scope initialization diagnostics to stderr and restore stdout on return.
			if cmd.Name() == "image" && cmd.Parent() != nil && cmd.Parent().Name() == "scan" {
				if listOnly, err := cmd.Flags().GetBool("list-only"); err == nil && listOnly {
					originalStdout := os.Stdout
					defer func() { os.Stdout = originalStdout }()
					os.Stdout = os.Stderr
				}
			}
			// list writes its result to stdout, where the structured logger writes too.
			// The logger is chosen by the real stdout first, and then made with stderr.
			isList := cmd.Name() == "list" && cmd.Parent() == cmd.Root()
			localList := isList && cmd.Flags().Changed("use-artifacts-from")
			if localList && cmd.Root().PersistentFlags().Changed("server") {
				return fmt.Errorf("--use-artifacts-from cannot be used with --server")
			}
			if isList {
				resolveLoggerName()
				originalStdout := os.Stdout
				defer func() { os.Stdout = originalStdout }()
				os.Stdout = os.Stderr
			}
			lsp.ClaimStdout(cmd)
			if !localList {
				k8sinterface.SetClusterContextName(rootInfo.KubeContext)
			}
			initLogger()
			if err := initLoggerLevel(cmd); err != nil {
				return err
			}
			if localList {
				return nil
			}
			initCacheDir(cmd)
			ctx := cmd.Context()
			if ks != nil && ks.Context() != nil {
				ctx = ks.Context()
			}
			if err := initEnvironment(ctx); err != nil {
				return err
			}
			return nil
		},
	}

	if cautils.IsKrewPlugin() {
		// Invoked as a kubectl plugin.

		// Cobra doesn't have a way to specify a two word command (i.e. "kubectl kubescape"), so set a custom usage template
		// with kubectl in it. Cobra will use this template for the root and all child commands.
		oldUsageTemplate := rootCmd.UsageTemplate()
		newUsageTemplate := strings.NewReplacer("{{.UseLine}}", "kubectl {{.UseLine}}", "{{.CommandPath}}", "kubectl {{.CommandPath}}").Replace(oldUsageTemplate)
		rootCmd.SetUsageTemplate(newUsageTemplate)
	}

	rootCmd.PersistentFlags().StringVar(&rootInfo.DiscoveryServerURL, "server", "", "Backend discovery server URL")

	var dummyEnvironment, dummyEnv string
	rootCmd.PersistentFlags().StringVar(&dummyEnvironment, "environment", "", "'environment' is no longer supported, Use 'server' instead.")
	rootCmd.PersistentFlags().StringVar(&dummyEnv, "env", "", "'env' is no longer supported, Use 'server' instead.")
	_ = rootCmd.PersistentFlags().MarkDeprecated("environment", "'environment' is no longer supported, Use 'server' instead. Feel free to contact the Kubescape maintainers for more information.")
	_ = rootCmd.PersistentFlags().MarkDeprecated("env", "'env' is no longer supported, Use 'server' instead. Feel free to contact the Kubescape maintainers for more information.")
	_ = rootCmd.PersistentFlags().MarkHidden("environment")
	_ = rootCmd.PersistentFlags().MarkHidden("env")

	rootCmd.PersistentFlags().StringVar(&rootInfo.LoggerName, "logger-name", "", fmt.Sprintf("Logger name. Supported: %s [$KS_LOGGER_NAME]", strings.Join(logger.ListLoggersNames(), "/")))
	_ = rootCmd.PersistentFlags().MarkHidden("logger-name") // #nosec G104 -- flag is defined on this command; MarkHidden only errors for an unknown flag

	rootCmd.PersistentFlags().StringVarP(&rootInfo.Logger, "logger", "l", helpers.InfoLevel.String(), fmt.Sprintf("Logger level. Supported: %s [$KS_LOGGER]", strings.Join(helpers.SupportedLevels(), "/")))

	if err := rootCmd.RegisterFlagCompletionFunc(
		"logger",
		func(
			cmd *cobra.Command,
			args []string,
			toComplete string,
		) ([]string, cobra.ShellCompDirective) {
			var matches []string

			loggerName := rootInfo.LoggerName
			if cmd != nil {
				if flag := cmd.Flag("logger-name"); flag != nil && flag.Value.String() != "" {
					loggerName = flag.Value.String()
				}
			}
			if loggerName == "" {
				loggerName = strings.TrimSpace(os.Getenv("KS_LOGGER_NAME"))
			}

			for _, level := range helpers.SupportedLevels() {
				if strings.EqualFold(loggerName, zaplogger.LoggerName) && strings.EqualFold(level, "success") {
					continue
				}
				if strings.HasPrefix(
					strings.ToLower(level),
					strings.ToLower(toComplete),
				) {
					if len(toComplete) <= len(level) {
						matches = append(matches, toComplete+level[len(toComplete):])
					}
				}
			}

			return matches, cobra.ShellCompDirectiveNoFileComp
		},
	); err != nil {
		panic(err)
	}

	rootCmd.PersistentFlags().StringVar(&rootInfo.CacheDir, "cache-dir", getter.DefaultLocalStore, "Cache directory [$KS_CACHE_DIR]")

	rootCmd.PersistentFlags().StringVarP(&rootInfo.KubeContext, "kube-context", "", "", "Kube context. Default will use the current-context")
	// Supported commands
	rootCmd.AddCommand(scan.GetScanCommand(ks))
	rootCmd.AddCommand(decrypt.GetDecryptCommand())
	rootCmd.AddCommand(attest.GetAttestCommand(ksVersion))
	rootCmd.AddCommand(attest.GetVerifyCommand())
	rootCmd.AddCommand(download.GetDownloadCmd(ks))
	rootCmd.AddCommand(list.GetListCmd(ks))
	rootCmd.AddCommand(completion.GetCompletionCmd())
	rootCmd.AddCommand(version.GetVersionCmd(ks, ksVersion, ksCommit, ksDate))
	rootCmd.AddCommand(config.GetConfigCmd(ks))
	rootCmd.AddCommand(update.GetUpdateCmd(ks))
	rootCmd.AddCommand(fix.GetFixCmd(ks))
	rootCmd.AddCommand(diff.GetDiffCmd(ks))
	rootCmd.AddCommand(patch.GetPatchCmd(ks))
	rootCmd.AddCommand(vap.GetVapHelperCmd())
	rootCmd.AddCommand(policy.GetPolicyCmd())
	rootCmd.AddCommand(operator.GetOperatorCmd(ks))
	rootCmd.AddCommand(prerequisites.GetPreReqCmd(ks))
	rootCmd.AddCommand(mcpserver.GetMCPServerCmd())
	rootCmd.AddCommand(prioritize.GetPrioritizeCmd())
	rootCmd.AddCommand(lsp.GetLSPCmd(ks))
	rootCmd.AddCommand(predict.GetPredictCmd())
	rootCmd.AddCommand(webhook.GetWebhookCmd())

	// deprecated commands
	rootCmd.AddCommand(&cobra.Command{
		Use:        "submit",
		Deprecated: "This command is deprecated. Contact Kubescape maintainers for more information.",
	})
	rootCmd.AddCommand(&cobra.Command{
		Use:        "delete",
		Deprecated: "This command is deprecated. Contact Kubescape maintainers for more information.",
	})

	return rootCmd
}

func Execute(ctx context.Context, ksVersion, ksCommit, ksDate string) error {
	ks := NewDefaultKubescapeCommand(ctx, ksVersion, ksCommit, ksDate)
	return ks.ExecuteContext(ctx)
}
