package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/backend/pkg/servicediscovery"
	sdClientV2 "github.com/kubescape/backend/pkg/servicediscovery/v2"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/go-logger/iconlogger"
	"github.com/kubescape/go-logger/zaplogger"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestScanSubcommand_RunsRootPersistentPreRun verifies that root PersistentPreRun hooks execute when running scan subcommands.
func TestScanSubcommand_RunsRootPersistentPreRun(t *testing.T) {
	prevLoggerVal := rootInfo.Logger
	prevLoggerName := rootInfo.LoggerName
	prevCacheDir := rootInfo.CacheDir
	prevStore := getter.DefaultLocalStore
	prevLevel := logger.L().GetLevel()
	t.Cleanup(func() {
		rootInfo.Logger = prevLoggerVal
		rootInfo.LoggerName = prevLoggerName
		rootInfo.CacheDir = prevCacheDir
		getter.DefaultLocalStore = prevStore
		_ = logger.L().SetLevel(prevLevel)
	})

	// Force a known baseline that ONLY root's PersistentPreRun (via initLoggerLevel) can move off of.
	require.NoError(t, logger.L().SetLevel(helpers.WarningLevel.String()))

	cmd := NewDefaultKubescapeCommand(context.Background(), "", "", "")
	cmd.SetArgs([]string{"scan", "--controls-version", "bad/value", "-l", "debug"})
	err := cmd.Execute()

	// scanCmd's PersistentPreRunE still runs and still validates --controls-version.
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid --controls-version")

	// rootCmd's PersistentPreRun also ran: initLoggerLevel moved the logger singleton
	// off the "warning" baseline to "debug" — the ONLY code path that can do that here.
	// With the bug present (hook shadowed), this would still read "warning" and fail.
	assert.Equal(t, helpers.DebugLevel.String(), logger.L().GetLevel())
}

// TestEnableTraverseRunHooksIsSetForRootAndScanHooks verifies that cobra.EnableTraverseRunHooks is enabled for hook inheritance.
func TestEnableTraverseRunHooksIsSetForRootAndScanHooks(t *testing.T) {
	assert.True(t, cobra.EnableTraverseRunHooks, "root.go's PersistentPreRun and scan.go's PersistentPreRunE both need cobra to traverse all ancestor hooks, not just the closest one")
}

// TestExecute_Success verifies that Execute runs the root command with valid arguments and returns no error.
func TestExecute_Success(t *testing.T) {
	prevArgs := os.Args
	t.Cleanup(func() { os.Args = prevArgs })
	os.Args = []string{"kubescape", "version", "--format", "json"}

	t.Setenv("KS_SKIP_UPDATE_CHECK", "true")
	err := Execute(context.Background(), "v3.0.0", "abc1234", "2026-01-01")
	require.NoError(t, err)
}

// TestExecute_Error verifies that Execute returns an error when given an invalid subcommand.
func TestExecute_Error(t *testing.T) {
	prevArgs := os.Args
	t.Cleanup(func() { os.Args = prevArgs })
	os.Args = []string{"kubescape", "nonexistent-subcommand"}

	err := Execute(context.Background(), "v3.0.0", "abc1234", "2026-01-01")
	require.Error(t, err)
}

// TestRootCmd_KrewPluginUsageTemplate verifies that NewDefaultKubescapeCommand adjusts the usage template when invoked as a kubectl plugin.
func TestRootCmd_KrewPluginUsageTemplate(t *testing.T) {
	prevArgs := os.Args
	t.Cleanup(func() { os.Args = prevArgs })
	os.Args = []string{"kubectl-kubescape"}

	cmd := NewDefaultKubescapeCommand(context.Background(), "v3.0.0", "abc1234", "2026-01-01")
	require.NotNil(t, cmd)
	assert.Contains(t, cmd.UsageTemplate(), "kubectl {{.UseLine}}")
	assert.Contains(t, cmd.UsageTemplate(), "kubectl {{.CommandPath}}")
}

// TestRootCmd_PersistentPreRunE_LoggerError verifies that PersistentPreRunE returns an error when an invalid logger level is specified.
func TestRootCmd_PersistentPreRunE_LoggerError(t *testing.T) {
	prevLoggerVal := rootInfo.Logger
	prevLoggerName := rootInfo.LoggerName
	t.Cleanup(func() {
		rootInfo.Logger = prevLoggerVal
		rootInfo.LoggerName = prevLoggerName
	})

	cmd := NewDefaultKubescapeCommand(context.Background(), "", "", "")
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--logger", "invalid-level", "version"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "supported levels")
}

// TestPrioritizeInitializationErrorDoesNotPrintUsage verifies that an error
// from the root command's setup, which runs before the command does, is not
// followed by the prioritize usage text.
func TestPrioritizeInitializationErrorDoesNotPrintUsage(t *testing.T) {
	prevLoggerVal := rootInfo.Logger
	prevLoggerName := rootInfo.LoggerName
	t.Cleanup(func() {
		rootInfo.Logger = prevLoggerVal
		rootInfo.LoggerName = prevLoggerName
	})

	cmd := NewDefaultKubescapeCommand(context.Background(), "", "", "")
	// SilenceUsage and SilenceErrors are left as the command sets them.
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"prioritize", "--logger", "invalid-level"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "supported levels")
	assert.NotContains(t, out.String(), "Usage:")
}

// TestRootCmd_PersistentPreRunE_DiscoveryServerError verifies that PersistentPreRunE returns an error when an invalid server discovery URL is provided.
func TestRootCmd_PersistentPreRunE_DiscoveryServerError(t *testing.T) {
	cmd := NewDefaultKubescapeCommand(context.Background(), "", "", "")
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--server", "://invalid-scheme", "version"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create service discovery client")
}

// TestRootCmd_PersistentPreRunE_KubeContext verifies that the --kube-context flag sets both rootInfo.KubeContext and k8sinterface context.
func TestRootCmd_PersistentPreRunE_KubeContext(t *testing.T) {
	prevContext := rootInfo.KubeContext
	prevK8sContext := k8sinterface.GetContextName()
	t.Cleanup(func() {
		rootInfo.KubeContext = prevContext
		k8sinterface.SetClusterContextName(prevK8sContext)
	})

	t.Setenv("KS_SKIP_UPDATE_CHECK", "true")
	cmd := NewDefaultKubescapeCommand(context.Background(), "", "", "")
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--kube-context", "test-cluster-context", "version", "--format", "json"})

	err := cmd.Execute()
	require.NoError(t, err)
	assert.Equal(t, "test-cluster-context", rootInfo.KubeContext)
	assert.Equal(t, "test-cluster-context", k8sinterface.GetContextName())
}

func TestRootCmd_NilKubescape(t *testing.T) {
	cmd := getRootCmd(nil, "v3.0.0", "abc1234", "2026-01-01")
	require.NotNil(t, cmd)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"scan"})
	err := cmd.Execute()
	require.EqualError(t, err, "uninitialized kubescape interface")
}

func TestLoggerCompletionPreservesCase(t *testing.T) {
	previous := rootInfo
	t.Cleanup(func() {
		rootInfo = previous
	})

	cmd := getRootCmd(nil, "", "", "")

	complete, ok := cmd.GetFlagCompletionFunc("logger")
	require.True(t, ok)

	suggestions, directive := complete(cmd, nil, "W")

	assert.Contains(t, suggestions, "Warning")
	assert.NotContains(t, suggestions, "warning")
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)
}

func TestLoggerCompletionZapExcludesSuccess(t *testing.T) {
	previous := rootInfo
	t.Cleanup(func() {
		rootInfo = previous
	})

	t.Run("via flag", func(t *testing.T) {
		cmd := getRootCmd(nil, "", "", "")
		require.NoError(t, cmd.ParseFlags([]string{"--logger-name", zaplogger.LoggerName}))

		complete, ok := cmd.GetFlagCompletionFunc("logger")
		require.True(t, ok)

		suggestions, _ := complete(cmd, nil, "s")
		assert.NotContains(t, suggestions, "success")
	})

	t.Run("via env var", func(t *testing.T) {
		t.Setenv("KS_LOGGER_NAME", zaplogger.LoggerName)
		cmd := getRootCmd(nil, "", "", "")

		complete, ok := cmd.GetFlagCompletionFunc("logger")
		require.True(t, ok)

		suggestions, _ := complete(cmd, nil, "s")
		assert.NotContains(t, suggestions, "success")
	})

	t.Run("via env var mixed case", func(t *testing.T) {
		t.Setenv("KS_LOGGER_NAME", "Zap")
		cmd := getRootCmd(nil, "", "", "")

		complete, ok := cmd.GetFlagCompletionFunc("logger")
		require.True(t, ok)

		suggestions, _ := complete(cmd, nil, "s")
		assert.NotContains(t, suggestions, "success")
	})
}

func TestLoggerCompletionNonZapIncludesSuccess(t *testing.T) {
	previous := rootInfo
	t.Cleanup(func() {
		rootInfo = previous
	})

	t.Setenv("KS_LOGGER_NAME", "")
	rootInfo.LoggerName = ""
	cmd := getRootCmd(nil, "", "", "")

	complete, ok := cmd.GetFlagCompletionFunc("logger")
	require.True(t, ok)

	suggestions, directive := complete(cmd, nil, "s")
	assert.Contains(t, suggestions, "success")
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)
}

func TestRootCmd_PersistentPreRunE_ServerDiscoveryUsesCacheDir(t *testing.T) {
	const (
		discoveredAPIURL    = "https://api.discovered.example.com"
		discoveredReportURL = "https://report.discovered.example.com"
	)

	sdServer := sdClientV2.NewServiceDiscoveryServerV2(sdClientV2.ServicesV2{
		ApiServerUrl:         discoveredAPIURL,
		EventReceiverHttpUrl: discoveredReportURL,
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sdClientV2.ServiceDiscoveryPathV2 {
			http.NotFound(w, r)
			return
		}
		servicediscovery.WriteServiceDiscoveryResponse(w, sdServer)
	}))
	defer srv.Close()

	runDiscovery := func(t *testing.T, customStore string, args []string) {
		t.Helper()
		prevRootInfo := rootInfo
		prevStore := getter.DefaultLocalStore
		prevConnector := getter.GetKSCloudAPIConnector()
		t.Cleanup(func() {
			rootInfo = prevRootInfo
			getter.DefaultLocalStore = prevStore
			getter.SetKSCloudAPIConnector(prevConnector)
		})

		defaultStore := t.TempDir()
		getter.DefaultLocalStore = defaultStore
		t.Setenv("KS_SKIP_UPDATE_CHECK", "true")

		cmd := NewDefaultKubescapeCommand(context.Background(), "v3.0.0", "abc1234", "2026-01-01")
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs(args)

		require.NoError(t, cmd.Execute())

		assert.Equal(t, customStore, getter.DefaultLocalStore)
		assert.NoFileExists(t, filepath.Join(defaultStore, "config.json"))

		configPath := filepath.Join(customStore, "config.json")
		require.FileExists(t, configPath)
		data, err := os.ReadFile(configPath)
		require.NoError(t, err)

		var cfg cautils.ConfigObj
		require.NoError(t, json.Unmarshal(data, &cfg))
		assert.Equal(t, discoveredAPIURL, cfg.CloudAPIURL)
		assert.Equal(t, discoveredReportURL, cfg.CloudReportURL)
	}

	t.Run("via --cache-dir flag", func(t *testing.T) {
		customStore := t.TempDir()
		runDiscovery(t, customStore, []string{"--server", srv.URL, "--cache-dir", customStore, "version", "--format", "json"})
	})

	t.Run("via KS_CACHE_DIR env var", func(t *testing.T) {
		customStore := t.TempDir()
		t.Setenv("KS_CACHE_DIR", customStore)
		runDiscovery(t, customStore, []string{"--server", srv.URL, "version", "--format", "json"})
	})
}

// TestRootCmd_ServerDiscoveryDoesNotOverwriteAnUnreadableConfig verifies that a discovery response does not replace a
// saved config.json that cannot be parsed, and that config set and config delete <key> then stop with an error.
func TestRootCmd_ServerDiscoveryDoesNotOverwriteAnUnreadableConfig(t *testing.T) {
	const unreadable = `{"accountID":"11111111-2222-3333-4444-555555555555","accessKey":"keep-me",}`

	sdServer := sdClientV2.NewServiceDiscoveryServerV2(sdClientV2.ServicesV2{
		ApiServerUrl:         "https://api.discovered.example.com",
		EventReceiverHttpUrl: "https://report.discovered.example.com",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sdClientV2.ServiceDiscoveryPathV2 {
			http.NotFound(w, r)
			return
		}
		servicediscovery.WriteServiceDiscoveryResponse(w, sdServer)
	}))
	defer srv.Close()

	for name, command := range map[string][]string{
		"config set":    {"config", "set", "clusterName", "other"},
		"config delete": {"config", "delete", "clusterName"},
	} {
		t.Run(name, func(t *testing.T) {
			prevRootInfo := rootInfo
			prevStore := getter.DefaultLocalStore
			prevConnector := getter.GetKSCloudAPIConnector()
			t.Cleanup(func() {
				rootInfo = prevRootInfo
				getter.DefaultLocalStore = prevStore
				getter.SetKSCloudAPIConnector(prevConnector)
			})
			t.Setenv("KS_SKIP_UPDATE_CHECK", "true")
			t.Cleanup(cautils.SetServicesConfigPath(filepath.Join(t.TempDir(), "services.json")))

			store := t.TempDir()
			configPath := filepath.Join(store, "config.json")
			require.NoError(t, os.WriteFile(configPath, []byte(unreadable), 0o600))

			cmd := NewDefaultKubescapeCommand(context.Background(), "v3.0.0", "abc1234", "2026-01-01")
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs(append([]string{"--server", srv.URL, "--cache-dir", store}, command...))

			err := cmd.Execute()

			require.ErrorIs(t, err, cautils.ErrCachedConfigUnreadable)
			assert.Contains(t, err.Error(), configPath)
			got, readErr := os.ReadFile(configPath)
			require.NoError(t, readErr)
			assert.Equal(t, unreadable, string(got), "the file must be left as it was")
		})
	}
}

func TestServiceDiscoveryWarnsWhenSettingsCannotBeSaved(t *testing.T) {
	cautils.SetDiscoveredCloudURLs("", "")
	t.Setenv("KS_CLOUD_API_URL", "")
	t.Setenv("KS_CLOUD_REPORT_URL", "")
	const (
		apiURL    = "https://api.discovered.example.com"
		reportURL = "https://report.discovered.example.com"
		malformed = "not JSON"
	)
	services := sdClientV2.NewServiceDiscoveryServerV2(sdClientV2.ServicesV2{
		ApiServerUrl:         apiURL,
		EventReceiverHttpUrl: reportURL,
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sdClientV2.ServiceDiscoveryPathV2 {
			http.NotFound(w, r)
			return
		}
		servicediscovery.WriteServiceDiscoveryResponse(w, services)
	}))
	defer server.Close()

	oldRoot, oldStore, oldConnector := rootInfo, getter.DefaultLocalStore, getter.GetKSCloudAPIConnector()
	oldLoggerName := logger.L().LoggerName()
	oldLoggerLevel := logger.L().GetLevel()
	oldLoggerWriter := logger.L().GetWriter()
	logger.InitLogger(iconlogger.LoggerName)
	t.Cleanup(func() {
		logger.InitLogger(oldLoggerName)
		logger.L().SetWriter(oldLoggerWriter)
		_ = logger.L().SetLevel(oldLoggerLevel)
	})
	loggerInstance := logger.L()
	oldWriter, oldLevel := loggerInstance.GetWriter(), loggerInstance.GetLevel()
	t.Cleanup(func() {
		rootInfo, getter.DefaultLocalStore = oldRoot, oldStore
		getter.SetKSCloudAPIConnector(oldConnector)
		cautils.SetDiscoveredCloudURLs("", "")
		loggerInstance.SetWriter(oldWriter)
		_ = loggerInstance.SetLevel(oldLevel)
	})
	rootInfo.DiscoveryServerURL = server.URL
	getter.DefaultLocalStore = t.TempDir()
	path := filepath.Join(getter.DefaultLocalStore, "config.json")
	require.NoError(t, os.WriteFile(path, []byte(malformed), 0o600))
	output, err := os.CreateTemp(t.TempDir(), "discovery-log-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = output.Close() })
	loggerInstance.SetWriter(output)
	require.NoError(t, loggerInstance.SetLevel(helpers.ErrorLevel.String()))

	require.NoError(t, initEnvironment(context.Background()))
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, malformed, string(saved))
	tenant := cautils.NewLocalConfig("", "", "", "")
	require.Equal(t, apiURL, tenant.GetCloudAPIURL())
	require.Equal(t, reportURL, tenant.GetCloudReportURL())
	settingsLog, err := os.ReadFile(output.Name())
	require.NoError(t, err)
	require.Contains(t, string(settingsLog), "backend settings apply to this run only")
	require.Contains(t, string(settingsLog), "Pass --server again on later runs")
	require.Contains(t, string(settingsLog), "failed to update cached config")
}
