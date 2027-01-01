package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/go-logr/logr/funcr"
	v1 "github.com/kubescape/backend/pkg/client/v1"
	"github.com/kubescape/backend/pkg/servicediscovery"
	sdClientV2 "github.com/kubescape/backend/pkg/servicediscovery/v2"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/go-logger/iconlogger"
	"github.com/kubescape/go-logger/zaplogger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
)

var isTerminal = isatty.IsTerminal

// resolveLoggerName settles which logger to make: the one asked for, otherwise
// one that fits a terminal or a pipe on standard output.
func resolveLoggerName() {
	if rootInfo.LoggerName == "" {
		if l := strings.TrimSpace(os.Getenv("KS_LOGGER_NAME")); l != "" {
			rootInfo.LoggerName = l
		} else {
			if isTerminal(os.Stdout.Fd()) {
				rootInfo.LoggerName = iconlogger.LoggerName
			} else {
				rootInfo.LoggerName = zaplogger.LoggerName
			}
		}
	}
}

func initLogger() {
	resolveLoggerName()
	logger.InitLogger(rootInfo.LoggerName)
	initControllerRuntimeLogger()
}

// initControllerRuntimeLogger gives controller-runtime a logger. Until it has
// one, controller-runtime discards what it logs and, once the process is 30
// seconds old, prints a "log.SetLogger(...) was never called" notice with a
// goroutine stack trace to stderr the first time it logs. k8sinterface logs
// through it when it finds no kubeconfig, so a scan of local files that took
// more than 30 seconds to reach that point printed a trace that looks like a
// crash. Its lines go to the debug log instead.
func initControllerRuntimeLogger() {
	ctrllog.SetLogger(funcr.New(func(prefix, args string) {
		logger.L().Debug("controller-runtime", helpers.String("log", strings.TrimSpace(prefix+" "+args)))
	}, funcr.Options{}))
}

func initLoggerLevel(cmd *cobra.Command) error {
	loggerExplicit := false
	if cmd != nil {
		// Persistent flags are parsed on the root while traversing to the subcommand.
		// cmd.Flag("logger") on a child can be a merged copy that never gets Changed=true;
		// the root flag holds the authoritative parse state (see cobra Traverse + ParseFlags).
		r := cmd.Root()
		if lf := r.Flag("logger"); lf != nil {
			loggerExplicit = lf.Changed
		} else if lf := cmd.Flag("logger"); lf != nil {
			loggerExplicit = lf.Changed
		}
	}
	if !loggerExplicit && rootInfo.Logger == helpers.InfoLevel.String() {
		if l := strings.TrimSpace(os.Getenv("KS_LOGGER")); l != "" {
			rootInfo.Logger = l
		}
	}

	level := strings.ToLower(strings.TrimSpace(rootInfo.Logger))
	if logger.L().LoggerName() == zaplogger.LoggerName && level == "success" {
		level = "info"
	}

	if err := logger.L().SetLevel(level); err != nil {
		return fmt.Errorf("supported levels: %s: %w", strings.Join(helpers.SupportedLevels(), "/"), err)
	}
	rootInfo.Logger = level
	return nil
}

func initCacheDir(cmd *cobra.Command) {
	cacheDirExplicit := false
	if cmd != nil {
		// Persistent flags are parsed on the root while traversing to the subcommand.
		// cmd.Flag("cache-dir") on a child can be a merged copy that never gets Changed=true;
		// the root flag holds the authoritative parse state (see cobra Traverse + ParseFlags).
		r := cmd.Root()
		if f := r.Flag("cache-dir"); f != nil {
			cacheDirExplicit = f.Changed
		} else if f := cmd.Flag("cache-dir"); f != nil {
			cacheDirExplicit = f.Changed
		}
	}
	if !cacheDirExplicit {
		if cacheDir := strings.TrimSpace(os.Getenv("KS_CACHE_DIR")); cacheDir != "" {
			getter.DefaultLocalStore = cacheDir
			logger.L().Debug("cache dir updated", helpers.String("path", getter.DefaultLocalStore))
		}
	} else {
		getter.DefaultLocalStore = rootInfo.CacheDir
		logger.L().Debug("cache dir updated", helpers.String("path", getter.DefaultLocalStore))
	}
}
func initEnvironment(ctx context.Context) error {
	if rootInfo.DiscoveryServerURL == "" {
		return nil
	}

	logger.L().Debug("fetching URLs from service discovery server", helpers.String("server", rootInfo.DiscoveryServerURL))

	client, err := sdClientV2.NewServiceDiscoveryClientV2(rootInfo.DiscoveryServerURL)
	if err != nil {
		return fmt.Errorf("failed to create service discovery client for %q: %w", rootInfo.DiscoveryServerURL, err)
	}

	services, err := servicediscovery.GetServices(
		client,
	)

	if err != nil {
		return fmt.Errorf("failed to get services from server %q: %w", rootInfo.DiscoveryServerURL, err)
	}

	logger.L().Debug("configuring service discovery URLs", helpers.String("cloudAPIURL", services.GetApiServerUrl()), helpers.String("cloudReportURL", services.GetReportReceiverHttpUrl()))

	tenant := cautils.GetTenantConfig(ctx, "", "", "", "", nil)
	if services.GetApiServerUrl() != "" {
		tenant.GetConfigObj().CloudAPIURL = services.GetApiServerUrl()
	}
	if services.GetReportReceiverHttpUrl() != "" {
		tenant.GetConfigObj().CloudReportURL = services.GetReportReceiverHttpUrl()
	}

	if err = tenant.UpdateCachedConfig(); err != nil {
		logger.L().Error("service discovery succeeded but failed to update cached config. The backend settings apply to this run only. Pass --server again on later runs until the cache can be saved", helpers.Error(err))
		// The selection could not be saved, so keep it for this run: a later
		// load of the unreadable cache would otherwise fall back to the
		// cluster ConfigMap's URLs and could send a scan to another backend.
		cautils.SetDiscoveredCloudURLs(services.GetApiServerUrl(), services.GetReportReceiverHttpUrl())
	}

	ksCloud, err := v1.NewKSCloudAPI(
		services.GetApiServerUrl(),
		services.GetReportReceiverHttpUrl(),
		"",
		"",
	)
	if err != nil {
		return fmt.Errorf("failed to create KS Cloud client: %w", err)
	}

	getter.SetKSCloudAPIConnector(ksCloud)
	return nil
}
