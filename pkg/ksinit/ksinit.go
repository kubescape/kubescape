package ksinit

import (
	"os"
	"path/filepath"
	"time"

	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// CreateKsObjectConnection initializes a KS object connection, shared by mcpserver and httphandler.
// kubeContext is the kubeconfig context the rest of the process was told to use
// (--kube-context, KS_CONTEXT); empty means the kubeconfig's current-context.
func CreateKsObjectConnection(namespace string, maxElapsedTime time.Duration, kubeContext string) (spdxv1beta1.SpdxV1beta1Interface, error) {
	cfg, err := restConfig(kubeContext)
	if err != nil {
		return nil, err
	}

	// disable rate limiting
	cfg.QPS = 0
	cfg.RateLimiter = nil
	// force GRPC
	cfg.AcceptContentTypes = "application/vnd.kubernetes.protobuf"
	cfg.ContentType = "application/vnd.kubernetes.protobuf"

	return spdxv1beta1.NewForConfig(cfg)
}

// restConfig resolves the cluster the storage client talks to the way kubectl
// and the scanner's own clients do, so storage reads always come from the same
// cluster as the scans next to them:
//   - KUBECONFIG naming one file loads that file, which must exist;
//   - KUBECONFIG naming a list of files (os.PathListSeparator) merges them;
//   - otherwise the kubeconfig under the home directory is used;
//   - kubeContext, when set, replaces the kubeconfig's current-context.
//
// Without KUBECONFIG, a missing or unusable home kubeconfig falls back to the
// in-cluster configuration. os.UserHomeDir resolves USERPROFILE on Windows
// (where HOME is normally not set at all) and reports an error when there is no
// home directory to resolve; the file-based lookup is then skipped entirely
// rather than resolving ".kube/config" against the current working directory.
func restConfig(kubeContext string) (*rest.Config, error) {
	kubeconfig := os.Getenv("KUBECONFIG")
	rules := &clientcmd.ClientConfigLoadingRules{}
	switch paths := filepath.SplitList(kubeconfig); {
	case len(paths) == 1:
		rules.ExplicitPath = paths[0]
	case len(paths) > 1:
		rules.Precedence = paths
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return rest.InClusterConfig()
		}
		rules.Precedence = []string{filepath.Join(home, ".kube", "config")}
	}

	overrides := &clientcmd.ConfigOverrides{CurrentContext: kubeContext}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil && kubeconfig == "" {
		// Running in a cluster wins over an unusable home kubeconfig. Outside a
		// cluster, the in-cluster error only explains anything when no
		// kubeconfig was found at all; otherwise the kubeconfig's own error
		// (for example an unknown kubeContext) is the one to report.
		inCluster, inClusterErr := rest.InClusterConfig()
		if inClusterErr == nil || clientcmd.IsEmptyConfig(err) {
			return inCluster, inClusterErr
		}
	}
	return cfg, err
}
