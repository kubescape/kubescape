package ksinit

import (
	"os"
	"path/filepath"
	"time"

	spdxv1beta1 "github.com/kubescape/storage/pkg/generated/clientset/versioned/typed/softwarecomposition/v1beta1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// CreateKsObjectConnection initializes a KS object connection, shared by mcpserver and httphandler.
// kubeContext is the kubeconfig context the rest of the process was told to use
// (--kube-context, KS_CONTEXT); empty means the kubeconfig's current-context.
func CreateKsObjectConnection(namespace string, maxElapsedTime time.Duration, kubeContext string) (spdxv1beta1.SpdxV1beta1Interface, error) {
	cfg, err := restConfig(kubeContext)
	if err != nil {
		return nil, err
	}

	// Disable client-side rate limiting. Zero would select client-go's default
	// of 5 requests per second.
	cfg.QPS = -1
	cfg.RateLimiter = nil
	// force GRPC
	cfg.AcceptContentTypes = "application/vnd.kubernetes.protobuf"
	cfg.ContentType = "application/vnd.kubernetes.protobuf"

	return spdxv1beta1.NewForConfig(cfg)
}

// inClusterConfig is rest.InClusterConfig; tests replace it to run as if in a pod.
var inClusterConfig = rest.InClusterConfig

// restConfig resolves the cluster the storage client talks to the way kubectl
// and the scanner's own clients do, so storage reads always come from the same
// cluster as the scans next to them:
//   - KUBECONFIG naming one file loads that file, which must exist;
//   - KUBECONFIG naming a list of files (os.PathListSeparator) merges them;
//   - otherwise the kubeconfig under the home directory is used;
//   - kubeContext, when set, replaces the kubeconfig's current-context.
//
// A KUBECONFIG is never replaced by the in-cluster configuration: its error,
// including one for listed files that are all missing, is returned. Without
// KUBECONFIG, the in-cluster configuration is used when there is no home
// kubeconfig, and when the home kubeconfig is unusable and no kubeContext was
// selected; a selected kubeContext that the home kubeconfig cannot provide is
// reported instead of silently using the pod's own cluster.
//
// os.UserHomeDir resolves USERPROFILE on Windows (where HOME is normally not
// set at all) and reports an error when there is no home directory to resolve;
// the file-based lookup is then skipped entirely rather than resolving
// ".kube/config" against the current working directory.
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
			return inClusterConfig()
		}
		rules.Precedence = []string{filepath.Join(home, ".kube", "config")}
	}

	// Load and build without clientcmd's deferred loader, which would quietly
	// substitute the in-cluster configuration for an empty one.
	raw, err := rules.Load()
	if err == nil && kubeconfig == "" && clientcmdapi.IsConfigEmpty(raw) {
		return inClusterConfig()
	}
	var cfg *rest.Config
	if err == nil {
		cfg, err = clientcmd.NewNonInteractiveClientConfig(*raw, kubeContext, &clientcmd.ConfigOverrides{}, rules).ClientConfig()
	}
	if err != nil && kubeconfig == "" && kubeContext == "" {
		if inCluster, inClusterErr := inClusterConfig(); inClusterErr == nil {
			return inCluster, nil
		}
	}
	return cfg, err
}
