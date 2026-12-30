package resourcehandler

import (
	"context"
	"errors"
	"slices"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// needsClusterNamespaces reports whether the output depends on which namespaces
// exist and the scan does not list all of them itself. The PolicyReport format
// puts the findings of an RBAC subject into the subject's namespace, which can be
// deleted while a binding still names it.
func needsClusterNamespaces(scanInfo *cautils.ScanInfo, session *cautils.OPASessionObj) bool {
	// --hide and --encrypt replace the names, so nothing can be compared with them.
	if session.SingleResourceScan != nil || scanInfo.Hide || scanInfo.EncryptionEnabled ||
		!slices.Contains(scanInfo.Formats(), printer.PolicyReportFormat) {
		return false
	}
	_, roleBindings := session.ListedGVRs["rbac.authorization.k8s.io/v1/rolebindings"]
	_, clusterRoleBindings := session.ListedGVRs["rbac.authorization.k8s.io/v1/clusterrolebindings"]
	if !roleBindings && !clusterRoleBindings {
		return false
	}
	// A label selector or a kind filter can leave out namespaces that the scan listed.
	return scanInfo.LabelSelector != "" || !newKindFilters(scanInfo).allows("Namespace") || !session.ListedGVRs["/v1/namespaces"]
}

// collectClusterNamespaces returns the names of all namespaces in the cluster, or
// no names if the list failed or is incomplete: every cluster has namespaces.
// It ignores the filters of the scan: a namespace they leave out still exists. The
// names are no scan targets.
func (k8sHandler *K8sResourceHandler) collectClusterNamespaces(ctx context.Context) map[string]struct{} {
	names := map[string]struct{}{}
	listed := 0
	namespaced := false
	failures, err := k8sHandler.pullSingleResourceInto(ctx, &schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}, "", "", &EmptySelector{}, &namespaced, func(namespace *unstructured.Unstructured) error {
		listed++
		if isTerminatingNamespace(namespace) {
			return nil
		}
		names[namespace.GetName()] = struct{}{}
		return nil
	})
	if err == nil && len(failures) > 0 {
		err = failures[0].err
	}
	if err == nil && listed == 0 {
		err = errors.New("the list is empty")
	}
	if err != nil {
		logger.L().Ctx(ctx).Warning("could not list all namespaces, a PolicyReport can name a namespace that does not exist", helpers.Error(err))
		return map[string]struct{}{}
	}
	return names
}

func isTerminatingNamespace(namespace *unstructured.Unstructured) bool {
	if namespace == nil {
		return false
	}
	if namespace.GetDeletionTimestamp() != nil {
		return true
	}
	phase, _, _ := unstructured.NestedString(namespace.Object, "status", "phase")
	return phase == "Terminating"
}
