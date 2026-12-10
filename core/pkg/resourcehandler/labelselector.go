package resourcehandler

import (
	"fmt"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

// labelSelectorContextResources names the RBAC and policy objects by API group and
// resource, for a query whose Kind the resolver could not name.
var labelSelectorContextResources = map[groupName]struct{}{
	{"", "serviceaccounts"}:                              {},
	{"rbac.authorization.k8s.io", "roles"}:               {},
	{"rbac.authorization.k8s.io", "clusterroles"}:        {},
	{"rbac.authorization.k8s.io", "rolebindings"}:        {},
	{"rbac.authorization.k8s.io", "clusterrolebindings"}: {},
	{"networking.k8s.io", "networkpolicies"}:             {},
	{"cilium.io", "ciliumnetworkpolicies"}:               {},
	{"cilium.io", "ciliumclusterwidenetworkpolicies"}:    {},
}

// groupName is an API group with a lower-case Kind or resource name.
type groupName struct{ group, name string }

// isLabelSelectorContextKind reports whether objects of kind in group are kept
// as evaluation context when --label-selector does not match them.
func isLabelSelectorContextKind(group, kind string) bool {
	kind = strings.ToLower(kind)
	rbacGroup, rbac := rbacContextGroups[kind]
	_, policy := networkPolicyContextKinds[groupName{group, kind}]
	return (rbac && rbacGroup == group) || policy
}

// labelSelectorForQuery returns the label selector to send with the LIST for
// qr. Context kinds are listed without it, so the objects a control joins on
// are available whatever labels they carry; applyLabelSelectorContext then
// keeps the ones the selector does not match out of the report.
func labelSelectorForQuery(qr QueryableResource, labelSelector string) string {
	if labelSelector == "" {
		return ""
	}
	group, _, resource := k8sinterface.StringToResourceGroup(qr.GroupVersionResourceTriplet)
	if qr.Kind != "" {
		if isLabelSelectorContextKind(group, qr.Kind) {
			return ""
		}
		return labelSelector
	}
	if _, ok := labelSelectorContextResources[groupName{group, strings.ToLower(resource)}]; ok {
		return ""
	}
	return labelSelector
}

// applyLabelSelectorContext adds the IDs of context objects whose labels do
// not match labelSelector. Controls still read them during evaluation. The
// shared context set excludes them from results, the catalog and namespace
// counts. An empty selector leaves the context unchanged.
func applyLabelSelectorContext(allResources map[string]workloadinterface.IMetadata, labelSelector string, context map[string]struct{}) (map[string]struct{}, error) {
	if labelSelector == "" {
		return context, nil
	}
	selector, err := labels.Parse(labelSelector)
	if err != nil {
		return context, fmt.Errorf("invalid label selector %q: %w", labelSelector, err)
	}

	added := 0
	for id, res := range allResources {
		group, _ := k8sinterface.SplitApiVersion(res.GetApiVersion())
		if !isLabelSelectorContextKind(group, res.GetKind()) {
			continue
		}
		if _, already := context[id]; already {
			continue
		}
		objLabels, _, err := unstructured.NestedStringMap(res.GetObject(), "metadata", "labels")
		if err == nil && selector.Matches(labels.Set(objLabels)) {
			continue
		}
		if context == nil {
			context = make(map[string]struct{})
		}
		context[id] = struct{}{}
		added++
	}
	if added > 0 {
		logger.L().Debug("label selector kept non-matching objects as evaluation context",
			helpers.Int("count", added),
			helpers.String("labelSelector", labelSelector),
		)
	}
	return context, nil
}
