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

// labelSelectorContextKinds lists, by API group and Kind, the objects a
// control joins on to decide a verdict about a workload, and which rarely
// carry the workload's own labels: the RBAC objects behind its permissions
// (C-0272) and the network policies that select its pods (C-0260).
// --label-selector narrows which workloads are scanned and reported, but
// sending it to these LISTs dropped the context and flipped verdicts: a
// cluster-admin workload passed C-0272 and a workload covered by a
// NetworkPolicy failed C-0260. The group is part of the key, so a custom
// resource that reuses one of these names is still filtered.
var labelSelectorContextKinds = map[groupName]struct{}{
	{"", "serviceaccount"}:                              {},
	{"rbac.authorization.k8s.io", "role"}:               {},
	{"rbac.authorization.k8s.io", "clusterrole"}:        {},
	{"rbac.authorization.k8s.io", "rolebinding"}:        {},
	{"rbac.authorization.k8s.io", "clusterrolebinding"}: {},
	{"networking.k8s.io", "networkpolicy"}:              {},
	{"cilium.io", "ciliumnetworkpolicy"}:                {},
	{"cilium.io", "ciliumclusterwidenetworkpolicy"}:     {},
}

// labelSelectorContextResources names the same objects by API group and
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
	_, ok := labelSelectorContextKinds[groupName{group, strings.ToLower(kind)}]
	return ok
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

// applyLabelSelectorContext adds to context the IDs of collected objects of a
// context kind (see labelSelectorContextKinds) whose labels labelSelector does
// not match. Controls still read them, but like kind-filter context they are
// dropped from the results, the catalog and the namespace counts, so the
// selector still decides what is reported. Objects the selector matches are
// scan targets as before. The updated context is returned; it is unchanged
// when labelSelector is empty.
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
