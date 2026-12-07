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

// labelSelectorContextKinds lists the kinds a control joins on to decide a
// verdict about a workload, and which rarely carry the workload's own labels:
// the RBAC objects behind its permissions (C-0272) and the network policies
// that select its pods (C-0260). --label-selector narrows which workloads are
// scanned and reported, but sending it to these LISTs dropped the context and
// flipped verdicts: a cluster-admin workload passed C-0272 and a workload
// covered by a NetworkPolicy failed C-0260.
var labelSelectorContextKinds = map[string]struct{}{
	"serviceaccount":                 {},
	"role":                           {},
	"clusterrole":                    {},
	"rolebinding":                    {},
	"clusterrolebinding":             {},
	"networkpolicy":                  {},
	"ciliumnetworkpolicy":            {},
	"ciliumclusterwidenetworkpolicy": {},
}

// labelSelectorContextResources names the same kinds by resource, for a query
// whose Kind the resolver could not name.
var labelSelectorContextResources = map[string]struct{}{
	"serviceaccounts":                  {},
	"roles":                            {},
	"clusterroles":                     {},
	"rolebindings":                     {},
	"clusterrolebindings":              {},
	"networkpolicies":                  {},
	"ciliumnetworkpolicies":            {},
	"ciliumclusterwidenetworkpolicies": {},
}

// isLabelSelectorContextKind reports whether objects of kind are kept as
// evaluation context when --label-selector does not match them.
func isLabelSelectorContextKind(kind string) bool {
	_, ok := labelSelectorContextKinds[strings.ToLower(kind)]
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
	if qr.Kind != "" {
		if isLabelSelectorContextKind(qr.Kind) {
			return ""
		}
		return labelSelector
	}
	_, _, resource := k8sinterface.StringToResourceGroup(qr.GroupVersionResourceTriplet)
	if _, ok := labelSelectorContextResources[strings.ToLower(resource)]; ok {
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
		if !isLabelSelectorContextKind(res.GetKind()) {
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
