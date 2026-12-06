package resourcehandler

import (
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	FieldSelectorsSeparator         = ","
	FieldSelectorsEqualsOperator    = "=="
	FieldSelectorsNotEqualsOperator = "!="
)

// splitNamespaces parses a comma-separated namespace list (as passed to
// --include-namespaces / --exclude-namespaces) into a deduplicated slice.
// Empty entries, surrounding whitespace, and duplicate values are dropped.
func splitNamespaces(s string) []string {
	if s == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			if _, exists := seen[v]; !exists {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}

type IFieldSelector interface {
	// GetNamespacesSelectors returns one field selector per LIST query, or nil
	// if the namespace filter cannot be applied safely.
	GetNamespacesSelectors(*schema.GroupVersionResource, *bool) []string
	// GetNamespaceScopedQueries returns the namespaces whose namespaced
	// collection endpoint the scan may address directly for this resource,
	// or nil when collection must stay cluster-scoped. Addressing
	// /apis/<gv>/namespaces/<ns>/<resource> returns the same objects a
	// cluster-scoped LIST filtered by metadata.namespace does, but Kubernetes
	// authorizes it against a namespaced Role rather than requiring a
	// ClusterRole.
	GetNamespaceScopedQueries(*schema.GroupVersionResource, *bool) []string
	GetClusterScope(*schema.GroupVersionResource) bool
	// AllowsNamespace reports whether the given resource identity and namespace
	// are permitted by the selector. For cluster-scoped resources, it returns true
	// (except for the "namespaces" resource itself, where namespace/name is filtered).
	// For namespaced resources, it checks whether the namespace is allowed.
	AllowsNamespace(resource *schema.GroupVersionResource, namespace string, namespaced *bool) bool
}

type EmptySelector struct {
}

func (es *EmptySelector) GetNamespacesSelectors(resource *schema.GroupVersionResource, namespaced *bool) []string {
	return []string{""} //
}

func (es *EmptySelector) GetNamespaceScopedQueries(*schema.GroupVersionResource, *bool) []string {
	return nil
}

func (es *EmptySelector) GetClusterScope(*schema.GroupVersionResource) bool {
	return true
}

func (es *EmptySelector) AllowsNamespace(resource *schema.GroupVersionResource, namespace string, namespaced *bool) bool {
	return true
}

type ExcludeSelector struct {
	namespace string
}

func NewExcludeSelector(ns string) *ExcludeSelector {
	return &ExcludeSelector{namespace: ns}
}

func (es *ExcludeSelector) GetClusterScope(resource *schema.GroupVersionResource) bool {
	// for selector, 'namespace' is in Namespaced scope
	return isCoreNamespaceResource(resource)
}

// GetNamespaceScopedQueries always returns nil: excluding namespaces means
// collecting every other one, which needs the cluster-scoped collection and so
// cannot be expressed as a bounded set of namespaced queries.
func (es *ExcludeSelector) GetNamespaceScopedQueries(*schema.GroupVersionResource, *bool) []string {
	return nil
}

func (es *ExcludeSelector) AllowsNamespace(resource *schema.GroupVersionResource, namespace string, namespaced *bool) bool {
	excluded := splitNamespaces(es.namespace)
	if len(excluded) == 0 {
		return true
	}
	if isCoreNamespaceResource(resource) {
		for _, ex := range excluded {
			if namespace == ex {
				return false
			}
		}
		return true
	}
	if !isNamespacedTarget(resource, namespaced) {
		return true
	}
	for _, ex := range excluded {
		if namespace == ex {
			return false
		}
	}
	return true
}

type IncludeSelector struct {
	namespace string
}

func NewIncludeSelector(ns string) *IncludeSelector {
	return &IncludeSelector{namespace: ns}
}

func (is *IncludeSelector) GetClusterScope(resource *schema.GroupVersionResource) bool {
	// for selector, 'namespace' is in Namespaced scope
	return isCoreNamespaceResource(resource)
}

// GetNamespaceScopedQueries returns the included namespaces when the resource is
// namespaced, so collection can address each namespace's own endpoint. A
// cluster-scoped resource, and the Namespace kind itself (which the include
// selector narrows by metadata.name on a cluster-scoped collection), keep the
// cluster-scoped query and return nil.
func (is *IncludeSelector) GetNamespaceScopedQueries(resource *schema.GroupVersionResource, namespaced *bool) []string {
	if !isNamespacedTarget(resource, namespaced) {
		return nil
	}
	return splitNamespaces(is.namespace)
}

func (is *IncludeSelector) AllowsNamespace(resource *schema.GroupVersionResource, namespace string, namespaced *bool) bool {
	included := splitNamespaces(is.namespace)
	if len(included) == 0 {
		return true
	}
	if isCoreNamespaceResource(resource) {
		for _, inc := range included {
			if namespace == inc {
				return true
			}
		}
		return false
	}
	if !isNamespacedTarget(resource, namespaced) {
		return true
	}
	for _, inc := range included {
		if namespace == inc {
			return true
		}
	}
	return false
}

func isCoreNamespaceResource(resource *schema.GroupVersionResource) bool {
	return resource != nil && resource.Group == "" && resource.Resource == "namespaces"
}

// The static scope table is keyed by resource plural. Its entry for core
// Namespaces cannot determine the scope of another group's namespaces resource.
func isCustomNamespaceResourceWithUnknownScope(resource *schema.GroupVersionResource, namespaced *bool) bool {
	return namespaced == nil && resource != nil && resource.Group != "" && resource.Resource == "namespaces"
}

// isNamespacedTarget reports whether resource is served under a namespaced
// endpoint, preferring the scope discovery reported and falling back to
// k8s-interface's static table when it did not.
func isNamespacedTarget(resource *schema.GroupVersionResource, namespaced *bool) bool {
	if isCoreNamespaceResource(resource) {
		return false
	}
	if namespaced != nil {
		return *namespaced
	}
	if resource != nil {
		return k8sinterface.IsResourceInNamespaceScope(resource.Resource)
	}
	return false
}

func (es *ExcludeSelector) GetNamespacesSelectors(resource *schema.GroupVersionResource, namespaced *bool) []string {
	fieldSelectors := ""
	for n := range strings.SplitSeq(es.namespace, FieldSelectorsSeparator) {
		n = strings.TrimSpace(n)
		if n != "" {
			if isCustomNamespaceResourceWithUnknownScope(resource, namespaced) {
				return nil
			}
			fieldSelectors = combineFieldSelectors(fieldSelectors, getNamespacesSelectorWithOptionalScope(resource, n, FieldSelectorsNotEqualsOperator, namespaced))
		}
	}
	return []string{fieldSelectors}

}

// GetNamespacesSelectors returns one field selector per query. An empty
// selector string requests an unfiltered LIST, while nil tells the collector
// that the requested namespace filter cannot be applied safely.
func (is *IncludeSelector) GetNamespacesSelectors(resource *schema.GroupVersionResource, namespaced *bool) []string {
	fieldSelectors := []string{}
	for n := range strings.SplitSeq(is.namespace, FieldSelectorsSeparator) {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if isCustomNamespaceResourceWithUnknownScope(resource, namespaced) {
			return nil
		}
		sel := getNamespacesSelectorWithOptionalScope(resource, n, FieldSelectorsEqualsOperator, namespaced)
		if sel == "" {
			// Cluster-scoped target: per-namespace filtering is meaningless, so a
			// single unfiltered query suffices. Returning one entry per namespace
			// would cause pullSingleResource to LIST the full cluster-scoped
			// collection N times and append duplicates to k8sResources[gvr].
			return []string{""}
		}
		fieldSelectors = append(fieldSelectors, sel)
	}
	if len(fieldSelectors) == 0 {
		// The value named no namespace, so it narrows nothing; fall back to the
		// unfiltered query rather than dropping the resource.
		return []string{""}
	}
	return fieldSelectors
}

func getNamespacesSelectorWithOptionalScope(resource *schema.GroupVersionResource, ns, operator string, namespaced *bool) string {
	return getNamespacesSelectorForScope(resource, ns, operator, isNamespacedTarget(resource, namespaced))
}

func getNamespacesSelectorForScope(resource *schema.GroupVersionResource, ns, operator string, namespaced bool) string {
	if ns == "" {
		return ""
	}
	if isCoreNamespaceResource(resource) {
		return getNameFieldSelectorString(ns, operator)
	}
	if namespaced {
		return getNamespaceFieldSelectorString(ns, operator)
	}
	return ""
}

func getNamespacesSelector(kind, ns, operator string) string {
	if ns == "" {
		return ""
	}

	if kind == "namespaces" || kind == "Namespace" {
		return getNameFieldSelectorString(ns, operator)
	}

	if k8sinterface.IsResourceInNamespaceScope(kind) {
		return getNamespaceFieldSelectorString(ns, operator)
	}

	return ""
}

func getNameFieldSelectorString(resourceName, operator string) string {
	return strings.Join([]string{"metadata.name", resourceName}, operator)
}

func getNamespaceFieldSelectorString(namespace, operator string) string {
	return strings.Join([]string{"metadata.namespace", namespace}, operator)
}

func combineFieldSelectors(selectors ...string) string {
	var nonEmptyStrings []string
	for i := range selectors {
		if selectors[i] != "" {
			nonEmptyStrings = append(nonEmptyStrings, selectors[i])
		}
	}
	return strings.Join(nonEmptyStrings, FieldSelectorsSeparator)
}
