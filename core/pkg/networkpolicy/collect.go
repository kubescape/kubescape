package networkpolicy

import (
	"context"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
)

// CollectUnsupportedPolicies lists CNI policy kinds advertised in a discovery
// snapshot. A failure discovering one API group does not invalidate the others.
// Namespace restricts namespaced kinds only.
func CollectUnsupportedPolicies(ctx context.Context, dyn dynamic.Interface, lists []*metav1.APIResourceList, discoveryErr error, namespace string) UnsupportedPolicies {
	var result UnsupportedPolicies
	failedGroups, partial := discovery.GroupDiscoveryFailedErrorGroups(discoveryErr)
	for _, source := range knownSources {
		state := SourceAbsent
		if discoveryErr != nil && !partial {
			state = sourceError(discoveryErr)
		}
		for gv, err := range failedGroups {
			if gv.Group == source.Group {
				state = sourceError(err)
				if state == SourceFailed {
					break
				}
			}
		}
		gvr, resource := discoveredPolicyResource(lists, failedGroups, source)
		if resource != nil {
			state = SourceFailed
			if dyn != nil && resource.Namespaced != source.ClusterScoped && slices.Contains(resource.Verbs, "list") {
				state = listPolicySource(ctx, dyn, gvr, namespace, source, &result)
			}
		}
		result.Sources = append(result.Sources, SourceStatus{Source: source, State: state})
	}
	return result
}

func discoveredPolicyResource(lists []*metav1.APIResourceList, failed map[schema.GroupVersion]error, source PolicySource) (schema.GroupVersionResource, *metav1.APIResource) {
	for _, list := range lists {
		if list == nil {
			continue
		}
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil || gv.Group != source.Group {
			continue
		}
		if _, stale := failed[gv]; stale {
			continue
		}
		for i := range list.APIResources {
			r := &list.APIResources[i]
			if r.Kind == source.Kind && !strings.Contains(r.Name, "/") {
				return gv.WithResource(r.Name), r
			}
		}
	}
	return schema.GroupVersionResource{}, nil
}

func sourceError(err error) SourceState {
	if apierrors.IsForbidden(err) {
		return SourceForbidden
	}
	return SourceFailed
}

func listPolicySource(ctx context.Context, dyn dynamic.Interface, gvr schema.GroupVersionResource, namespace string, source PolicySource, result *UnsupportedPolicies) SourceState {
	client := dyn.Resource(gvr)
	var scoped dynamic.ResourceInterface = client
	if !source.ClusterScoped {
		scoped = client.Namespace(namespace)
	}
	options := metav1.ListOptions{Limit: 500}
	for {
		page, err := scoped.List(ctx, options)
		if err != nil || page == nil {
			if options.Continue != "" {
				return SourceIncomplete
			}
			return sourceError(err)
		}
		for i := range page.Items {
			obj := &page.Items[i]
			result.Policies = append(result.Policies, UnsupportedPolicy{Source: source, Namespace: obj.GetNamespace(), Name: obj.GetName()})
		}
		if page.GetContinue() == "" {
			return SourceChecked
		}
		if page.GetContinue() == options.Continue {
			return SourceIncomplete
		}
		options.Continue = page.GetContinue()
	}
}
