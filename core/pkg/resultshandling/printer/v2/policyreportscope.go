package printer

import (
	"reflect"
	"sync"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/kustomize/kyaml/openapi"
	kyaml "sigs.k8s.io/kustomize/kyaml/yaml"
)

// isNamespaceScopedKind reports whether a manifest of this apiVersion and kind
// is namespaced, and whether its scope is known at all, without a cluster.
//
// Built-in kinds are looked up in builtinKindScopes, which follows the
// Kubernetes version client-go is built for. kyaml's bundled OpenAPI data
// (Kubernetes v1.21.2) is the fallback for anything client-go does not know.
func isNamespaceScopedKind(apiVersion, kind string) (namespaced, found bool) {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err == nil {
		if namespaced, found := builtinKindScopes()[gv.WithKind(kind).GroupKind()]; found {
			return namespaced, true
		}
	}
	return openapi.IsNamespaceScoped(kyaml.TypeMeta{APIVersion: apiVersion, Kind: kind})
}

// builtinKindScopes maps each built-in group and kind to whether it is
// namespaced. A kind keeps its scope across API versions, so the version is
// left out.
//
// The scopes come from the typed clientset: a namespaced resource's getter
// takes the namespace (CoreV1().Pods(namespace)) and a cluster-scoped one
// takes nothing (CoreV1().Nodes()). The getter's Get method returns the Go
// type, which the client-go scheme maps to its group and kind.
var builtinKindScopes = sync.OnceValue(func() map[schema.GroupKind]bool {
	scopes := map[schema.GroupKind]bool{}
	clientset := reflect.TypeFor[kubernetes.Interface]()
	for i := range clientset.NumMethod() {
		groupClient := clientset.Method(i).Type
		if groupClient.NumIn() != 0 || groupClient.NumOut() != 1 || groupClient.Out(0).Kind() != reflect.Interface {
			continue
		}
		resources := groupClient.Out(0)
		for j := range resources.NumMethod() {
			getter := resources.Method(j).Type
			if getter.NumOut() != 1 || getter.Out(0).Kind() != reflect.Interface {
				continue
			}
			var namespaced bool
			switch {
			case getter.NumIn() == 0:
				namespaced = false
			case getter.NumIn() == 1 && getter.In(0).Kind() == reflect.String:
				namespaced = true
			default:
				continue
			}
			get, ok := getter.Out(0).MethodByName("Get")
			if !ok || get.Type.NumOut() != 2 || get.Type.Out(0).Kind() != reflect.Pointer {
				continue
			}
			obj, ok := reflect.New(get.Type.Out(0).Elem()).Interface().(runtime.Object)
			if !ok {
				continue
			}
			gvks, _, err := scheme.Scheme.ObjectKinds(obj)
			if err != nil {
				continue
			}
			for _, gvk := range gvks {
				scopes[gvk.GroupKind()] = namespaced
			}
		}
	}
	return scopes
})
