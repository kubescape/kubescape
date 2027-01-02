package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
)

// Inventory is the union of binding, step and exclusion dependencies, before
// response filtering. A permission on Secrets does not require reading Secrets.
func scenarioInventory(defs []attackscenario.Definition) map[string]bool {
	needs := map[string]bool{}
	add := func(names ...string) {
		for _, name := range names {
			needs[name] = true
		}
	}
	rbac := func() { add("roles", "clusterroles", "rolebindings", "clusterrolebindings") }
	controllers := func() { add("deployments", "statefulsets", "daemonsets", "replicasets", "cronjobs") }
	routes := func() { add("gateways", "httproutes", "grpcroutes") }
	var visit func(map[string]any)
	visit = func(expr map[string]any) {
		fact, _ := expr["fact"].(string)
		switch fact {
		case "rbac.directlyAllows", "rbac.anySubjectAllows":
			rbac()
		case "controller.generatedIdentity":
			rbac()
			add("serviceaccounts", "customresourcedefinitions")
			routes()
		case "rbac.directEscalationAllows":
			rbac()
			add("serviceaccounts")
		case "identity.token":
			add("pods", "serviceaccounts")
		case "crd.schemaField":
			add("customresourcedefinitions")
		case "admission.mutationConfigured":
			// Admission matching checks which workload versions are served.
			controllers()
			add("pods", "jobs")
			if expr["mechanism"] == "native-policy" {
				add("mutatingadmissionpolicies", "namespaces")
			} else {
				add("mutatingwebhookconfigurations")
			}
		case "workload.templateServiceAccountAllows":
			controllers()
			rbac()
			add("serviceaccounts")
		case "workload.templateCapability":
			controllers()
			add("pods", "jobs")
			if mode, _ := expr["mode"].(string); strings.Contains(mode, "secret-reader") {
				rbac()
				add("serviceaccounts")
			}
		case "posture.controlFailed":
			add("services")
		case "exposure.service", "exposure.serviceWithBackend":
			add("services", "ingresses", "namespaces", "pods", "referencegrants")
			routes()
		case "network.reaches":
			add("networkpolicies", "namespaces", "pods")
		case "apiregistration.serviceBackend":
			add("apiservices", "services")
		case "reference.crossNamespaceWithoutGrant":
			routes()
			add("customresourcedefinitions", "services", "configmaps", "secrets", "referencegrants")
		case "controller.localResourceReference":
			routes()
			add("customresourcedefinitions")
		case "vulnerability.workload", "heuristic.exploitableVulnerability":
			controllers()
			add("pods", "jobs")
		}
		for _, key := range []string{"all", "any"} {
			children, _ := expr[key].([]any)
			for _, child := range children {
				if sub, ok := child.(map[string]any); ok {
					visit(sub)
				}
			}
		}

	}
	for _, def := range defs {
		for _, b := range def.Bind {
			switch b.From {
			case "rbac.namespaces":
				add("namespaces")
			case "rbac.serviceAccounts":
				add("serviceaccounts")
			case "rbac.subjects", "rbac.subjectIdentities":
				rbac()
			case "workloads.controllers":
				controllers()
			case "crd.namespacedKinds":
				add("customresourcedefinitions")
			case "network.podDeclaredPortFlows":
				add("pods")
			case "posture.serviceControls":
				add("services")
			}
		}
		for _, step := range def.Steps {
			visit(step.Require)
		}
		for _, expr := range def.Exclude {
			visit(expr)
		}
	}
	return needs
}

// Only policies with a named parameter binding need a parameter inventory.
// The collection loops still restrict requests to the supported GVRs.
func addNativeParameterNeeds(needs map[string]bool, resources map[string]workloadinterface.IMetadata) {
	bound := map[string]bool{}
	params := map[string]schema.GroupVersionResource{}
	for _, obj := range resources {
		data := obj.GetObject()
		switch obj.GetKind() {
		case "MutatingAdmissionPolicyBinding":
			name, _, _ := unstructured.NestedString(data, "spec", "policyName")
			ref, _, _ := unstructured.NestedString(data, "spec", "paramRef", "name")
			if name != "" && ref != "" {
				bound[name] = true
			}
		case "MutatingAdmissionPolicy":
			version, _, _ := unstructured.NestedString(data, "spec", "paramKind", "apiVersion")
			kind, _, _ := unstructured.NestedString(data, "spec", "paramKind", "kind")
			gv, err := schema.ParseGroupVersion(version)
			if err == nil && gv.Version != "" && kind != "" {
				params[obj.GetName()], _ = meta.UnsafeGuessKindToResource(gv.WithKind(kind))
			}
		}
	}
	supported := slices.Concat(attackScenarioCoreGVRs, attackScenarioOptionalGVRs)
	for name, gvr := range params {
		if !bound[name] {
			continue
		}
		for _, candidate := range supported {
			if candidate.GroupResource() == gvr.GroupResource() {
				needs[candidate.Resource] = true
				break
			}
		}
	}
}

// Reference checks need target identities only. Do not negotiate a fallback
// to full Secret objects if the API cannot serve partial metadata.
func collectScenarioSecretNames(ctx context.Context, client rest.Interface, resources map[string]workloadinterface.IMetadata) error {
	if client == nil {
		return fmt.Errorf("secret metadata client unavailable")
	}
	raw, err := client.Get().AbsPath("/api/v1/secrets").SetHeader("Accept", "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1").DoRaw(ctx)
	if err != nil {
		return err
	}
	var list metav1.PartialObjectMetadataList
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	if list.APIVersion != "meta.k8s.io/v1" || list.Kind != "PartialObjectMetadataList" || list.Continue != "" {
		return fmt.Errorf("incomplete Secret metadata list")
	}
	for _, item := range list.Items {
		w := workloadinterface.NewWorkloadObj(map[string]any{"kind": "Secret", "apiVersion": "v1", "metadata": map[string]any{"name": item.Name, "namespace": item.Namespace}})
		resources[w.GetID()] = w
	}
	return nil
}
