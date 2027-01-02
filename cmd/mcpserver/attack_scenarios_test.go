package mcpserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

func attackScenarioTestListKinds() map[schema.GroupVersionResource]string {
	listKinds := make(map[schema.GroupVersionResource]string, len(attackScenarioCoreGVRs)+len(attackScenarioOptionalGVRs))
	kindNames := map[string]string{
		"roles":                           "RoleList",
		"clusterroles":                    "ClusterRoleList",
		"rolebindings":                    "RoleBindingList",
		"clusterrolebindings":             "ClusterRoleBindingList",
		"serviceaccounts":                 "ServiceAccountList",
		"services":                        "ServiceList",
		"pods":                            "PodList",
		"namespaces":                      "NamespaceList",
		"ingresses":                       "IngressList",
		"networkpolicies":                 "NetworkPolicyList",
		"deployments":                     "DeploymentList",
		"statefulsets":                    "StatefulSetList",
		"daemonsets":                      "DaemonSetList",
		"replicasets":                     "ReplicaSetList",
		"cronjobs":                        "CronJobList",
		"jobs":                            "JobList",
		"secrets":                         "SecretList",
		"configmaps":                      "ConfigMapList",
		"customresourcedefinitions":       "CustomResourceDefinitionList",
		"mutatingwebhookconfigurations":   "MutatingWebhookConfigurationList",
		"apiservices":                     "APIServiceList",
		"gateways":                        "GatewayList",
		"httproutes":                      "HTTPRouteList",
		"grpcroutes":                      "GRPCRouteList",
		"referencegrants":                 "ReferenceGrantList",
		"mutatingadmissionpolicies":       "MutatingAdmissionPolicyList",
		"mutatingadmissionpolicybindings": "MutatingAdmissionPolicyBindingList",
	}
	for _, gvr := range append(append([]schema.GroupVersionResource{}, attackScenarioCoreGVRs...), attackScenarioOptionalGVRs...) {
		if lk, ok := kindNames[gvr.Resource]; ok {
			listKinds[gvr] = lk
		} else {
			listKinds[gvr] = gvr.Resource + "List"
		}
	}
	for _, ver := range mutatingAdmissionPolicyVersions {
		for _, resName := range mutatingAdmissionPolicyResources {
			gvr := schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: ver, Resource: resName}
			listKinds[gvr] = kindNames[resName]
		}
	}
	return listKinds
}

func newAttackScenarioTestServerWithFakeClient(t *testing.T, objects ...runtime.Object) (*KubescapeMcpserver, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), attackScenarioTestListKinds(), objects...)
	ksServer := &KubescapeMcpserver{
		s: server.NewMCPServer(
			"kubescape-test",
			"test",
			server.WithToolCapabilities(false),
			server.WithRecovery(),
		),
		k8sClient: &k8sinterface.KubernetesApi{
			DynamicClient: dyn,
		},
	}
	createAttackScenarioTools(ksServer)
	return ksServer, dyn
}

func newAttackScenarioTestServer(t *testing.T, objects ...runtime.Object) *KubescapeMcpserver {
	t.Helper()
	ksServer, _ := newAttackScenarioTestServerWithFakeClient(t, objects...)
	return ksServer
}

func decodeToolJSON(t *testing.T, ksServer *KubescapeMcpserver, toolName string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	res := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, toolName, args))
	if res.IsError {
		return nil, true
	}
	var out map[string]any
	require.Len(t, res.Content, 1)
	text := res.Content[0]
	rawBytes, err := json.Marshal(text)
	require.NoError(t, err)
	var envelope struct {
		Text string `json:"text"`
	}
	require.NoError(t, json.Unmarshal(rawBytes, &envelope))
	require.NoError(t, json.Unmarshal([]byte(envelope.Text), &out))
	return out, false
}

func TestListAttackScenarios_CatalogAndFilters(t *testing.T) {
	ksServer := newAttackScenarioTestServer(t)

	allOut, isErr := decodeToolJSON(t, ksServer, "list_attack_scenarios", map[string]any{})
	require.False(t, isErr)
	total := int(allOut["total"].(float64))
	returned := int(allOut["returned"].(float64))
	require.GreaterOrEqual(t, total, 20)
	require.Equal(t, total, returned)

	impactOut, isErr := decodeToolJSON(t, ksServer, "list_attack_scenarios", map[string]any{
		"impact": "cluster-control",
	})
	require.False(t, isErr)
	impactReturned := int(impactOut["returned"].(float64))
	require.Greater(t, impactReturned, 0)
	require.Less(t, impactReturned, total)
	for _, raw := range impactOut["scenarios"].([]any) {
		item := raw.(map[string]any)
		require.Equal(t, "cluster-control", item["impact"])
		require.NotEmpty(t, item["name"])
		require.NotEmpty(t, item["description"])
	}

	searchOut, isErr := decodeToolJSON(t, ksServer, "list_attack_scenarios", map[string]any{
		"search": "RBAC",
	})
	require.False(t, isErr)
	require.Greater(t, int(searchOut["returned"].(float64)), 0)

	res := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "list_attack_scenarios", map[string]any{
		"impact": "not-a-real-impact",
	}))
	require.True(t, res.IsError)
}

func TestAnalyzeAttackScenarios_DetectsRBACEscalationFinding(t *testing.T) {
	ns := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   map[string]any{"name": "prod"},
	}}
	sa := unstructuredServiceAccount("prod", "binder")
	binderCR := unstructuredClusterRole(
		"binder-role",
		unstructuredPolicyRule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles", "clusterrolebindings"}, []string{"bind", "create"}, nil),
	)
	secretReaderCR := unstructuredClusterRole(
		"secret-reader",
		unstructuredPolicyRule([]string{""}, []string{"secrets"}, []string{"get"}, nil),
	)
	crb := unstructuredClusterRoleBinding("crb-binder", "binder-role", "prod", "binder")

	ksServer := newAttackScenarioTestServer(t, ns, sa, binderCR, secretReaderCR, crb)

	out, isErr := decodeToolJSON(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"scenario": "high-privilege-binding-to-secret-read",
	})
	require.False(t, isErr)

	results := out["results"].([]any)
	require.NotEmpty(t, results)
	for _, raw := range results {
		item := raw.(map[string]any)
		require.Equal(t, "high-privilege-binding-to-secret-read", item["scenario"])
		require.Equal(t, attackscenario.True.String(), item["verdict"])
	}

	summary := out["summary"].(map[string]any)
	require.Greater(t, int(summary["true"].(float64)), 0)

	readinessByProvider := map[string]string{}
	for _, raw := range out["provider_readiness"].([]any) {
		pr := raw.(map[string]any)
		readinessByProvider[pr["provider"].(string)] = pr["status"].(string)
	}
	require.Equal(t, string(attackscenario.ProviderReady), readinessByProvider["rbac.directlyAllows"])
	require.Equal(t, string(attackscenario.ProviderReady), readinessByProvider["rbac.directEscalationAllows"])
}

func TestAnalyzeAttackScenarios_IncludeNegativeAndLimit(t *testing.T) {
	sa := unstructuredServiceAccount("prod", "app")
	cr := unstructuredClusterRole("pod-reader", unstructuredPolicyRule([]string{""}, []string{"pods"}, []string{"get"}, nil))
	crb := unstructuredClusterRoleBinding("crb-pod-reader", "pod-reader", "prod", "app")

	ksServer := newAttackScenarioTestServer(t, sa, cr, crb)

	out, isErr := decodeToolJSON(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"include_negative": true,
		"limit":            2,
	})
	require.False(t, isErr)
	results := out["results"].([]any)
	require.LessOrEqual(t, len(results), 2)
	totalMatching := int(out["total_matching"].(float64))
	require.Greater(t, totalMatching, 2)
	require.Equal(t, true, out["truncated"])
	require.Equal(t, []any{}, out["omitted_scenarios"])
	require.Equal(t, float64(len(results)), out["returned"])

	resLow := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"limit": 0,
	}))
	require.True(t, resLow.IsError)

	resHigh := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"limit": attackScenarioMaxLimit + 1,
	}))
	require.True(t, resHigh.IsError)
}

func TestAnalyzeAttackScenarios_FiltersAndValidation(t *testing.T) {
	defs, err := attackscenario.Load()
	require.NoError(t, err)
	require.NotEmpty(t, defs)

	ksServer := newAttackScenarioTestServer(t)

	out, isErr := decodeToolJSON(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"scenario":         defs[0].Name,
		"include_negative": true,
	})
	require.False(t, isErr)
	results := out["results"].([]any)
	require.NotEmpty(t, results)
	for _, raw := range results {
		item := raw.(map[string]any)
		require.Equal(t, defs[0].Name, item["scenario"])
	}

	resMissing := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"scenario": "definitely-not-a-scenario",
	}))
	require.True(t, resMissing.IsError)

	resBadImpact := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"impact": "bad-impact",
	}))
	require.True(t, resBadImpact.IsError)
}

func TestAnalyzeAttackScenarios_OptionalGVRNotFoundVsForbidden(t *testing.T) {
	gwGVR := schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}

	ksServerNotFound, dynNotFound := newAttackScenarioTestServerWithFakeClient(t)
	dynNotFound.PrependReactor("list", "gateways", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}, "")
	})
	sessionNotFound, err := collectAttackScenarioSession(t.Context(), dynNotFound, nil, scenarioInventory(mustScenarioDefs(t)), nil)
	require.NoError(t, err)
	require.True(t, sessionNotFound.ListedGVRs[gvrKey(gwGVR)])
	_, skippedNotFound := sessionNotFound.InfoMap[gvrKey(gwGVR)]
	require.False(t, skippedNotFound)
	_, isErr := decodeToolJSON(t, ksServerNotFound, "analyze_attack_scenarios", map[string]any{})
	require.False(t, isErr)

	ksServerForbidden, dynForbidden := newAttackScenarioTestServerWithFakeClient(t)
	dynForbidden.PrependReactor("list", "gateways", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}, "", errors.New("forbidden"))
	})
	sessionForbidden, err := collectAttackScenarioSession(t.Context(), dynForbidden, nil, scenarioInventory(mustScenarioDefs(t)), nil)
	require.NoError(t, err)
	require.False(t, sessionForbidden.ListedGVRs[gvrKey(gwGVR)])
	infoForbidden, skippedForbidden := sessionForbidden.InfoMap[gvrKey(gwGVR)]
	require.True(t, skippedForbidden)
	require.Equal(t, apis.StatusSkipped, infoForbidden.InnerStatus)
	outForbidden, isErr := decodeToolJSON(t, ksServerForbidden, "analyze_attack_scenarios", map[string]any{})
	require.False(t, isErr)
	require.Equal(t, false, outForbidden["complete"])
}

func TestAnalyzeAttackScenarios_CoreGVRListErrorFails(t *testing.T) {
	ksServer, dyn := newAttackScenarioTestServerWithFakeClient(t)
	dyn.PrependReactor("list", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver unavailable")
	})

	res := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_attack_scenarios", map[string]any{}))
	require.True(t, res.IsError)
}

func TestAnalyzeAttackScenarios_ForbiddenMutatingPolicySingleScenario(t *testing.T) {
	ksServer, dyn := newAttackScenarioTestServerWithFakeClient(t)
	dyn.PrependReactor("list", "mutatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "mutatingadmissionpolicies"}, "", errors.New("forbidden"))
	})

	out, isErr := decodeToolJSON(t, ksServer, "analyze_attack_scenarios", map[string]any{
		"scenario": "native-mutation-policy-to-workload-change",
	})
	require.False(t, isErr)
	require.Equal(t, false, out["complete"])
	summary := out["summary"].(map[string]any)
	require.Greater(t, int(summary["unknown"].(float64)), 0)
	require.NotEmpty(t, out["coverage_gaps"])
}

func TestAnalyzeAttackScenarios_DiscoversV1MutatingAdmissionPolicy(t *testing.T) {
	_, dyn := newAttackScenarioTestServerWithFakeClient(t)
	dyn.PrependReactor("list", "mutatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetResource().Version == "v1alpha1" {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "mutatingadmissionpolicies"}, "")
		}
		return false, nil, nil
	})

	session, err := collectAttackScenarioSession(t.Context(), dyn, nil, scenarioInventory(mustScenarioDefs(t)), nil)
	require.NoError(t, err)
	require.True(t, session.ListedGVRs["admissionregistration.k8s.io/v1/mutatingadmissionpolicies"])
}

func TestAnalyzeAttackScenarios_SimultaneousSkippedGVRs(t *testing.T) {
	ksServer, dyn := newAttackScenarioTestServerWithFakeClient(t)
	dyn.PrependReactor("list", "mutatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "mutatingadmissionpolicies"}, "", errors.New("map forbidden"))
	})
	dyn.PrependReactor("list", "gateways", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}, "", errors.New("gateway forbidden"))
	})

	out, isErr := decodeToolJSON(t, ksServer, "analyze_attack_scenarios", map[string]any{})
	require.False(t, isErr)
	require.Equal(t, false, out["complete"])

	rawGaps := out["coverage_gaps"].([]any)
	var hasScenarioGap, hasPolicyGap, hasGatewayGap bool
	for _, item := range rawGaps {
		gap := item.(map[string]any)
		if gap["scenario"] == "native-mutation-policy-to-workload-change" {
			hasScenarioGap = true
		}
		if missing, ok := gap["missing"].([]any); ok {
			for _, m := range missing {
				switch m.(string) {
				case "admissionregistration.k8s.io/v1/mutatingadmissionpolicies":
					hasPolicyGap = true
				case "gateway.networking.k8s.io/v1/gateways":
					hasGatewayGap = true
				}
			}
		}
	}
	require.True(t, hasScenarioGap, "expected scenario coverage gap in %v", rawGaps)
	require.True(t, hasPolicyGap, "expected skipped mutatingadmissionpolicies gap in %v", rawGaps)
	require.True(t, hasGatewayGap, "expected skipped gateways gap in %v", rawGaps)
}

func TestAnalyzeAttackScenarios_DiscoversV1ViaDiscoveryClient(t *testing.T) {
	_, dyn := newAttackScenarioTestServerWithFakeClient(t)
	disc := &fakediscovery.FakeDiscovery{
		Fake: &k8stesting.Fake{
			Resources: []*metav1.APIResourceList{
				{
					GroupVersion: "admissionregistration.k8s.io/v1",
					APIResources: []metav1.APIResource{
						{Name: "mutatingadmissionpolicies"},
						{Name: "mutatingadmissionpolicybindings"},
					},
				},
			},
		},
	}

	var listedVersions []string
	dyn.PrependReactor("list", "mutatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
		listedVersions = append(listedVersions, action.GetResource().Version)
		return false, nil, nil
	})

	session, err := collectAttackScenarioSession(t.Context(), dyn, disc, scenarioInventory(mustScenarioDefs(t)), nil)
	require.NoError(t, err)
	require.Equal(t, []string{"v1"}, listedVersions)
	require.True(t, session.ListedGVRs["admissionregistration.k8s.io/v1/mutatingadmissionpolicies"])
	require.True(t, session.ListedGVRs["admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings"])
}

func TestScenarioInventoryScope(t *testing.T) {
	s, dyn := newAttackScenarioTestServerWithFakeClient(t)
	dyn.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("fixture: Secret list denied")
	})
	args := map[string]any{"scenario": "high-privilege-binding-to-secret-read"}
	resp := dispatchRegisteredTool(t, s, "analyze_attack_scenarios", args)
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	t.Log(string(raw))
	require.False(t, registeredToolResult(t, resp).IsError)
	require.NotEmpty(t, dyn.Actions())
	for _, a := range dyn.Actions() {
		require.Contains(t, []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings", "serviceaccounts", "namespaces"}, a.GetResource().Resource)
	}
}

func TestScenarioInventoryBounds(t *testing.T) {
	s, dyn := newAttackScenarioTestServerWithFakeClient(t)
	slots := make(chan struct{}, 1)
	registerScenarioTools(s, attackscenario.Options{}, slots)
	started, release := make(chan struct{}), make(chan struct{})
	dyn.PrependReactor("list", "roles", func(k8stesting.Action) (bool, runtime.Object, error) {
		close(started)
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		return true, nil, errors.New("fixture: unavailable")
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.s.HandleMessage(t.Context(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"analyze_attack_scenarios","arguments":{"scenario":"high-privilege-binding-to-secret-read"}}}`))
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("inventory did not start")
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	out := registeredToolResult(t, dispatchRegisteredTool(t, s, "analyze_attack_scenarios", map[string]any{"limit": 1}))
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	require.True(t, out.IsError)
	require.Contains(t, string(raw), "inventory busy")
	close(release)
	<-done
	require.Len(t, dyn.Actions(), 1)
	require.Empty(t, slots)
}

func TestScenarioEvaluatorOmissions(t *testing.T) {
	s := newAttackScenarioTestServer(t)
	registerScenarioTools(s, attackscenario.Options{MaxResults: 1}, make(chan struct{}, 1))
	out, failed := decodeToolJSON(t, s, "analyze_attack_scenarios", map[string]any{"include_negative": true, "limit": 1})
	require.False(t, failed)
	require.Equal(t, false, out["truncated"])
	require.Equal(t, false, out["complete"])
	defs := mustScenarioDefs(t)
	require.Contains(t, out["omitted_scenarios"], defs[len(defs)-1].Name)
}

func mustScenarioDefs(t *testing.T) []attackscenario.Definition {
	t.Helper()
	defs, err := attackscenario.Load()
	require.NoError(t, err)
	return defs
}

func TestScenarioReferenceMetadata(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusNotAcceptable} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			requests := make(chan *http.Request, 2)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				if code == http.StatusOK {
					_, _ = w.Write([]byte(`{"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadataList","items":[{"metadata":{"name":"ref","namespace":"test"}}]}`))
				}
			}))
			defer api.Close()
			client, err := kubernetes.NewForConfig(&rest.Config{Host: api.URL})
			require.NoError(t, err)
			_, dyn := newAttackScenarioTestServerWithFakeClient(t)
			needs := map[string]bool{"secrets": true}
			session, err := collectAttackScenarioSession(t.Context(), dyn, nil, needs, client.CoreV1().RESTClient())
			require.NoError(t, err)
			require.Empty(t, dyn.Actions())
			require.Len(t, requests, 1)
			req := <-requests
			require.Equal(t, "/api/v1/secrets", req.URL.Path)
			require.Equal(t, "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1", req.Header.Get("Accept"))
			if code == http.StatusOK {
				require.Len(t, session.AllResources, 1)
				require.Empty(t, session.InfoMap)
			} else {
				require.Empty(t, session.ListedGVRs)
				require.Len(t, session.InfoMap, 1)
			}
		})
	}
}

func TestScenarioNativePolicyParameter(t *testing.T) {
	const version = "admissionregistration.k8s.io/v1"
	const scenario = "native-mutation-policy-to-workload-change"
	for _, kind := range []string{"ServiceAccount", "Service"} {
		t.Run(kind, func(t *testing.T) {
			ref := map[string]any{"name": "settings", "namespace": "prod"}
			policy := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": version, "kind": "MutatingAdmissionPolicy",
				"metadata": map[string]any{"name": "policy"},
				"spec": map[string]any{
					"paramKind": map[string]any{"apiVersion": "v1", "kind": kind},
					"mutations": []any{map[string]any{"patchType": "ApplyConfiguration"}},
					"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
						"operations": []any{"CREATE"}, "apiGroups": []any{""},
						"apiVersions": []any{"v1"}, "resources": []any{"pods"},
					}}},
				},
			}}
			binding := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": version, "kind": "MutatingAdmissionPolicyBinding",
				"metadata": map[string]any{"name": "binding"},
				"spec":     map[string]any{"policyName": "policy", "paramRef": ref},
			}}
			param := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": kind, "metadata": ref}}
			s, dyn := newAttackScenarioTestServerWithFakeClient(t, policy, binding, param)
			out, failed := decodeToolJSON(t, s, "analyze_attack_scenarios", map[string]any{"scenario": scenario})
			require.False(t, failed)
			results := out["results"].([]any)
			require.Len(t, results, 1, "summary: %v", out["summary"])
			require.Equal(t, attackscenario.True.String(), results[0].(map[string]any)["verdict"])
			for _, a := range dyn.Actions() {
				resource := a.GetResource().Resource
				require.NotEqual(t, "secrets", resource)
				require.NotEqual(t, "configmaps", resource)
				if kind == "Service" {
					require.NotEqual(t, "serviceaccounts", resource)
				} else {
					require.NotEqual(t, "services", resource)
				}
			}
		})
	}
}
