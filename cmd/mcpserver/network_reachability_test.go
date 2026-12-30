package mcpserver

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func newReachabilityTestServer(objects ...runtime.Object) *KubescapeMcpserver {
	listKinds := map[schema.GroupVersionResource]string{
		networkPolicyGVR: "NetworkPolicyList",
		cniTestGVR:       "CiliumNetworkPolicyList",
		namespaceGVR:     "NamespaceList",
		podGVR:           "PodList",
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)

	ksServer := &KubescapeMcpserver{
		s: server.NewMCPServer(
			"kubescape-test",
			"test",
			server.WithToolCapabilities(false),
			server.WithRecovery(),
		),
		k8sClient: &k8sinterface.KubernetesApi{DynamicClient: dyn, DiscoveryClient: cniTestDiscovery()},
	}
	createNetworkReachabilityTools(ksServer)
	return ksServer
}

func unstructuredPod(namespace, name string, labels map[string]any) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
		},
	}
	if labels != nil {
		obj["metadata"].(map[string]any)["labels"] = labels
	}
	return &unstructured.Unstructured{Object: obj}
}

func unstructuredNetworkPolicy(namespace, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
		},
		"spec": spec,
	}}
}

func TestAnalyzeNetworkReachability_DefaultDenyBlocksUnrelatedSource(t *testing.T) {
	deny := unstructuredNetworkPolicy("prod", "deny-all", map[string]any{
		"podSelector": map[string]any{},
		"policyTypes": []any{"Ingress"},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(deny, server, client)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))

	require.Equal(t, "denied", parsed["verdict"])
	ingress := parsed["ingress"].(map[string]any)
	require.Equal(t, "denied", ingress["verdict"])
}

func TestAnalyzeNetworkReachability_HostNetworkDestinationIsUnknownNotDenied(t *testing.T) {
	deny := unstructuredNetworkPolicy("prod", "deny-all", map[string]any{
		"podSelector": map[string]any{},
		"policyTypes": []any{"Ingress"},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	hostServer := unstructuredPod("prod", "host-server", map[string]any{"app": "server"})
	hostServer.Object["spec"] = map[string]any{"hostNetwork": true}
	client := unstructuredPod("other", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(deny, server, hostServer, client)

	verdictFor := func(destination string) map[string]any {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
			"source_namespace":      "other",
			"source_pod":            "client",
			"destination_namespace": "prod",
			"destination_pod":       destination,
		}))
		require.False(t, result.IsError)

		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
		return parsed
	}

	require.Equal(t, "denied", verdictFor("server")["verdict"])

	// Most network plugins do not enforce the policy on the hostNetwork Pod,
	// so the same default-deny is not a confirmed denial for it.
	parsed := verdictFor("host-server")
	require.Equal(t, "unknown", parsed["verdict"])
	ingress := parsed["ingress"].(map[string]any)
	require.Equal(t, "unknown", ingress["verdict"])
	assert.Contains(t, ingress["reason"], "host network")
}

func TestAnalyzeNetworkReachability_SelectedPeerBetweenHostNetworkPodsIsAllowed(t *testing.T) {
	allowClient := unstructuredNetworkPolicy("prod", "allow-client", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "server"}},
		"policyTypes": []any{"Ingress"},
		"ingress": []any{
			map[string]any{
				"from": []any{
					map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}},
				},
			},
		},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	server.Object["spec"] = map[string]any{"hostNetwork": true}
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})
	client.Object["spec"] = map[string]any{"hostNetwork": true}

	ksServer := newReachabilityTestServer(allowClient, server, client)

	for name, port := range map[string]any{"TCP port 80": float64(80), "omitted port": nil} {
		args := map[string]any{
			"source_namespace":      "prod",
			"source_pod":            "client",
			"destination_namespace": "prod",
			"destination_pod":       "server",
		}
		if port != nil {
			args["port"] = port
		}
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", args))
		require.False(t, result.IsError, name)

		var parsed map[string]any
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed), name)

		// Enforced, the policy admits the client; ignored for hostNetwork
		// Pods, it does not isolate the server. Both agree on allowed.
		require.Equal(t, "allowed", parsed["verdict"], name)
		ingress := parsed["ingress"].(map[string]any)
		require.Equal(t, "allowed", ingress["verdict"], name)
		require.Equal(t, "prod/allow-client", ingress["matched_policy"], name)
	}
}

func TestAnalyzeNetworkReachability_AllowsSelectedPeer(t *testing.T) {
	allow := unstructuredNetworkPolicy("prod", "allow-client", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "server"}},
		"policyTypes": []any{"Ingress"},
		"ingress": []any{
			map[string]any{
				"from": []any{
					map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}},
				},
			},
		},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(allow, server, client)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	require.Equal(t, "allowed", parsed["verdict"])
	ingress := parsed["ingress"].(map[string]any)
	require.Equal(t, "prod/allow-client", ingress["matched_policy"])
}

func TestAnalyzeNetworkReachability_MissingArgumentsReturnError(t *testing.T) {
	ksServer := newReachabilityTestServer()

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace": "prod",
		"source_pod":       "client",
		// destination_namespace/destination_pod deliberately omitted
	}))
	require.True(t, result.IsError)
}

func TestAnalyzeNetworkReachability_PortRespected(t *testing.T) {
	allowPort80 := unstructuredNetworkPolicy("prod", "allow-port-80", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "server"}},
		"policyTypes": []any{"Ingress"},
		"ingress": []any{
			map[string]any{
				"ports": []any{
					map[string]any{"protocol": "TCP", "port": int64(80)},
				},
			},
		},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(allowPort80, server, client)

	allowed := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
		"port":                  float64(80),
	}))
	var allowedParsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, allowed)), &allowedParsed))
	require.Equal(t, "allowed", allowedParsed["verdict"])

	denied := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
		"port":                  float64(443),
	}))
	var deniedParsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, denied)), &deniedParsed))
	require.Equal(t, "denied", deniedParsed["verdict"])
}

func TestAnalyzeNetworkReachability_NoPoliciesAllowsByDefault(t *testing.T) {
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(server, client)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	require.Equal(t, "allowed", parsed["verdict"])
}

func TestAnalyzeNetworkReachability_LowercaseProtocolIsNormalized(t *testing.T) {
	allowPort80 := unstructuredNetworkPolicy("prod", "allow-port-80", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "server"}},
		"policyTypes": []any{"Ingress"},
		"ingress": []any{
			map[string]any{
				"ports": []any{
					map[string]any{"protocol": "TCP", "port": int64(80)},
				},
			},
		},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(allowPort80, server, client)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
		"port":                  float64(80),
		"protocol":              "tcp",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	require.Equal(t, "allowed", parsed["verdict"], "a lowercase protocol must be normalized, not silently fail every port match")
}

func TestAnalyzeNetworkReachability_InvalidProtocolReturnsError(t *testing.T) {
	ksServer := newReachabilityTestServer()

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
		"port":                  float64(80),
		"protocol":              "ICMP",
	}))
	require.True(t, result.IsError)
}

func TestAnalyzeNetworkReachability_PortAboveRangeReturnsError(t *testing.T) {
	ksServer := newReachabilityTestServer()

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
		"port":                  float64(70000),
	}))
	require.True(t, result.IsError)
}

func TestAnalyzeNetworkReachability_MalformedPodSelectorDowngradesVerdictToUnknown(t *testing.T) {
	bad := unstructuredNetworkPolicy("prod", "broken", map[string]any{
		"podSelector": map[string]any{
			"matchExpressions": []any{
				map[string]any{"key": "x", "operator": "NotARealOperator"},
			},
		},
		"policyTypes": []any{"Ingress"},
	})
	server := unstructuredPod("prod", "server", map[string]any{"app": "server"})
	client := unstructuredPod("prod", "client", map[string]any{"app": "client"})

	ksServer := newReachabilityTestServer(bad, server, client)

	result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
		"source_namespace":      "prod",
		"source_pod":            "client",
		"destination_namespace": "prod",
		"destination_pod":       "server",
	}))
	require.False(t, result.IsError)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &parsed))
	require.Equal(t, "unknown", parsed["verdict"], "a dropped, unparseable policy must downgrade the verdict, not silently report a confident allowed")
	require.NotEmpty(t, parsed["decode_warnings"])
}

func TestAnalyzeNetworkReachability_NamespaceListForbidden(t *testing.T) {
	args := map[string]any{
		"source_namespace": "clients", "source_pod": "web",
		"destination_namespace": "apps", "destination_pod": "api",
		"port": float64(8080),
	}
	pods := []runtime.Object{unstructuredPod("clients", "web", nil), unstructuredPod("apps", "api", nil)}
	forbidden := apierrors.NewForbidden(namespaceGVR.GroupResource(), "", errors.New("namespace inventory unavailable"))

	for _, tt := range []struct {
		name     string
		selector map[string]any
		verdict  string
	}{
		{name: "no_policy", verdict: "allowed"},
		{name: "namespace_name_match", selector: map[string]any{"matchLabels": map[string]any{corev1.LabelMetadataName: "clients"}}, verdict: "allowed"},
		{name: "namespace_name_mismatch", selector: map[string]any{"matchLabels": map[string]any{corev1.LabelMetadataName: "monitoring"}}, verdict: "denied"},
		{name: "uncollected_custom_label", selector: map[string]any{"matchExpressions": []any{
			map[string]any{"key": "team", "operator": "DoesNotExist"},
		}}, verdict: "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			objects := pods
			if tt.selector != nil {
				objects = append(objects, unstructuredNetworkPolicy("apps", "allow-selected-namespaces", map[string]any{
					"podSelector": map[string]any{},
					"policyTypes": []any{"Ingress"},
					"ingress": []any{map[string]any{"from": []any{
						map[string]any{"namespaceSelector": tt.selector},
					}}},
				}))
			}
			ks := newReachabilityTestServer(objects...)
			client := ks.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
			client.PrependReactor("list", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, forbidden
			})
			result := registeredToolResult(t, dispatchRegisteredTool(t, ks, "analyze_network_reachability", args))
			body := toolResultText(t, result)
			require.False(t, result.IsError, "want %s verdict; got %s", tt.verdict, body)
			var reply struct {
				Verdict            string   `json:"verdict"`
				CollectionWarnings []string `json:"collection_warnings"`
				DecodeWarnings     []string `json:"decode_warnings"`
			}
			require.NoError(t, json.Unmarshal([]byte(body), &reply))
			require.Equal(t, tt.verdict, reply.Verdict)
			require.Len(t, reply.CollectionWarnings, 1)
			require.Contains(t, reply.CollectionWarnings[0], "failed to list Namespace objects")
			require.Contains(t, reply.CollectionWarnings[0], "namespace inventory unavailable")
			require.Empty(t, reply.DecodeWarnings)
		})
	}

	for _, tt := range []struct {
		name, verb, resource, namespace string
		err                             error
		code                            ErrorCode
		message                         string
	}{
		{"network_policy_list", "list", "networkpolicies", "", apierrors.NewForbidden(networkPolicyGVR.GroupResource(), "", errors.New("policy inventory unavailable")), ErrCodeRBACDenied, "failed to list NetworkPolicy objects"},
		{"source_pod_get", "get", "pods", "clients", apierrors.NewNotFound(podGVR.GroupResource(), "web"), ErrCodeResourceNotFound, "failed to get source pod clients/web"},
		{"destination_pod_get", "get", "pods", "apps", apierrors.NewNotFound(podGVR.GroupResource(), "api"), ErrCodeResourceNotFound, "failed to get destination pod apps/api"},
		{"namespace_list_timeout", "list", "namespaces", "", apierrors.NewTimeoutError("namespace inventory timed out", 0), ErrCodeTimeout, "failed to list Namespace objects"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ks := newReachabilityTestServer(pods...)
			client := ks.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient)
			client.PrependReactor(tt.verb, tt.resource, func(action k8stesting.Action) (bool, runtime.Object, error) {
				if action.GetNamespace() == tt.namespace {
					return true, nil, tt.err
				}
				return false, nil, nil
			})
			result := registeredToolResult(t, dispatchRegisteredTool(t, ks, "analyze_network_reachability", args))
			require.True(t, result.IsError)
			var reply ToolError
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &reply))
			require.Equal(t, tt.code, reply.Code)
			require.Contains(t, reply.Message, tt.message)
		})
	}
}

func TestAnalyzeNetworkReachability_WhitespaceArgumentsRejected(t *testing.T) {
	ksServer := newReachabilityTestServer()

	requiredArgs := []string{"source_namespace", "source_pod", "destination_namespace", "destination_pod"}
	for _, arg := range requiredArgs {
		t.Run(arg, func(t *testing.T) {
			args := map[string]any{
				"source_namespace":      "prod",
				"source_pod":            "client",
				"destination_namespace": "prod",
				"destination_pod":       "server",
			}
			args[arg] = "   "
			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", args))
			require.True(t, result.IsError)
			var toolErr ToolError
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &toolErr))
			assert.Equal(t, ErrCodeInvalidArgument, toolErr.Code)
			assert.Equal(t, arg, toolErr.Details["argument"])
		})
	}
}

func TestAnalyzeNetworkReachability_NilK8sClientOrDynamicClientReturnsError(t *testing.T) {
	t.Run("nil DynamicClient returns K8S_CLIENT_ERROR without panic", func(t *testing.T) {
		ksServer := newReachabilityTestServer()
		ksServer.k8sClient = &k8sinterface.KubernetesApi{}

		require.NotPanics(t, func() {
			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
				"source_namespace":      "prod",
				"source_pod":            "client",
				"destination_namespace": "prod",
				"destination_pod":       "server",
			}))
			require.True(t, result.IsError)
			var toolErr ToolError
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &toolErr))
			assert.Equal(t, ErrCodeK8sClientError, toolErr.Code)
		})
	})

	t.Run("nil KubernetesApi returned by getK8sClient returns K8S_CLIENT_ERROR without panic", func(t *testing.T) {
		origLoad := loadK8sConfig
		origNew := newK8sClient
		origConn := setConnectedToCluster
		t.Cleanup(func() {
			loadK8sConfig = origLoad
			newK8sClient = origNew
			setConnectedToCluster = origConn
		})
		loadK8sConfig = func() error { return nil }
		newK8sClient = func() *k8sinterface.KubernetesApi { return nil }
		setConnectedToCluster = func(bool) {}

		ksServer := &KubescapeMcpserver{
			s: server.NewMCPServer("kubescape-test", "test", server.WithToolCapabilities(false)),
		}
		createNetworkReachabilityTools(ksServer)

		require.NotPanics(t, func() {
			result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "analyze_network_reachability", map[string]any{
				"source_namespace":      "prod",
				"source_pod":            "client",
				"destination_namespace": "prod",
				"destination_pod":       "server",
			}))
			require.True(t, result.IsError)
			var toolErr ToolError
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &toolErr))
			assert.Equal(t, ErrCodeK8sClientError, toolErr.Code)
		})
	})
}
