package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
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
