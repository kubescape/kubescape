package reportcrypto

import (
	"errors"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsNonIdentifying(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "empty string", value: "", want: true},
		{name: "wildcard", value: "*", want: true},
		{name: "headless service None", value: "None", want: true},
		{name: "localhost literal", value: "localhost", want: true},
		{name: "IPv4 unspecified prefix", value: "0.0.0.0/0", want: true},
		{name: "IPv6 unspecified prefix", value: "::/0", want: true},
		{name: "IPv6 expanded unspecified prefix", value: "0:0:0:0:0:0:0:0/0", want: true},
		{name: "IPv4 unspecified address", value: "0.0.0.0", want: true},
		{name: "IPv6 unspecified address", value: "::", want: true},
		{name: "IPv4 loopback address", value: "127.0.0.1", want: true},
		{name: "IPv6 loopback address", value: "::1", want: true},
		{name: "IPv6 expanded loopback address", value: "0:0:0:0:0:0:0:1", want: true},
		{name: "non-zero IPv4 unspecified prefix is identifying", value: "0.0.0.0/8", want: false},
		{name: "private IPv4 CIDR is identifying", value: "10.0.0.0/8", want: false},
		{name: "non-zero IPv6 prefix is identifying", value: "::/64", want: false},
		{name: "non-default IPv4 loopback is identifying", value: "127.0.0.2", want: false},
		{name: "private IPv4 address is identifying", value: "10.96.0.1", want: false},
		{name: "IPv6 address is identifying", value: "2001:db8::1", want: false},
		{name: "hostname is identifying", value: "api.internal.example", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isNonIdentifying(tt.value))
		})
	}
}

func TestRewriteNetworkIdentifiers_NoOps(t *testing.T) {
	called := false
	rewrite := func(prefix, value string) (string, error) {
		called = true
		return prefix + ":" + value, nil
	}

	t.Run("nil resource", func(t *testing.T) {
		called = false
		require.NoError(t, RewriteNetworkIdentifiers(nil, rewrite))
		assert.False(t, called)
	})

	t.Run("resource with nil object", func(t *testing.T) {
		called = false
		require.NoError(t, RewriteNetworkIdentifiers(workloadinterface.NewWorkloadObj(nil), rewrite))
		assert.False(t, called)
	})

	t.Run("RegoResponseVectorObject is skipped", func(t *testing.T) {
		called = false
		vector := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"spec": map[string]any{
				"nodeName":   "worker-1",
				"containers": []any{map[string]any{"name": "app"}},
			},
		})
		require.NoError(t, RewriteNetworkIdentifiers(vector, rewrite))
		assert.False(t, called)
	})

	t.Run("resource without spec", func(t *testing.T) {
		called = false
		res := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"metadata":   map[string]any{"name": "empty-svc"},
		})
		require.NoError(t, RewriteNetworkIdentifiers(res, rewrite))
		assert.False(t, called)
	})
}

func TestRewriteNetworkIdentifiers_PodSpecs(t *testing.T) {
	tagRewrite := func(prefix, value string) (string, error) {
		return prefix + ":" + value, nil
	}

	t.Run("Pod fields and non-exempt nodeName", func(t *testing.T) {
		podSpec := map[string]any{
			"nodeName":   "localhost",
			"hostname":   "web-0",
			"subdomain":  "localhost",
			"containers": []any{map[string]any{"name": "app"}},
			"hostAliases": []any{
				map[string]any{
					"ip":        "10.0.0.5",
					"hostnames": []any{"db.internal", "localhost"},
				},
				map[string]any{
					"ip":        "127.0.0.1",
					"hostnames": []any{"local.internal"},
				},
			},
			"dnsConfig": map[string]any{
				"nameservers": []any{"10.96.0.10", "127.0.0.1"},
				"searches":    []any{"prod.svc.cluster.local", "*"},
			},
		}
		pod := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"spec":       podSpec,
		})

		require.NoError(t, RewriteNetworkIdentifiers(pod, tagRewrite))

		assert.Equal(t, "res:localhost", podSpec["nodeName"])
		assert.Equal(t, "host:web-0", podSpec["hostname"])
		assert.Equal(t, "localhost", podSpec["subdomain"])

		aliases := podSpec["hostAliases"].([]any)
		firstAlias := aliases[0].(map[string]any)
		assert.Equal(t, "ip:10.0.0.5", firstAlias["ip"])
		assert.Equal(t, []any{"host:db.internal", "localhost"}, firstAlias["hostnames"])

		secondAlias := aliases[1].(map[string]any)
		assert.Equal(t, "127.0.0.1", secondAlias["ip"])
		assert.Equal(t, []any{"host:local.internal"}, secondAlias["hostnames"])

		dns := podSpec["dnsConfig"].(map[string]any)
		assert.Equal(t, []any{"ip:10.96.0.10", "127.0.0.1"}, dns["nameservers"])
		assert.Equal(t, []any{"host:prod.svc.cluster.local", "*"}, dns["searches"])
	})

	t.Run("nested CronJob pod template", func(t *testing.T) {
		nestedPodSpec := map[string]any{
			"nodeName":   "worker-02",
			"hostname":   "batch-runner",
			"containers": []any{map[string]any{"name": "job"}},
		}
		cronJob := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "batch/v1",
			"kind":       "CronJob",
			"spec": map[string]any{
				"jobTemplate": map[string]any{
					"spec": map[string]any{
						"template": map[string]any{
							"spec": nestedPodSpec,
						},
					},
				},
			},
		})

		require.NoError(t, RewriteNetworkIdentifiers(cronJob, tagRewrite))
		assert.Equal(t, "res:worker-02", nestedPodSpec["nodeName"])
		assert.Equal(t, "host:batch-runner", nestedPodSpec["hostname"])
	})

	t.Run("Deployment pod template", func(t *testing.T) {
		templatePodSpec := map[string]any{
			"nodeName":   "worker-03",
			"hostname":   "web-7f8c",
			"subdomain":  "api.internal",
			"containers": []any{map[string]any{"name": "app"}},
		}
		deployment := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"spec": map[string]any{
				"template": map[string]any{
					"spec": templatePodSpec,
				},
			},
		})

		require.NoError(t, RewriteNetworkIdentifiers(deployment, tagRewrite))
		assert.Equal(t, "res:worker-03", templatePodSpec["nodeName"])
		assert.Equal(t, "host:web-7f8c", templatePodSpec["hostname"])
		assert.Equal(t, "host:api.internal", templatePodSpec["subdomain"])
	})
}

func TestRewriteNetworkIdentifiers_Service(t *testing.T) {
	tagRewrite := func(prefix, value string) (string, error) {
		return prefix + ":" + value, nil
	}

	spec := map[string]any{
		"clusterIP":                "10.96.0.15",
		"loadBalancerIP":           "203.0.113.10",
		"clusterIPs":               []any{"10.96.0.15", "None"},
		"externalIPs":              []any{"198.51.100.4", "0.0.0.0"},
		"loadBalancerSourceRanges": []any{"203.0.113.0/24", "0.0.0.0/0"},
		"externalName":             "db.prod.internal",
	}
	svc := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"spec":       spec,
	})

	require.NoError(t, RewriteNetworkIdentifiers(svc, tagRewrite))

	assert.Equal(t, "ip:10.96.0.15", spec["clusterIP"])
	assert.Equal(t, "ip:203.0.113.10", spec["loadBalancerIP"])
	assert.Equal(t, []any{"ip:10.96.0.15", "None"}, spec["clusterIPs"])
	assert.Equal(t, []any{"ip:198.51.100.4", "0.0.0.0"}, spec["externalIPs"])
	assert.Equal(t, []any{"ip:203.0.113.0/24", "0.0.0.0/0"}, spec["loadBalancerSourceRanges"])
	assert.Equal(t, "host:db.prod.internal", spec["externalName"])
}

func TestRewriteNetworkIdentifiers_Ingress(t *testing.T) {
	tagRewrite := func(prefix, value string) (string, error) {
		return prefix + ":" + value, nil
	}

	spec := map[string]any{
		"rules": []any{
			map[string]any{"host": "app.prod.internal"},
			map[string]any{"host": "*"},
		},
		"tls": []any{
			map[string]any{"hosts": []any{"app.prod.internal", "api.prod.internal", "*"}},
		},
	}
	ing := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "Ingress",
		"spec":       spec,
	})

	require.NoError(t, RewriteNetworkIdentifiers(ing, tagRewrite))

	rules := spec["rules"].([]any)
	assert.Equal(t, "host:app.prod.internal", rules[0].(map[string]any)["host"])
	assert.Equal(t, "*", rules[1].(map[string]any)["host"])

	tlsEntries := spec["tls"].([]any)
	assert.Equal(t, []any{"host:app.prod.internal", "host:api.prod.internal", "*"}, tlsEntries[0].(map[string]any)["hosts"])
}

func TestRewriteNetworkIdentifiers_NetworkPolicy(t *testing.T) {
	tagRewrite := func(prefix, value string) (string, error) {
		return prefix + ":" + value, nil
	}

	spec := map[string]any{
		"ingress": []any{
			map[string]any{
				"from": []any{
					map[string]any{"podSelector": map[string]any{}},
					map[string]any{
						"ipBlock": map[string]any{
							"cidr":   "10.10.0.0/16",
							"except": []any{"10.10.1.0/24", "0.0.0.0/0"},
						},
					},
				},
			},
		},
		"egress": []any{
			map[string]any{
				"to": []any{
					map[string]any{
						"ipBlock": map[string]any{
							"cidr":   "0.0.0.0/0",
							"except": []any{"198.51.100.0/24", "::/0"},
						},
					},
				},
			},
		},
	}
	np := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"spec":       spec,
	})

	require.NoError(t, RewriteNetworkIdentifiers(np, tagRewrite))

	ingressPeer := spec["ingress"].([]any)[0].(map[string]any)["from"].([]any)[1].(map[string]any)
	ingressBlock := ingressPeer["ipBlock"].(map[string]any)
	assert.Equal(t, "ip:10.10.0.0/16", ingressBlock["cidr"])
	assert.Equal(t, []any{"ip:10.10.1.0/24", "0.0.0.0/0"}, ingressBlock["except"])

	egressPeer := spec["egress"].([]any)[0].(map[string]any)["to"].([]any)[0].(map[string]any)
	egressBlock := egressPeer["ipBlock"].(map[string]any)
	assert.Equal(t, "0.0.0.0/0", egressBlock["cidr"])
	assert.Equal(t, []any{"ip:198.51.100.0/24", "::/0"}, egressBlock["except"])
}

func TestRewriteNetworkIdentifiers_ErrorPropagation(t *testing.T) {
	boom := errors.New("rewrite failed")
	failRewrite := func(_, _ string) (string, error) {
		return "", boom
	}

	tests := []struct {
		name     string
		resource workloadinterface.IMetadata
		wantSub  string
	}{
		{
			name: "pod nodeName",
			resource: workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"spec": map[string]any{
					"nodeName":   "worker-1",
					"containers": []any{map[string]any{"name": "app"}},
				},
			}),
			wantSub: "failed to rewrite nodeName",
		},
		{
			name: "service clusterIP",
			resource: workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": "v1",
				"kind":       "Service",
				"spec":       map[string]any{"clusterIP": "10.96.0.1"},
			}),
			wantSub: "failed to rewrite clusterIP",
		},
		{
			name: "ingress rule host",
			resource: workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": "networking.k8s.io/v1",
				"kind":       "Ingress",
				"spec": map[string]any{
					"rules": []any{map[string]any{"host": "app.example.internal"}},
				},
			}),
			wantSub: "failed to rewrite host",
		},
		{
			name: "networkpolicy cidr",
			resource: workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": "networking.k8s.io/v1",
				"kind":       "NetworkPolicy",
				"spec": map[string]any{
					"egress": []any{
						map[string]any{
							"to": []any{
								map[string]any{
									"ipBlock": map[string]any{"cidr": "10.20.0.0/16"},
								},
							},
						},
					},
				},
			}),
			wantSub: "failed to rewrite cidr",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := RewriteNetworkIdentifiers(tt.resource, failRewrite)
			require.Error(t, err)
			assert.ErrorIs(t, err, boom)
			assert.Contains(t, err.Error(), tt.wantSub)
		})
	}
}

func TestDecryptNetworkIdentifiers(t *testing.T) {
	dekBytes, err := GenerateDEK()
	require.NoError(t, err)
	reportKey, err := NewReportKey(dekBytes)
	require.NoError(t, err)

	encryptFn := func(_, value string) (string, error) {
		return reportKey.EncryptString(value)
	}

	t.Run("round-trip on direct Service resource", func(t *testing.T) {
		spec := map[string]any{
			"clusterIP":    "10.96.1.25",
			"externalName": "cache.prod.internal",
			"clusterIPs":   []any{"10.96.1.25", "None"},
		}
		svc := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"spec":       spec,
		})

		require.NoError(t, RewriteNetworkIdentifiers(svc, encryptFn))
		assert.True(t, strings.HasPrefix(spec["clusterIP"].(string), "ENC["))
		assert.True(t, strings.HasPrefix(spec["externalName"].(string), "ENC["))
		assert.Equal(t, "None", spec["clusterIPs"].([]any)[1])

		require.NoError(t, DecryptNetworkIdentifiers(svc, reportKey))
		assert.Equal(t, "10.96.1.25", spec["clusterIP"])
		assert.Equal(t, "cache.prod.internal", spec["externalName"])
		assert.Equal(t, []any{"10.96.1.25", "None"}, spec["clusterIPs"])
	})

	t.Run("round-trip on RegoResponseVectorObject related objects", func(t *testing.T) {
		encNode, err := reportKey.EncryptString("worker-prod-01")
		require.NoError(t, err)
		encHost, err := reportKey.EncryptString("payments.internal")
		require.NoError(t, err)

		relatedPodSpec := map[string]any{
			"nodeName":   encNode,
			"hostname":   encHost,
			"containers": []any{map[string]any{"name": "payments"}},
		}
		vector := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
			"apiVersion": "",
			"kind":       "RegoResponseVectorObject",
			"name":       "vector-1",
			"relatedObjects": []any{
				map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"metadata":   map[string]any{"name": "payments-pod"},
					"spec":       relatedPodSpec,
				},
			},
		})

		require.NoError(t, DecryptNetworkIdentifiers(vector, reportKey))
		assert.Equal(t, "worker-prod-01", relatedPodSpec["nodeName"])
		assert.Equal(t, "payments.internal", relatedPodSpec["hostname"])
	})

	t.Run("plaintext values pass through unchanged", func(t *testing.T) {
		spec := map[string]any{
			"clusterIP":    "10.96.2.10",
			"externalName": "plain.internal",
		}
		svc := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"spec":       spec,
		})

		require.NoError(t, DecryptNetworkIdentifiers(svc, reportKey))
		assert.Equal(t, "10.96.2.10", spec["clusterIP"])
		assert.Equal(t, "plain.internal", spec["externalName"])
	})

	t.Run("wrong key returns error", func(t *testing.T) {
		otherDEK, err := GenerateDEK()
		require.NoError(t, err)
		wrongKey, err := NewReportKey(otherDEK)
		require.NoError(t, err)

		encIP, err := reportKey.EncryptString("10.96.9.9")
		require.NoError(t, err)
		svc := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"spec":       map[string]any{"clusterIP": encIP},
		})

		err = DecryptNetworkIdentifiers(svc, wrongKey)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to rewrite clusterIP")
	})

	t.Run("malformed ciphertext returns error", func(t *testing.T) {
		svc := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Service",
			"spec":       map[string]any{"clusterIP": "ENC[AES256_GCM,invalid]"},
		})

		err := DecryptNetworkIdentifiers(svc, reportKey)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to rewrite clusterIP")
	})
}

func TestRewriteNetworkIdentifiers_LegacyIngressBackends(t *testing.T) {
	tagRewrite := func(prefix, value string) (string, error) {
		return prefix + ":" + value, nil
	}

	defaultBackend := map[string]any{"serviceName": "fallback"}
	backend := map[string]any{"serviceName": "billing"}
	ing := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "networking.k8s.io/v1beta1",
		"kind":       "Ingress",
		"spec": map[string]any{
			"backend": defaultBackend,
			"rules":   []any{map[string]any{"http": map[string]any{"paths": []any{map[string]any{"backend": backend}}}}},
		},
	})

	require.NoError(t, RewriteNetworkIdentifiers(ing, tagRewrite))

	assert.Equal(t, nodeNamePrefix+":fallback", defaultBackend["serviceName"])
	assert.Equal(t, nodeNamePrefix+":billing", backend["serviceName"])
}
