package attackscenario

import (
	"strconv"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestBuiltInSeedThroughKubescapeRuntime(t *testing.T) {
	definition := builtInDefinition(t, "failed-control-on-exposed-service")
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{
			"type": "LoadBalancer", "clusterIP": "10.96.0.10",
			"ports": []any{map[string]any{"port": int64(443), "protocol": "TCP"}},
		},
	})
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	session := testSession(service, namespace)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-runtime-golden", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)

	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{definition}, runtime, runtime, Options{}, "runtime-input", "runtime-context")
	if report.Summary != (Summary{True: 1, Total: 1}) || len(report.Results) != 1 {
		t.Fatalf("runtime seed report = summary:%#v results:%#v", report.Summary, report.Results)
	}
	result := report.Results[0]
	if result.Scenario != definition.Name || result.Verdict != True.String() || result.ExecutionVerified {
		t.Fatalf("runtime seed result = %#v", result)
	}
}

func TestTokenPivotSeedThroughKubescapeRuntime(t *testing.T) {
	definition := builtInDefinition(t, "service-account-token-pivot")
	for _, declaredPort := range []int64{8443, 9443} {
		t.Run("declared-port-"+strconv.FormatInt(declaredPort, 10), func(t *testing.T) {
			namespace := testResource(map[string]any{
				"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
			})
			serviceAccount := testResource(map[string]any{
				"apiVersion": "v1", "kind": "ServiceAccount",
				"metadata": map[string]any{"namespace": "team", "name": "app"},
			})
			source := testPod("source", "10.0.0.10")
			target := testPodWithDeclaredPort("target", "10.0.0.11", declaredPort)
			policy := testResource(map[string]any{
				"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
				"metadata": map[string]any{"namespace": "team", "name": "target-declared-port-only"},
				"spec": map[string]any{
					"podSelector": map[string]any{"matchLabels": map[string]any{"app": "target"}},
					"policyTypes": []any{"Ingress"},
					"ingress": []any{map[string]any{"ports": []any{map[string]any{
						"protocol": "TCP", "port": declaredPort,
					}}}},
				},
			})
			session := testSession(namespace, serviceAccount, source, target, policy)
			markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
			runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{
				ScanInfo:             &cautils.ScanInfo{},
				PodInventoryComplete: true,
				Vulnerabilities: fixtureVulnerabilitySource{
					kind: "Pod", namespace: "team", name: "target",
					observation: VulnerabilityObservation{
						Findings: []VulnerabilityFinding{{ID: "CVE-RUNTIME", Severity: "Critical"}}, Complete: true,
					},
				},
			})

			report := Evaluate([]Definition{definition}, runtime, runtime, Options{}, "runtime-input", "runtime-context")
			if report.Summary != (Summary{Unknown: 1, Total: 1}) || len(report.Results) != 1 {
				t.Fatalf("runtime token seed report = summary:%#v results:%#v", report.Summary, report.Results)
			}
			result := report.Results[0]
			if result.Reason != "evaluation_incomplete" || len(result.Missing) != 1 || result.Missing[0] != "heuristic.exploitableVulnerability" {
				t.Fatalf("runtime token seed result = %#v", result)
			}
			for _, step := range result.Steps {
				if step.ID != "target-vulnerability-is-exploitable" && step.Verdict != True.String() {
					t.Fatalf("runtime-backed step %s = %#v, want TRUE", step.ID, step)
				}
			}
			for _, tc := range []struct {
				port int64
				want Value
			}{{port: declaredPort, want: True}, {port: 443, want: False}} {
				got := runtime.Evaluate("network.reaches", map[string]any{
					"source": resourceValue(source), "target": resourceValue(target),
					"port": tc.port, "protocol": "TCP",
				})
				if got.Value != tc.want {
					t.Fatalf("network.reaches port %d = %+v, want %s", tc.port, got, tc.want)
				}
			}
		})
	}
}

func testPodWithDeclaredPort(name, ip string, port int64) workloadinterface.IMetadata {
	return testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "team", "name": name, "labels": map[string]any{"app": name}},
		"spec": map[string]any{
			"serviceAccountName": "app", "automountServiceAccountToken": true,
			"containers": []any{map[string]any{
				"name": "app", "image": "example.invalid/app",
				"ports": []any{map[string]any{"containerPort": port, "protocol": "TCP"}},
			}},
		},
		"status": map[string]any{"podIP": ip, "podIPs": []any{map[string]any{"ip": ip}}},
	})
}

func BenchmarkBuiltInSeedThroughKubescapeRuntime(b *testing.B) {
	definition := builtInDefinition(b, "failed-control-on-exposed-service")
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec":     map[string]any{"type": "LoadBalancer"},
	})
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	session := testSession(service, namespace)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-runtime-benchmark", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report := Evaluate([]Definition{definition}, runtime, runtime, Options{}, "", "")
		if report.Summary.True != 1 {
			b.Fatalf("runtime benchmark summary = %#v", report.Summary)
		}
	}
}

type testingTB interface {
	Helper()
	Fatal(...any)
}

func builtInDefinition(tb testingTB, name string) Definition {
	tb.Helper()
	definitions, err := Load()
	if err != nil {
		tb.Fatal(err)
	}
	for _, definition := range definitions {
		if definition.Name == name {
			return definition
		}
	}
	tb.Fatal("built-in definition not found: " + name)
	return Definition{}
}
