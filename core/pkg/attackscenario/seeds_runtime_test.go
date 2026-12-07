package attackscenario

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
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
