package attackscenario

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestBuiltInSeedGoldenVerdicts(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Definition{}
	for _, def := range defs {
		byName[def.Name] = def
	}
	cases := []struct {
		scenario string
		mode     string
	}{
		{"secret-read-via-operator", ""},
		{"secret-read-via-operator", "secret-false"},
		{"service-account-token-pivot", ""},
		{"service-account-token-pivot", "token-false"},
		{"service-account-token-pivot", "token-unknown"},
		{"failed-control-on-exposed-service", ""},
		{"failed-control-on-exposed-service", "posture-false"},
		{"failed-control-on-exposed-service", "posture-unknown"},
	}
	got := make([]any, 0, len(cases))
	for _, tc := range cases {
		report := Evaluate([]Definition{byName[tc.scenario]}, fixtureProvider{mode: tc.mode}, fixtureBinder{}, Options{}, "input", "context")
		if len(report.Results) != 1 {
			t.Fatalf("%s/%s: got %d results", tc.scenario, tc.mode, len(report.Results))
		}
		result := report.Results[0]
		steps := make([]any, 0, len(result.Steps))
		for _, step := range result.Steps {
			steps = append(steps, map[string]any{"id": step.ID, "verdict": step.Verdict, "reason": step.Reason})
		}
		got = append(got, map[string]any{
			"scenario": result.Scenario, "mode": tc.mode, "verdict": result.Verdict,
			"ceiling": result.Ceiling, "reason": result.Reason, "missing": result.Missing,
			"steps": steps, "executionVerified": result.ExecutionVerified,
		})
	}
	gotJSON, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	gotJSON = append(gotJSON, '\n')
	want, err := os.ReadFile(filepath.Join("testdata", "golden", "seed-verdicts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var gotCompact, wantCompact bytes.Buffer
	if err := json.Compact(&gotCompact, gotJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&wantCompact, want); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCompact.Bytes(), wantCompact.Bytes()) {
		t.Fatalf("golden mismatch\nGOT:\n%s\nWANT:\n%s", gotJSON, want)
	}
}

func TestBuiltInSeedSummaryAPI(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	report := Evaluate(defs, fixtureProvider{}, fixtureBinder{}, Options{}, "input", "context")
	if report.Summary != (Summary{True: 1, Unknown: 2, Total: 3}) {
		t.Fatalf("unexpected seed summary: %#v", report.Summary)
	}
	byScenario := report.SummariesByScenario()
	if len(byScenario) != 3 || byScenario[0].Scenario != "failed-control-on-exposed-service" || byScenario[0].True != 1 ||
		byScenario[1].Scenario != "secret-read-via-operator" || byScenario[1].Unknown != 1 ||
		byScenario[2].Scenario != "service-account-token-pivot" || byScenario[2].Unknown != 1 {
		t.Fatalf("unexpected per-scenario counts: %#v", byScenario)
	}
}

func TestBuiltInSeedsThroughKubescapeRuntime(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Definition{}
	for _, def := range defs {
		byName[def.Name] = def
	}

	t.Run("failed control on exposed service", func(t *testing.T) {
		service := testResource(map[string]any{
			"apiVersion": "v1", "kind": "Service",
			"metadata": map[string]any{"namespace": "team", "name": "public"},
			"spec":     map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": int64(443), "protocol": "TCP"}}},
		})
		namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
		session := testSession(service, namespace)
		session.Report = &reporthandlingv2.PostureReport{}
		session.ResourcesResult = map[string]resourcesresults.Result{
			service.GetID(): {
				ResourceID: service.GetID(),
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: "C-runtime", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
				}},
			},
		}
		markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
		report := Evaluate([]Definition{byName["failed-control-on-exposed-service"]}, newFullRuntime(session), newFullRuntime(session), Options{}, "runtime", "runtime")
		if report.Summary != (Summary{True: 1, Total: 1}) {
			t.Fatalf("runtime service summary = %#v", report.Summary)
		}
	})

	t.Run("reachable vulnerable token workload stays heuristic unknown", func(t *testing.T) {
		namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
		serviceAccount := testResource(map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "app"},
		})
		source := testPod("source", "10.0.0.10")
		target := testPodWithPort("target", "10.0.0.11", 8443)
		session := testSession(namespace, serviceAccount, source, target)
		markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
		runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{
			ScanInfo: &cautils.ScanInfo{},
			Vulnerabilities: fixtureVulnerabilitySource{observation: VulnerabilityObservation{
				Findings: []VulnerabilityFinding{{ID: "CVE-RUNTIME", Severity: "Critical"}}, Complete: true,
			}},
		})
		report := Evaluate([]Definition{byName["service-account-token-pivot"]}, runtime, runtime, Options{}, "runtime", "runtime")
		if report.Summary.Total != 1 || report.Summary.Unknown != 1 || report.Results[0].Reason != "evaluation_incomplete" {
			t.Fatalf("runtime token summary = %#v results=%#v", report.Summary, report.Results)
		}
		if len(report.Results[0].Missing) != 1 || report.Results[0].Missing[0] != "heuristic.exploitableVulnerability" {
			t.Fatalf("runtime token missing = %#v", report.Results[0].Missing)
		}
	})
}

func testPodWithPort(name, ip string, port int64) workloadinterface.IMetadata {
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

func BenchmarkEvaluateKubescapeRuntimeSeed(b *testing.B) {
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	serviceAccount := testResource(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(namespace, serviceAccount, testPod("source", "10.0.0.10"), testPodWithPort("target", "10.0.0.11", 8443))
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{
		ScanInfo: &cautils.ScanInfo{},
		Vulnerabilities: fixtureVulnerabilitySource{observation: VulnerabilityObservation{
			Findings: []VulnerabilityFinding{{ID: "CVE-RUNTIME", Severity: "Critical"}}, Complete: true,
		}},
	})
	defs, err := Load()
	if err != nil {
		b.Fatal(err)
	}
	var def Definition
	for _, candidate := range defs {
		if candidate.Name == "service-account-token-pivot" {
			def = candidate
			break
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report := Evaluate([]Definition{def}, runtime, runtime, Options{}, "runtime", "runtime")
		if report.Summary.Total != 1 || report.Summary.Unknown != 1 {
			b.Fatalf("runtime benchmark summary = %#v", report.Summary)
		}
	}
}
