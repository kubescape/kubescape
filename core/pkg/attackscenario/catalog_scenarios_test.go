package attackscenario

import (
	"strings"
	"testing"
)

type catalogDefinitionProvider struct{ value Value }

func (p catalogDefinitionProvider) Evaluate(name string, _ map[string]any) FactResult {
	if strings.HasPrefix(name, "external.") {
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_external_evidence_unavailable"}
	}
	if p.value == Unknown {
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_catalog_evidence_incomplete"}
	}
	return FactResult{Value: p.value, Status: StatusEvaluated, Reason: "fixture_catalog_fact"}
}

type catalogActorBinder struct{}

func (catalogActorBinder) Domain(source string, _ int) Domain {
	if source != "rbac.subjects" {
		return Domain{Complete: false, Reason: "fixture_binding_source_unsupported"}
	}
	return Domain{Complete: true, Values: []any{
		map[string]any{"subject": map[string]any{"kind": "User", "name": "allowed"}},
		map[string]any{"subject": map[string]any{"kind": "User", "name": "denied"}},
	}}
}

type catalogActorProvider struct{}

func (catalogActorProvider) Evaluate(name string, args map[string]any) FactResult {
	if name != "rbac.directlyAllows" {
		return FactResult{Value: Unknown, Status: StatusInputInvalid, Reason: "fixture_fact_unsupported"}
	}
	subject, _ := args["subject"].(map[string]any)
	actor, _ := subject["name"].(string)
	if actor == "allowed" {
		return FactResult{Value: True, Status: StatusEvaluated, Reason: "fixture_actor_allowed"}
	}
	return FactResult{Value: False, Status: StatusEvaluated, Reason: "fixture_actor_denied"}
}

func assertCatalogScenarioVerdicts(t *testing.T, scenarios map[string]bool) {
	t.Helper()
	for name, staticCeiling := range scenarios {
		for _, input := range []Value{True, False, Unknown} {
			t.Run(name+"/"+input.String(), func(t *testing.T) {
				report := Evaluate([]Definition{builtInDefinition(t, name)}, catalogDefinitionProvider{value: input}, fixtureBinder{}, Options{}, "", "")
				if len(report.Results) != 1 {
					t.Fatalf("results = %#v", report.Results)
				}
				want := input
				if input == True && staticCeiling {
					want = Unknown
				}
				result := report.Results[0]
				if result.Verdict != want.String() {
					t.Fatalf("verdict = %s, want %s; result=%#v", result.Verdict, want, result)
				}
				if input == True && staticCeiling {
					foundExternalGap := false
					for _, step := range result.Steps {
						if step.Verdict == Unknown.String() && step.Status == StatusInputMissing && step.Reason == "outside_static_snapshot" &&
							len(step.Missing) == 1 && strings.HasPrefix(step.Missing[0], "external.") {
							foundExternalGap = true
							break
						}
					}
					if !foundExternalGap {
						t.Fatalf("static ceiling lost its external evidence gap: %#v", result)
					}
				}
				if result.ExecutionVerified {
					t.Fatal("static catalog scenario claimed execution verification")
				}
			})
		}
	}
}

func TestCatalogAdmissionPrimitiveScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"native-mutation-policy-to-workload-change":     false,
		"existing-webhook-control-to-workload-mutation": true,
		"new-webhook-creation-to-workload-mutation":     false,
	})
}

func TestNewWebhookCreationKeepsPermissionBoundToOneActor(t *testing.T) {
	definition := builtInDefinition(t, "new-webhook-creation-to-workload-mutation")
	actor, found := definition.Bind["actor"]
	if !found || actor.From != "rbac.subjects" || definition.MaxBindings != 512 {
		t.Fatalf("actor binding = %#v, maxBindings = %d", actor, definition.MaxBindings)
	}
	if len(definition.Steps) != 1 {
		t.Fatalf("steps = %#v, want one actor-scoped permission step", definition.Steps)
	}
	requirement := definition.Steps[0].Require
	if requirement["fact"] != "rbac.directlyAllows" || requirement["subject"] != "$bindings.actor.subject" {
		t.Fatalf("permission requirement = %#v, want bound directlyAllows", requirement)
	}

	report := Evaluate([]Definition{definition}, catalogActorProvider{}, catalogActorBinder{}, Options{}, "", "")
	if len(report.Results) != 2 {
		t.Fatalf("results = %#v, want one row per actor", report.Results)
	}
	verdicts := map[string]string{}
	for _, result := range report.Results {
		binding, ok := result.Bindings["actor"].(map[string]any)
		if !ok {
			t.Fatalf("actor binding = %#v", result.Bindings["actor"])
		}
		subject, ok := binding["subject"].(map[string]any)
		if !ok {
			t.Fatalf("actor subject = %#v", binding["subject"])
		}
		name, _ := subject["name"].(string)
		verdicts[name] = result.Verdict
	}
	if verdicts["allowed"] != True.String() || verdicts["denied"] != False.String() {
		t.Fatalf("actor verdicts = %#v, want allowed TRUE and denied FALSE", verdicts)
	}
}

func TestCatalogAdmissionConsequenceScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"webhook-mutation-to-secret-reader":       true,
		"webhook-mutation-to-scheduled-execution": true,
		"webhook-mutation-to-multinode-impact":    true,
	})
}

func TestCatalogIdentityAndControllerTransitionScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"anonymous-api-to-workload-execution":        true,
		"csr-approval-to-workload-execution":         true,
		"controller-recreation-to-credential-access": false,
		"scheduled-workload-to-secret-read":          false,
	})
}

func TestCatalogWorkloadAndNodeScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"multinode-workload-deployment":            false,
		"multinode-workload-to-secret-read":        false,
		"static-pod-manifest-write-potential":      true,
		"workload-host-capability-to-node-control": true,
	})
}

func TestCatalogImpactAndControlPlaneScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"role-binding-to-availability-impact":      true,
		"service-exposure-to-backend-reachability": false,
		"aggregated-api-backend-control":           false,
	})
}

func TestCatalogControllerDelegationScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"controller-generated-overprivileged-identity":       false,
		"cross-namespace-reference-without-delegation-grant": false,
		"controller-user-input-to-local-resource-read":       true,
	})
}
