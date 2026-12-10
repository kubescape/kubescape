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

func assertCatalogScenarioVerdicts(t *testing.T, scenarios map[string]bool) {
	t.Helper()
	for name, externalCeiling := range scenarios {
		for _, input := range []Value{True, False, Unknown} {
			t.Run(name+"/"+input.String(), func(t *testing.T) {
				report := Evaluate([]Definition{builtInDefinition(t, name)}, catalogDefinitionProvider{value: input}, fixtureBinder{}, Options{}, "", "")
				if len(report.Results) != 1 {
					t.Fatalf("results = %#v", report.Results)
				}
				want := input
				if input == True && externalCeiling {
					want = Unknown
				}
				if report.Results[0].Verdict != want.String() {
					t.Fatalf("verdict = %s, want %s; result=%#v", report.Results[0].Verdict, want, report.Results[0])
				}
				if report.Results[0].ExecutionVerified {
					t.Fatal("static catalog scenario claimed execution verification")
				}
			})
		}
	}
}

func TestCatalogAdmissionPrimitiveScenarios(t *testing.T) {
	assertCatalogScenarioVerdicts(t, map[string]bool{
		"native-mutation-policy-to-workload-change":      false,
		"existing-webhook-control-to-workload-mutation": true,
		"new-webhook-creation-to-workload-mutation":      false,
	})
}
