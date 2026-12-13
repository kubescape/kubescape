package attackscenario

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
	seedNames := map[string]struct{}{
		"failed-control-on-exposed-service": {},
		"secret-read-via-operator":          {},
		"service-account-token-pivot":       {},
	}
	seeds := make([]Definition, 0, len(seedNames))
	for _, def := range defs {
		if _, ok := seedNames[def.Name]; ok {
			seeds = append(seeds, def)
		}
	}
	report := Evaluate(seeds, fixtureProvider{}, fixtureBinder{}, Options{}, "input", "context")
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
