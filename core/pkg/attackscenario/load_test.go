package attackscenario

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
)

func TestLoadBuiltinsAndEmbeddedSchema(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"secret-read-via-operator",
	}
	if len(defs) != len(want) {
		t.Fatalf("got %d builtins, want %d", len(defs), len(want))
	}
	for i, def := range defs {
		if def.Name != want[i] || !def.Reviewed || !strings.HasPrefix(def.Source, "builtin:") {
			t.Fatalf("unexpected builtin %d: %#v", i, def)
		}
	}
	if defs[0].Ceiling != Unknown {
		t.Fatalf("unexpected ceiling: %s", defs[0].Ceiling)
	}
	var schema map[string]any
	if err := json.Unmarshal(Schema(), &schema); err != nil {
		t.Fatalf("embedded schema is not valid JSON: %v", err)
	}
	if schema["$id"] == "" {
		t.Fatal("embedded schema has no $id")
	}
}

func TestExternalFactKeepsSnapshotOnlyEvaluationUnknown(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	report := Evaluate(defs, fixtureProvider{}, fixtureBinder{}, Options{}, "input", "context")
	if len(report.Results) != 1 {
		t.Fatalf("got %d results, want 1", len(report.Results))
	}
	result := report.Results[0]
	if result.Verdict != Unknown.String() || result.Ceiling != Unknown.String() || result.ExecutionVerified {
		t.Fatalf("external fact escaped the static ceiling: %#v", result)
	}
	if len(result.Missing) != 1 || result.Missing[0] != "external.codeReview" {
		t.Fatalf("unexpected missing facts: %#v", result.Missing)
	}
}

func TestStrictCompileRejectsInvalidDocuments(t *testing.T) {
	valid := `apiVersion: scenarios.kubescape.io/v1alpha1
kind: AttackScenario
metadata:
  name: strict-test
spec:
  description: strict fixture
  impact: recon
  steps:
    - id: check
      require:
        fact: inventory.exists
`
	cases := map[string]string{
		"unknown-field":      strings.Replace(valid, "  impact: recon", "  impact: recon\n  surprise: true", 1),
		"duplicate-step":     valid + "    - id: check\n      require:\n        fact: inventory.other\n",
		"multiple-documents": valid + "---\n" + valid,
		"yaml-alias":         strings.Replace(valid, "description: strict fixture", "description: &desc strict fixture", 1),
		"mixed-expression":   strings.Replace(valid, "        fact: inventory.exists", "        fact: inventory.exists\n        all: []", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := compile([]byte(raw), false, "test"); err == nil {
				t.Fatal("invalid document was accepted")
			}
		})
	}
	if _, err := compile(make([]byte, MaxDefinitionBytes+1), false, "test"); err == nil {
		t.Fatal("oversized document was accepted")
	}
}

func TestHeuristicDefinitionGetsUnknownCeiling(t *testing.T) {
	raw := `apiVersion: scenarios.kubescape.io/v1alpha1
kind: AttackScenario
metadata:
  name: heuristic-test
spec:
  description: heuristic fixture
  impact: recon
  steps:
    - id: check
      require:
        fact: heuristic.likelyReachable
`
	def, err := compile([]byte(raw), false, "test")
	if err != nil {
		t.Fatal(err)
	}
	if def.Ceiling != Unknown {
		t.Fatalf("got ceiling %s, want UNKNOWN", def.Ceiling)
	}
}

func TestEmbeddedDefinitionsValidateAgainstPublishedSchema(t *testing.T) {
	entries, err := fs.ReadDir(embedded, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !isYAML(entry.Name()) {
			continue
		}
		raw, err := embedded.ReadFile("scenarios/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if err := validateSchema(raw); err != nil {
			t.Fatalf("%s: %v", entry.Name(), err)
		}
	}
}

func TestSchemaAndGoValidationRejectAmbiguousFactOperators(t *testing.T) {
	raw := []byte(`apiVersion: scenarios.kubescape.io/v1alpha1
kind: AttackScenario
metadata:
  name: ambiguous
spec:
  description: must fail both validators
  impact: recon
  steps:
    - id: ambiguous
      require:
        fact: rbac.directlyAllows
        all: []
`)
	if err := validateSchema(raw); err == nil {
		t.Fatal("published schema accepted a fact expression with an aggregate operator")
	}
	if _, err := compile(raw, false, "test"); err == nil {
		t.Fatal("loader accepted a fact expression with an aggregate operator")
	}
}

func TestCompileRejectsUnknownFactsBindingSourcesAndReferences(t *testing.T) {
	base := `apiVersion: scenarios.kubescape.io/v1alpha1
kind: AttackScenario
metadata:
  name: registry-test
spec:
  description: registry fixture
  impact: recon
  bind:
    actor:
      from: rbac.subjects
  steps:
    - id: check
      require:
        fact: rbac.directlyAllows
        subject: $bindings.actor.subject
        verb: get
        resource: secrets
`
	if _, err := compile([]byte(base), false, "test"); err != nil {
		t.Fatalf("valid registered definition failed: %v", err)
	}
	vulnerability := strings.Replace(base, "rbac.directlyAllows", "vulnerability.workloadAtOrAbove", 1)
	if _, err := compile([]byte(vulnerability), false, "test"); err != nil {
		t.Fatalf("vulnerability workload threshold fact failed: %v", err)
	}
	cases := map[string]string{
		"fact":      strings.Replace(base, "rbac.directlyAllows", "rbac.typo", 1),
		"source":    strings.Replace(base, "rbac.subjects", "rbac.subject", 1),
		"reference": strings.Replace(base, "$bindings.actor.subject", "$bindings.actro.subject", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := compile([]byte(raw), false, "test"); err == nil {
				t.Fatal("invalid registry reference was accepted")
			}
		})
	}
}

func FuzzCompileNeverPanics(f *testing.F) {
	f.Add([]byte(`apiVersion: scenarios.kubescape.io/v1alpha1
kind: AttackScenario
metadata:
  name: fuzz-seed
spec:
  description: valid seed
  impact: recon
  steps:
    - id: check
      require:
        fact: inventory.exists
`))
	f.Add([]byte("&a [*a]"))
	f.Add([]byte("---\n{}\n---\n{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxDefinitionBytes+1 {
			t.Skip()
		}
		_, _ = compile(raw, false, "fuzz")
	})
}
