package attackscenario

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strings"
	"testing"
)

// fixtureProvider belongs to the loader/seed test layer rather than the Phase
// 1 evaluator tests. Later stacked phases reuse its modes for golden fixtures.
type fixtureProvider struct{ mode string }

func (p fixtureProvider) Evaluate(name string, args map[string]any) FactResult {
	require := func(keys ...string) bool {
		for _, key := range keys {
			if value, present := args[key]; !present || value == nil || value == "" {
				return false
			}
		}
		return true
	}
	invalid := func() FactResult {
		return FactResult{Value: Unknown, Status: StatusInputInvalid, Reason: "fixture_arguments_invalid"}
	}
	switch name {
	case "rbac.directlyAllows":
		if !require("subject", "verb", "resource") {
			return invalid()
		}
		verb, _ := args["verb"].(string)
		if verb == "create" {
			if !require("namespace") {
				return invalid()
			}
		} else if (verb == "get" || verb == "watch") && args["scope"] != "cluster" {
			return invalid()
		}
	case "crd.schemaField":
		_, hasMatch := args["match"]
		matches, hasMatches := args["matches"].([]any)
		if !require("kind") || hasMatch == hasMatches || (hasMatches && len(matches) == 0) {
			return invalid()
		}
	case "external.codeReview":
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_code_review_unavailable"}
	}
	value, reason := True, "fixture_true"
	if name == "rbac.directlyAllows" && args["verb"] == "get" && args["resource"] == "secrets" {
		if subject, ok := args["subject"].(map[string]any); ok && subject["username"] == "actor" {
			value, reason = False, "fixture_actor_cannot_read_secret"
		}
	}
	switch p.mode {
	case "secret-false":
		if name == "rbac.directlyAllows" && args["verb"] == "create" {
			value, reason = False, "fixture_create_denied"
		}
	case "token-false":
		if name == "network.reaches" {
			value, reason = False, "fixture_network_denied"
		}
	case "token-unknown":
		if name == "identity.token" {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_token_unknown"}
		}
	case "posture-false":
		if name == "exposure.service" {
			value, reason = False, "fixture_service_internal"
		}
	case "posture-unknown":
		if name == "posture.controlFailed" {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_control_skipped"}
		}
	}
	return FactResult{Value: value, Status: StatusEvaluated, Reason: reason}
}

func TestLoadBuiltinsAndEmbeddedSchema(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"aggregated-api-backend-control",
		"anonymous-api-to-workload-execution",
		"cluster-role-escalation-and-binding",
		"constrained-impersonation-to-workload-execution",
		"controller-generated-overprivileged-identity",
		"controller-recreation-to-credential-access",
		"controller-user-input-to-local-resource-read",
		"cross-namespace-reference-without-delegation-grant",
		"csr-approval-to-workload-execution",
		"existing-webhook-control-to-workload-mutation",
		"failed-control-on-exposed-service",
		"high-privilege-binding-to-secret-read",
		"multinode-workload-deployment",
		"multinode-workload-to-secret-read",
		"native-mutation-policy-to-workload-change",
		"new-webhook-creation-to-workload-mutation",
		"role-binding-to-availability-impact",
		"role-rules-mutation-to-secret-read",
		"scheduled-workload-to-secret-read",
		"secret-read-via-operator",
		"service-account-token-mint-to-secret-read",
		"service-account-token-pivot",
		"service-exposure-to-backend-reachability",
		"static-pod-manifest-write-potential",
		"webhook-mutation-to-multinode-impact",
		"webhook-mutation-to-scheduled-execution",
		"webhook-mutation-to-secret-reader",
		"workload-creation-through-secret-reader",
		"workload-host-capability-to-node-control",
	}
	if len(defs) != len(want) {
		t.Fatalf("got %d builtins, want %d", len(defs), len(want))
	}
	got := make([]string, 0, len(defs))
	for i, def := range defs {
		got = append(got, def.Name)
		if !def.Reviewed || !strings.HasPrefix(def.Source, "builtin:") {
			t.Fatalf("unexpected builtin %d: %#v", i, def)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("builtin names = %v, want %v", got, want)
	}
	ceilings := map[string]Value{}
	for _, def := range defs {
		ceilings[def.Name] = def.Ceiling
	}
	if ceilings["secret-read-via-operator"] != Unknown || ceilings["service-account-token-pivot"] != Unknown ||
		ceilings["cluster-role-escalation-and-binding"] != True || ceilings["workload-creation-through-secret-reader"] != True {
		t.Fatalf("unexpected ceilings: %#v", ceilings)
	}
	var schema map[string]any
	if err := json.Unmarshal(Schema(), &schema); err != nil {
		t.Fatalf("embedded schema is not valid JSON: %v", err)
	}
	if id, ok := schema["$id"].(string); !ok || id == "" {
		t.Fatal("embedded schema has no $id")
	}
}

func TestBuiltinExtensionPolicyMatchesEmbedPattern(t *testing.T) {
	if !isYAML("scenario.yaml") || isYAML("scenario.yml") || isYAML("scenario.YAML") {
		t.Fatal("built-in extension policy does not match the lowercase .yaml embed pattern")
	}
	entries, err := fs.ReadDir(embedded, "scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if isYAML(entry.Name()) {
			if _, err := embedded.ReadFile("scenarios/" + entry.Name()); err != nil {
				t.Fatalf("accepted built-in %s is not embedded: %v", entry.Name(), err)
			}
		}
	}
}

func TestExternalFactKeepsSnapshotOnlyEvaluationUnknown(t *testing.T) {
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	report := Evaluate(defs, fixtureProvider{}, fixtureBinder{}, Options{}, "input", "context")
	var result *Result
	for i := range report.Results {
		if report.Results[i].Scenario == "secret-read-via-operator" {
			result = &report.Results[i]
			break
		}
	}
	if result == nil {
		t.Fatal("secret-read-via-operator result missing")
	}
	if result.Verdict != Unknown.String() || result.Ceiling != Unknown.String() || result.ExecutionVerified {
		t.Fatalf("external fact escaped the static ceiling: %#v", *result)
	}
	if len(result.Missing) != 1 || result.Missing[0] != "external.codeReview" {
		t.Fatalf("unexpected missing facts: %#v", result.Missing)
	}
	for _, step := range result.Steps {
		if step.Status == StatusInputInvalid {
			t.Fatalf("built-in static fact arguments are invalid: %#v", step)
		}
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
        fact: rbac.directlyAllows
`
	if _, err := compile([]byte(valid), false, "test"); err != nil {
		t.Fatalf("valid strict fixture failed: %v", err)
	}
	cases := map[string]string{
		"unknown-field":            strings.Replace(valid, "  impact: recon", "  impact: recon\n  surprise: true", 1),
		"duplicate-step":           valid + "    - id: check\n      require:\n        fact: rbac.directlyAllows\n",
		"multiple-documents":       valid + "---\n" + valid,
		"multiple-documents-alias": valid + "---\nanchor: &value [one, two]\ncopy: *value\n",
		"yaml-alias":               strings.Replace(valid, "description: strict fixture", "description: &desc strict fixture", 1),
		"mixed-expression":         strings.Replace(valid, "        fact: rbac.directlyAllows", "        fact: rbac.directlyAllows\n        all: []", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := compile([]byte(raw), false, "test"); err == nil {
				t.Fatal("invalid document was accepted")
			}
		})
	}
	duplicateErr := func() error {
		_, err := compile([]byte(cases["duplicate-step"]), false, "test")
		return err
	}()
	if duplicateErr == nil || !strings.Contains(duplicateErr.Error(), "duplicate_step_id") {
		t.Fatalf("duplicate step error = %v", duplicateErr)
	}
	oversized := []byte(valid + strings.Repeat("# padding\n", MaxDefinitionBytes/10+1))
	if len(oversized) <= MaxDefinitionBytes {
		t.Fatal("oversized fixture is not oversized")
	}
	if _, err := compile(oversized, false, "test"); err == nil || !strings.Contains(err.Error(), "definition_size_limit_exceeded") {
		t.Fatal("oversized document was accepted")
	}
	if err := validateYAMLShape([]byte("1: value\n")); err == nil || !strings.Contains(err.Error(), "yaml_non_string_mapping_key") {
		t.Fatalf("non-string YAML mapping key error = %v", err)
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

func TestStaticBindingsRejectNonFiniteNumbers(t *testing.T) {
	document := func(value string) []byte {
		return []byte(`apiVersion: scenarios.kubescape.io/v1alpha1
kind: AttackScenario
metadata:
  name: finite-binding
spec:
  description: numeric binding fixture
  impact: recon
  bind:
    value:
      values: [` + value + `]
  steps:
    - id: check
      require:
        fact: rbac.directlyAllows
`)
	}
	if _, err := compile(document("1.5"), false, "test"); err != nil {
		t.Fatalf("finite value rejected: %v", err)
	}
	for _, value := range []string{".nan", ".inf", "-.inf", "{nested: [.nan]}", "2025-01-02", "!!binary /w=="} {
		if _, err := compile(document(value), false, "test"); err == nil || !strings.Contains(err.Error(), "invalid_binding_value") {
			t.Fatalf("non-JSON binding %s error = %v", value, err)
		}
	}
}

func TestFactArgumentsRejectNonJSONValues(t *testing.T) {
	for name, value := range map[string]any{
		"nan":    math.NaN(),
		"nested": map[string]any{"threshold": math.Inf(1)},
	} {
		nodes := 0
		err := validateExpression(map[string]any{
			"fact": "rbac.directlyAllows", "threshold": value,
		}, 0, &nodes)
		if err == nil || !strings.Contains(err.Error(), "invalid_fact_argument: threshold") {
			t.Fatalf("%s fact argument error = %v", name, err)
		}
	}
	nodes := 0
	if err := validateExpression(map[string]any{
		"fact": "rbac.directlyAllows", "threshold": map[string]any{"value": 1.5}, "subject": "$bindings.actor",
	}, 0, &nodes); err != nil {
		t.Fatalf("finite literal fact arguments rejected: %v", err)
	}
	oversized := make(map[string]any, maxExpressionNodes)
	for i := 0; i < maxExpressionNodes; i++ {
		oversized[fmt.Sprintf("key-%04d", i)] = i
	}
	nodes = 0
	if err := validateExpression(map[string]any{
		"fact": "rbac.directlyAllows", "subject": oversized,
	}, 0, &nodes); err == nil || !strings.Contains(err.Error(), "fact_argument_limit_exceeded: subject") {
		t.Fatalf("oversized fact argument error = %v", err)
	}
}

func TestStaticBindingsEnforceEvaluatorTraversalBudgets(t *testing.T) {
	oversized := make(map[string]any, maxBindingValueNodes)
	for i := 0; i < maxBindingValueNodes; i++ {
		oversized[fmt.Sprintf("key-%04d", i)] = i
	}
	doc := wireDocument{
		APIVersion: APIVersion,
		Kind:       Kind,
		Metadata:   wireMetadata{Name: "oversized-binding"},
		Spec: wireSpec{
			Description: "oversized binding fixture",
			Impact:      "recon",
			Bind:        map[string]wireBinding{"subject": {Values: []any{oversized}}},
			Steps:       []wireStep{{ID: "check", Require: map[string]any{"fact": "rbac.directlyAllows"}}},
		},
	}
	if err := validateDocument(doc); err == nil || !strings.Contains(err.Error(), "invalid_binding_value: subject") {
		t.Fatalf("oversized static binding error = %v", err)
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
	nodes := 0
	if err := validateExpression(map[string]any{
		"fact": "rbac.directlyAllows", "all": []any{map[string]any{"fact": "rbac.directlyAllows"}},
	}, 0, &nodes); err == nil || !strings.Contains(err.Error(), "expression_requires_exactly_one_operator") {
		t.Fatalf("Go expression validator error = %v", err)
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
		"fact":             strings.Replace(base, "rbac.directlyAllows", "rbac.typo", 1),
		"source":           strings.Replace(base, "rbac.subjects", "rbac.subject", 1),
		"reference":        strings.Replace(base, "$bindings.actor.subject", "$bindings.actro.subject", 1),
		"nested-reference": strings.Replace(base, "subject: $bindings.actor.subject", "subject:\n          fact: $bindings.actro.subject", 1),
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
        fact: rbac.directlyAllows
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
