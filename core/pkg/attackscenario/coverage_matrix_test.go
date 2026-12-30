package attackscenario

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

type scenarioCoverageExpectation struct {
	facts         []string
	staticCeiling bool
}

var expectedScenarioCoverage = map[string]scenarioCoverageExpectation{
	"aggregated-api-backend-control": {
		facts: []string{"apiregistration.serviceBackend", "rbac.directlyAllows"},
	},
	"anonymous-api-to-workload-execution": {
		facts: []string{"external.anonymousAuthenticationConfiguration", "rbac.directlyAllows"}, staticCeiling: true,
	},
	"cluster-role-escalation-and-binding": {
		facts: []string{"rbac.directlyAllows"},
	},
	"constrained-impersonation-to-workload-execution": {
		facts: []string{"rbac.directEscalationAllows", "rbac.directlyAllows"},
	},
	"controller-generated-overprivileged-identity": {
		facts: []string{"controller.generatedIdentity"},
	},
	"controller-recreation-to-credential-access": {
		facts: []string{"rbac.directlyAllows", "workload.templateServiceAccountAllows"},
	},
	"controller-user-input-to-local-resource-read": {
		facts: []string{"controller.localResourceReference", "external.controllerLocalResourceRead"}, staticCeiling: true,
	},
	"cross-namespace-reference-without-delegation-grant": {
		facts: []string{"reference.crossNamespaceWithoutGrant"},
	},
	"csr-approval-to-workload-execution": {
		facts: []string{"external.certificateIdentityUse", "rbac.directlyAllows"}, staticCeiling: true,
	},
	"existing-webhook-control-to-workload-mutation": {
		facts: []string{"admission.mutationConfigured", "external.webhookMutationBehavior"}, staticCeiling: true,
	},
	"failed-control-on-exposed-service": {
		facts: []string{"exposure.service", "posture.controlFailed"},
	},
	"high-privilege-binding-to-secret-read": {
		facts: []string{"rbac.directEscalationAllows", "rbac.directlyAllows"},
	},
	"multinode-workload-deployment": {
		facts: []string{"rbac.directlyAllows"},
	},
	"multinode-workload-to-secret-read": {
		facts: []string{"workload.templateServiceAccountAllows"},
	},
	"native-mutation-policy-to-workload-change": {
		facts: []string{"admission.mutationConfigured"},
	},
	"new-webhook-creation-to-workload-mutation": {
		facts: []string{"rbac.directlyAllows"},
	},
	"role-binding-to-availability-impact": {
		facts: []string{"external.availabilityImpactObservation", "rbac.directlyAllows"}, staticCeiling: true,
	},
	"role-rules-mutation-to-secret-read": {
		facts: []string{"rbac.directEscalationAllows", "rbac.directlyAllows"},
	},
	"scheduled-workload-to-secret-read": {
		facts: []string{"workload.templateServiceAccountAllows"},
	},
	"secret-read-via-operator": {
		facts: []string{"crd.schemaField", "external.codeReview", "rbac.directlyAllows"}, staticCeiling: true,
	},
	"service-account-token-mint-to-secret-read": {
		facts: []string{"rbac.directEscalationAllows", "rbac.directlyAllows"},
	},
	"service-account-token-pivot": {
		facts: []string{"heuristic.exploitableVulnerability", "identity.token", "network.reaches", "vulnerability.workload"}, staticCeiling: true,
	},
	"service-exposure-to-backend-reachability": {
		facts: []string{"exposure.serviceWithBackend"},
	},
	"static-pod-manifest-write-potential": {
		facts: []string{"external.kubeletStaticManifestConsumption", "workload.templateCapability"}, staticCeiling: true,
	},
	"webhook-mutation-to-multinode-impact": {
		facts: []string{"admission.mutationConfigured", "external.webhookMultinodePlacement"}, staticCeiling: true,
	},
	"webhook-mutation-to-scheduled-execution": {
		facts: []string{"admission.mutationConfigured", "external.webhookScheduledExecution"}, staticCeiling: true,
	},
	"webhook-mutation-to-secret-reader": {
		facts: []string{"admission.mutationConfigured", "external.webhookServiceAccountMutation"}, staticCeiling: true,
	},
	"workload-creation-through-secret-reader": {
		facts: []string{"rbac.directlyAllows"},
	},
	"workload-host-capability-to-node-control": {
		facts: []string{"external.nodeControlObservation", "workload.templateCapability"}, staticCeiling: true,
	},
}

type coverageMatrixProvider struct {
	scenario string
	value    Value
}

func (p coverageMatrixProvider) Evaluate(name string, args map[string]any) FactResult {
	if strings.HasPrefix(name, "external.") || strings.HasPrefix(name, "heuristic.") {
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_non_snapshot_evidence_unavailable"}
	}
	// The five transition scenarios exclude actors that already have direct
	// Secret access. Keep that negative guard false while making the composed
	// transition facts true; otherwise a provider that blindly returns TRUE for
	// every fact would exercise the exclusion rather than the scenario path.
	if name == "rbac.directlyAllows" &&
		(actorDirectSecretRead(args) || (p.scenario == "constrained-impersonation-to-workload-execution" && actorDirectPodCreate(args))) {
		return FactResult{Value: False, Status: StatusEvaluated, Reason: "fixture_actor_has_no_direct_secret_read"}
	}
	if p.value == Unknown {
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_snapshot_evidence_incomplete"}
	}
	return FactResult{Value: p.value, Status: StatusEvaluated, Reason: "fixture_snapshot_fact"}
}

func actorDirectPodCreate(args map[string]any) bool {
	if nestedString(args["subject"], "username") == "" {
		return false
	}
	verb, _ := args["verb"].(string)
	resource, _ := args["resource"].(string)
	return verb == "create" && resource == "pods"
}

func actorDirectSecretRead(args map[string]any) bool {
	if nestedString(args["subject"], "username") == "" {
		return false
	}
	if verb, _ := args["verb"].(string); verb != "get" {
		return false
	}
	resource, _ := args["resource"].(string)
	if resource == "" {
		resource = nestedString(args["resource"], "resource")
	}
	return resource == "secrets"
}

func TestBuiltinScenarioCoverageMatrix(t *testing.T) {
	definitions, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(definitions) != 29 || len(expectedScenarioCoverage) != 29 {
		t.Fatalf("definitions=%d matrix=%d, want 29 each", len(definitions), len(expectedScenarioCoverage))
	}

	seen := make(map[string]struct{}, len(definitions))
	for _, definition := range definitions {
		expectation, ok := expectedScenarioCoverage[definition.Name]
		if !ok {
			t.Errorf("scenario %q is missing from coverage matrix", definition.Name)
			continue
		}
		seen[definition.Name] = struct{}{}
		t.Run(definition.Name, func(t *testing.T) {
			facts := map[string]struct{}{}
			for _, step := range definition.Steps {
				collectCatalogFacts(step.Require, facts)
			}
			for _, exclude := range definition.Exclude {
				collectCatalogFacts(exclude, facts)
			}
			gotFacts := make([]string, 0, len(facts))
			for fact := range facts {
				gotFacts = append(gotFacts, fact)
			}
			sort.Strings(gotFacts)
			if !reflect.DeepEqual(gotFacts, expectation.facts) {
				t.Fatalf("facts=%q, want %q", gotFacts, expectation.facts)
			}

			for _, input := range []Value{True, False, Unknown} {
				report := Evaluate([]Definition{definition}, coverageMatrixProvider{scenario: definition.Name, value: input}, fixtureBinder{}, Options{}, "", "")
				if len(report.Results) != 1 {
					t.Fatalf("%s results=%#v", input, report.Results)
				}
				want := input
				if input == True && expectation.staticCeiling {
					want = Unknown
				}
				if got := report.Results[0].Verdict; got != want.String() {
					t.Fatalf("%s verdict=%s, want %s; result=%#v", input, got, want, report.Results[0])
				}
				if report.Results[0].ExecutionVerified || report.ExecutionVerified {
					t.Fatal("static coverage fixture claimed execution verification")
				}
			}
		})
	}
	for name := range expectedScenarioCoverage {
		if _, ok := seen[name]; !ok {
			t.Errorf("matrix scenario %q is not in built-in catalog", name)
		}
	}
}

type splitCorrelationProvider struct{ scenario string }

func (p splitCorrelationProvider) Evaluate(name string, args map[string]any) FactResult {
	allowed := false
	switch p.scenario {
	case "cluster-role-escalation-and-binding":
		verb, _ := args["verb"].(string)
		username := nestedString(args["subject"], "username")
		allowed = (username == "actor-a" && (verb == "create" || verb == "escalate")) ||
			(username == "actor-b" && (verb == "bind" || nestedString(args["resource"], "resource") == "clusterrolebindings"))
	case "controller-recreation-to-credential-access":
		switch name {
		case "rbac.directlyAllows":
			allowed = args["namespace"] == "namespace-a"
		case "workload.templateServiceAccountAllows":
			allowed = nestedString(args["workload"], "namespace") == "namespace-b"
		}
	case "service-account-token-pivot":
		target := args["workload"]
		if name == "network.reaches" {
			target = args["target"]
		}
		targetName := nestedResourceName(target)
		switch name {
		case "network.reaches", "heuristic.exploitableVulnerability":
			allowed = true
		case "identity.token":
			allowed = targetName == "target-a"
		case "vulnerability.workload":
			allowed = targetName == "target-b"
		}
	}
	if allowed {
		return FactResult{Value: True, Status: StatusEvaluated, Reason: "fixture_fact_present"}
	}
	return FactResult{Value: False, Status: StatusEvaluated, Reason: "fixture_fact_absent"}
}

func nestedString(value any, key string) string {
	object, _ := value.(map[string]any)
	result, _ := object[key].(string)
	return result
}

func nestedResourceName(value any) string {
	if name := nestedString(value, "name"); name != "" {
		return name
	}
	object, _ := value.(map[string]any)
	return nestedString(object["resource_ref"], "name")
}

func TestScenarioBindingsRejectSplitCorrelation(t *testing.T) {
	actor := func(name string) any {
		return map[string]any{"subject": map[string]any{"username": name}}
	}
	controller := func(namespace, name string) any {
		return map[string]any{
			"resource": map[string]any{"group": "apps", "resource": "deployments"},
			"workload": map[string]any{"kind": "Deployment", "namespace": namespace, "name": name},
		}
	}
	pod := func(name string) any {
		return map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": name}}
	}

	cases := []struct {
		name    string
		domains namedDomainBinder
	}{
		{
			name: "cluster-role-escalation-and-binding",
			domains: namedDomainBinder{
				"rbac.subjects": {Values: []any{actor("actor-a"), actor("actor-b")}, Complete: true},
			},
		},
		{
			name: "controller-recreation-to-credential-access",
			domains: namedDomainBinder{
				"rbac.subjects":         {Values: []any{actor("actor")}, Complete: true},
				"workloads.controllers": {Values: []any{controller("namespace-a", "a"), controller("namespace-b", "b")}, Complete: true},
			},
		},
		{
			name: "service-account-token-pivot",
			domains: namedDomainBinder{
				"network.podDeclaredPortFlows": {Values: []any{
					map[string]any{"source": pod("source"), "target": pod("target-a"), "port": int64(8443), "protocol": "TCP"},
					map[string]any{"source": pod("source"), "target": pod("target-b"), "port": int64(8443), "protocol": "TCP"},
				}, Complete: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := Evaluate([]Definition{builtInDefinition(t, tc.name)}, splitCorrelationProvider{scenario: tc.name}, tc.domains, Options{}, "", "")
			if len(report.Results) < 2 {
				t.Fatalf("results=%#v, want at least two independently bound candidates", report.Results)
			}
			for _, result := range report.Results {
				if result.Verdict == True.String() {
					t.Fatalf("split evidence from different bound entities composed into TRUE: %#v", result)
				}
			}
		})
	}
}
