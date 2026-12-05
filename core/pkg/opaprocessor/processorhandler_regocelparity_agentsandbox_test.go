package opaprocessor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/require"
)

// TestRegoCELParityAgentSandboxEdgeCases reproduces and pins the five
// Agent Sandbox Rego-vs-CEL disagreements tracked in #6257 (first observed in
// #6227) for null, empty, type-mismatched, and missing manifest fields.
//
// Kubescape scans local manifests offline without a live API server normalizing
// or rejecting schema-invalid objects, so each case records:
//   - the current Rego and CEL verdicts (via processRule),
//   - the CRD schema and expected offline file-scan verdict, and
//   - the owning library (cel-admission-library or regolibrary) where any
//     required policy fix belongs.
//
// When #6227's vendored regolibrary v2.0.39 rules exist under
// testdata/regocelparity/rules, they are loaded directly; otherwise the
// identical regolibrary v2.0.39 rule definitions pinned below are used so this
// test runs independently of #6227's merge order without conflicts.
func TestRegoCELParityAgentSandboxEdgeCases(t *testing.T) {
	settings := regoLibrarySettings(t)

	cases := []struct {
		name           string
		controlID      string
		ruleName       string
		fallbackRule   reporthandling.PolicyRule
		object         map[string]any
		resourceID     string
		wantRego       parityVerdict
		wantCEL        parityVerdict
		expectedScan   parityVerdict
		owningLibrary  string
		schemaDecision string
	}{
		// C-0309: SandboxTemplate with automountServiceAccountToken: null
		// CRD schema: extensions.agents.x-k8s.io/v1beta1 SandboxTemplate embeds
		// corev1.PodSpec, where automountServiceAccountToken is *bool (omitempty).
		// In Kubernetes PodSpec semantics, null decodes to nil (unset), retaining
		// SandboxTemplate's secure default (false). Because SandboxTemplate is a
		// CRD, cel.normalizeNullFields leaves the null key intact, so has(...) is
		// true and null == false evaluates to false.
		// Expected offline file-scan verdict: passed.
		// Owning library: cel-admission-library (accept == null alongside !has(...)).
		{
			name:          "C-0309/sandboxtemplate-automount-null",
			controlID:     "C-0309",
			ruleName:      "agent-sandbox-service-account-token",
			fallbackRule:  agentSandboxServiceAccountTokenRule(),
			resourceID:    "extensions.agents.x-k8s.io/v1beta1/default/SandboxTemplate/null-automount",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusPassed),
			owningLibrary: "cel-admission-library",
			schemaDecision: "PodSpec.automountServiceAccountToken is *bool; null is equivalent to omitted, " +
				"retaining SandboxTemplate's secure default (false)",
			object: map[string]any{
				"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
				"kind":       "SandboxTemplate",
				"metadata": map[string]any{
					"name":      "null-automount",
					"namespace": "default",
				},
				"spec": map[string]any{
					"podTemplate": map[string]any{
						"spec": map[string]any{
							"automountServiceAccountToken": nil,
						},
					},
				},
			},
		},

		// C-0309: SandboxTemplate with string automountServiceAccountToken: "true"
		// CRD schema: automountServiceAccountToken is type boolean; a live API
		// server rejects string "true". Offline, Rego only fails boolean true
		// (automount == true), silently passing the string; CEL fails closed
		// because the field is present and not boolean false.
		// Expected offline file-scan verdict: failed (fail closed on malformed boolean).
		// Owning library: regolibrary (fail non-false values when present, rather than
		// only boolean true).
		{
			name:          "C-0309/sandboxtemplate-automount-string-true",
			controlID:     "C-0309",
			ruleName:      "agent-sandbox-service-account-token",
			fallbackRule:  agentSandboxServiceAccountTokenRule(),
			resourceID:    "extensions.agents.x-k8s.io/v1beta1/default/SandboxTemplate/string-automount",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "regolibrary",
			schemaDecision: "PodSpec.automountServiceAccountToken is boolean; string \"true\" is schema-invalid " +
				"and should fail closed offline rather than silently passing",
			object: map[string]any{
				"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
				"kind":       "SandboxTemplate",
				"metadata": map[string]any{
					"name":      "string-automount",
					"namespace": "default",
				},
				"spec": map[string]any{
					"podTemplate": map[string]any{
						"spec": map[string]any{
							"automountServiceAccountToken": "true",
						},
					},
				},
			},
		},

		// C-0311: Container CPU limit present as cpu: ""
		// CRD schema: containers[*].resources.limits is corev1.ResourceList
		// (map[ResourceName]resource.Quantity). An empty string is not a valid
		// Quantity (ParseQuantity("") errors) and is rejected by a live API server.
		// Offline (e.g. unpopulated Helm template values), Rego treats "" as
		// missing and fails; CEL only checks key membership ('cpu' in limits) and
		// passes.
		// Expected offline file-scan verdict: failed.
		// Owning library: cel-admission-library (require non-empty/valid cpu and
		// memory limit values, not just key presence).
		{
			name:          "C-0311/container-cpu-limit-empty-string",
			controlID:     "C-0311",
			ruleName:      "agent-sandbox-container-limits",
			fallbackRule:  agentSandboxContainerLimitsRule(),
			resourceID:    "agents.x-k8s.io/v1beta1/default/Sandbox/empty-cpu-limit",
			wantRego:      parityVerdict(apis.StatusFailed),
			wantCEL:       parityVerdict(apis.StatusPassed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "cel-admission-library",
			schemaDecision: "ResourceList values are Kubernetes Quantities; cpu: \"\" is invalid and must not " +
				"satisfy a required CPU limit in an offline scan",
			object: map[string]any{
				"apiVersion": "agents.x-k8s.io/v1beta1",
				"kind":       "Sandbox",
				"metadata": map[string]any{
					"name":      "empty-cpu-limit",
					"namespace": "default",
				},
				"spec": map[string]any{
					"podTemplate": map[string]any{
						"spec": map[string]any{
							"containers": []any{
								map[string]any{
									"name":  "agent",
									"image": "ghcr.io/example/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
									"resources": map[string]any{
										"limits": map[string]any{
											"cpu":    "",
											"memory": "256Mi",
										},
									},
								},
							},
						},
					},
				},
			},
		},

		// C-0312: Container without image
		// CRD schema: corev1.Container.image is an optional string in OpenAPI,
		// though required to run a container. Rego indexes c.image directly inside
		// a comprehension, so missing image is undefined and the container is
		// silently skipped (pass). CEL evaluates c.image.matches(...) which errors
		// with no such key under failurePolicy: Fail (fail).
		// Expected offline file-scan verdict: failed (a container without an image
		// is not pinned to a SHA-256 digest).
		// Owning library: regolibrary (use object.get(c, "image", "") so missing
		// image fails); cel-admission-library may optionally add has(c.image) for a
		// cleaner validation message instead of a runtime error.
		{
			name:          "C-0312/container-without-image",
			controlID:     "C-0312",
			ruleName:      "agent-runtime-image-digests",
			fallbackRule:  agentRuntimeImageDigestsRule(),
			resourceID:    "agents.x-k8s.io/v1beta1/default/Sandbox/missing-container-image",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "regolibrary",
			schemaDecision: "a container omitting image does not have a SHA-256 digest pin and should fail " +
				"closed rather than being silently skipped by undefined Rego lookup",
			object: map[string]any{
				"apiVersion": "agents.x-k8s.io/v1beta1",
				"kind":       "Sandbox",
				"metadata": map[string]any{
					"name":      "missing-container-image",
					"namespace": "default",
				},
				"spec": map[string]any{
					"podTemplate": map[string]any{
						"spec": map[string]any{
							"containers": []any{
								map[string]any{
									"name": "agent",
								},
							},
						},
					},
				},
			},
		},

		// C-0312: WorkerPool without workerImage
		// CRD schema: ate.dev/v1alpha1 WorkerPool.spec.workerImage is a required
		// string. The CEL policy explicitly requires has(object.spec.workerImage)
		// and fails when it is absent. Rego references wl.spec.workerImage
		// directly, which is undefined when omitted and causes the rule to pass.
		// Expected offline file-scan verdict: failed (matches CRD requirement and
		// CEL's explicit has(workerImage) check).
		// Owning library: regolibrary (use object.get(wl.spec, "workerImage", "")
		// so missing workerImage fails with failedPath spec.workerImage).
		{
			name:          "C-0312/workerpool-without-workerimage",
			controlID:     "C-0312",
			ruleName:      "agent-runtime-image-digests",
			fallbackRule:  agentRuntimeImageDigestsRule(),
			resourceID:    "ate.dev/v1alpha1/default/WorkerPool/missing-worker-image",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "regolibrary",
			schemaDecision: "WorkerPool.spec.workerImage is required by the ate.dev/v1alpha1 CRD and " +
				"explicitly required by the CEL policy's has(object.spec.workerImage) check",
			object: map[string]any{
				"apiVersion": "ate.dev/v1alpha1",
				"kind":       "WorkerPool",
				"metadata": map[string]any{
					"name":      "missing-worker-image",
					"namespace": "default",
				},
				"spec": map[string]any{
					"replicas": 1,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := loadAgentSandboxParityRule(t, tc.ruleName, tc.fallbackRule)
			control := regoCELControl{controlID: tc.controlID, rules: []string{tc.ruleName}}
			testCase := parityCase{
				name:    tc.name,
				objects: []map[string]any{tc.object},
			}

			rego := regoVerdicts(t, control, []reporthandling.PolicyRule{rule}, testCase, settings)
			cel := celVerdicts(t, control, []reporthandling.PolicyRule{rule}, testCase, settings)

			require.Equal(t, tc.wantRego, verdictOr(rego, tc.resourceID),
				"%s: unexpected Rego verdict (expected offline scan=%s, owning library=%s; %s)",
				tc.name, tc.expectedScan, tc.owningLibrary, tc.schemaDecision)
			require.Equal(t, tc.wantCEL, verdictOr(cel, tc.resourceID),
				"%s: unexpected CEL verdict (expected offline scan=%s, owning library=%s; %s)",
				tc.name, tc.expectedScan, tc.owningLibrary, tc.schemaDecision)

			diff := compareVerdicts(rego, cel)
			require.Equal(t,
				[]string{tc.resourceID + ": rego=" + string(tc.wantRego) + " cel=" + string(tc.wantCEL)},
				diff,
				"%s: divergence changed; if %s fixed this policy, update or remove this pinned divergence",
				tc.name, tc.owningLibrary)
			t.Logf("pinned divergence %s (%s; expected offline=%s, owner=%s)", tc.name, diff[0], tc.expectedScan, tc.owningLibrary)
		})
	}
}

func loadAgentSandboxParityRule(t *testing.T, ruleName string, fallback reporthandling.PolicyRule) reporthandling.PolicyRule {
	t.Helper()

	dir := filepath.Join(regoCELParityRulesDir, ruleName)
	if _, err := os.Stat(filepath.Join(dir, "raw.rego")); err == nil {
		rules := loadParityRules(t, []string{ruleName})
		require.Len(t, rules, 1)
		return rules[0]
	}
	return fallback
}

func mustUnmarshalPolicyRule(rawMetadata, rawRego string) reporthandling.PolicyRule {
	var rule reporthandling.PolicyRule
	if err := json.Unmarshal([]byte(rawMetadata), &rule); err != nil {
		panic(err)
	}
	rule.Rule = rawRego
	return rule
}

// Pinned from regolibrary v2.0.39 (rules/agent-sandbox-service-account-token).
func agentSandboxServiceAccountTokenRule() reporthandling.PolicyRule {
	return mustUnmarshalPolicyRule(`{
  "name": "agent-sandbox-service-account-token",
  "attributes": {
    "hostSensorRule": "false",
    "imageScanRelated": false
  },
  "ruleLanguage": "Rego",
  "match": [
    {
      "apiGroups": ["agents.x-k8s.io"],
      "apiVersions": ["v1beta1"],
      "resources": ["Sandbox"]
    },
    {
      "apiGroups": ["extensions.agents.x-k8s.io"],
      "apiVersions": ["v1beta1"],
      "resources": ["SandboxTemplate"]
    }
  ],
  "ruleDependencies": [],
  "description": "Checks that Agent Sandbox workloads do not opt in to Kubernetes service account token automounting.",
  "remediation": "Set spec.podTemplate.spec.automountServiceAccountToken to false on direct Sandbox resources. For SandboxTemplate resources, either omit the field to retain its secure default or set it to false explicitly.",
  "ruleQuery": "armo_builtins"
}`, `# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	sandbox := input[_]
	sandbox.kind == "Sandbox"

	automount := object.get(sandbox, ["spec", "podTemplate", "spec", "automountServiceAccountToken"], null)
	automount != false

	msga := {
		"alertMessage": sprintf("Sandbox '%v' must set automountServiceAccountToken to false; direct Sandbox resources do not receive the SandboxTemplate secure default.", [resource_name(sandbox)]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": ["spec.podTemplate.spec.automountServiceAccountToken"],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [sandbox]},
	}
}

deny contains msga if {
	template := input[_]
	template.kind == "SandboxTemplate"

	automount := object.get(template, ["spec", "podTemplate", "spec", "automountServiceAccountToken"], false)
	automount == true

	msga := {
		"alertMessage": sprintf("SandboxTemplate '%v' explicitly enables service account token automounting; omit the field or set it to false.", [resource_name(template)]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": ["spec.podTemplate.spec.automountServiceAccountToken"],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [template]},
	}
}

resource_name(resource) := object.get(resource, ["metadata", "name"], "<unnamed>")
`)
}

// Pinned from regolibrary v2.0.39 (rules/agent-sandbox-container-limits).
func agentSandboxContainerLimitsRule() reporthandling.PolicyRule {
	return mustUnmarshalPolicyRule(`{
  "name": "agent-sandbox-container-limits",
  "attributes": {},
  "ruleLanguage": "Rego",
  "match": [
    {
      "apiGroups": ["agents.x-k8s.io"],
      "apiVersions": ["v1alpha1", "v1beta1"],
      "resources": ["Sandbox"]
    },
    {
      "apiGroups": ["extensions.agents.x-k8s.io"],
      "apiVersions": ["v1alpha1", "v1beta1"],
      "resources": ["SandboxTemplate"]
    }
  ],
  "ruleDependencies": [],
  "description": "requires CPU and memory limits on all embedded containers",
  "remediation": "Set CPU and memory limits on every regular and init container.",
  "ruleQuery": "armo_builtins"
}`, `# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	wl := input[_]
	wl.kind in {"Sandbox", "SandboxTemplate"}
	pod_spec := object.get(object.get(wl.spec, "podTemplate", {}), "spec", {})
	container_sets := [{"name": "containers", "items": object.get(pod_spec, "containers", [])}, {"name": "initContainers", "items": object.get(pod_spec, "initContainers", [])}]
	container_set := container_sets[_]
	container := container_set.items[i]
	missing := [resource | resource := ["cpu", "memory"][_]; object.get(container, ["resources", "limits", resource], "") == ""]
	count(missing) > 0
	path := sprintf("spec.podTemplate.spec.%s[%d].resources.limits", [container_set.name, i])
	msg := agent_limit_message(wl, container, missing, path)
}

agent_limit_message(wl, container, missing, path) := {"alertMessage": sprintf("Container %q is missing %v limits", [container.name, missing]), "packagename": "armo_builtins", "failedPaths": [path], "fixPaths": [], "alertScore": 7, "alertObject": {"k8sApiObjects": [wl]}}
`)
}

// Pinned from regolibrary v2.0.39 (rules/agent-runtime-image-digests).
func agentRuntimeImageDigestsRule() reporthandling.PolicyRule {
	return mustUnmarshalPolicyRule(`{
  "name": "agent-runtime-image-digests",
  "attributes": {},
  "ruleLanguage": "Rego",
  "match": [
    {
      "apiGroups": ["agents.x-k8s.io"],
      "apiVersions": ["v1alpha1", "v1beta1"],
      "resources": ["Sandbox"]
    },
    {
      "apiGroups": ["extensions.agents.x-k8s.io"],
      "apiVersions": ["v1alpha1", "v1beta1"],
      "resources": ["SandboxTemplate"]
    },
    {
      "apiGroups": ["ate.dev"],
      "apiVersions": ["v1alpha1"],
      "resources": ["WorkerPool"]
    }
  ],
  "ruleDependencies": [],
  "description": "Requires exact lowercase SHA-256 image pins on Sandbox, SandboxTemplate and WorkerPool resources.",
  "remediation": "Use image@sha256:<64 lowercase or uppercase hexadecimal characters>.",
  "ruleQuery": "armo_builtins"
}`, `# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	wl := input[_]
	image_ref := agent_digest_image_refs(wl)[_]
	not regex.match(`+"`^.+@sha256:[a-f0-9]{64}$`"+`, image_ref.image)
	msg := agent_digest_message(wl, image_ref.path)
}

agent_digest_image_refs(wl) := [ref | some i; some set in [{"name": "containers", "items": object.get(pod_spec, "containers", [])}, {"name": "initContainers", "items": object.get(pod_spec, "initContainers", [])}]; c := set.items[i]; ref := {"image": c.image, "path": sprintf("spec.podTemplate.spec.%s[%d].image", [set.name, i])}] if {
	wl.kind in {"Sandbox", "SandboxTemplate"}
	pod_spec := object.get(object.get(wl.spec, "podTemplate", {}), "spec", {})
}

agent_digest_image_refs(wl) := [{"image": wl.spec.workerImage, "path": "spec.workerImage"}] if wl.kind == "WorkerPool"

agent_digest_message(wl, path) := {"alertMessage": sprintf("%v image must be pinned to an exact SHA-256 digest", [wl.kind]), "packagename": "armo_builtins", "failedPaths": [path], "fixPaths": [], "alertScore": 8, "alertObject": {"k8sApiObjects": [wl]}}
`)
}
