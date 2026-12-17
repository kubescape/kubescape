package opaprocessor

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/require"
)

// TestRegoCELParityAgentSandboxEdgeCases reproduces the five Agent Sandbox
// Rego-vs-CEL disagreements tracked in #6257 (first observed in #6227) for null,
// empty, type-mismatched, and missing manifest fields. Three are still pinned as
// divergences. The two owned by cel-admission-library#223 (C-0309 null and
// C-0311 empty string) were fixed in cel-admission-library v0.17, so those cases
// now assert that the two sides agree.
//
// Kubescape scans local manifests offline without a live API server normalizing
// or rejecting schema-invalid objects, so each case loads the shared vendored
// regolibrary rule from testdata/regocelparity/rules and records:
//   - the current Rego and CEL verdicts (via processRule),
//   - the CRD schema and expected offline file-scan verdict, and
//   - the owning library and upstream tracking issue where the policy fix
//     belongs (kubescape/cel-admission-library#223 or kubescape/regolibrary#1048).
func TestRegoCELParityAgentSandboxEdgeCases(t *testing.T) {
	settings := regoLibrarySettings(t)

	cases := []struct {
		name           string
		controlID      string
		ruleName       string
		object         map[string]any
		resourceID     string
		wantRego       parityVerdict
		wantCEL        parityVerdict
		expectedScan   parityVerdict
		owningLibrary  string
		trackingIssue  string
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
		// Owning library: cel-admission-library (kubescape/cel-admission-library#223).
		// Fixed in cel-admission-library v0.17: the two sides agree.
		{
			name:          "C-0309/sandboxtemplate-automount-null",
			controlID:     "C-0309",
			ruleName:      "agent-sandbox-service-account-token",
			resourceID:    "extensions.agents.x-k8s.io/v1beta1/default/SandboxTemplate/null-automount",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusPassed),
			expectedScan:  parityVerdict(apis.StatusPassed),
			owningLibrary: "cel-admission-library",
			trackingIssue: "kubescape/cel-admission-library#223",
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
		// Owning library: regolibrary (kubescape/regolibrary#1048).
		{
			name:          "C-0309/sandboxtemplate-automount-string-true",
			controlID:     "C-0309",
			ruleName:      "agent-sandbox-service-account-token",
			resourceID:    "extensions.agents.x-k8s.io/v1beta1/default/SandboxTemplate/string-automount",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "regolibrary",
			trackingIssue: "kubescape/regolibrary#1048",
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
		// Owning library: cel-admission-library (kubescape/cel-admission-library#223).
		// Fixed in cel-admission-library v0.17: the two sides agree.
		{
			name:          "C-0311/container-cpu-limit-empty-string",
			controlID:     "C-0311",
			ruleName:      "agent-sandbox-container-limits",
			resourceID:    "agents.x-k8s.io/v1beta1/default/Sandbox/empty-cpu-limit",
			wantRego:      parityVerdict(apis.StatusFailed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "cel-admission-library",
			trackingIssue: "kubescape/cel-admission-library#223",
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
		// Owning library: regolibrary (kubescape/regolibrary#1048); optional
		// has(c.image) guard tracked in kubescape/cel-admission-library#223.
		{
			name:          "C-0312/container-without-image",
			controlID:     "C-0312",
			ruleName:      "agent-runtime-image-digests",
			resourceID:    "agents.x-k8s.io/v1beta1/default/Sandbox/missing-container-image",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "regolibrary",
			trackingIssue: "kubescape/regolibrary#1048",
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
		// Owning library: regolibrary (kubescape/regolibrary#1048).
		{
			name:          "C-0312/workerpool-without-workerimage",
			controlID:     "C-0312",
			ruleName:      "agent-runtime-image-digests",
			resourceID:    "ate.dev/v1alpha1/default/WorkerPool/missing-worker-image",
			wantRego:      parityVerdict(apis.StatusPassed),
			wantCEL:       parityVerdict(apis.StatusFailed),
			expectedScan:  parityVerdict(apis.StatusFailed),
			owningLibrary: "regolibrary",
			trackingIssue: "kubescape/regolibrary#1048",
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
			rules := loadParityRules(t, []string{tc.ruleName})
			control := regoCELControl{controlID: tc.controlID, rules: []string{tc.ruleName}}
			testCase := parityCase{
				name:    tc.name,
				objects: []map[string]any{tc.object},
			}

			rego := regoVerdicts(t, control, rules, testCase, settings)
			cel := celVerdicts(t, control, rules, testCase, settings)

			require.Equal(t, tc.wantRego, verdictOr(rego, tc.resourceID),
				"%s: unexpected Rego verdict (expected offline scan=%s, owner=%s, tracking=%s; %s)",
				tc.name, tc.expectedScan, tc.owningLibrary, tc.trackingIssue, tc.schemaDecision)
			require.Equal(t, tc.wantCEL, verdictOr(cel, tc.resourceID),
				"%s: unexpected CEL verdict (expected offline scan=%s, owner=%s, tracking=%s; %s)",
				tc.name, tc.expectedScan, tc.owningLibrary, tc.trackingIssue, tc.schemaDecision)

			diff := compareVerdicts(rego, cel)
			if tc.wantRego == tc.wantCEL {
				require.Empty(t, diff,
					"%s: Rego and CEL should agree on the expected offline scan verdict %s (owner=%s, tracking=%s)",
					tc.name, tc.expectedScan, tc.owningLibrary, tc.trackingIssue)
				t.Logf("agreement %s (rego=%s cel=%s; expected offline=%s, owner=%s, tracking=%s)",
					tc.name, tc.wantRego, tc.wantCEL, tc.expectedScan, tc.owningLibrary, tc.trackingIssue)
				return
			}
			require.Equal(t,
				[]string{tc.resourceID + ": rego=" + string(tc.wantRego) + " cel=" + string(tc.wantCEL)},
				diff,
				"%s: divergence changed; if %s (%s) fixed this policy, update or remove this pinned divergence",
				tc.name, tc.owningLibrary, tc.trackingIssue)
			t.Logf("pinned divergence %s (%s; expected offline=%s, owner=%s, tracking=%s)",
				tc.name, diff[0], tc.expectedScan, tc.owningLibrary, tc.trackingIssue)
		})
	}
}
