package opaprocessor

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// TestRegoCELParityC0313Configured verifies C-0313 (Agent Sandbox image
// registries) Rego/CEL parity when both engines are configured with matching
// imageRepositoryAllowList settings, and asserts the intended verdict on each
// representative case so equal incorrect results fail (#6265).
//
// With shipped defaults, regolibrary sets imageRepositoryAllowList to []
// (disabling C-0313) while the CEL bundle sets it to ["gcr.io"] (enforcing it,
// tracked upstream in kubescape/cel-admission-library#219). A dedicated
// subtest pins that default-configuration drift alongside the aligned nonempty
// and empty configurations below.
//
// When #6228's vendored regolibrary v2.0.39 rule exists under
// testdata/regocelparity/rules/agent-runtime-image-registries, it is loaded
// directly; otherwise the identical regolibrary v2.0.39 rule definition pinned
// below is used so this test runs independently of #6228's merge order.
func TestRegoCELParityC0313Configured(t *testing.T) {
	baseSettings := regoLibrarySettings(t)
	rule := loadC0313ParityRule(t)
	control := regoCELControl{
		controlID: "C-0313",
		rules:     []string{"agent-runtime-image-registries"},
	}

	t.Run("shipped_defaults_drift", func(t *testing.T) {
		// Document and pin the shipped default-configuration difference:
		// regolibrary's default-config-inputs.json ships an empty allow-list
		// (disabling C-0313), whereas the CEL bundle's ControlConfiguration
		// ships ["gcr.io"].
		require.Empty(t, baseSettings["imageRepositoryAllowList"],
			"vendored regolibrary default imageRepositoryAllowList changed; review C-0313 default-drift tracking")

		unlisted := c0313Sandbox("default-drift-unlisted", "quay.io/acme/agent:1.0", nil)
		unlistedID := "agents.x-k8s.io/v1beta1/default/Sandbox/default-drift-unlisted"
		tc := parityCase{name: "C-0313/default-drift-unlisted", objects: []map[string]any{unlisted}}

		rego := regoVerdicts(t, control, []reporthandling.PolicyRule{rule}, tc, baseSettings)
		celV := celVerdicts(t, control, []reporthandling.PolicyRule{rule}, tc, baseSettings)

		require.Equal(t, parityVerdict(apis.StatusPassed), verdictOr(rego, unlistedID))
		require.Equal(t, parityVerdict(apis.StatusFailed), verdictOr(celV, unlistedID))

		gcr := c0313Sandbox("default-drift-gcr", "gcr.io/acme/agent:1.0", nil)
		gcrID := "agents.x-k8s.io/v1beta1/default/Sandbox/default-drift-gcr"
		tcGCR := parityCase{name: "C-0313/default-drift-gcr", objects: []map[string]any{gcr}}

		regoGCR := regoVerdicts(t, control, []reporthandling.PolicyRule{rule}, tcGCR, baseSettings)
		celGCR := celVerdicts(t, control, []reporthandling.PolicyRule{rule}, tcGCR, baseSettings)

		require.Equal(t, parityVerdict(apis.StatusPassed), verdictOr(regoGCR, gcrID))
		require.Equal(t, parityVerdict(apis.StatusPassed), verdictOr(celGCR, gcrID))
	})

	cases := []struct {
		name        string
		allowList   []string
		object      map[string]any
		resourceID  string
		wantVerdict parityVerdict
	}{
		// Matching allowList=["gcr.io"]: allowed registry passes, Docker Hub short
		// names, unlisted registries, port/localhost registries, and prefix
		// lookalikes fail.
		{
			name:        "gcr_only/sandbox_allowed_gcr",
			allowList:   []string{"gcr.io"},
			object:      c0313Sandbox("allowed-gcr", "gcr.io/acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/allowed-gcr",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "gcr_only/sandbox_docker_short_name_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313Sandbox("docker-short", "nginx:1.27", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/docker-short",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "gcr_only/sandbox_docker_org_short_name_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313Sandbox("docker-org-short", "acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/docker-org-short",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "gcr_only/sandbox_unlisted_registry_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313Sandbox("unlisted-quay", "quay.io/acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/unlisted-quay",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "gcr_only/sandbox_prefix_lookalike_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313Sandbox("prefix-lookalike", "gcr.io.evil.example/acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/prefix-lookalike",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "gcr_only/sandbox_init_container_unlisted_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313Sandbox("init-unlisted", "gcr.io/acme/agent:1.0", []string{"ghcr.io/acme/init:1.0"}),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/init-unlisted",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "gcr_only/sandboxtemplate_allowed_gcr",
			allowList:   []string{"gcr.io"},
			object:      c0313SandboxTemplate("tmpl-allowed", "gcr.io/acme/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
			resourceID:  "extensions.agents.x-k8s.io/v1beta1/default/SandboxTemplate/tmpl-allowed",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "gcr_only/sandboxtemplate_unlisted_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313SandboxTemplate("tmpl-unlisted", "ghcr.io/acme/agent:1.0"),
			resourceID:  "extensions.agents.x-k8s.io/v1beta1/default/SandboxTemplate/tmpl-unlisted",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "gcr_only/workerpool_allowed_gcr",
			allowList:   []string{"gcr.io"},
			object:      c0313WorkerPool("wp-allowed", "gcr.io/acme/worker:1.0"),
			resourceID:  "ate.dev/v1alpha1/default/WorkerPool/wp-allowed",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "gcr_only/workerpool_unlisted_rejected",
			allowList:   []string{"gcr.io"},
			object:      c0313WorkerPool("wp-unlisted", "quay.io/acme/worker:1.0"),
			resourceID:  "ate.dev/v1alpha1/default/WorkerPool/wp-unlisted",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},

		// Matching allowList=["docker.io"]: Docker Hub short names (single segment
		// and org/repo), plus explicit docker.io/ references pass; localhost,
		// host:port, and other dotted registries fail.
		{
			name:        "docker_only/sandbox_short_single_segment_allowed",
			allowList:   []string{"docker.io"},
			object:      c0313Sandbox("docker-short-allowed", "nginx:1.27", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/docker-short-allowed",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "docker_only/sandbox_short_org_repo_allowed",
			allowList:   []string{"docker.io"},
			object:      c0313Sandbox("docker-org-allowed", "library/nginx:1.27", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/docker-org-allowed",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "docker_only/sandbox_explicit_docker_io_allowed",
			allowList:   []string{"docker.io"},
			object:      c0313Sandbox("docker-explicit-allowed", "docker.io/library/nginx:1.27", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/docker-explicit-allowed",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "docker_only/sandbox_localhost_rejected",
			allowList:   []string{"docker.io"},
			object:      c0313Sandbox("localhost-rejected", "localhost/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/localhost-rejected",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "docker_only/sandbox_port_registry_rejected",
			allowList:   []string{"docker.io"},
			object:      c0313Sandbox("port-registry-rejected", "registry:5000/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/port-registry-rejected",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "docker_only/sandbox_unlisted_dotted_registry_rejected",
			allowList:   []string{"docker.io"},
			object:      c0313Sandbox("unlisted-gcr-rejected", "gcr.io/acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/unlisted-gcr-rejected",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},
		{
			name:        "docker_only/workerpool_short_name_allowed",
			allowList:   []string{"docker.io"},
			object:      c0313WorkerPool("wp-docker-short", "acme/worker:1.0"),
			resourceID:  "ate.dev/v1alpha1/default/WorkerPool/wp-docker-short",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},

		// Multi-registry allowList=["gcr.io", "docker.io"]: mixed gcr.io + Docker Hub
		// short-name containers pass; unlisted registry still fails.
		{
			name:        "multi_registry/sandbox_gcr_and_docker_short_init_allowed",
			allowList:   []string{"gcr.io", "docker.io"},
			object:      c0313Sandbox("multi-allowed", "gcr.io/acme/agent:1.0", []string{"busybox:1.36"}),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/multi-allowed",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
		{
			name:        "multi_registry/sandbox_unlisted_registry_rejected",
			allowList:   []string{"gcr.io", "docker.io"},
			object:      c0313Sandbox("multi-unlisted", "quay.io/acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/multi-unlisted",
			wantVerdict: parityVerdict(apis.StatusFailed),
		},

		// Matching empty allowList=[]: both engines disable the registry check and
		// pass unlisted registries.
		{
			name:        "empty_allowlist/sandbox_unlisted_passes_when_disabled",
			allowList:   []string{},
			object:      c0313Sandbox("empty-disabled", "quay.io/acme/agent:1.0", nil),
			resourceID:  "agents.x-k8s.io/v1beta1/default/Sandbox/empty-disabled",
			wantVerdict: parityVerdict(apis.StatusPassed),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			regoSettings := maps.Clone(baseSettings)
			regoSettings["imageRepositoryAllowList"] = slices.Clone(tc.allowList)

			testCase := parityCase{
				name:    "C-0313/" + tc.name,
				objects: []map[string]any{tc.object},
			}

			rego := regoVerdicts(t, control, []reporthandling.PolicyRule{rule}, testCase, regoSettings)
			celV := celVerdictsWithAllowList(t, control, []reporthandling.PolicyRule{rule}, testCase, regoSettings, tc.allowList)

			require.Equal(t, tc.wantVerdict, verdictOr(rego, tc.resourceID),
				"%s: Rego verdict mismatch for allowList=%v", tc.name, tc.allowList)
			require.Equal(t, tc.wantVerdict, verdictOr(celV, tc.resourceID),
				"%s: CEL verdict mismatch for allowList=%v", tc.name, tc.allowList)
			require.Empty(t, compareVerdicts(rego, celV),
				"%s: Rego and CEL disagree for allowList=%v", tc.name, tc.allowList)
		})
	}
}

func celVerdictsWithAllowList(
	t *testing.T,
	control regoCELControl,
	rules []reporthandling.PolicyRule,
	testCase parityCase,
	settings map[string][]string,
	allowList []string,
) map[string]parityVerdict {
	t.Helper()

	celRule := reporthandling.PolicyRule{RuleLanguage: reporthandling.CELLanguage}
	celRule.Name = "cel-" + control.controlID
	for i := range rules {
		celRule.Match = append(celRule.Match, rules[i].Match...)
		celRule.DynamicMatch = append(celRule.DynamicMatch, rules[i].DynamicMatch...)
	}

	scanner := newParityScanner(t, testCase.objects, settings)
	setParityImageRepositoryAllowList(t, scanner, control.controlID, allowList)
	asControl := reporthandling.Control{ControlID: control.controlID, Rules: []reporthandling.PolicyRule{celRule}}

	results, err := scanner.processRule(context.Background(), &celRule, nil, evaluationScope{}, &asControl)
	require.NoError(t, err, "control %s", control.controlID)

	verdicts := make(map[string]parityVerdict)
	mergeVerdicts(verdicts, results)
	return verdicts
}

func setParityImageRepositoryAllowList(t *testing.T, scanner *OPAProcessor, controlID string, allowList []string) {
	t.Helper()

	vap, err := cel.LoadVAP(controlID)
	require.NoError(t, err)

	raw, err := os.ReadFile(filepath.Join("cel", "vapdata", "basic-control-configuration.yaml"))
	require.NoError(t, err)
	params := make(map[string]any)
	require.NoError(t, yaml.Unmarshal(raw, &params))
	cfgSettings, ok := params["settings"].(map[string]any)
	require.True(t, ok, "the bundled control configuration has no settings")

	anyList := make([]any, len(allowList))
	for i, entry := range allowList {
		anyList[i] = entry
	}
	cfgSettings["imageRepositoryAllowList"] = anyList
	params["metadata"] = map[string]any{"name": "parity-image-repository-allowlist"}

	scanner.VAPParamObjects = append(scanner.VAPParamObjects, unstructured.Unstructured{Object: params})
	scanner.VAPBindings = append(scanner.VAPBindings, unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicyBinding",
		"metadata":   map[string]any{"name": "parity-image-repository-allowlist"},
		"spec": map[string]any{
			"policyName":        vap.PolicyName,
			"paramRef":          map[string]any{"name": "parity-image-repository-allowlist", "parameterNotFoundAction": "Deny"},
			"validationActions": []any{"Deny"},
		},
	}})
}

func c0313Sandbox(name, image string, initImages []string) map[string]any {
	podSpec := map[string]any{
		"containers": []any{
			map[string]any{
				"name":  "agent",
				"image": image,
			},
		},
	}
	if len(initImages) > 0 {
		inits := make([]any, len(initImages))
		for i, img := range initImages {
			inits[i] = map[string]any{
				"name":  "init",
				"image": img,
			}
		}
		podSpec["initContainers"] = inits
	}
	return map[string]any{
		"apiVersion": "agents.x-k8s.io/v1beta1",
		"kind":       "Sandbox",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
		"spec": map[string]any{
			"podTemplate": map[string]any{
				"spec": podSpec,
			},
		},
	}
}

func c0313SandboxTemplate(name, image string) map[string]any {
	return map[string]any{
		"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
		"kind":       "SandboxTemplate",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
		"spec": map[string]any{
			"podTemplate": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  "agent",
							"image": image,
						},
					},
				},
			},
		},
	}
}

func c0313WorkerPool(name, workerImage string) map[string]any {
	return map[string]any{
		"apiVersion": "ate.dev/v1alpha1",
		"kind":       "WorkerPool",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
		"spec": map[string]any{
			"replicas":    1,
			"workerImage": workerImage,
		},
	}
}

func loadC0313ParityRule(t *testing.T) reporthandling.PolicyRule {
	t.Helper()

	const ruleName = "agent-runtime-image-registries"
	dir := filepath.Join(regoCELParityRulesDir, ruleName)
	if _, err := os.Stat(filepath.Join(dir, "raw.rego")); err == nil {
		rules := loadParityRules(t, []string{ruleName})
		require.Len(t, rules, 1)
		return rules[0]
	}

	// Pinned from regolibrary v2.0.39 (rules/agent-runtime-image-registries).
	var rule reporthandling.PolicyRule
	require.NoError(t, json.Unmarshal([]byte(`{
		"name": "agent-runtime-image-registries",
		"attributes": {},
		"ruleLanguage": "Rego",
		"match": [
			{"apiGroups": ["agents.x-k8s.io"], "apiVersions": ["v1alpha1", "v1beta1"], "resources": ["Sandbox"]},
			{"apiGroups": ["extensions.agents.x-k8s.io"], "apiVersions": ["v1alpha1", "v1beta1"], "resources": ["SandboxTemplate"]},
			{"apiGroups": ["ate.dev"], "apiVersions": ["v1alpha1"], "resources": ["WorkerPool"]}
		],
		"ruleDependencies": [],
		"description": "Checks Sandbox, SandboxTemplate and WorkerPool image registries against imageRepositoryAllowList.",
		"remediation": "Use a registry listed in imageRepositoryAllowList.",
		"ruleQuery": "armo_builtins",
		"configInputs": ["settings.postureControlInputs.imageRepositoryAllowList"],
		"controlConfigInputs": [
			{
				"path": "settings.postureControlInputs.imageRepositoryAllowList",
				"name": "imageRepositoryAllowList",
				"description": "Configuration for agent-runtime-image-registries; an empty list disables this check."
			}
		]
	}`), &rule))
	rule.Rule = `# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	allowed := object.get(data.postureControlInputs, "imageRepositoryAllowList", [])
	count(allowed) > 0
	wl := input[_]
	ref := agent_registry_image_refs(wl)[_]
	not agent_registry_allowed(ref.image, allowed)
	msg := agent_registry_message(wl, ref.path)
}

agent_registry_image_refs(wl) := [ref | some i; some set in [{"name": "containers", "items": object.get(pod_spec, "containers", [])}, {"name": "initContainers", "items": object.get(pod_spec, "initContainers", [])}]; c := set.items[i]; ref := {"image": c.image, "path": sprintf("spec.podTemplate.spec.%s[%d].image", [set.name, i])}] if {
	wl.kind in {"Sandbox", "SandboxTemplate"}
	pod_spec := object.get(object.get(wl.spec, "podTemplate", {}), "spec", {})
}

agent_registry_image_refs(wl) := [{"image": wl.spec.workerImage, "path": "spec.workerImage"}] if wl.kind == "WorkerPool"

agent_registry_allowed(image, allowed) if {
	registry := allowed[_]
	startswith(image, concat("", [registry, "/"]))
}

agent_registry_allowed(image, allowed) if {
	"docker.io" in allowed
	parts := split(image, "/")
	count(parts) > 1
	first := parts[0]
	not contains(first, ".")
	not contains(first, ":")
	first != "localhost"
}

agent_registry_allowed(image, allowed) if {
	"docker.io" in allowed
	count(split(image, "/")) == 1
}

agent_registry_message(wl, path) := {"alertMessage": sprintf("%v image uses a registry outside imageRepositoryAllowList", [wl.kind]), "packagename": "armo_builtins", "failedPaths": [path], "fixPaths": [], "alertScore": 8, "alertObject": {"k8sApiObjects": [wl]}}
`
	return rule
}
