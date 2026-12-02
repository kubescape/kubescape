package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customRuleTestVAP = `# @baseScore 9
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-team-label
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  validations:
    - expression: "has(object.metadata.labels) && 'team' in object.metadata.labels"
      message: "Pods must declare a team label"
`

const customRuleTestRego = `# @baseScore 8
package armo_builtins

deny contains alert if {
	pod := input[_]
	pod.kind == "Pod"
	not pod.metadata.labels.env
	alert := {
		"alertMessage": "Pod missing env label",
		"alertObject": {"k8sApiObjects": [pod]},
	}
}
`

func newCustomRuleTestServer(t *testing.T, dir string) *KubescapeMcpserver {
	t.Helper()
	// Minimal built-in framework containing a benign passing rule so local PolicyGetter works completely offline.
	baseRule := reporthandling.PolicyRule{
		PortalBase:   armotypes.PortalBase{Name: "base-noop-check"},
		RuleLanguage: reporthandling.RegoLanguage,
		Match:        []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}},
		Rule:         "package armo_builtins\ndeny := []",
	}
	fw := reporthandling.Framework{
		PortalBase: armotypes.PortalBase{Name: "custom-test-base"},
		Controls: []reporthandling.Control{
			{ControlID: "C-0001", BaseScore: 1, Rules: []reporthandling.PolicyRule{baseRule}},
		},
	}
	fwPath := filepath.Join(dir, "base-framework.json")
	require.NoError(t, getter.SaveInFile(fw, fwPath))

	ksServer := &KubescapeMcpserver{
		s:            server.NewMCPServer("kubescape-test", "test"),
		policyGetter: getter.NewLoadPolicy([]string{fwPath}),
		workspaceDir: dir,
	}
	registerTools(ksServer)
	return ksServer
}

func TestCustomRules_LocalIaCAndManifestScans(t *testing.T) {
	const podWithoutLabels = `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
spec:
  containers:
  - name: web
    image: nginx:1.27
`
	const podWithLabels = `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
  labels:
    team: security
    env: prod
spec:
  containers:
  - name: web
    image: nginx:1.27
`

	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	require.NoError(t, os.MkdirAll(rulesDir, 0o750))
	vapFile := filepath.Join(rulesDir, "require-team.yaml")
	regoFile := filepath.Join(rulesDir, "require-env.rego")
	require.NoError(t, os.WriteFile(vapFile, []byte(customRuleTestVAP), 0o600))
	require.NoError(t, os.WriteFile(regoFile, []byte(customRuleTestRego), 0o600))

	manifestPath := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(podWithoutLabels), 0o600))

	ksServer := newCustomRuleTestServer(t, dir)

	t.Run("scan_local_iac with custom_rules directory runs Rego and CEL rules", func(t *testing.T) {
		res, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":         manifestPath,
			"framework":    "custom-test-base",
			"custom_rules": "rules",
		})
		require.NoError(t, err)
		text := toolResultText(t, res)
		require.False(t, res.IsError, text)

		var resp scanResponse
		require.NoError(t, json.Unmarshal([]byte(text), &resp))
		assert.Equal(t, 3, resp.TotalControls)
		assert.Equal(t, 1, resp.TotalFailed)
		assert.Contains(t, text, "custom-require-team-label")
		assert.Contains(t, text, "custom-require-env")
	})

	t.Run("scan_local_iac_controls evaluates custom_rules alongside control_ids", func(t *testing.T) {
		res, err := ksServer.CallTool(context.Background(), "scan_local_iac_controls", map[string]any{
			"path":         manifestPath,
			"control_ids":  []any{"C-0001"},
			"custom_rules": vapFile,
		})
		require.NoError(t, err)
		text := toolResultText(t, res)
		require.False(t, res.IsError, text)

		var resp scanResponse
		require.NoError(t, json.Unmarshal([]byte(text), &resp))
		assert.Equal(t, 2, resp.TotalControls)
		assert.Equal(t, 1, resp.TotalFailed)
		assert.Contains(t, text, "custom-require-team-label")
	})

	t.Run("scan_manifest with inline custom_policy_yaml catches non-compliant pods and passes compliant pods", func(t *testing.T) {
		resFail, err := ksServer.CallTool(context.Background(), "scan_manifest", map[string]any{
			"manifest":           podWithoutLabels,
			"framework":          "custom-test-base",
			"custom_policy_yaml": customRuleTestVAP,
		})
		require.NoError(t, err)
		textFail := toolResultText(t, resFail)
		require.False(t, resFail.IsError, textFail)

		var respFail scanResponse
		require.NoError(t, json.Unmarshal([]byte(textFail), &respFail))
		assert.Equal(t, 2, respFail.TotalControls)
		assert.Equal(t, 1, respFail.TotalFailed)
		assert.Contains(t, textFail, "custom-require-team-label")

		resPass, err := ksServer.CallTool(context.Background(), "scan_manifest", map[string]any{
			"manifest":           podWithLabels,
			"framework":          "custom-test-base",
			"custom_policy_yaml": customRuleTestVAP,
		})
		require.NoError(t, err)
		textPass := toolResultText(t, resPass)
		require.False(t, resPass.IsError, textPass)

		var respPass scanResponse
		require.NoError(t, json.Unmarshal([]byte(textPass), &respPass))
		assert.Equal(t, 2, respPass.TotalControls)
		assert.Equal(t, 0, respPass.TotalFailed)
	})
}

func TestCustomRules_ValidationAndContainment(t *testing.T) {
	workspace := t.TempDir()
	outsideDir := t.TempDir()
	outsideRule := filepath.Join(outsideDir, "outside.yaml")
	require.NoError(t, os.WriteFile(outsideRule, []byte(customRuleTestVAP), 0o600))

	nestedDir := filepath.Join(workspace, "rules-with-symlink")
	require.NoError(t, os.MkdirAll(nestedDir, 0o750))
	require.NoError(t, os.Symlink(outsideRule, filepath.Join(nestedDir, "escaped.yaml")))

	validRule := filepath.Join(workspace, "valid.yaml")
	require.NoError(t, os.WriteFile(validRule, []byte(customRuleTestVAP), 0o600))

	manifestFile := filepath.Join(workspace, "pod.yaml")
	require.NoError(t, os.WriteFile(manifestFile, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"), 0o600))

	ksServer := newCustomRuleTestServer(t, workspace)

	t.Run("rejects path escaping workspace", func(t *testing.T) {
		res, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":         manifestFile,
			"custom_rules": outsideRule,
		})
		require.NoError(t, err)
		require.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
	})

	t.Run("rejects symlink inside custom_rules directory escaping workspace", func(t *testing.T) {
		res, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":         manifestFile,
			"custom_rules": "rules-with-symlink",
		})
		require.NoError(t, err)
		require.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
	})

	t.Run("rejects custom_rules and custom_policy_yaml together", func(t *testing.T) {
		res, err := ksServer.CallTool(context.Background(), "scan_manifest", map[string]any{
			"manifest":           samplePrivilegedPodManifest,
			"custom_rules":       validRule,
			"custom_policy_yaml": customRuleTestVAP,
		})
		require.NoError(t, err)
		require.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
	})

	t.Run("rejects custom_policy_yaml on scan_local_iac and custom_rules on cluster scan", func(t *testing.T) {
		res, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":               manifestFile,
			"custom_policy_yaml": customRuleTestVAP,
		})
		require.NoError(t, err)
		require.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))

		resCluster, err := ksServer.CallTool(context.Background(), "run_framework_security_scan", map[string]any{
			"framework_name": "nsa",
			"custom_rules":   validRule,
		})
		require.NoError(t, err)
		require.True(t, resCluster.IsError)
		assert.Contains(t, toolResultText(t, resCluster), string(ErrCodeInvalidArgument))
	})

	t.Run("rejects invalid inline VAP YAML and oversized payload upfront", func(t *testing.T) {
		resInvalid, err := ksServer.CallTool(context.Background(), "scan_manifest", map[string]any{
			"manifest":           samplePrivilegedPodManifest,
			"custom_policy_yaml": "kind: Pod\napiVersion: v1\nmetadata:\n  name: not-a-vap\n",
		})
		require.NoError(t, err)
		require.True(t, resInvalid.IsError)
		assert.Contains(t, toolResultText(t, resInvalid), string(ErrCodeInvalidArgument))

		resOversized, err := ksServer.CallTool(context.Background(), "scan_manifest", map[string]any{
			"manifest":           samplePrivilegedPodManifest,
			"custom_policy_yaml": strings.Repeat("x", maxManifestBytes+1),
		})
		require.NoError(t, err)
		require.True(t, resOversized.IsError)
		assert.Contains(t, toolResultText(t, resOversized), string(ErrCodeInvalidArgument))
	})

	t.Run("cache key isolates different custom_rules and custom_policy_yaml values", func(t *testing.T) {
		f1 := scanFilterArgs{customRules: "/tmp/a.yaml"}
		f2 := scanFilterArgs{customRules: "/tmp/b.yaml"}
		assert.NotEqual(t, f1.keySuffix(), f2.keySuffix())

		p1 := scanFilterArgs{customPolicyYAML: customRuleTestVAP}
		p2 := scanFilterArgs{customPolicyYAML: customRuleTestVAP + "\n# extra"}
		assert.NotEqual(t, p1.keySuffix(), p2.keySuffix())
	})
}
