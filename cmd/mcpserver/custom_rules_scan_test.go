package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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
		if runtime.GOOS == "windows" {
			if err := os.Symlink(outsideRule, filepath.Join(nestedDir, "escaped.yaml")); err != nil {
				t.Skip("symlink tests require SeCreateSymbolicLinkPrivilege on Windows")
			}
		} else {
			require.NoError(t, os.Symlink(outsideRule, filepath.Join(nestedDir, "escaped.yaml")))
		}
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

	t.Run("rejects malformed Rego rules upfront with INVALID_ARGUMENT", func(t *testing.T) {
		badRego := filepath.Join(workspace, "broken.rego")
		require.NoError(t, os.WriteFile(badRego, []byte("package armo_builtins\ndeny if {\n  broken syntax (\n"), 0o600))

		res, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":         manifestFile,
			"framework":    "custom-test-base",
			"custom_rules": badRego,
		})
		require.NoError(t, err)
		require.True(t, res.IsError)
		assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))

		badDir := filepath.Join(workspace, "broken-rule-dir")
		require.NoError(t, os.MkdirAll(badDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(badDir, "rule.metadata.json"), []byte(`{"name":"broken-dir"}`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(badDir, "raw.rego"), []byte("package armo_builtins\ndeny if { ??? }\n"), 0o600))

		resDir, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":         manifestFile,
			"framework":    "custom-test-base",
			"custom_rules": badDir,
		})
		require.NoError(t, err)
		require.True(t, resDir.IsError)
		assert.Contains(t, toolResultText(t, resDir), string(ErrCodeInvalidArgument))
	})

	t.Run("rejects malformed CEL expressions upfront with INVALID_ARGUMENT", func(t *testing.T) {
		cases := []struct {
			name     string
			policyID string
			expr     string
			yamlBody string
		}{
			{
				name:     "malformed validation expression",
				policyID: "bad-cel-validation",
				expr:     "object.spec.(",
				yamlBody: `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: bad-cel-validation
spec:
  validations:
    - expression: "object.spec.("
`,
			},
			{
				name:     "malformed matchCondition expression",
				policyID: "bad-cel-matchcond",
				expr:     "object.metadata.labels == (",
				yamlBody: `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: bad-cel-matchcond
spec:
  matchConditions:
    - name: gate
      expression: "object.metadata.labels == ("
  validations:
    - expression: "true"
`,
			},
			{
				name:     "malformed variable expression",
				policyID: "bad-cel-variable",
				expr:     "object.spec.((",
				yamlBody: `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: bad-cel-variable
spec:
  variables:
    - name: bad
      expression: "object.spec.(("
  validations:
    - expression: "true"
`,
			},
			{
				name:     "malformed messageExpression",
				policyID: "bad-cel-msgexpr",
				expr:     "object.metadata.name + (",
				yamlBody: `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: bad-cel-msgexpr
spec:
  validations:
    - expression: "false"
      messageExpression: "object.metadata.name + ("
`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resInline, err := ksServer.CallTool(context.Background(), "scan_manifest", map[string]any{
					"manifest":           samplePrivilegedPodManifest,
					"framework":          "custom-test-base",
					"custom_policy_yaml": tc.yamlBody,
				})
				require.NoError(t, err)
				require.True(t, resInline.IsError)
				textInline := toolResultText(t, resInline)
				assert.Contains(t, textInline, string(ErrCodeInvalidArgument))
				assert.Contains(t, textInline, tc.policyID)
				assert.Contains(t, textInline, tc.expr)

				ruleFile := filepath.Join(workspace, tc.policyID+".yaml")
				require.NoError(t, os.WriteFile(ruleFile, []byte(tc.yamlBody), 0o600))
				resFile, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
					"path":         manifestFile,
					"framework":    "custom-test-base",
					"custom_rules": ruleFile,
				})
				require.NoError(t, err)
				require.True(t, resFile.IsError)
				textFile := toolResultText(t, resFile)
				assert.Contains(t, textFile, string(ErrCodeInvalidArgument))
				assert.Contains(t, textFile, tc.policyID)
				assert.Contains(t, textFile, tc.expr)
			})
		}
	})

	t.Run("accepts legacy Rego v0 rules and contained symlinks without reopening paths in ScanInfo", func(t *testing.T) {
		v0Rego := filepath.Join(workspace, "shared-v0.rego")
		require.NoError(t, os.WriteFile(v0Rego, []byte("package armo_builtins\ndeny[alert] {\n\tpod := input[_]\n\tpod.kind == \"Pod\"\n\tnot pod.metadata.labels.owner\n\talert := {\"alertMessage\": \"missing owner\", \"alertObject\": {\"k8sApiObjects\": [pod]}}\n}\n"), 0o600))

		ruleArg := "shared-v0.rego"
		if runtime.GOOS != "windows" {
			containedLink := filepath.Join(workspace, "v0-link.rego")
			require.NoError(t, os.Symlink(v0Rego, containedLink))
			ruleArg = "v0-link.rego"
		} else if err := os.Symlink(v0Rego, filepath.Join(workspace, "v0-link.rego")); err == nil {
			ruleArg = "v0-link.rego"
		}

		filters, toolErr := ksServer.parseLocalIaCFilters(map[string]any{
			"custom_rules": ruleArg,
		})
		require.Nil(t, toolErr)
		require.NotNil(t, filters.customRulesFramework)

		var req scanRequest
		filters.applyToRequest(&req)
		scanInfo := buildScanInfo(req)
		assert.Empty(t, scanInfo.CustomRules, "validated MCP custom rules should not be reopened by path")
		assert.NotNil(t, scanInfo.CustomRulesFramework)

		res, err := ksServer.CallTool(context.Background(), "scan_local_iac", map[string]any{
			"path":         manifestFile,
			"framework":    "custom-test-base",
			"custom_rules": ruleArg,
		})
		require.NoError(t, err)
		text := toolResultText(t, res)
		require.False(t, res.IsError, text)
		assert.Contains(t, text, "custom-shared-v0")
	})

	t.Run("preserves uniformly indented custom_policy_yaml and rejects unsupported rule languages", func(t *testing.T) {
		indentedYAML := "  apiVersion: admissionregistration.k8s.io/v1\n  kind: ValidatingAdmissionPolicy\n  metadata:\n    name: indented-check\n  spec:\n    validations:\n      - expression: \"has(object.metadata.labels)\"\n"
		filters, toolErr := ksServer.parseManifestFilters(map[string]any{
			"custom_policy_yaml": indentedYAML,
		})
		require.Nil(t, toolErr)
		assert.Equal(t, indentedYAML, filters.customPolicyYAML)

		pyRuleDir := filepath.Join(workspace, "python-rule")
		require.NoError(t, os.MkdirAll(pyRuleDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(pyRuleDir, "rule.metadata.json"), []byte(`{"name":"py-rule","ruleLanguage":"python"}`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(pyRuleDir, "raw.rego"), []byte("print('hello')\n"), 0o600))

		_, pyErr := ksServer.parseLocalIaCFilters(map[string]any{
			"custom_rules": pyRuleDir,
		})
		require.NotNil(t, pyErr)
		assert.Contains(t, toolResultText(t, pyErr), string(ErrCodeInvalidArgument))
	})

	t.Run("custom_rules snapshot digest isolates cache key when file contents change", func(t *testing.T) {
		snapFile := filepath.Join(workspace, "snap-rule.rego")
		require.NoError(t, os.WriteFile(snapFile, []byte("package armo_builtins\ndeny := []\n"), 0o600))

		f1, err1 := ksServer.parseLocalIaCFilters(map[string]any{"custom_rules": snapFile})
		require.Nil(t, err1)

		f1Same, errSame := ksServer.parseLocalIaCFilters(map[string]any{"custom_rules": snapFile})
		require.Nil(t, errSame)
		assert.Equal(t, f1.keySuffix(), f1Same.keySuffix())

		require.NoError(t, os.WriteFile(snapFile, []byte("# @baseScore 9\npackage armo_builtins\ndeny := []\n"), 0o600))
		f2, err2 := ksServer.parseLocalIaCFilters(map[string]any{"custom_rules": snapFile})
		require.Nil(t, err2)
		assert.NotEqual(t, f1.keySuffix(), f2.keySuffix())
	})
}
