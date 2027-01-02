package getter

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/kubescape/v4/core/pkg/ruledir"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/unicode"
)

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		require.NoError(t, err)
	}
}

func TestLoadCustomRules_EmptyPath(t *testing.T) {
	fw, err := LoadCustomRules("")
	assert.NoError(t, err)
	assert.Nil(t, fw)
}

func TestLoadCustomRules_DirDoesNotExist(t *testing.T) {
	_, err := LoadCustomRules("/does/not/exist/custom-rules")
	assert.Error(t, err)
}

func TestLoadCustomRules_NoRegoFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "not-a-rule.txt"), []byte("hello"), 0o600))

	fw, err := LoadCustomRules(dir)
	assert.Error(t, err)
	assert.Nil(t, fw)
}

func TestLoadCustomRules_WrongExtension(t *testing.T) {
	f := filepath.Join(t.TempDir(), "not-a-rule.txt")
	require.NoError(t, os.WriteFile(f, []byte("hello"), 0o600))

	fw, err := LoadCustomRules(f)
	assert.Error(t, err)
	assert.Nil(t, fw)
}

func TestLoadCustomRules_FromDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-privileged.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "privileged container found" }`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-root.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "root user found" }`), 0o600))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)

	assert.Equal(t, "custom-rules", fw.Name)
	assert.Len(t, fw.Controls, 2)
	assert.Equal(t, "custom-no-privileged", fw.Controls[0].ControlID)
	assert.Equal(t, "custom-no-root", fw.Controls[1].ControlID)
	assert.Len(t, fw.Controls[0].Rules, 1)
	assert.Contains(t, fw.Controls[0].Rules[0].Rule, "package armo_builtins")
	assert.Equal(t, "Rego", string(fw.Controls[0].Rules[0].RuleLanguage))
	assert.Len(t, fw.Controls[0].Rules[0].Match, 1)
	assert.Equal(t, []string{"*"}, fw.Controls[0].Rules[0].Match[0].APIGroups)
}

func TestLoadCustomRules_FromSingleFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "no-privileged.rego")
	require.NoError(t, os.WriteFile(f, []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "ok" }`), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.NotNil(t, fw)
	assert.Len(t, fw.Controls, 1)
	assert.Equal(t, "custom-no-privileged", fw.Controls[0].ControlID)
}

// writeRuleDir creates a rule directory in the layout used by the repository's
// rules/ tree: raw.rego next to rule.metadata.json.
func writeRuleDir(t *testing.T, parent, name, metadata string) string {
	t.Helper()

	dir := filepath.Join(parent, name)
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "raw.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "finding" }`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "rule.metadata.json"), []byte(metadata), 0o600))
	return dir
}

const rbacRuleMetadata = `{
  "name": "approve-csr-v1",
  "ruleLanguage": "Rego",
  "description": "subjects that can approve their own CSRs",
  "remediation": "Do not grant approve on signers",
  "ruleQuery": "armo_builtins",
  "match": [{"apiGroups": ["rbac.authorization.k8s.io"], "apiVersions": ["v1"], "resources": ["ClusterRole"]}]
}`

func TestLoadCustomRules_FromRuleDirectory(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "approve-csr-v1", rbacRuleMetadata)

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)

	require.Len(t, fw.Controls, 1)
	control := fw.Controls[0]
	assert.Equal(t, "custom-approve-csr-v1", control.ControlID)
	assert.Equal(t, "subjects that can approve their own CSRs", control.Description)
	assert.Equal(t, "Do not grant approve on signers", control.Remediation)

	require.Len(t, control.Rules, 1)
	rule := control.Rules[0]
	assert.Contains(t, rule.Rule, "package armo_builtins")
	assert.Equal(t, "Rego", string(rule.RuleLanguage))

	// The declared selectors are kept, so the rule is only evaluated against
	// the kinds it targets instead of every collected resource.
	require.Len(t, rule.Match, 1)
	assert.Equal(t, []string{"rbac.authorization.k8s.io"}, rule.Match[0].APIGroups)
	assert.Equal(t, []string{"ClusterRole"}, rule.Match[0].Resources)
}

func TestLoadCustomRules_SingleRuleDirectoryPath(t *testing.T) {
	dir := writeRuleDir(t, t.TempDir(), "approve-csr-v1", rbacRuleMetadata)

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)

	require.Len(t, fw.Controls, 1)
	assert.Equal(t, "custom-approve-csr-v1", fw.Controls[0].ControlID)
}

func TestLoadCustomRules_FromSymlinkedRuleDirectories(t *testing.T) {
	dir := t.TempDir()

	regoTarget := writeRuleDir(t, t.TempDir(), "linked-rego", rbacRuleMetadata)
	symlinkOrSkip(t, regoTarget, filepath.Join(dir, "linked-rego"))

	policyTarget := filepath.Join(t.TempDir(), "linked-policy")
	require.NoError(t, os.MkdirAll(policyTarget, 0o750))
	policy := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-network
spec:
  validations:
    - expression: "!has(object.spec.hostNetwork) || !object.spec.hostNetwork"
`
	require.NoError(t, os.WriteFile(filepath.Join(policyTarget, ruledir.CELPolicyFileName), []byte(policy), 0o600))
	symlinkOrSkip(t, policyTarget, filepath.Join(dir, "linked-policy"))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)

	ids := make([]string, 0, len(fw.Controls))
	for _, control := range fw.Controls {
		ids = append(ids, control.ControlID)
	}
	assert.ElementsMatch(t, []string{"custom-linked-rego", "custom-disallow-host-network"}, ids)
}

func TestLoadCustomRules_RealCELDirectoryAndSymlinkLoadOnce(t *testing.T) {
	dir := t.TempDir()
	policyTarget := filepath.Join(dir, "real-policy")
	require.NoError(t, os.MkdirAll(policyTarget, 0o750))
	policy := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-network
spec:
  validations:
    - expression: "!has(object.spec.hostNetwork) || !object.spec.hostNetwork"
`
	require.NoError(t, os.WriteFile(filepath.Join(policyTarget, ruledir.CELPolicyFileName), []byte(policy), 0o600))
	symlinkOrSkip(t, policyTarget, filepath.Join(dir, "linked-policy"))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 1)
	assert.Equal(t, "custom-disallow-host-network", fw.Controls[0].ControlID)
}

func TestLoadCustomRules_RealRegoDirectoryAndSymlinkLoadOnce(t *testing.T) {
	dir := t.TempDir()
	target := writeRuleDir(t, dir, "no-latest", rbacRuleMetadata)
	symlinkOrSkip(t, target, filepath.Join(dir, "current"))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 1)
	assert.Equal(t, "custom-no-latest", fw.Controls[0].ControlID)
}

func TestLoadCustomRules_MixedLayouts(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "approve-csr-v1", rbacRuleMetadata)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-root.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "root user found" }`), 0o600))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)

	ids := make([]string, 0, len(fw.Controls))
	for _, control := range fw.Controls {
		ids = append(ids, control.ControlID)
	}
	assert.ElementsMatch(t, []string{"custom-approve-csr-v1", "custom-no-root"}, ids)
}

func TestLoadCustomRules_RuleDirectoriesAreOrdered(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"c-rule", "a-rule", "b-rule"} {
		writeRuleDir(t, dir, name, `{"name":"`+name+`","ruleLanguage":"Rego","match":[]}`)
	}

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)

	require.Len(t, fw.Controls, 3)
	assert.Equal(t, "custom-a-rule", fw.Controls[0].ControlID)
	assert.Equal(t, "custom-b-rule", fw.Controls[1].ControlID)
	assert.Equal(t, "custom-c-rule", fw.Controls[2].ControlID)
}

func TestLoadCustomRules_RuleDirectoryWithoutMatchFallsBackToAllKinds(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "no-selectors", `{"name":"no-selectors","ruleLanguage":"Rego"}`)

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)

	require.Len(t, fw.Controls, 1)
	rule := fw.Controls[0].Rules[0]
	require.Len(t, rule.Match, 1)
	assert.Equal(t, []string{"*"}, rule.Match[0].Resources)
}

func TestLoadCustomRules_IncompleteRuleDirectoryIsIgnored(t *testing.T) {
	dir := t.TempDir()
	partial := filepath.Join(dir, "half-a-rule")
	require.NoError(t, os.MkdirAll(partial, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(partial, "raw.rego"), []byte("package armo_builtins"), 0o600))

	fw, err := LoadCustomRules(dir)

	// A directory holding only raw.rego is not a rule, and the error names both
	// files a caller needs to supply.
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "rule.metadata.json")
}

func TestLoadCustomRules_MalformedMetadataIsReported(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "broken", `{"name": `)

	_, err := LoadCustomRules(dir)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule.metadata.json")
}

// A control with a zero base score is "Unknown" severity, which the
// --severity-threshold gate treats as exceeding every threshold. Custom rules
// must therefore always carry a base score that buckets to a real severity.
func TestLoadCustomRules_BaseScoreDefaultsToMedium(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "approve-csr-v1", rbacRuleMetadata)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-root.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "root user found" }`), 0o600))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.Len(t, fw.Controls, 2)

	for _, control := range fw.Controls {
		assert.Equal(t, float32(defaultCustomRuleBaseScore), control.BaseScore, control.ControlID)
		assert.Equal(t, apis.SeverityMediumString, apis.ControlSeverityToString(control.BaseScore), control.ControlID)
	}
}

func TestLoadCustomRules_BaseScoreAnnotationOverridesDefault(t *testing.T) {
	testCases := []struct {
		Description  string
		Annotation   string
		Want         float32
		WantSeverity string
	}{
		{"critical", "# @baseScore 9", 9, apis.SeverityCriticalString},
		{"low", "# @baseScore 1", 1, apis.SeverityLowString},
		{"fractional", "# @baseScore 7.5", 7.5, apis.SeverityHighString},
		{"no space after the comment marker", "#@baseScore 10", 10, apis.SeverityCriticalString},
		{"indented", "   #  @baseScore 4  ", 4, apis.SeverityMediumString},
	}

	for _, tc := range testCases {
		t.Run(tc.Description, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "no-root.rego"), []byte(tc.Annotation+`
package armo_builtins

deny[{"alertMessage": msg}] { msg := "root user found" }`), 0o600))

			fw, err := LoadCustomRules(dir)
			require.NoError(t, err)

			require.Len(t, fw.Controls, 1)
			assert.Equal(t, tc.Want, fw.Controls[0].BaseScore)
			assert.Equal(t, tc.WantSeverity, apis.ControlSeverityToString(fw.Controls[0].BaseScore))
		})
	}
}

func TestLoadCustomRules_BaseScoreAnnotationInRuleDirectory(t *testing.T) {
	dir := t.TempDir()
	ruleDir := writeRuleDir(t, dir, "approve-csr-v1", rbacRuleMetadata)
	require.NoError(t, os.WriteFile(filepath.Join(ruleDir, "raw.rego"), []byte(`package armo_builtins

# @baseScore 9.5
deny[{"alertMessage": msg}] { msg := "finding" }`), 0o600))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)

	require.Len(t, fw.Controls, 1)
	assert.Equal(t, float32(9.5), fw.Controls[0].BaseScore)
}

func TestLoadCustomRules_InvalidBaseScoreAnnotationIsRejected(t *testing.T) {
	testCases := []struct {
		Description string
		Annotation  string
	}{
		{"not a number", "# @baseScore high"},
		{"above the range", "# @baseScore 11"},
		{"below the range, which would bucket as unknown", "# @baseScore 0"},
		{"negative", "# @baseScore -3"},
		{"not a number ParseFloat would accept", "# @baseScore NaN"},
		{"no value", "# @baseScore"},
		{"more than one value", "# @baseScore 5 7"},
		{"duplicate annotations", "# @baseScore 9\n# @baseScore 1"},
	}

	for _, tc := range testCases {
		t.Run(tc.Description, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "no-root.rego")
			require.NoError(t, os.WriteFile(f, []byte(tc.Annotation+"\npackage armo_builtins"), 0o600))

			// Defaulting on a malformed annotation would report a severity the
			// rule did not ask for, so the load fails and names the file.
			fw, err := LoadCustomRules(f)
			require.Error(t, err)
			assert.Nil(t, fw)
			assert.Contains(t, err.Error(), "@baseScore")
			assert.Contains(t, err.Error(), "no-root.rego")
		})
	}
}

func TestLoadCustomRules_UnrelatedCommentsAreNotBaseScoreAnnotations(t *testing.T) {
	f := filepath.Join(t.TempDir(), "no-root.rego")
	require.NoError(t, os.WriteFile(f, []byte(`# @baseScoreOfSomethingElse nonsense
# see @baseScore in the docs
package armo_builtins`), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)

	require.Len(t, fw.Controls, 1)
	assert.Equal(t, float32(defaultCustomRuleBaseScore), fw.Controls[0].BaseScore)
}

func TestLoadCustomRules_DuplicateNameAcrossLayoutsIsRejected(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "no-host-network", rbacRuleMetadata)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-host-network.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "from the bare file" }`), 0o600))

	fw, err := LoadCustomRules(dir)

	// Both resolve to custom-no-host-network, and results are keyed by control
	// ID, so silently keeping one would drop a rule the user wrote.
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "no-host-network")
	assert.Contains(t, err.Error(), "defined twice")
}

func TestLoadCustomRules_OversizedRegoFileIsRejected(t *testing.T) {
	size := int64(32*1024*1024 + 1)

	t.Run("bare file", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "big.rego")
		require.NoError(t, os.WriteFile(f, []byte("package armo_builtins"), 0o600))
		require.NoError(t, os.Truncate(f, size))

		fw, err := LoadCustomRules(f)

		require.ErrorIs(t, err, ruledir.ErrFileTooLarge)
		assert.Nil(t, fw)
	})

	t.Run("rule directory", func(t *testing.T) {
		dir := writeRuleDir(t, t.TempDir(), "big", rbacRuleMetadata)
		require.NoError(t, os.Truncate(filepath.Join(dir, "raw.rego"), size))

		fw, err := LoadCustomRules(dir)

		require.ErrorIs(t, err, ruledir.ErrFileTooLarge)
		assert.Nil(t, fw)
	})
}

func TestLoadCustomRules_RegoFileAtSizeLimitIsLoaded(t *testing.T) {
	f := filepath.Join(t.TempDir(), "limit.rego")
	require.NoError(t, os.WriteFile(f, []byte("package armo_builtins\n"), 0o600))
	// Padding past the content keeps the file valid Rego, and sparse.
	require.NoError(t, os.Truncate(f, 32*1024*1024))

	fw, err := LoadCustomRules(f)

	require.NoError(t, err)
	require.Len(t, fw.Controls, 1)
	assert.Len(t, fw.Controls[0].Rules[0].Rule, 32*1024*1024)
}

func TestLoadCustomRules_MissingRegoFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "gone.rego")

	// controlFromRegoFile is what a path vanishing after discovery reaches.
	_, err := controlFromRegoFile(f)

	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Contains(t, err.Error(), f)
}

func TestLoadCustomRules_RuleDirWithDirectoryAsRuleFileIsNotARule(t *testing.T) {
	dir := writeRuleDir(t, t.TempDir(), "odd", rbacRuleMetadata)
	require.NoError(t, os.Remove(filepath.Join(dir, "raw.rego")))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "raw.rego"), 0o750))

	fw, err := LoadCustomRules(dir)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no custom rules found")
	assert.Nil(t, fw)
}

func TestLoadCustomRules_FromSingleYAMLFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "disallow-host-ipc.yaml")
	content := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-ipc
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  validations:
    - expression: "!has(object.spec.hostIPC) || !object.spec.hostIPC"
      message: "hostIPC must not be enabled"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 1)

	control := fw.Controls[0]
	assert.Equal(t, "custom-disallow-host-ipc", control.ControlID)
	assert.Equal(t, float32(defaultCustomRuleBaseScore), control.BaseScore)
	require.Len(t, control.Rules, 1)
	assert.Equal(t, reporthandling.CELLanguage, control.Rules[0].RuleLanguage)
	assert.Contains(t, control.Rules[0].Rule, "disallow-host-ipc")
}

func TestLoadCustomRules_FromSingleYAMLFile_WithMetadata(t *testing.T) {
	f := filepath.Join(t.TempDir(), "check.yaml")
	content := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: check
  annotations:
    kubescape.io/description: "Containers must not run as privileged"
    kubescape.io/remediation: "Set securityContext.privileged to false"
spec:
  validations:
    - expression: "true"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.Len(t, fw.Controls, 1)
	control := fw.Controls[0]
	assert.Equal(t, "Containers must not run as privileged", control.Description)
	assert.Equal(t, "Set securityContext.privileged to false", control.Remediation)
	require.Len(t, control.Rules, 1)
	assert.Equal(t, control.Description, control.Rules[0].Description)
	assert.Equal(t, control.Remediation, control.Rules[0].Remediation)
}

func TestLoadCustomRules_FromSingleYAMLFile_WithBaseScore(t *testing.T) {
	f := filepath.Join(t.TempDir(), "check.yaml")
	content := `# @baseScore 8.5
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: high-sev-check
spec:
  validations:
    - expression: "true"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 1)
	assert.Equal(t, float32(8.5), fw.Controls[0].BaseScore)
}

func TestLoadCustomRules_FromDirectory_MixedRegoAndYAML(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-root.rego"), []byte(`package armo_builtins
deny[{"alertMessage": msg}] { msg := "root user found" }`), 0o600))

	vapContent := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-network
spec:
  validations:
    - expression: "!has(object.spec.hostNetwork) || !object.spec.hostNetwork"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "host-net.yaml"), []byte(vapContent), 0o600))

	fw, err := LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 2)

	languages := map[reporthandling.RuleLanguages]bool{}
	for _, c := range fw.Controls {
		require.Len(t, c.Rules, 1)
		languages[c.Rules[0].RuleLanguage] = true
	}
	assert.True(t, languages[reporthandling.RegoLanguage], "should include Rego rule")
	assert.True(t, languages[reporthandling.CELLanguage], "should include CEL rule")
}

func TestLoadCustomRules_FromDirectory_WithCELRuleDirectories(t *testing.T) {
	dir := t.TempDir()
	writeRuleDir(t, dir, "rbac-check", rbacRuleMetadata)
	policyDir := filepath.Join(dir, "pod-policy")
	fixtureDir := filepath.Join(policyDir, "test", "clean", "input")
	require.NoError(t, os.MkdirAll(fixtureDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(fixtureDir, "pod.yaml"), []byte(`apiVersion: v1
kind: Pod
metadata:
  name: fixture
`), 0o600))
	policy := []byte(`apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-network
spec:
  validations:
    - expression: "!has(object.spec.hostNetwork) || !object.spec.hostNetwork"
`)
	require.NoError(t, os.WriteFile(filepath.Join(policyDir, "policy.yaml"), policy, 0o600))

	t.Run("loads both rule directories", func(t *testing.T) {
		fw, err := LoadCustomRules(dir)
		require.NoError(t, err)
		var ids []string
		for _, control := range fw.Controls {
			ids = append(ids, control.ControlID)
		}
		require.ElementsMatch(t, []string{"custom-rbac-check", "custom-disallow-host-network"}, ids)
	})
	t.Run("rejects duplicate names across layouts", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "host-net.yaml"), policy, 0o600))
		fw, err := LoadCustomRules(dir)
		require.ErrorContains(t, err, `custom rule "disallow-host-network" is defined twice`)
		require.Nil(t, fw)
	})
}

func TestLoadCustomRules_CELRuleDirectories(t *testing.T) {
	const policy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: no-host-ipc
spec:
  validations:
    - expression: "!has(object.spec.hostIPC) || !object.spec.hostIPC"
`
	for _, tc := range []struct {
		name      string
		regoName  string
		policy    string
		wantError string
	}{
		{name: "CEL only", policy: policy},
		{name: "mixed Rego and CEL", regoName: "approve-csr-v1", policy: policy},
		{name: "duplicate name", regoName: "no-host-ipc", policy: policy, wantError: `custom rule "no-host-ipc" is defined twice`},
		{name: "invalid policy", regoName: "approve-csr-v1", policy: "kind: Pod\n", wantError: "expected admissionregistration.k8s.io/v1 ValidatingAdmissionPolicy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.regoName != "" {
				writeRuleDir(t, dir, tc.regoName, rbacRuleMetadata)
			}
			ruleDir := filepath.Join(dir, "cel-rule")
			inputDir := filepath.Join(ruleDir, "test", "flagged", "input")
			require.NoError(t, os.MkdirAll(inputDir, 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(ruleDir, "policy.yaml"), []byte(tc.policy), 0o600))
			// A fixture manifest must never be loaded as a policy.
			require.NoError(t, os.WriteFile(filepath.Join(inputDir, "resource.yaml"), []byte("apiVersion: v1\nkind: Pod\n"), 0o600))

			fw, err := LoadCustomRules(dir)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				assert.Nil(t, fw)
				return
			}
			require.NoError(t, err)
			languages := make(map[string]reporthandling.RuleLanguages)
			for _, control := range fw.Controls {
				require.Len(t, control.Rules, 1)
				languages[control.ControlID] = control.Rules[0].RuleLanguage
			}
			want := map[string]reporthandling.RuleLanguages{"custom-no-host-ipc": reporthandling.CELLanguage}
			if tc.regoName != "" {
				want["custom-"+tc.regoName] = reporthandling.RegoLanguage
			}
			assert.Equal(t, want, languages)
			assert.Len(t, fw.Controls, len(want))
		})
	}
}

func TestLoadCustomRules_DuplicateNameAcrossRegoAndYAMLIsRejected(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "duplicate-check.rego"), []byte(`package armo_builtins
deny[{"alertMessage": msg}] { msg := "from rego" }`), 0o600))

	vapContent := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: duplicate-check
spec:
  validations:
    - expression: "true"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "duplicate-check.yaml"), []byte(vapContent), 0o600))

	fw, err := LoadCustomRules(dir)
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "duplicate-check")
	assert.Contains(t, err.Error(), "defined twice")
}

func TestLoadCustomRules_InvalidVAP_Rejected(t *testing.T) {
	f := filepath.Join(t.TempDir(), "not-a-vap.yaml")
	content := `apiVersion: v1
kind: Pod
metadata:
  name: just-a-pod
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "expected admissionregistration.k8s.io/v1 ValidatingAdmissionPolicy")
}

func TestLoadCustomRules_VAPWithNoValidations_Rejected(t *testing.T) {
	f := filepath.Join(t.TempDir(), "no-val.yaml")
	content := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: no-validations
spec:
  failurePolicy: Fail
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "declares no validations")
}

func TestLoadCustomRules_FromMultiDocumentYAMLFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "policies.yaml")
	content := `# @baseScore 9
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: no-host-ipc
spec:
  validations:
    - expression: "!has(object.spec.hostIPC) || !object.spec.hostIPC"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: no-host-network
spec:
  validations:
    - expression: "!has(object.spec.hostNetwork) || !object.spec.hostNetwork"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 2)

	controls := make(map[string]reporthandling.Control, len(fw.Controls))
	for _, control := range fw.Controls {
		controls[control.ControlID] = control
	}

	ipc, ok := controls["custom-no-host-ipc"]
	require.True(t, ok, "first document must become its own control")
	assert.Equal(t, float32(9), ipc.BaseScore, "severity must come from this document only")
	require.Len(t, ipc.Rules, 1)
	assert.Equal(t, reporthandling.CELLanguage, ipc.Rules[0].RuleLanguage)
	assert.Contains(t, ipc.Rules[0].Rule, "no-host-ipc")
	assert.NotContains(t, ipc.Rules[0].Rule, "no-host-network")
	_, err = cel.ParseVAP([]byte(ipc.Rules[0].Rule))
	require.NoError(t, err, "each rule must remain a standalone, parseable policy")

	network, ok := controls["custom-no-host-network"]
	require.True(t, ok, "second document must become its own control")
	assert.Equal(t, float32(defaultCustomRuleBaseScore), network.BaseScore, "a document without an annotation stays medium")
	require.Len(t, network.Rules, 1)
	assert.Equal(t, reporthandling.CELLanguage, network.Rules[0].RuleLanguage)
	assert.Contains(t, network.Rules[0].Rule, "no-host-network")
	assert.NotContains(t, network.Rules[0].Rule, "no-host-ipc")
	_, err = cel.ParseVAP([]byte(network.Rules[0].Rule))
	require.NoError(t, err, "each rule must remain a standalone, parseable policy")
}

func TestLoadCustomRules_MultiDocumentYAMLLeadingAnnotationAppliesToFirstDocument(t *testing.T) {
	f := filepath.Join(t.TempDir(), "policies.yaml")
	content := `# @baseScore 9
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: first-policy
spec:
  validations:
    - expression: "true"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: second-policy
spec:
  validations:
    - expression: "true"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 2)

	scores := make(map[string]float32, len(fw.Controls))
	for _, control := range fw.Controls {
		scores[control.ControlID] = control.BaseScore
	}
	assert.Equal(t, float32(9), scores["custom-first-policy"])
	assert.Equal(t, float32(defaultCustomRuleBaseScore), scores["custom-second-policy"])
}

// The same file with the leading `---` yamllint's document-start rule asks for.
func TestLoadCustomRules_LeadingSeparatorBeforeAnnotation(t *testing.T) {
	f := filepath.Join(t.TempDir(), "policies.yaml")
	content := `---
# @baseScore 9
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: first-policy
spec:
  validations:
    - expression: "true"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.NoError(t, err)
	require.NotNil(t, fw)
	require.Len(t, fw.Controls, 1)
	assert.Equal(t, "custom-first-policy", fw.Controls[0].ControlID)
	assert.Equal(t, float32(9), fw.Controls[0].BaseScore)
}

func TestLoadCustomRules_MultiDocumentYAMLDuplicateNameRejected(t *testing.T) {
	f := filepath.Join(t.TempDir(), "duplicates.yaml")
	content := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: same-name
spec:
  validations:
    - expression: "true"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: same-name
spec:
  validations:
    - expression: "false"
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "same-name")
	assert.Contains(t, err.Error(), "defined twice")
}

func TestLoadCustomRules_MultiDocumentYAMLInvalidDocumentRejected(t *testing.T) {
	f := filepath.Join(t.TempDir(), "mixed.yaml")
	content := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: valid-policy
spec:
  validations:
    - expression: "true"
---
apiVersion: v1
kind: Pod
metadata:
  name: not-a-policy
`
	require.NoError(t, os.WriteFile(f, []byte(content), 0o600))

	fw, err := LoadCustomRules(f)
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "document 2:")
	assert.Contains(t, err.Error(), "expected admissionregistration.k8s.io/v1 ValidatingAdmissionPolicy")
}

func TestLoadCustomRules_DuplicateNameAcrossYAMLFilesIsRejected(t *testing.T) {
	dir := t.TempDir()
	policy := func(expression string) string {
		return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: same-name
spec:
  validations:
    - expression: "` + expression + `"
`
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "first.yaml"), []byte(policy("true")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "second.yaml"), []byte(policy("false")), 0o600))

	fw, err := LoadCustomRules(dir)
	require.Error(t, err)
	assert.Nil(t, fw)
	assert.Contains(t, err.Error(), "same-name")
	assert.Contains(t, err.Error(), "defined twice")
}

// A byte order mark in front of the first line hid the annotation, so a rule
// declared critical loaded as medium and passed --severity-threshold critical.
func TestLoadCustomRules_BaseScoreSurvivesByteOrderMark(t *testing.T) {
	const source = "# @baseScore 9\npackage armo_builtins\n"

	utf16le, err := unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewEncoder().String(source)
	require.NoError(t, err)

	for name, contents := range map[string]string{
		"UTF-8 with a mark": "\ufeff" + source,
		"UTF-16":            utf16le,
	} {
		t.Run(name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "no-root.rego")
			require.NoError(t, os.WriteFile(f, []byte(contents), 0o600))

			fw, err := LoadCustomRules(f)
			require.NoError(t, err)

			require.Len(t, fw.Controls, 1)
			assert.Equal(t, float32(9), fw.Controls[0].BaseScore)
			assert.Equal(t, source, fw.Controls[0].Rules[0].Rule)
		})
	}
}

func TestLoadCustomRules_PackageMustBeArmoBuiltins(t *testing.T) {
	const body = `deny[{"alertMessage": msg}] { msg := "finding" }`

	t.Run("a bare file in another package is rejected", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "no-latest.rego")
		require.NoError(t, os.WriteFile(f, []byte("package mycompany.rules\n\n"+body), 0o600))

		_, err := LoadCustomRules(f)
		require.Error(t, err)
		// The error formats the path with %q, which escapes Windows backslashes.
		assert.Contains(t, err.Error(), strconv.Quote(f))
		assert.Contains(t, err.Error(), `package "mycompany.rules" is never evaluated`)
		assert.Contains(t, err.Error(), "package armo_builtins")
	})

	t.Run("a rule directory in another package is rejected", func(t *testing.T) {
		dir := t.TempDir()
		ruleDir := writeRuleDir(t, dir, "approve-csr-v1", rbacRuleMetadata)
		require.NoError(t, os.WriteFile(filepath.Join(ruleDir, "raw.rego"), []byte("package other\n\n"+body), 0o600))

		_, err := LoadCustomRules(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), strconv.Quote(filepath.Join(ruleDir, "raw.rego")))
		assert.Contains(t, err.Error(), `package "other" is never evaluated`)
	})

	// Both spellings of the language are run as Rego by the evaluator, so both
	// must be checked; a CEL rule has no package and is left alone.
	for _, language := range []string{"Rego", "rego"} {
		t.Run("a rule directory with ruleLanguage "+language+" in another package is rejected", func(t *testing.T) {
			dir := t.TempDir()
			metadata := strings.Replace(rbacRuleMetadata, `"ruleLanguage": "Rego"`, `"ruleLanguage": "`+language+`"`, 1)
			ruleDir := writeRuleDir(t, dir, "approve-csr-v1", metadata)
			require.NoError(t, os.WriteFile(filepath.Join(ruleDir, "raw.rego"), []byte("package other\n\n"+body), 0o600))

			_, err := LoadCustomRules(dir)
			require.Error(t, err)
			assert.Contains(t, err.Error(), `package "other" is never evaluated`)
		})
	}

	t.Run("a rule directory with ruleLanguage CEL is not checked for a Rego package", func(t *testing.T) {
		dir := t.TempDir()
		metadata := strings.Replace(rbacRuleMetadata, `"ruleLanguage": "Rego"`, `"ruleLanguage": "CEL"`, 1)
		ruleDir := writeRuleDir(t, dir, "approve-csr-v1", metadata)
		require.NoError(t, os.WriteFile(filepath.Join(ruleDir, "raw.rego"), []byte("package other\n\n"+body), 0o600))

		_, err := LoadCustomRules(dir)
		require.NoError(t, err)
	})

	t.Run("armo_builtins is accepted in v0 and v1 syntax", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "v0.rego"), []byte("package armo_builtins\n\n"+body), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "v1.rego"), []byte("package armo_builtins\n\nimport rego.v1\n\ndeny contains msga if {\n\tmsga := {\"alertMessage\": \"finding\"}\n}\n"), 0o600))

		fw, err := LoadCustomRules(dir)
		require.NoError(t, err)
		assert.Len(t, fw.Controls, 2)
	})

	t.Run("a rule that does not parse is left to the evaluator", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "broken.rego")
		require.NoError(t, os.WriteFile(f, []byte("package mycompany.rules\n\ndeny[ {"), 0o600))

		_, err := LoadCustomRules(f)
		require.NoError(t, err)
	})
}
