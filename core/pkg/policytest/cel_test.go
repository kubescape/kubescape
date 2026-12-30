package policytest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/ruledir"
	"github.com/stretchr/testify/require"
)

func TestPolicyTestValidatingAdmissionPolicy(t *testing.T) {
	const policy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-team-label
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: ["apps"]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["deployments"]
  validations:
  - expression: "has(object.metadata.labels) && 'team' in object.metadata.labels"
    message: "team label is required"
`
	const manifests = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: compliant
  labels:
    team: platform
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: missing-label
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: unrelated
`

	root := t.TempDir()
	dir := filepath.Join(root, "require-team-label")
	input := filepath.Join(dir, "test", "mixed", "input")
	require.NoError(t, os.MkdirAll(input, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(policy), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(input, "objects.yaml"), []byte(manifests), 0600))

	rules, err := DiscoverPath(root)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	direct, err := DiscoverPath(dir)
	require.NoError(t, err)
	require.Equal(t, direct, rules)
	rule := rules[0]
	require.Len(t, rule.Cases, 1)

	responses, err := EvaluateCase(t.Context(), rule, rule.Cases[0])
	require.NoError(t, err)
	require.Len(t, responses, 1)
	require.Equal(t, "team label is required", responses[0].AlertMessage)
	require.Len(t, responses[0].AlertObject.K8SApiObjects, 1)
	require.Equal(t, "missing-label", responses[0].AlertObject.K8SApiObjects[0]["metadata"].(map[string]any)["name"])

	updates := UpdateRule(t.Context(), rule)
	require.Len(t, updates, 1)
	require.NoError(t, updates[0].Err)
	require.True(t, updates[0].Changed)
	results := RunRule(t.Context(), rule)
	require.Len(t, results, 1)
	require.NoError(t, results[0].Err)
	require.True(t, results[0].Passed, results[0].Diff)
}

func TestPolicyTestCELNamespaceFixture(t *testing.T) {
	const policy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: require-team-namespace
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: ["apps"]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["deployments"]
  validations:
  - expression: "namespaceObject.metadata.labels['team'] == 'platform'"
    message: "Deployment must be in a platform namespace"
`
	const deployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: staging
`
	const namespace = `apiVersion: v1
kind: Namespace
metadata:
  name: staging
  labels:
    team: application
`

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ruledir.CELPolicyFileName), []byte(policy), 0600))
	withNamespace := filepath.Join(dir, "test", "with-namespace")
	withoutNamespace := filepath.Join(dir, "test", "without-namespace")
	for _, caseDir := range []string{withNamespace, withoutNamespace} {
		input := filepath.Join(caseDir, "input")
		require.NoError(t, os.MkdirAll(input, 0755))
		require.NoError(t, os.WriteFile(filepath.Join(input, "deployment.yaml"), []byte(deployment), 0600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(withNamespace, "input", "namespace.yaml"), []byte(namespace), 0600))

	rules, err := DiscoverPath(dir)
	require.NoError(t, err)
	require.Len(t, rules, 1)

	updates := UpdateRule(t.Context(), rules[0])
	require.Len(t, updates, 2)
	require.Equal(t, "with-namespace", updates[0].CaseName)
	require.NoError(t, updates[0].Err)
	require.True(t, updates[0].Changed)
	responses, err := LoadCaseExpected(withNamespace)
	require.NoError(t, err)
	require.Len(t, responses, 1)
	require.Equal(t, "Deployment must be in a platform namespace", responses[0].AlertMessage)

	require.Equal(t, "without-namespace", updates[1].CaseName)
	require.ErrorContains(t, updates[1].Err, "CEL evaluation skipped 1 resource(s)")
	require.ErrorContains(t, updates[1].Err, `namespace "staging" was not collected`)
	require.False(t, updates[1].Changed)
	_, err = os.Stat(filepath.Join(withoutNamespace, expectedFileName))
	require.ErrorIs(t, err, os.ErrNotExist)
}
