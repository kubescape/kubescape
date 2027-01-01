package opaprocessor

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNamespaceObjectError(t *testing.T) {
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "web"}}
	assert.NoError(t, namespaceObjectError(false, pod, nil), "a validation independent of namespaceObject can still run")
	assert.NoError(t, namespaceObjectError(true, map[string]any{"apiVersion": "v1", "kind": "Namespace"}, nil), "cluster-scoped resources legitimately bind null")
	pod["metadata"].(map[string]any)["namespace"] = "prod"
	assert.ErrorContains(t, namespaceObjectError(true, pod, nil), `namespace "prod" was not collected`)
	assert.NoError(t, namespaceObjectError(true, pod, map[string]any{"kind": "Namespace"}))
}

func TestCELDeploymentWithoutDestinationNamespace(t *testing.T) {
	scanner := newParityScanner(t, []map[string]any{
		{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web"}},
		{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "prod"}},
		{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "prod"}},
	}, nil)
	scanner.InfoMap = make(map[string]apis.StatusInfo)
	rule := reporthandling.PolicyRule{
		PortalBase:   armotypes.PortalBase{Name: "restrict-prod"},
		RuleLanguage: reporthandling.CELLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"},
		}},
		Rule: `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: restrict-prod
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["deployments"]
  validations:
    - expression: "namespaceObject == null || namespaceObject.metadata.name != 'prod'"
`,
	}
	control := reporthandling.Control{ControlID: "restrict-prod", Rules: []reporthandling.PolicyRule{rule}}
	results, err := scanner.processRule(t.Context(), &rule, nil, evaluationScope{}, &control)
	require.NoError(t, err)
	require.Len(t, results, 2)
	for id, want := range map[string]apis.ScanningStatus{
		"apps/v1//Deployment/web":     apis.StatusSkipped,
		"apps/v1/prod/Deployment/web": apis.StatusFailed,
	} {
		require.NotNil(t, results[id], id)
		assert.Equal(t, want, results[id].Status, id)
	}
	assert.Equal(t, apis.SubStatusUnknown, results["apps/v1//Deployment/web"].SubStatus)
	assert.Contains(t, scanner.InfoMap["apps/v1//Deployment/web"].InnerInfo, "destination namespace is unknown")
}
