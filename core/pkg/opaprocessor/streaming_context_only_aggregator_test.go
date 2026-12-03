package opaprocessor

import (
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	resources "github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/require"
)

// A streaming scan whose only collected objects are RBAC context (for example
// --include-kinds Deployment on a cluster with no Deployments) has no scan
// targets. A rule with the subject-role-rolebinding aggregator writes new
// subject objects into AllResources during evaluation, so comparing
// AllResources with KindFilterContext after evaluation misses this case.
func TestProcessWithStreamingRejectsContextOnlyWhenAggregatorRuleRuns(t *testing.T) {
	ctx := context.Background()

	binding := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": "rb", "namespace": "prod"},
		"roleRef":    map[string]any{"kind": "Role", "name": "my-role"},
		"subjects": []any{
			map[string]any{"kind": "ServiceAccount", "name": "sa1", "namespace": "prod"},
			map[string]any{"kind": "ServiceAccount", "name": "sa2", "namespace": "prod"},
		},
	})
	role := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": "my-role", "namespace": "prod"},
	})

	aggregatorRule := reporthandling.PolicyRule{
		Rule:         "package armo_builtins\n\ndeny[msga] {\n    false\n    msga := {\"alertMessage\": \"unused\"}\n}\n",
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{
			{
				APIGroups:   []string{"rbac.authorization.k8s.io"},
				APIVersions: []string{"v1"},
				Resources:   []string{"RoleBinding", "Role"},
			},
		},
	}
	aggregatorRule.Name = "subject-role-rolebinding-aggregator"
	aggregatorRule.Attributes = map[string]interface{}{"resourcesAggregator": "subject-role-rolebinding"}

	control := reporthandling.Control{
		ControlID: "C-TEST-AGG",
		Name:      "aggregator control",
		Rules:     []reporthandling.PolicyRule{aggregatorRule},
	}
	framework := reporthandling.Framework{Name: "test", Controls: []reporthandling.Control{control}}

	session := cautils.NewOPASessionObj(ctx, []reporthandling.Framework{framework}, nil, &cautils.ScanInfo{}, nil)
	session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{}
	session.SetResource(binding)
	session.SetResource(role)

	batch := cautils.NewResourceBatch(cautils.ClusterScope)
	batch.AllResources[binding.GetID()] = binding
	batch.AllResources[role.GetID()] = role
	batch.K8SResources["rbac.authorization.k8s.io/v1/rolebindings"] = []string{binding.GetID()}
	batch.K8SResources["rbac.authorization.k8s.io/v1/roles"] = []string{role.GetID()}
	batch.KindFilterContext = map[string]struct{}{binding.GetID(): {}, role.GetID(): {}}

	batchChan := make(chan *cautils.ResourceBatch, 1)
	batchChan <- batch
	close(batchChan)
	errChan := make(chan error)
	close(errChan)

	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test-cluster", "", "", false, nil)
	err := opap.ProcessWithStreaming(ctx, batchChan, errChan, nil, 0)

	require.ErrorContains(t, err, "no resources found to scan")
}
