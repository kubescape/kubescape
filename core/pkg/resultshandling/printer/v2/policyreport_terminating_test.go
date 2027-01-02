package printer

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// The API server rejects a new PolicyReport in a namespace that is being
// deleted, so every finding there belongs in a report that can be created.
func TestPolicyReport_TerminatingNamespace(t *testing.T) {
	object := func(apiVersion, kind, namespace, name string) map[string]any {
		metadata := map[string]any{"name": name}
		if namespace != "" {
			metadata["namespace"] = namespace
		}
		return map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata}
	}
	// The scan removes the status, and with it the phase, from the resources it evaluated.
	terminating := object("v1", "Namespace", "", "stuck")
	terminating["metadata"].(map[string]any)["deletionTimestamp"] = "2026-01-02T03:04:05Z"
	workload := func(namespace string) workloadinterface.IMetadata {
		return localworkload.NewLocalWorkload(object("apps/v1", "Deployment", namespace, "web"))
	}
	const rbac = "rbac.authorization.k8s.io/v1"
	subject := func(namespace string, binding map[string]any) workloadinterface.IMetadata {
		return objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
			"kind": "ServiceAccount", "name": "deployer", "namespace": namespace, "relatedObjects": []any{binding},
		})
	}
	clusterRoleBinding := object(rbac, "ClusterRoleBinding", "", "deployer")

	tests := []struct {
		name          string
		resource      workloadinterface.IMetadata
		change        func(session *cautils.OPASessionObj)
		wantNamespace string // "" is the ClusterPolicyReport
	}{
		{name: "subject of a ClusterRoleBinding", resource: subject("stuck", clusterRoleBinding), wantNamespace: ""},
		{name: "subject of a RoleBinding in an active namespace", resource: subject("stuck", object(rbac, "RoleBinding", "active", "deployer")), wantNamespace: "active"},
		{name: "subject of a RoleBinding in the terminating namespace", resource: subject("stuck", object(rbac, "RoleBinding", "stuck", "deployer")), wantNamespace: ""},
		{name: "deleted namespace, RoleBinding in a terminating namespace", resource: subject("deleted", object(rbac, "RoleBinding", "stuck", "deployer")), wantNamespace: ""},
		{name: "workload", resource: workload("stuck"), wantNamespace: ""},
		{name: "subject in an active namespace", resource: subject("active", clusterRoleBinding), wantNamespace: "active"},
		{name: "subject in an active namespace, RoleBinding in a terminating namespace", resource: subject("active", object(rbac, "RoleBinding", "stuck", "deployer")), wantNamespace: "active"},
		{name: "workload in an active namespace", resource: workload("active"), wantNamespace: "active"},
		{name: "workload in a namespace created during the scan", resource: workload("new"), wantNamespace: "new"},
		{name: "hidden or encrypted names", resource: workload("stuck"), wantNamespace: "stuck", change: func(session *cautils.OPASessionObj) {
			session.SourcePathsAnonymized = true
		}},
		{name: "manifest scan", resource: workload("stuck"), wantNamespace: "stuck", change: func(session *cautils.OPASessionObj) {
			session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.File
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
			session.ListedGVRs = map[string]bool{namespacesGVR: true}
			session.AllResources["active"] = localworkload.NewLocalWorkload(object("v1", "Namespace", "", "active"))
			session.AllResources["stuck"] = localworkload.NewLocalWorkload(terminating)
			session.AllResources["finding"] = tt.resource
			session.ResourcesResult["finding"] = resourcesresults.Result{
				ResourceID: "finding",
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-0035", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
			}
			if tt.change != nil {
				tt.change(session)
			}

			output := filepath.Join(t.TempDir(), "report.yaml")
			pp := NewPolicyReportPrinter()
			require.NoError(t, pp.SetWriter(context.Background(), output))
			require.NoError(t, pp.ActionPrint(context.Background(), session, nil))
			require.NoError(t, pp.CloseWriter())
			content, err := os.ReadFile(output)
			require.NoError(t, err)
			require.NotContains(t, string(content), "---", "one report only")
			var report policyReport
			require.NoError(t, yaml.UnmarshalStrict(content, &report))

			wantKind := policyReportKind
			if tt.wantNamespace == "" {
				wantKind = clusterPolicyReportKind
			}
			assert.Equal(t, wantKind, report.Kind)
			assert.Equal(t, tt.wantNamespace, report.Metadata.Namespace)
			require.Len(t, report.Results, 1)
			require.Len(t, report.Results[0].Resources, 1)
			assert.Equal(t, tt.resource.GetNamespace(), report.Results[0].Resources[0].Namespace, "the result still names the resource")
		})
	}
}
