package printer

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

const (
	rbacAggregatedRoleFile = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        example.com/aggregate-to-platform-ops: "true"
rules: []
`
	rbacContributingRoleFile = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops-secrets
  labels:
    example.com/aggregate-to-platform-ops: "true"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["list"]
`
	rbacAggregatedBindingFile = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: platform-ops
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform-ops
subjects:
  - kind: ServiceAccount
    name: deployer
    namespace: ci
`
)

func localWorkloadFromYAML(t *testing.T, manifest, path string) *localworkload.LocalWorkload {
	t.Helper()
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(manifest), &object))
	workload := localworkload.NewLocalWorkload(object)
	workload.SetPath(path)
	return workload
}

func rbacAggregatedSubjectSession(t *testing.T, includeContributor bool) *cautils.OPASessionObj {
	t.Helper()
	t.Setenv("GITHUB_STEP_SUMMARY", "")

	dir := t.TempDir()
	files := map[string]string{
		"aggregate.yaml":   rbacAggregatedRoleFile,
		"binding.yaml":     rbacAggregatedBindingFile,
		"contributor.yaml": rbacContributingRoleFile,
	}
	if !includeContributor {
		delete(files, "contributor.yaml")
	}
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
	}

	aggregate := localWorkloadFromYAML(t, rbacAggregatedRoleFile, "aggregate.yaml:0")
	contributor := localWorkloadFromYAML(t, rbacContributingRoleFile, "contributor.yaml:0")
	binding := localWorkloadFromYAML(t, rbacAggregatedBindingFile, "binding.yaml:0")
	aggregateInput := localWorkloadFromYAML(t, rbacAggregatedRoleFile, "aggregate.yaml:0")
	aggregateInput.GetObject()["rules"] = []any{map[string]any{
		"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"list"},
	}}

	subjects, err := reporthandling.AggregateResourcesBySubjects([]workloadinterface.IMetadata{aggregateInput, binding})
	require.NoError(t, err)
	require.Len(t, subjects, 1)

	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
		},
	}
	session.ResourceSource = map[string]reporthandling.Source{
		aggregate.GetID():   {Path: dir, RelativePath: "aggregate.yaml", FileType: reporthandling.SourceTypeYaml},
		contributor.GetID(): {Path: dir, RelativePath: "contributor.yaml", FileType: reporthandling.SourceTypeYaml},
		binding.GetID():     {Path: dir, RelativePath: "binding.yaml", FileType: reporthandling.SourceTypeYaml},
	}
	session.AllResources[aggregate.GetID()] = aggregate
	session.AllResources[binding.GetID()] = binding
	if includeContributor {
		session.AllResources[contributor.GetID()] = contributor
	}

	subject := subjects[0]
	session.AllResources[subject.GetID()] = subject
	session.ResourcesResult[subject.GetID()] = resourcesresults.Result{
		ResourceID: subject.GetID(),
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
			ControlID: "C-0035",
			Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name:   "rule-list-all-cluster-admins-v1",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{ReviewPath: "relatedObjects[1].rules[0].verbs[0]"},
				},
			}},
		}},
	}
	ctrlSummary := reportsummary.ControlSummary{
		ControlID:   "C-0035",
		Name:        "Administrative Roles",
		Description: "Attackers who have cluster admin permissions can take advantage of their privileges",
		Remediation: "Remove the binding",
		ScoreFactor: 8.0,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	ctrlSummary.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, subject.GetID())
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{"C-0035": ctrlSummary},
		},
	}
	return session
}

func TestSARIFPrinter_AggregatedClusterRoleRelatedLocation(t *testing.T) {
	t.Run("resolves an inherited rule in the contributing manifest", func(t *testing.T) {
		raw := renderSARIF(t, NewSARIFPrinter(false), rbacAggregatedSubjectSession(t, true))
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		require.Len(t, results[0].RelatedLocations, 1)

		related := results[0].RelatedLocations[0]
		require.Equal(t, "contributor.yaml", *related.PhysicalLocation.ArtifactLocation.URI)
		require.Equal(t, 10, *related.PhysicalLocation.Region.StartLine)
		require.Equal(t, "relatedObjects[1].rules[0].verbs[0] (inherited from ClusterRole platform-ops-secrets)", *related.Message.Text)
	})

	t.Run("marks the aggregate location as an approximate fallback when the contributor is unavailable", func(t *testing.T) {
		raw := renderSARIF(t, NewSARIFPrinter(false), rbacAggregatedSubjectSession(t, false))
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		require.Len(t, results[0].RelatedLocations, 1)

		related := results[0].RelatedLocations[0]
		require.Equal(t, "aggregate.yaml", *related.PhysicalLocation.ArtifactLocation.URI)
		assert.Contains(t, *related.Message.Text, "approximate fallback")
		assert.Contains(t, *related.Message.Text, "ClusterRole aggregation")
		assert.True(t, *related.PhysicalLocation.Region.StartLine > 0, fmt.Sprintf("line %d", *related.PhysicalLocation.Region.StartLine))
	})
}
