package printer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	files := map[string]string{
		"aggregate.yaml":   rbacAggregatedRoleFile,
		"binding.yaml":     rbacAggregatedBindingFile,
		"contributor.yaml": rbacContributingRoleFile,
	}
	if !includeContributor {
		delete(files, "contributor.yaml")
	}
	return rbacAggregatedSubjectSessionWithFiles(t, files)
}

func rbacAggregatedSubjectSessionWithFiles(t *testing.T, files map[string]string) *cautils.OPASessionObj {
	t.Helper()
	t.Setenv("GITHUB_STEP_SUMMARY", "")

	dir := t.TempDir()
	workloads := make(map[string]*localworkload.LocalWorkload, len(files))
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
		workloads[name] = localWorkloadFromYAML(t, content, name+":0")
	}

	binding := workloads["binding.yaml"]
	aggregateInput := localWorkloadFromYAML(t, files["aggregate.yaml"], "aggregate.yaml:0")
	if own, _ := aggregateInput.GetObject()["rules"].([]any); len(own) == 0 {
		aggregateInput.GetObject()["rules"] = []any{map[string]any{
			"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"list"},
		}}
	}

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
	session.ResourceSource = make(map[string]reporthandling.Source, len(workloads))
	for name, workload := range workloads {
		session.ResourceSource[workload.GetID()] = reporthandling.Source{Path: dir, RelativePath: name, FileType: reporthandling.SourceTypeYaml}
		session.AllResources[workload.GetID()] = workload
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

func rbacContributingRoleFileWithName(name string) string {
	return fmt.Sprintf(`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %s
  labels:
    example.com/aggregate-to-platform-ops: "true"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["list"]
`, name)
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

	t.Run("resolves a later readable contributor when the first matching one has no source", func(t *testing.T) {
		session := rbacAggregatedSubjectSessionWithFiles(t, map[string]string{
			"aggregate.yaml":     rbacAggregatedRoleFile,
			"binding.yaml":       rbacAggregatedBindingFile,
			"a-unavailable.yaml": rbacContributingRoleFileWithName("a-unavailable"),
			"z-readable.yaml":    rbacContributingRoleFileWithName("z-readable"),
		})
		for id, source := range session.ResourceSource {
			if source.RelativePath == "a-unavailable.yaml" {
				delete(session.ResourceSource, id)
			}
		}
		raw := renderSARIF(t, NewSARIFPrinter(false), session)
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		require.Len(t, results[0].RelatedLocations, 1)

		related := results[0].RelatedLocations[0]
		require.Equal(t, "z-readable.yaml", *related.PhysicalLocation.ArtifactLocation.URI)
		assert.Contains(t, *related.Message.Text, "inherited from ClusterRole z-readable")
	})

	t.Run("ignores contributors outside the RBAC API group", func(t *testing.T) {
		raw := renderSARIF(t, NewSARIFPrinter(false), rbacAggregatedSubjectSessionWithFiles(t, map[string]string{
			"aggregate.yaml":   rbacAggregatedRoleFile,
			"binding.yaml":     rbacAggregatedBindingFile,
			"aaa.yaml":         strings.Replace(rbacContributingRoleFileWithName("aaa"), "rbac.authorization.k8s.io/v1", "example.org/v1", 1),
			"contributor.yaml": rbacContributingRoleFile,
		}))
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		require.Len(t, results[0].RelatedLocations, 1)

		related := results[0].RelatedLocations[0]
		require.Equal(t, "contributor.yaml", *related.PhysicalLocation.ArtifactLocation.URI)
		assert.Contains(t, *related.Message.Text, "inherited from ClusterRole platform-ops-secrets")
	})

	t.Run("keeps an aliased own rule out of the inherited fallback", func(t *testing.T) {
		ownAliasFile := `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops
  annotations:
    seed: &verbs ["list"]
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        example.com/aggregate-to-platform-ops: "true"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: *verbs
`
		raw := renderSARIF(t, NewSARIFPrinter(false), rbacAggregatedSubjectSessionWithFiles(t, map[string]string{
			"aggregate.yaml":   ownAliasFile,
			"binding.yaml":     rbacAggregatedBindingFile,
			"contributor.yaml": rbacContributingRoleFile,
		}))
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		require.Len(t, results[0].RelatedLocations, 1)

		related := results[0].RelatedLocations[0]
		require.Equal(t, "aggregate.yaml", *related.PhysicalLocation.ArtifactLocation.URI)
		assert.NotContains(t, *related.Message.Text, "inherited from ClusterRole")
		assert.NotContains(t, *related.Message.Text, "approximate fallback")
		assert.Contains(t, *related.Message.Text, "approximate location")
	})

	t.Run("marks an aliased contributor location as approximate", func(t *testing.T) {
		raw := renderSARIF(t, NewSARIFPrinter(false), rbacAggregatedSubjectSessionWithFiles(t, map[string]string{
			"aggregate.yaml": rbacAggregatedRoleFile,
			"binding.yaml":   rbacAggregatedBindingFile,
			"contributor.yaml": `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops-secrets
  labels:
    example.com/aggregate-to-platform-ops: "true"
  annotations:
    seed: &verbs ["list"]
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: *verbs
`,
		}))
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		require.Len(t, results[0].RelatedLocations, 1)

		related := results[0].RelatedLocations[0]
		require.Equal(t, "contributor.yaml", *related.PhysicalLocation.ArtifactLocation.URI)
		assert.Contains(t, *related.Message.Text, "inherited from ClusterRole platform-ops-secrets")
		assert.Contains(t, *related.Message.Text, "approximate location")
	})
}
