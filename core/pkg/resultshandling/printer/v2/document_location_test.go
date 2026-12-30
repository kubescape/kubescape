package printer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/owenrumney/go-sarif/v2/sarif"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// configMapThenPod has a Pod in its second document. Its kind value is on line 9,
// column 7.
const configMapThenPod = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
data:
  mode: production
---
apiVersion: v1
kind: Pod
metadata:
  name: debug
spec:
  containers:
    - name: shell
      image: busybox:1.36
`

const podKindLine = 9

func TestResolveFixLocationFallsBackToTheDocumentKind(t *testing.T) {
	manifestPath := filepath.Join(t.TempDir(), "manifests.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(configMapThenPod), 0600))
	resolver, err := locationresolver.NewPathLocationResolver(manifestPath)
	require.NoError(t, err)

	session := cautils.NewOPASessionObjMock()
	for id, doc := range map[string]struct{ kind, name, path string }{
		"/v1/default/ConfigMap/settings": {kind: "ConfigMap", name: "settings", path: "manifests.yaml:0"},
		"/v1/default/Pod/debug":          {kind: "Pod", name: "debug", path: "manifests.yaml:1"},
	} {
		lw := localworkload.NewLocalWorkload(map[string]interface{}{"kind": doc.kind, "metadata": map[string]interface{}{"name": doc.name}})
		lw.SetPath(doc.path)
		session.AllResources[id] = lw
	}
	session.AllResources["/v1/default/Pod/cluster"] = workloadinterface.NewWorkloadObj(map[string]interface{}{"kind": "Pod", "metadata": map[string]interface{}{"name": "cluster"}})

	withFixPath := func(path string) *resourcesresults.ResourceAssociatedControl {
		return &resourcesresults.ResourceAssociatedControl{
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{FixPath: armotypes.FixPath{Path: path, Value: "x"}}}},
			},
		}
	}
	noPath := &resourcesresults.ResourceAssociatedControl{}

	for _, tc := range []struct {
		name       string
		resourceID string
		ac         *resourcesresults.ResourceAssociatedControl
		resolver   *locationresolver.PathLocationResolver
		want       locationresolver.Location
	}{
		{name: "a resolved fix path wins", resourceID: "/v1/default/Pod/debug", ac: withFixPath("spec.containers[0].image"), resolver: resolver, want: locationresolver.Location{Line: 15, Column: 14}},
		{name: "no path in a later document anchors at its kind", resourceID: "/v1/default/Pod/debug", ac: noPath, resolver: resolver, want: locationresolver.Location{Line: podKindLine, Column: 7}},
		{name: "no path in the first document anchors at its kind", resourceID: "/v1/default/ConfigMap/settings", ac: noPath, resolver: resolver, want: locationresolver.Location{Line: 2, Column: 7}},
		{name: "a resource with no document falls back to line 1", resourceID: "/v1/default/Pod/cluster", ac: noPath, resolver: resolver, want: locationresolver.Location{Line: 1, Column: 1}},
		{name: "no resolver falls back to line 1", resourceID: "/v1/default/Pod/debug", ac: noPath, want: locationresolver.Location{Line: 1, Column: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolveFixLocation(session, tc.resolver, tc.ac, tc.resourceID))
			assert.Equal(t, tc.want.Line, codeQualityLine(session, tc.resolver, tc.ac, tc.resourceID), "GitLab Code Quality must agree")
		})
	}
}

// wholeObjectFindingSession scans configMapThenPod and fails a control on the Pod
// with no failed or fix path, as a control about a naked pod does.
func wholeObjectFindingSession(t *testing.T) *cautils.OPASessionObj {
	t.Helper()
	const controlID = "C-0073"

	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "manifests.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(configMapThenPod), 0600))

	resourceID := "/v1/default/Pod/debug"
	lw := localworkload.NewLocalWorkload(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]interface{}{"name": "debug"},
	})
	lw.SetPath("manifests.yaml:1")

	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.File},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			FileContextMetadata: &reporthandlingv2.FileContextMetadata{FilePath: manifestPath},
		},
	}
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID: resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
			ControlID: controlID,
			Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Name: "naked-pods", Status: apis.StatusFailed},
			},
		}},
	}
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {Path: manifestDir, RelativePath: "manifests.yaml", FileType: reporthandling.SourceTypeYaml},
	}
	session.AllResources[resourceID] = lw
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{
					ControlID:   controlID,
					Name:        "Naked pods",
					Description: "Do not create pods without a parent workload",
					ScoreFactor: 3.0,
				},
			},
		},
	}
	return session
}

func TestWholeObjectFindingAnchorsAtItsOwnDocument(t *testing.T) {
	t.Chdir(t.TempDir())

	t.Run("SARIF", func(t *testing.T) {
		tmp, err := os.CreateTemp(t.TempDir(), "whole-object-*.sarif")
		require.NoError(t, err)
		sp := NewSARIFPrinter(false)
		sp.writer = tmp
		require.NoError(t, sp.printConfigurationScan(context.Background(), wholeObjectFindingSession(t)))
		require.NoError(t, tmp.Close())

		raw, err := os.ReadFile(tmp.Name())
		require.NoError(t, err)
		var report sarif.Report
		require.NoError(t, json.Unmarshal(raw, &report))
		require.Len(t, report.Runs, 1)
		require.Len(t, report.Runs[0].Results, 1)
		region := report.Runs[0].Results[0].Locations[0].PhysicalLocation.Region
		require.NotNil(t, region)
		assert.Equal(t, podKindLine, *region.StartLine, "the finding must point at the Pod, not at the ConfigMap on line 1")
	})

	t.Run("GitLab SAST", func(t *testing.T) {
		report := gitLabReportFor(t, wholeObjectFindingSession(t))
		require.Len(t, report.Vulnerabilities, 1)
		assert.Equal(t, podKindLine, report.Vulnerabilities[0].Location.StartLine, "the finding must point at the Pod, not at the ConfigMap on line 1")
	})
}
