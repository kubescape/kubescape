package printer_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	printer "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/require"
)

func TestHiddenAzureIDReuse(t *testing.T) {
	const original = "dev.azure.com/org~project/repo@main/pod.yaml:0"
	report := func(moved, local bool) []byte {
		s := cautils.NewOPASessionObjMock()
		s.OmitRawResources = true
		s.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{"C-0017": {ControlID: "C-0017", Name: "test"}}
		s.AzureManifestIDs = map[string]string{}
		s.AzureRefManifestIDs = map[string]string{}
		add := func(path string, azure, failed bool) {
			pod := localworkload.NewLocalWorkload(map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "private-pod", "namespace": "default"}})
			pod.SetPath(path)
			id := pod.GetID()
			s.AllResources[id] = pod
			if azure {
				s.AzureManifestIDs[id] = "private-manifest"
				s.AzureRefManifestIDs[id] = "private-ref"
				s.LegacyAzureResourceIDs = map[string]string{id: "private-legacy"}
			}
			if failed {
				s.ResourcesResult[id] = resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: "C-0017", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{Name: "test", Status: apis.StatusFailed, Paths: []armotypes.PosturePaths{{FailedPath: "spec.hostNetwork"}}}},
				}}}
			}
		}
		if moved {
			add("~azure-1/"+original, true, !local)
		} else {
			add(original, true, true)
		}
		if local {
			add(original, false, true)
		}
		require.NoError(t, anonymizer.Apply(&resultshandling.ResultsHandler{ScanData: s}))
		path := filepath.Join(t.TempDir(), "report.json")
		p := printer.NewJsonPrinter()
		require.NoError(t, p.SetWriter(t.Context(), path))
		require.NoError(t, p.ActionPrint(t.Context(), s, nil))
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var body map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &body))
		require.NotContains(t, body, "resources")
		require.NotContains(t, string(raw), "private-")
		require.NotContains(t, string(raw), "dev.azure.com")
		return raw
	}
	before, after, moved := report(false, false), report(true, true), report(true, false)
	for _, g := range []diff.Granularity{diff.GranularityControl, diff.GranularityEvidence} {
		for _, pair := range [][2][]byte{{before, after}, {after, before}} {
			cs, err := diff.ComputeFromJSON(pair[0], pair[1], diff.Options{Granularity: g})
			require.NoError(t, err)
			t.Logf("%s: new=%d resolved=%d unchanged=%d", g, len(cs.New), len(cs.Resolved), len(cs.Unchanged))
			require.Empty(t, cs.Unchanged)
			require.Len(t, cs.New, 1)
			require.Len(t, cs.Resolved, 1)
		}
		cs, err := diff.ComputeFromJSON(before, moved, diff.Options{Granularity: g})
		require.NoError(t, err)
		require.Len(t, cs.Unchanged, 1)
	}
}
