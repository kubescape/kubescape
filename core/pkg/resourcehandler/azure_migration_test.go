package resourcehandler

import (
	"context"
	"encoding/json"
	"maps"
	"testing"

	giturl "github.com/kubescape/go-git-url"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/require"
)

func azureReport(t *testing.T, inputs []loadedInput, resultsOnly bool) []byte {
	t.Helper()
	aliases := map[string]string{}
	stable := map[string]string{}
	refs := map[string]string{}
	var resources []*reporthandling.Resource
	var results []map[string]any
	for _, input := range inputs {
		maps.Copy(aliases, input.legacyAzureIDs)
		maps.Copy(stable, input.azureManifestIDs)
		maps.Copy(refs, input.azureRefManifestIDs)
		pod := input.workloads[0]
		if !resultsOnly {
			resource := reporthandling.NewResourceIMetadata(pod)
			source := input.sources[pod.GetID()]
			resource.Source = &source
			resources = append(resources, resource)
		}
		results = append(results, map[string]any{
			"resourceID": pod.GetID(),
			"controls":   []map[string]any{{"controlID": "C-0017", "status": map[string]string{"status": "failed"}}},
		})
	}
	body := map[string]any{
		"results":        results,
		"summaryDetails": map[string]any{"controls": map[string]any{}},
	}
	if !resultsOnly {
		body["resources"] = resources
	}
	if len(aliases) > 0 {
		body["legacyAzureResourceIDs"] = aliases
	}
	if len(refs) > 0 {
		body["azureRefManifestIDs"] = refs
	}
	if len(stable) > 0 {
		body["azureManifestIDs"] = stable
	}
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return data
}

func TestAzureBaselineMigration(t *testing.T) {
	for _, extra := range []bool{false, true} {
		// Replay the previous loader: both projects used the same remote
		// name. Only an additional root triggered prefixing. The second Pod
		// then replaced the first in the resource map.
		old := []loadedInput{azurePod(t, "a", "pod.yaml:0"), azurePod(t, "b", "pod.yaml:0")}
		for i := range old {
			name := old[i].remote.legacy
			old[i].remote = remoteAnchor{legacy: name, qualified: name}
		}
		if extra {
			old = append(old, azurePod(t, "", "other.yaml:0"))
		}
		anchorInputs(context.Background(), old)
		require.Equal(t, old[0].workloads[0].GetID(), old[1].workloads[0].GetID())
		old = old[1:]
		current := azureProjects(t, extra)
		legacy := old[0].workloads[0].GetID()
		for _, input := range current[:2] {
			require.Equal(t, legacy, input.legacyAzureIDs[input.workloads[0].GetID()])
		}
		t.Logf("extra root %t: both aliases point to %s", extra, legacy)
		for _, resultsOnly := range []bool{false, true} {
			base, head := azureReport(t, old, resultsOnly), azureReport(t, current, resultsOnly)
			changes, err := diff.ComputeFromJSON(base, head, diff.Options{})
			require.NoError(t, err)
			require.Len(t, changes.Incomparable, 3, "extra root %t, results only %t", extra, resultsOnly)
			require.Empty(t, changes.New)
			require.Empty(t, changes.Resolved)
			t.Logf("results only %t: %d incomparable, %d new, %d resolved", resultsOnly, len(changes.Incomparable), len(changes.New), len(changes.Resolved))
		}
	}
}

func TestAzureDocumentIndexShift(t *testing.T) {
	report := func(project, index string) []byte {
		inputs := []loadedInput{azurePod(t, project, "pod.yaml:"+index), azurePod(t, "b", "pod.yaml:"+index)}
		anchorInputs(context.Background(), inputs)
		// Only the first Pod is in scope for this report.
		return azureReport(t, inputs[:1], false)
	}
	base := report("a", "0")
	for _, project := range []string{"c", "a"} {
		changes, err := diff.ComputeFromJSON(base, report(project, "1"), diff.Options{})
		require.NoError(t, err)
		if project == "a" {
			require.Len(t, changes.Unchanged, 1)
			require.Empty(t, changes.New)
			require.Empty(t, changes.Resolved)
		} else {
			require.Len(t, changes.New, 1)
			require.Len(t, changes.Resolved, 1)
		}
	}
}

func TestAzureSingleProjectGainsPeer(t *testing.T) {
	base := []loadedInput{azurePod(t, "a", "pod.yaml:0")}
	anchorInputs(context.Background(), base)
	require.Empty(t, base[0].legacyAzureIDs)
	require.NotEmpty(t, base[0].azureManifestIDs)
	head := []loadedInput{azurePod(t, "a", "pod.yaml:1"), azurePod(t, "b", "pod.yaml:1")}
	anchorInputs(context.Background(), head)
	require.NotEmpty(t, head[0].legacyAzureIDs)
	for _, only := range []bool{false, true} {
		cs, err := diff.ComputeFromJSON(azureReport(t, base, only), azureReport(t, head, only), diff.Options{})
		require.NoError(t, err)
		require.Len(t, cs.Unchanged, 1)
		require.Len(t, cs.New, 1)
		require.Equal(t, head[1].workloads[0].GetID(), cs.New[0].ResourceID)
		require.Empty(t, cs.Resolved)
		require.Equal(t, head[0].workloads[0].GetID(), cs.Unchanged[0].ResourceID)
		reverse, err := diff.ComputeFromJSON(azureReport(t, head, only), azureReport(t, base, only), diff.Options{})
		require.NoError(t, err)
		require.Empty(t, reverse.New)
		require.Len(t, reverse.Resolved, 1)
		require.Equal(t, head[1].workloads[0].GetID(), reverse.Resolved[0].ResourceID)
		require.Len(t, reverse.Unchanged, 1)
	}
}

func TestAzureSingleRootRefChange(t *testing.T) {
	scan := func(project, ref string) []loadedInput {
		repo, err := giturl.NewGitAPI("https://dev.azure.com/o/" + project + "/_git/r?version=" + ref)
		require.NoError(t, err)
		inputs := []loadedInput{azurePod(t, project, "pod.yaml:0")}
		inputs[0].remote = gitRemoteName(repo)
		anchorInputs(context.Background(), inputs)
		return inputs
	}
	for _, only := range []bool{false, true} {
		base := azureReport(t, scan("a", "GBmain"), only)
		for _, ref := range []string{"GBfeature/x", "GTv1"} {
			cs, err := diff.ComputeFromJSON(base, azureReport(t, scan("a", ref), only), diff.Options{})
			require.NoError(t, err)
			require.Len(t, cs.Unchanged, 1)
			require.Empty(t, cs.New)
			require.Empty(t, cs.Resolved)
		}
		cs, err := diff.ComputeFromJSON(base, azureReport(t, scan("b", "GBmain"), only), diff.Options{})
		require.NoError(t, err)
		require.Len(t, cs.New, 1)
		require.Len(t, cs.Resolved, 1)
	}
}

func TestAzureDuplicateDocumentsGainPeer(t *testing.T) {
	scan := func(peer bool) []loadedInput {
		inputs := []loadedInput{azurePod(t, "a", "pod.yaml:0"), azurePod(t, "a", "pod.yaml:1")}
		if peer {
			inputs = append(inputs, azurePod(t, "b", "pod.yaml:0"), azurePod(t, "b", "pod.yaml:1"))
		}
		anchorInputs(context.Background(), inputs)
		return inputs
	}
	base, head := scan(false), scan(true)
	for _, only := range []bool{false, true} {
		for _, g := range []diff.Granularity{diff.GranularityControl, diff.GranularityEvidence} {
			cs, err := diff.ComputeFromJSON(azureReport(t, base, only), azureReport(t, head, only), diff.Options{Granularity: g})
			require.NoError(t, err)
			require.Len(t, cs.Unchanged, 2)
			require.Len(t, cs.New, 2)
			require.ElementsMatch(t, []string{head[2].workloads[0].GetID(), head[3].workloads[0].GetID()}, []string{cs.New[0].ResourceID, cs.New[1].ResourceID})
			require.Empty(t, cs.Resolved)
			require.Empty(t, cs.Incomparable)
		}
	}
}

func TestAzureConcurrentRefs(t *testing.T) {
	scan := func(index string) []loadedInput {
		inputs := []loadedInput{azurePod(t, "a", "pod.yaml:"+index), azurePod(t, "a", "pod.yaml:0")}
		repo, err := giturl.NewGitAPI("https://dev.azure.com/o/a/_git/r?version=GBrelease")
		require.NoError(t, err)
		inputs[1].remote = gitRemoteName(repo)
		anchorInputs(context.Background(), inputs)
		return inputs
	}
	for _, only := range []bool{false, true} {
		base, head := scan("0"), scan("1")
		for _, g := range []diff.Granularity{diff.GranularityControl, diff.GranularityEvidence} {
			cs, err := diff.ComputeFromJSON(azureReport(t, base, only), azureReport(t, head, only), diff.Options{Granularity: g})
			require.NoError(t, err)
			require.Len(t, cs.Unchanged, 2)
			require.Empty(t, cs.New)
			require.Empty(t, cs.Resolved)
		}
	}
}

func TestAzureRefTransition(t *testing.T) {
	scan := func(index string, peer bool) []loadedInput {
		inputs := []loadedInput{azurePod(t, "a", "pod.yaml:"+index)}
		if peer {
			release := azurePod(t, "a", "pod.yaml:0")
			repo, err := giturl.NewGitAPI("https://dev.azure.com/o/a/_git/r?version=GBrelease")
			require.NoError(t, err)
			release.remote = gitRemoteName(repo)
			inputs = append(inputs, release)
		}
		anchorInputs(context.Background(), inputs)
		return inputs
	}
	for _, only := range []bool{false, true} {
		for _, g := range []diff.Granularity{diff.GranularityControl, diff.GranularityEvidence} {
			base, head := scan("0", true), scan("1", false)
			for _, reverse := range []bool{false, true} {
				left, right := base, head
				if reverse {
					left, right = head, base
				}
				cs, err := diff.ComputeFromJSON(azureReport(t, left, only), azureReport(t, right, only), diff.Options{Granularity: g})
				require.NoError(t, err)
				require.Len(t, cs.Unchanged, 1)
				require.Equal(t, right[0].workloads[0].GetID(), cs.Unchanged[0].ResourceID)
				if reverse {
					require.Len(t, cs.New, 1)
					require.Equal(t, base[1].workloads[0].GetID(), cs.New[0].ResourceID)
					require.Empty(t, cs.Resolved)
				} else {
					require.Len(t, cs.Resolved, 1)
					require.Equal(t, base[1].workloads[0].GetID(), cs.Resolved[0].ResourceID)
					require.Empty(t, cs.New)
				}
			}
		}
	}
}
