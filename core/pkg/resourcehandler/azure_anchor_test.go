package resourcehandler

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	giturl "github.com/kubescape/go-git-url"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func azurePod(t *testing.T, project, manifest string) loadedInput {
	t.Helper()
	var input loadedInput
	if project != "" {
		repo, err := giturl.NewGitAPI("https://dev.azure.com/o/" + project + "/_git/r?version=GBmain")
		require.NoError(t, err)
		input.remote = gitRemoteName(repo)
	} else {
		input.root = filepath.FromSlash("/work")
	}
	pod := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "demo", "namespace": "default"},
	})
	pod.SetPath(filepath.FromSlash(manifest))
	input.workloads = append(input.workloads, pod)
	file, _, _ := strings.Cut(manifest, ":")
	input.sources = map[string]reporthandling.Source{pod.GetID(): {
		Path: input.root, RelativePath: filepath.FromSlash(file), FileType: reporthandling.SourceTypeYaml,
	}}
	return input
}

func TestAzureReservesLocalIDs(t *testing.T) {
	for _, rebased := range []bool{false, true} {
		path := "dev.azure.com/o~a/r@main/pod.yaml:0"
		local := azurePod(t, "", path)
		inputs := []loadedInput{azurePod(t, "a", "pod.yaml:0"), azurePod(t, "b", "pod.yaml:0"), local}
		if rebased {
			local = azurePod(t, "", "o~a/r@main/pod.yaml:0")
			local.root = filepath.Join(local.root, "dev.azure.com")
			id := local.workloads[0].GetID()
			source := local.sources[id]
			source.Path = local.root
			local.sources[id] = source
			inputs[2] = local
			inputs = append(inputs, azurePod(t, "", "other.yaml:0"))
		}
		anchorInputs(context.Background(), inputs)
		ids := map[string]bool{}
		for _, input := range inputs {
			id := input.workloads[0].GetID()
			require.Contains(t, input.sources, id)
			ids[id] = true
		}
		require.Equal(t, path, filepath.ToSlash(inputs[2].workloads[0].(*localworkload.LocalWorkload).GetPath()))
		require.Len(t, ids, len(inputs), "each Pod must retain a distinct resource and source")
	}
}

func azureProjects(t *testing.T, extra bool) []loadedInput {
	t.Helper()
	inputs := []loadedInput{azurePod(t, "a", "pod.yaml:0"), azurePod(t, "b", "pod.yaml:0")}
	if extra {
		inputs = append(inputs, azurePod(t, "", "other.yaml:0"))
	}
	anchorInputs(context.Background(), inputs)
	return inputs
}

func TestAzureProjectIDs(t *testing.T) {
	for _, extra := range []bool{false, true} {
		inputs := azureProjects(t, extra)
		a, b := inputs[0].workloads[0], inputs[1].workloads[0]
		t.Logf("extra root %t: %s, %s", extra, a.GetID(), b.GetID())
		assert.NotEqual(t, a.GetID(), b.GetID())
	}
}
