package fixhandler

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Job with only metadata.generateName is scanned under an empty name. It must
// be reported as unfixed on its own, and not stop the fix of a named Job in the
// same file: the editor verifies every fix of a file by name before it writes
// any of them.
func TestApplyChanges_GenerateNameDoesNotBlockNamedResourceInSameFile(t *testing.T) {
	const job = `apiVersion: batch/v1
kind: Job
metadata:
  %s
  namespace: dev
spec:
  template:
    spec:
      containers:
        - name: c
          image: busybox
          securityContext:
            privileged: true
`
	generated := strings.Replace(job, "%s", "generateName: migrate-", 1)
	named := strings.Replace(job, "%s", "name: backup", 1)
	const privileged = "spec.template.spec.containers[0].securityContext.privileged"

	// The unnamed Job comes first, then second, so that the document index it
	// is reported at is checked at a value other than 0.
	for _, unnamedIndex := range []int{0, 1} {
		t.Run(fmt.Sprintf("unnamed Job at document %d", unnamedIndex), func(t *testing.T) {
			documents := []string{generated, named}
			if unnamedIndex == 1 {
				documents = []string{named, generated}
			}
			namedIndex := 1 - unnamedIndex

			ctx := context.Background()
			dir := t.TempDir()
			path := writeManifest(t, dir, "jobs.yaml", strings.Join(documents, "---\n"))
			loaded, _, err := cautils.LoadResourcesFromFiles(ctx, path, dir, nil)
			require.NoError(t, err)
			require.Len(t, loaded[path], 2)

			var resources []reporthandling.Resource
			var results []resourcesresults.Result
			for _, workload := range loaded[path] {
				resource := reporthandling.NewResource(workload.GetObject())
				resource.Source = &reporthandling.Source{Path: dir, RelativePath: "jobs.yaml", FileType: reporthandling.SourceTypeYaml}
				resources = append(resources, *resource)
				results = append(results, resourcesresults.Result{
					ResourceID:         resource.GetID(),
					AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-0016", "privileged", failedRuleWithFix(privileged, "false"))},
				})
			}
			require.Equal(t, "", resources[unnamedIndex].GetName(), "the loader scans a generateName-only manifest under an empty name")
			require.Equal(t, "backup", resources[namedIndex].GetName())

			h := newHandlerForResources(dir, results, resources, true)
			fixes := h.PrepareResourcesToFix(ctx)
			require.Len(t, fixes, 1, "only the named Job can be fixed")
			assert.Equal(t, "backup", fixes[0].Resource.GetName())
			assert.Equal(t, namedIndex, fixes[0].DocumentIndex)

			unfixed := h.UnfixedControls()
			require.Len(t, unfixed, 1)
			assert.Equal(t, "C-0016", unfixed[0].ControlID)
			assert.Equal(t, "Job", unfixed[0].ResourceKind)
			assert.Equal(t, unnamedIndex, unfixed[0].DocumentIndex, "the unnamed Job is reported at its own document")
			assert.Equal(t, noNameSkipReason, unfixed[0].Reason)

			count, errs := h.ApplyChanges(ctx, fixes)
			require.Empty(t, errs)
			require.Equal(t, 1, count)

			written := strings.Split(fileContentOf(t, path), "---\n")
			require.Len(t, written, 2)
			assert.Equal(t, generated, written[unnamedIndex], "the generateName-only Job is left as it was")
			assert.Contains(t, written[namedIndex], "privileged: false", "the named Job is fixed")
		})
	}
}

// A Kustomize patch target without a name matches every object of its kind in
// the namespace. A Helm-rendered resource with only generateName must be
// declined, and its named neighbour still patched.
func TestEmitKustomizePatch_DeclinesResourceWithoutName(t *testing.T) {
	spec := func() map[string]interface{} {
		return map[string]interface{}{
			"template": map[string]interface{}{
				"spec": map[string]interface{}{
					"containers": []interface{}{map[string]interface{}{"name": "c"}},
				},
			},
		}
	}
	generated := makeResource("Job", "")
	meta := generated.GetObject()["metadata"].(map[string]interface{})
	meta["generateName"] = "migrate-"
	generated.GetObject()["spec"] = spec()
	named := makeResource("Job", "backup")
	named.GetObject()["spec"] = spec()

	fix := []armotypes.FixPath{{Path: "spec.template.spec.containers[0].securityContext.privileged", Value: "false"}}
	suggestions := []HelmFixSuggestion{
		{Resource: generated, ChartName: "chart", FidelityProvenance: true, FixPaths: fix},
		{Resource: named, ChartName: "chart", FidelityProvenance: true, FixPaths: fix},
	}

	dir := t.TempDir()
	result, err := EmitKustomizePatch(suggestions, dir)
	require.NoError(t, err)
	require.Len(t, result.EmittedResources, 1)
	assert.Contains(t, result.EmittedResources[0], "backup")
	require.Len(t, result.SkippedResources, 1)
	assert.Equal(t, "Job/", result.SkippedResources[0].ResourceKey)
	assert.Equal(t, noNameSkipReason, result.SkippedResources[0].Reason)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var patches []string
	for _, entry := range entries {
		if name := entry.Name(); strings.HasSuffix(name, ".yaml") && name != "kustomization.yaml" && name != "base.yaml" {
			patches = append(patches, name)
		}
	}
	require.Len(t, patches, 1, "only the named Job gets a patch file")
	assert.Equal(t, resourcePatchFilename(resourceKey{Group: "batch", Version: "v1", Kind: "Job", Namespace: "default", Name: "backup"}), patches[0])

	kustomization := fileContentOf(t, filepath.Join(dir, "kustomization.yaml"))
	assert.Contains(t, kustomization, "name: backup")
}
