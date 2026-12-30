package fixhandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scan reads a UTF-16 manifest, so fix has to be able to edit it, and must
// leave it in the encoding it was in.
func TestApplyChangesKeepsTheEncodingOfAManifest(t *testing.T) {
	const manifest = "# é 🚀\r\napiVersion: apps/v1\r\nkind: Deployment\r\nmetadata:\r\n  name: web\r\nspec:\r\n  replicas: 1\r\n"
	const fixed = "# é 🚀\r\napiVersion: apps/v1\r\nkind: Deployment\r\nmetadata:\r\n  name: web\r\nspec:\r\n  replicas: 2\r\n"

	for _, enc := range fixReportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			path := filepath.Join(dir, "deploy.yaml")
			require.NoError(t, os.WriteFile(path, enc.encode([]byte(manifest)), 0o600))
			loaded, _, err := cautils.LoadResourcesFromFiles(ctx, path, dir, nil)
			require.NoError(t, err)
			require.Len(t, loaded[path], 1)

			resource := reporthandling.NewResource(loaded[path][0].GetObject())
			resource.Source = &reporthandling.Source{Path: dir, RelativePath: "deploy.yaml", FileType: reporthandling.SourceTypeYaml}
			results := []resourcesresults.Result{{
				ResourceID:         resource.GetID(),
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-1", "replicas", failedRuleWithFix("spec.replicas", "2"))},
			}}
			h := newHandlerForResources(dir, results, []reporthandling.Resource{*resource}, true)

			count, errs := h.ApplyChanges(ctx, h.PrepareResourcesToFix(ctx))

			require.Empty(t, errs)
			require.Equal(t, 1, count)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, enc.encode([]byte(fixed)), got)
		})
	}
}

// --output-patch must work on the same manifests as an in-place fix, and the
// patch has to apply to the file in the encoding it is in.
func TestBuildPatchKeepsTheEncodingOfAManifest(t *testing.T) {
	const manifest = "# é 🚀\r\napiVersion: apps/v1\r\nkind: Deployment\r\nmetadata:\r\n  name: web\r\nspec:\r\n  replicas: 1\r\n"
	const fixed = "# é 🚀\r\napiVersion: apps/v1\r\nkind: Deployment\r\nmetadata:\r\n  name: web\r\nspec:\r\n  replicas: 2\r\n"

	for _, enc := range fixReportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			path := filepath.Join(dir, "deploy.yaml")
			original := enc.encode([]byte(manifest))
			require.NoError(t, os.WriteFile(path, original, 0o600))
			loaded, _, err := cautils.LoadResourcesFromFiles(ctx, path, dir, nil)
			require.NoError(t, err)
			require.Len(t, loaded[path], 1)

			resource := reporthandling.NewResource(loaded[path][0].GetObject())
			resource.Source = &reporthandling.Source{Path: dir, RelativePath: "deploy.yaml", FileType: reporthandling.SourceTypeYaml}
			results := []resourcesresults.Result{{
				ResourceID:         resource.GetID(),
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-1", "replicas", failedRuleWithFix("spec.replicas", "2"))},
			}}
			h := newHandlerForResources(dir, results, []reporthandling.Resource{*resource}, true)

			result, err := h.BuildPatch(ctx, h.PrepareResourcesToFix(ctx))

			require.NoError(t, err)
			require.Equal(t, 1, result.Files)
			applied := applyPatchTo(t, map[string]string{"deploy.yaml": string(original)}, result.Patch)
			assert.Equal(t, string(enc.encode([]byte(fixed))), readText(t, filepath.Join(applied, "deploy.yaml")))
		})
	}
}
