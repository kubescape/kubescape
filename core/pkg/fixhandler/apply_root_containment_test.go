package fixhandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildHostNetworkFixHandler(t *testing.T, workspace, relPath, outputDir string, root *os.Root) (*FixHandler, []ResourceFixInfo) {
	t.Helper()
	res := buildResource(t, workspace, relPath, "Pod", "web", 0)
	results := []resourcesresults.Result{
		{
			ResourceID:  res.GetID(),
			RawResource: res,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				failedControl("C-0001", "host network", failedRuleWithFix("spec.hostNetwork", "false")),
			},
		},
	}
	h := newHandlerForResources(workspace, results, []reporthandling.Resource{*res}, false)
	h.fixInfo.OutputDir = outputDir
	h.sourceRoot = root
	toFix := h.PrepareResourcesToFix(context.Background())
	require.Len(t, toFix, 1)
	return h, toFix
}

func TestApplyChangesWithRoot_RejectsEscapingSymlinkReplacement(t *testing.T) {
	skipOnWindowsSymlink(t)

	for _, useOutputDir := range []bool{false, true} {
		name := "in-place"
		if useOutputDir {
			name = "output-dir"
		}
		t.Run(name, func(t *testing.T) {
			workspace := t.TempDir()
			manifests := filepath.Join(workspace, "manifests")
			require.NoError(t, os.Mkdir(manifests, 0o700))

			insideContent := "apiVersion: apps/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  hostNetwork: true\n"
			require.NoError(t, os.WriteFile(filepath.Join(manifests, "deploy.yaml"), []byte(insideContent), 0o600))

			root, err := os.OpenRoot(workspace)
			require.NoError(t, err)
			defer root.Close()

			var outputDir string
			if useOutputDir {
				outputDir = t.TempDir()
			}
			h, toFix := buildHostNetworkFixHandler(t, workspace, filepath.Join("manifests", "deploy.yaml"), outputDir, root)

			// Replace manifests directory with an escaping symlink after PrepareResourcesToFix.
			outside := t.TempDir()
			outsideContent := "apiVersion: apps/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  hostNetwork: true\n"
			outsideFile := filepath.Join(outside, "deploy.yaml")
			require.NoError(t, os.WriteFile(outsideFile, []byte(outsideContent), 0o600))
			require.NoError(t, os.Rename(manifests, filepath.Join(workspace, "manifests-original")))
			require.NoError(t, os.Symlink(outside, manifests))

			updated, errs := h.ApplyChanges(context.Background(), toFix)
			assert.Zero(t, updated)
			require.Len(t, errs, 1)
			assert.ErrorContains(t, errs[0], "outside the opened source root")

			gotOutside, err := os.ReadFile(outsideFile)
			require.NoError(t, err)
			assert.Equal(t, outsideContent, string(gotOutside), "outside target must not be modified")
			if useOutputDir {
				_, statErr := os.Stat(filepath.Join(outputDir, "manifests", "deploy.yaml"))
				assert.True(t, os.IsNotExist(statErr), "escaped manifest must not be copied into output-dir")
			}
		})
	}
}

func TestApplyChangesWithRoot_AppliesInRootManifestWhenCWDIsDifferent(t *testing.T) {
	for _, useOutputDir := range []bool{false, true} {
		name := "in-place"
		if useOutputDir {
			name = "output-dir"
		}
		t.Run(name, func(t *testing.T) {
			workspace := t.TempDir()
			manifests := filepath.Join(workspace, "manifests")
			require.NoError(t, os.Mkdir(manifests, 0o700))

			manifest := filepath.Join(manifests, "deploy.yaml")
			insideContent := "apiVersion: apps/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  hostNetwork: true\n"
			require.NoError(t, os.WriteFile(manifest, []byte(insideContent), 0o600))

			// Open sourceRoot via an absolute path while running with a completely
			// unrelated working directory so verifyManifestPathWithRoot must use sourceRoot.
			root, err := os.OpenRoot(workspace)
			require.NoError(t, err)
			defer root.Close()
			t.Chdir(t.TempDir())

			var outputDir string
			if useOutputDir {
				outputDir = t.TempDir()
			}
			h, toFix := buildHostNetworkFixHandler(t, workspace, filepath.Join("manifests", "deploy.yaml"), outputDir, root)

			updated, errs := h.ApplyChanges(context.Background(), toFix)
			require.Empty(t, errs)
			assert.Equal(t, 1, updated)

			target := manifest
			if useOutputDir {
				target = filepath.Join(outputDir, "manifests", "deploy.yaml")
			}
			got, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Contains(t, string(got), "hostNetwork: false")
		})
	}
}

func TestResolveKustomizeOverlaySourceWithRoot_RejectsEscapingKustomizationSymlink(t *testing.T) {
	skipOnWindowsSymlink(t)

	workspace := t.TempDir()
	overlayDir := filepath.Join(workspace, "overlay")
	require.NoError(t, os.Mkdir(overlayDir, 0o700))

	outside := t.TempDir()
	outsideKust := filepath.Join(outside, "kustomization.yaml")
	require.NoError(t, os.WriteFile(outsideKust, []byte("resources:\n- deploy.yaml\n"), 0o600))
	require.NoError(t, os.Symlink(outsideKust, filepath.Join(overlayDir, "kustomization.yaml")))

	root, err := os.OpenRoot(workspace)
	require.NoError(t, err)
	defer root.Close()

	res := buildResource(t, workspace, "overlay", "Deployment", "web", 0)
	res.Source.FileType = reporthandling.SourceTypeKustomizeDirectory
	res.Source.KustomizeDirectoryName = "overlay"

	h := newHandlerForResources(workspace, nil, []reporthandling.Resource{*res}, false)
	h.sourceRoot = root

	src := h.resolveKustomizeOverlaySource(context.Background(), res, res.Source.RelativePath)
	assert.Empty(t, src.filePath)
	assert.Equal(t, "skipped: kustomization file not found", src.skipReason)
}

func TestApplyChangesWithRoot_InRootSymlinkAllowed(t *testing.T) {
	skipOnWindowsSymlink(t)

	workspace := t.TempDir()
	manifests := filepath.Join(workspace, "manifests")
	require.NoError(t, os.Mkdir(manifests, 0o700))

	realFile := filepath.Join(manifests, "real.yaml")
	linkFile := filepath.Join(manifests, "link.yaml")
	insideContent := "apiVersion: apps/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  hostNetwork: true\n"
	require.NoError(t, os.WriteFile(realFile, []byte(insideContent), 0o600))
	require.NoError(t, os.Symlink("real.yaml", linkFile))

	root, err := os.OpenRoot(workspace)
	require.NoError(t, err)
	defer root.Close()

	h, toFix := buildHostNetworkFixHandler(t, workspace, filepath.Join("manifests", "link.yaml"), "", root)
	updated, errs := h.ApplyChanges(context.Background(), toFix)
	require.Empty(t, errs)
	assert.Equal(t, 1, updated)
	got, err := os.ReadFile(realFile)
	require.NoError(t, err)
	assert.Contains(t, string(got), "hostNetwork: false")
}
