//go:build windows

package webhook

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnalyzeLocalInputs_WindowsLexicalParentIdentityAndWalkRoot(t *testing.T) {
	requireWindowsSymlink := func(t *testing.T, target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create Windows symlinks on this host: %v", err)
		}
	}

	t.Run("distinct work\\pod.yaml via work\\link\\..\\pod.yaml and real\\pod.yaml are both analyzed", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		workPod := filepath.Join(workDir, "pod.yaml")
		whFile := filepath.Join(root, "wh.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: real-web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(workPod, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: work-web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(whFile, []byte(sampleMutatingWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		requireWindowsSymlink(t, childDir, linkPath)

		podViaLink := linkPath + `\..\pod.yaml`
		for _, tc := range []struct {
			name   string
			inputs []string
		}{
			{name: "link\\.. then real", inputs: []string{podViaLink, realPod}},
			{name: "real then link\\..", inputs: []string{realPod, podViaLink}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rep, files, err := analyzeLocalInputs(nil, tc.inputs, []string{whFile})
				require.NoError(t, err)
				assert.Len(t, files, 3)
				require.Len(t, rep.Analysis.Workloads, 2)
				names := []string{rep.Analysis.Workloads[0].Name, rep.Analysis.Workloads[1].Name}
				assert.ElementsMatch(t, []string{"work-web", "real-web"}, names)
			})
		}

		// Passing the alias work\link\..\pod.yaml and direct work\pod.yaml must deduplicate to work-web.
		rep, files, err := analyzeLocalInputs(nil, []string{podViaLink, workPod}, []string{whFile})
		require.NoError(t, err)
		assert.Len(t, files, 2)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "work-web", rep.Analysis.Workloads[0].Name)
	})

	t.Run("directory walker evaluates work\\link\\..\\manifests using Win32 lexical parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		realManifests := filepath.Join(realDir, "manifests")
		workDir := filepath.Join(root, "work")
		workManifests := filepath.Join(workDir, "manifests")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(realManifests, 0o755))
		require.NoError(t, os.MkdirAll(workManifests, 0o755))

		require.NoError(t, os.WriteFile(filepath.Join(realManifests, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: real-dir-web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(workManifests, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: work-dir-web\n  namespace: default\n"), 0o600))
		whFile := filepath.Join(root, "wh.yaml")
		require.NoError(t, os.WriteFile(whFile, []byte(sampleMutatingWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		requireWindowsSymlink(t, childDir, linkPath)

		dirViaLink := linkPath + `\..\manifests`
		rep, files, err := analyzeLocalInputs(nil, []string{dirViaLink}, []string{whFile})
		require.NoError(t, err)
		assert.Len(t, files, 2)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "work-dir-web", rep.Analysis.Workloads[0].Name)
	})

	t.Run("relative .. from symlinked working directory resolves via Win32 lexical parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		require.NoError(t, os.WriteFile(filepath.Join(realDir, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: real-web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: work-web\n  namespace: default\n"), 0o600))
		whFile := filepath.Join(root, "wh.yaml")
		require.NoError(t, os.WriteFile(whFile, []byte(sampleMutatingWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		requireWindowsSymlink(t, childDir, linkPath)

		t.Chdir(linkPath)
		rep, files, err := analyzeLocalInputs(nil, []string{`..\pod.yaml`}, []string{whFile})
		require.NoError(t, err)
		assert.Len(t, files, 2)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "work-web", rep.Analysis.Workloads[0].Name)
	})
}
