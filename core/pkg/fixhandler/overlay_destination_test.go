package fixhandler

import (
	"path/filepath"
	"testing"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeLocalTestResource(id, basePath, relPath string) reporthandling.Resource {
	return reporthandling.Resource{
		ResourceID: id,
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]any{"name": id},
			"sourcePath": relPath + ":0",
		},
		Source: &reporthandling.Source{
			FileType:     reporthandling.SourceTypeYaml,
			Path:         basePath,
			RelativePath: relPath,
		},
	}
}

func TestOverlayDestination_StaysWithinOutputDir(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "fixed-out")

	t.Run("single-root scan with parent-relative overlayDir falls back to base name", func(t *testing.T) {
		h := &FixHandler{
			fixInfo: &metav1.FixInfo{OutputDir: outputDir},
			reportObj: &reporthandlingv2.PostureReport{
				Resources: []reporthandling.Resource{
					makeLocalTestResource("r1", "repo", "deploy.yaml"),
				},
			},
		}
		plan := &overlayFixPlan{
			overlayDir: filepath.Join("..", "overlay"),
			kustFile:   filepath.Join("..", "overlay", "kustomization.yaml"),
		}

		dest := h.overlayDestination(outputDir, map[string]string{}, plan)
		require.True(t, isLexicallyWithin(outputDir, dest), "overlay destination %q escaped outputDir %q", dest, outputDir)
		assert.Equal(t, filepath.Join(outputDir, "overlay"), dest)
	})

	t.Run("multi-root scan with overlayDir outside sharedRoot falls back to base name", func(t *testing.T) {
		parent := t.TempDir()
		rootA := filepath.Join(parent, "sub", "a")
		rootB := filepath.Join(parent, "sub", "b")
		outsideOverlay := filepath.Join(parent, "outside-overlay")

		h := &FixHandler{
			fixInfo: &metav1.FixInfo{OutputDir: outputDir},
			reportObj: &reporthandlingv2.PostureReport{
				Resources: []reporthandling.Resource{
					makeLocalTestResource("r1", rootA, "deploy.yaml"),
					makeLocalTestResource("r2", rootB, "svc.yaml"),
				},
			},
		}
		plan := &overlayFixPlan{
			overlayDir: outsideOverlay,
			kustFile:   filepath.Join(outsideOverlay, "kustomization.yaml"),
		}

		dest := h.overlayDestination(outputDir, map[string]string{}, plan)
		require.True(t, isLexicallyWithin(outputDir, dest), "overlay destination %q escaped outputDir %q", dest, outputDir)
		assert.Equal(t, filepath.Join(outputDir, "outside-overlay"), dest)
	})

	t.Run("multi-root scan with overlayDir inside sharedRoot preserves relative path", func(t *testing.T) {
		parent := t.TempDir()
		rootA := filepath.Join(parent, "a")
		rootB := filepath.Join(parent, "b")
		insideOverlay := filepath.Join(parent, "overlays", "prod")

		h := &FixHandler{
			fixInfo: &metav1.FixInfo{OutputDir: outputDir},
			reportObj: &reporthandlingv2.PostureReport{
				Resources: []reporthandling.Resource{
					makeLocalTestResource("r1", rootA, "deploy.yaml"),
					makeLocalTestResource("r2", rootB, "svc.yaml"),
				},
			},
		}
		plan := &overlayFixPlan{
			overlayDir: insideOverlay,
			kustFile:   filepath.Join(insideOverlay, "kustomization.yaml"),
		}

		dest := h.overlayDestination(outputDir, map[string]string{}, plan)
		require.True(t, isLexicallyWithin(outputDir, dest), "overlay destination %q escaped outputDir %q", dest, outputDir)
		assert.Equal(t, filepath.Join(outputDir, "overlays", "prod"), dest)
	})
}
