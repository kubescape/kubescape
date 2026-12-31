package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The object of a manifest file that Terraform applies as it is, is reported
// once, and one that Terraform changes is reported next to it.
func TestTerraformObjectOfAScannedManifest(t *testing.T) {
	const manifest = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: shop\nspec:\n  containers:\n    - name: app\n      image: nginx\n      ports:\n        - containerPort: 80\n"
	for name, test := range map[string]struct {
		resource string
		want     int
	}{
		"text":               {"resource \"kubectl_manifest\" \"web\" {\n  yaml_body = file(\"${path.module}/app.yaml\")\n}\n", 1},
		"decoded":            {"resource \"kubernetes_manifest\" \"web\" {\n  manifest = yamldecode(file(\"${path.module}/app.yaml\"))\n}\n", 1},
		"module input":       {"module \"web\" {\n  source = \"./web\"\n  body   = file(\"${path.module}/app.yaml\")\n}\n", 1},
		"namespace replaced": {"resource \"kubectl_manifest\" \"web\" {\n  yaml_body          = file(\"${path.module}/app.yaml\")\n  override_namespace = \"other\"\n}\n", 2},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(test.resource), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "app.yaml"), []byte(manifest), 0o600))
			if name == "module input" {
				require.NoError(t, os.Mkdir(filepath.Join(dir, "web"), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "web", "web.tf"), []byte("variable \"body\" {}\nresource \"kubectl_manifest\" \"web\" {\n  yaml_body = var.body\n}\n"), 0o600))
			}

			load := func(input string) (int, map[string]int) {
				_, sources, workloads, skips, err := getResourcesFromInputWithChartAccounting(context.Background(), input, cautils.HelmValueOptions{}, nil, 0, map[string]cautils.SourceLocation{}, nil, nil, nil, make(cautils.ManifestDigests))
				require.NoError(t, err)
				assert.Empty(t, skips)
				files := map[string]int{}
				for _, source := range sources {
					files[filepath.Base(source.RelativePath)]++
				}
				return len(workloads), files
			}
			count, files := load(dir)
			assert.Equal(t, test.want, count)
			assert.Equal(t, 1, files["app.yaml"])
			assert.Equal(t, test.want-1, files["main.tf"]+files["web.tf"])

			// Only the Terraform file is scanned, so its object is reported.
			count, files = load(filepath.Join(dir, "main.tf"))
			assert.Equal(t, 1, count)
			assert.Equal(t, 1, files["main.tf"]+files["web.tf"])
		})
	}
}
