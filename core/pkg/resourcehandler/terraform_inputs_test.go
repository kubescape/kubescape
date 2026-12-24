package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Terraform configuration and a local module it calls render the same file
// with different values when both are named as inputs. Neither may replace the
// other, or the scan reports the defaults of the module instead of what the
// configuration deploys.
func TestGetResources_TerraformModuleRenderedByTwoInputs(t *testing.T) {
	const module = `
variable "image" { default = "default" }

resource "kubernetes_manifest" "web" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "web" }
    spec       = { containers = [{ name = "web", image = var.image }] }
  }
}
`
	call := func(source, image string) string {
		return "module \"web\" {\n  source = \"" + source + "\"\n  image = \"" + image + "\"\n}\n"
	}
	dir := t.TempDir()
	for name, content := range map[string]string{
		"infra/main.tf":          call("./web", "called"),
		"infra/web/main.tf":      module,
		"repo/a/main.tf":         call("../stack/web", "a"),
		"repo/stack/main.tf":     call("./web", "stack"),
		"repo/stack/web/main.tf": module,
		"alias/main.tf":          call("./web", "first") + "module \"second\" {\n  source = \"./web\"\n  image = \"second\"\n}\n",
		"alias/web/main.tf":      module,
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	framework := *mockFramework("test-framework", []reporthandling.Control{
		mockControl("test-control", []reporthandling.PolicyRule{
			mockRule("test-rule", []reporthandling.RuleMatchObjects{{
				APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
			}}, ""),
		}),
	})
	// scan returns the ID of the resource with each image.
	scan := func(t *testing.T, inputs ...string) map[string]string {
		t.Helper()
		patterns := make([]string, len(inputs))
		for i, input := range inputs {
			patterns[i] = filepath.Join(dir, input)
		}
		scanInfo := &cautils.ScanInfo{InputPatterns: patterns}
		session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
		_, resources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, scanInfo)
		require.NoError(t, err)

		ids := map[string]string{}
		for id, resource := range resources {
			assert.Equal(t, id, resource.GetID())
			containers, err := workloadinterface.NewWorkloadObj(resource.GetObject()).GetContainers()
			require.NoError(t, err)
			require.Len(t, containers, 1)
			assert.NotContains(t, ids, containers[0].Image, "the same resource must be reported once")
			ids[containers[0].Image] = id
			assert.Equal(t, terraformFileType, session.ResourceSource[id].FileType)
			assert.Equal(t, "main.tf", filepath.Base(session.ResourceSource[id].RelativePath))
			assert.Contains(t, session.TerraformSourceLocations, id)
		}
		assert.Len(t, session.ResourceSource, len(resources))
		assert.Len(t, session.TerraformSourceLocations, len(resources))
		return ids
	}

	for _, tt := range []struct {
		name   string
		inputs []string
		want   []string
	}{
		{name: "the configuration only", inputs: []string{"infra"}, want: []string{"called"}},
		{name: "the module only", inputs: []string{"infra/web"}, want: []string{"default"}},
		{name: "configuration first", inputs: []string{"infra", "infra/web"}, want: []string{"called", "default"}},
		{name: "module first", inputs: []string{"infra/web", "infra"}, want: []string{"called", "default"}},
		{name: "files", inputs: []string{"infra/main.tf", "infra/web/main.tf"}, want: []string{"called", "default"}},
		{name: "the same resource twice", inputs: []string{"infra", "infra/main.tf"}, want: []string{"called"}},
		{name: "again after another input", inputs: []string{"infra/web", "infra", "infra/web/main.tf", "infra/main.tf"}, want: []string{"called", "default"}},
		{name: "a call that both inputs contain", inputs: []string{"repo", "repo/stack"}, want: []string{"a", "stack"}},
		{name: "a call that both inputs contain, reversed", inputs: []string{"repo/stack", "repo"}, want: []string{"a", "stack"}},
		{name: "a module called twice", inputs: []string{"alias/web", "alias"}, want: []string{"default", "first", "second"}},
		{name: "a module called twice, module last", inputs: []string{"alias", "alias/web"}, want: []string{"default", "first", "second"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ids := scan(t, tt.inputs...)
			images := make([]string, 0, len(ids))
			for image := range ids {
				images = append(images, image)
			}
			assert.ElementsMatch(t, tt.want, images)
			assert.Equal(t, ids, scan(t, tt.inputs...), "the IDs must not change from one scan to the next")
		})
	}

	// The first input keeps the IDs it has when it is scanned alone.
	assert.Equal(t, scan(t, "infra")["called"], scan(t, "infra", "infra/web")["called"])
	assert.Equal(t, scan(t, "infra/web")["default"], scan(t, "infra/web", "infra")["default"])
}
