package resourcehandler

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A configuration and a module it calls, named as overlapping inputs, render
// the same object when the call passes nothing the module's defaults don't
// already set. The two renders are one resource, and its instance, which the
// SARIF "/v2" fingerprint is made from, must not depend on the order of the
// inputs: a reordering would otherwise look to a SARIF consumer like every
// finding of the resource being fixed and found again.
func TestGetResources_TerraformCoalescedRenderInstanceDoesNotDependOnOrder(t *testing.T) {
	const module = `
variable "image" { default = "nginx" }

resource "kubernetes_manifest" "web" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "web" }
    spec       = { containers = [{ name = "web", image = var.image }] }
  }
}
`
	dir := t.TempDir()
	for name, content := range map[string]string{
		"infra/main.tf":     "module \"web\" {\n  source = \"./web\"\n}\n",
		"infra/web/main.tf": module,
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	// instance returns the ID of the one resource the inputs load and its instance.
	instance := func(t *testing.T, inputs ...string) (string, string) {
		t.Helper()
		session := loadTerraformPods(t, dir, inputs...)
		require.Len(t, session.AllResources, 1, "the equal renders are one resource")
		for id := range session.AllResources {
			require.Contains(t, session.TerraformSourceLocations, id)
			return id, session.TerraformSourceLocations[id].Instance
		}
		return "", ""
	}

	callFirstID, callFirst := instance(t, "infra", "infra/web")
	moduleFirstID, moduleFirst := instance(t, "infra/web", "infra")
	assert.Equal(t, callFirstID, moduleFirstID, "the resource has one ID whatever the order")
	assert.Equal(t, callFirst, moduleFirst, "and one instance whatever the order")
}
