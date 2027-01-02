package resourcehandler

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renderedPod is a Pod that a scan of Terraform files found.
type renderedPod struct {
	name  string
	image string
	line  int // of the block that it is reported at
}

// loadTerraformPods loads the Pods from the inputs in dir.
func loadTerraformPods(t *testing.T, dir string, inputs ...string) *cautils.OPASessionObj {
	t.Helper()
	patterns := make([]string, len(inputs))
	for i, input := range inputs {
		patterns[i] = filepath.Join(dir, input)
	}
	framework := *mockFramework("test-framework", []reporthandling.Control{
		mockControl("test-control", []reporthandling.PolicyRule{
			mockRule("test-rule", []reporthandling.RuleMatchObjects{{
				APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
			}}, ""),
		}),
	})
	scanInfo := &cautils.ScanInfo{InputPatterns: patterns}
	session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
	_, resources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, scanInfo)
	require.NoError(t, err)
	session.AllResources = resources
	return session
}

// scanTerraformPods returns the Pods by ID that are loaded from the inputs in dir.
func scanTerraformPods(t *testing.T, dir string, inputs ...string) map[string]renderedPod {
	t.Helper()
	session := loadTerraformPods(t, dir, inputs...)
	resources := session.AllResources

	pods := map[string]renderedPod{}
	for id, resource := range resources {
		assert.Equal(t, id, resource.GetID())
		containers, err := workloadinterface.NewWorkloadObj(resource.GetObject()).GetContainers()
		require.NoError(t, err)
		require.Len(t, containers, 1)
		assert.Equal(t, terraformFileType, session.ResourceSource[id].FileType)
		assert.Equal(t, "main.tf", filepath.Base(session.ResourceSource[id].RelativePath))
		require.Contains(t, session.TerraformSourceLocations, id)
		pods[id] = renderedPod{name: resource.GetName(), image: containers[0].Image, line: session.TerraformSourceLocations[id].Line}
	}
	assert.Len(t, session.ResourceSource, len(resources))
	assert.Len(t, session.TerraformSourceLocations, len(resources))
	return pods
}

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
	// scan returns the ID of the resource with each image.
	scan := func(t *testing.T, inputs ...string) map[string]string {
		t.Helper()
		ids := map[string]string{}
		for id, pod := range scanTerraformPods(t, dir, inputs...) {
			assert.NotContains(t, ids, pod.image, "the same resource must be reported once")
			ids[pod.image] = id
		}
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

// Two blocks of a file can render the same object. Each of them is a place to
// fix, so an input that uses another block must not take the ID, and with it the
// reported line, of the block that an earlier input uses.
func TestGetResources_TerraformBlocksWithEqualObjects(t *testing.T) {
	const module = `
variable "extra" { default = 0 }
variable "blue" { default = 1 }
variable "green" { default = 0 }

resource "kubernetes_manifest" "extra" {
  count    = var.extra
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "extra" }, spec = { containers = [{ name = "c", image = "extra" }] } }
}

resource "kubernetes_manifest" "blue" {
  count    = var.blue
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, spec = { containers = [{ name = "c", image = "web" }] } }
}

resource "kubernetes_manifest" "green" {
  count    = var.green
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, spec = { containers = [{ name = "c", image = "web" }] } }
}
`
	dir := t.TempDir()
	// Every configuration has its own copy of the module, whose defaults use the blue block.
	for name, inputs := range map[string]string{
		"green":   "blue = 0, green = 1",
		"shifted": "extra = 1, blue = 0, green = 1",
		"later":   "extra = 1",
		"twice":   "blue = 2",
	} {
		call := "module \"web\" {\n  source = \"./web\"\n  " + strings.ReplaceAll(inputs, ", ", "\n  ") + "\n}\n"
		require.NoError(t, os.MkdirAll(filepath.Join(dir, name, "web"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name, "main.tf"), []byte(call), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name, "web", "main.tf"), []byte(module), 0o600))
	}
	extra := renderedPod{name: "extra", image: "extra", line: 6}
	blue := renderedPod{name: "web", image: "web", line: 11}
	green := renderedPod{name: "web", image: "web", line: 16}

	for _, tt := range []struct {
		name   string
		inputs []string
		want   []renderedPod
	}{
		{name: "blocks with the same number", inputs: []string{"green/web", "green"}, want: []renderedPod{blue, green}},
		{name: "blocks with the same number, reversed", inputs: []string{"green", "green/web"}, want: []renderedPod{blue, green}},
		{name: "blocks with different numbers", inputs: []string{"shifted/web", "shifted"}, want: []renderedPod{blue, extra, green}},
		{name: "blocks with different numbers, reversed", inputs: []string{"shifted", "shifted/web"}, want: []renderedPod{blue, extra, green}},
		{name: "blocks scanned twice", inputs: []string{"shifted/web", "shifted", "shifted/web/main.tf", "shifted/main.tf"}, want: []renderedPod{blue, extra, green}},
		{name: "one block with different numbers", inputs: []string{"later/web", "later"}, want: []renderedPod{blue, extra}},
		{name: "one block with different numbers, reversed", inputs: []string{"later", "later/web"}, want: []renderedPod{blue, extra}},
		{name: "two copies in one input", inputs: []string{"twice/web", "twice"}, want: []renderedPod{blue, blue}},
		{name: "two copies in one input, reversed", inputs: []string{"twice", "twice/web"}, want: []renderedPod{blue, blue}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pods := scanTerraformPods(t, dir, tt.inputs...)
			assert.ElementsMatch(t, tt.want, slices.Collect(maps.Values(pods)))
			assert.Equal(t, pods, scanTerraformPods(t, dir, tt.inputs...), "the IDs must not change from one scan to the next")
		})
	}
}

// One block can write the same object on different lines, when its keys are
// computed or its nested blocks are dynamic. The report has to name each line.
func TestGetResources_TerraformEqualObjectsFromOtherLines(t *testing.T) {
	const extra = `
variable "extra" { default = 0 }

resource "kubernetes_config_map" "extra" {
  count = var.extra
  metadata { name = "extra" }
}
`
	const keys = extra + `
variable "first" { default = "hostNetwork" }
variable "second" { default = "hostPID" }

resource "kubernetes_manifest" "web" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "web" }
    spec = {
      (var.first)  = true
      (var.second) = true
      containers   = [{ name = "c", image = "web" }]
    }
  }
}
`
	const blocks = extra + `
variable "first" { default = ["web"] }
variable "second" { default = [] }

resource "kubernetes_pod" "web" {
  metadata { name = "web" }
  spec {
    container {
      name  = "proxy"
      image = "proxy"
    }
    dynamic "container" {
      for_each = var.first
      content {
        name  = "c"
        image = container.value
      }
    }
    dynamic "container" {
      for_each = var.second
      content {
        name  = "c"
        image = container.value
      }
    }
  }
}
`
	for _, tt := range []struct {
		name, module, call, field string
		lines                     []int
	}{
		{name: "keys", module: keys, call: "first = \"hostPID\"\n second = \"hostNetwork\"", field: "spec.hostPID", lines: []int{18, 19}},
		{name: "dynamic blocks", module: blocks, call: "first = []\n second = [\"web\"]", field: "spec.containers[1].image", lines: []int{23, 30}},
	} {
		for _, shift := range []string{"", "\n extra = 1"} {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "web"), 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte("module \"web\" {\n source = \"./web\"\n "+tt.call+shift+"\n}\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "web", "main.tf"), []byte(tt.module), 0o600))
			for _, inputs := range [][]string{{"web", "."}, {".", "web"}, {".", "web", "main.tf", "web/main.tf"}} {
				t.Run(tt.name+shift+" "+strings.Join(inputs, ","), func(t *testing.T) {
					session := loadTerraformPods(t, dir, inputs...)
					var lines []int
					for id := range session.AllResources {
						location, ok := session.TerraformSourceLocations[id].Field(tt.field)
						require.True(t, ok)
						lines = append(lines, location.Line)
					}
					assert.ElementsMatch(t, tt.lines, lines)
				})
			}
		}
	}
}

// A value can be sensitive in one of the inputs that render a resource. That
// changes neither how often the resource is reported nor whether it is masked.
func TestGetResources_TerraformResourceSensitiveInOneInput(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"infra/main.tf": `
variable "config" {
  default   = "value"
  sensitive = true
}
module "web" {
  source = "./web"
  config = var.config
}
`,
		"infra/web/main.tf": `
variable "config" { default = "value" }

resource "kubernetes_manifest" "web" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "web", annotations = { config = var.config } }
    spec       = { containers = [{ name = "web", image = "web" }] }
  }
}
`,
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	for _, inputs := range [][]string{{"infra", "infra/web"}, {"infra/web", "infra"}} {
		session := loadTerraformPods(t, dir, inputs...)
		require.Len(t, session.AllResources, 1, "%v", inputs)
		for id := range session.AllResources {
			assert.Equal(t, []cautils.SensitiveField{{Path: []any{"metadata", "annotations", "config"}, Text: true, Null: true}}, session.TerraformSourceLocations[id].SensitiveFields(), "%v", inputs)
		}
	}
}

// What is next to a null in merge is open where the map isn't sensitive.
func TestGetResources_TerraformResourceNextToANullInOneInput(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"infra/main.tf": `
variable "labels" {
  default   = null
  sensitive = true
}
module "web" {
  source = "./web"
  labels = var.labels
}
`,
		"infra/web/main.tf": `
variable "labels" { default = null }

resource "kubernetes_manifest" "web" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata   = { name = "web", labels = merge({ team = "payments" }, var.labels) }
    spec       = { containers = [{ name = "web", image = "web" }] }
  }
}
`,
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	for want, lists := range map[int][][]string{1: {{"infra"}, {"infra", "infra"}}, 0: {{"infra", "infra/web"}, {"infra/web", "infra"}}} {
		for _, inputs := range lists {
			session := loadTerraformPods(t, dir, inputs...)
			require.Len(t, session.AllResources, 1, "%v", inputs)
			for id := range session.AllResources {
				fields := map[string]bool{}
				for _, field := range session.TerraformSourceLocations[id].SensitiveFields() {
					fields[fmt.Sprint(field.Path)] = true
				}
				assert.Len(t, fields, want, "%v", inputs)
			}
		}
	}
}

func TestSeparateTerraformRenders(t *testing.T) {
	type pod struct{ name, path, image string }
	for _, tt := range []struct {
		name   string
		inputs [][]pod
		want   [][]string
	}{
		{
			name: "the search for a free number is separate for every object of a file",
			inputs: [][]pod{
				{{"web", "main.tf:1", "a"}, {"db", "main.tf:3", "a"}},
				{{"db", "main.tf:3", "b"}, {"web", "main.tf:1", "b"}},
			},
			want: [][]string{{"main.tf:1", "main.tf:3"}, {"main.tf:4", "main.tf:2"}},
		},
		{
			name: "a free number below one that was given before is not skipped",
			inputs: [][]pod{
				{{"web", "main.tf:1", "a"}, {"web", "main.tf:3", "b"}},
				{{"web", "main.tf:3", "c"}},
				{{"web", "main.tf:1", "d"}},
				{{"web", "main.tf:1", "e"}},
			},
			want: [][]string{{"main.tf:1", "main.tf:3"}, {"main.tf:4"}, {"main.tf:2"}, {"main.tf:5"}},
		},
		{
			name: "file names that differ only in bytes that are not UTF-8 are different files",
			inputs: [][]pod{
				{{"web", "\xfe.tf:0", "a"}},
				{{"web", "\xff.tf:0", "a"}},
			},
			want: [][]string{{"\xfe.tf:0"}, {"\xff.tf:0"}},
		},
		{
			name: "objects that share an ID get the earlier ID if all of them are the same",
			inputs: [][]pod{
				{{"web", "main.tf:1", "a"}, {"web", "main.tf:1", "b"}},
				{{"web", "main.tf:1", "a"}, {"web", "main.tf:1", "b"}},
			},
			want: [][]string{{"main.tf:1", "main.tf:1"}, {"main.tf:1", "main.tf:1"}},
		},
		{
			name: "objects that share an ID stay apart from an earlier ID if only the first is the same",
			inputs: [][]pod{
				{{"web", "main.tf:1", "a"}},
				{{"web", "main.tf:1", "a"}, {"web", "main.tf:1", "b"}},
			},
			want: [][]string{{"main.tf:1"}, {"main.tf:2", "main.tf:2"}},
		},
		{
			name: "an object stays apart from an earlier ID that it shared with another object",
			inputs: [][]pod{
				{{"web", "main.tf:1", "a"}, {"web", "main.tf:1", "b"}},
				{{"web", "main.tf:1", "b"}},
			},
			want: [][]string{{"main.tf:1", "main.tf:1"}, {"main.tf:2"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var inputs []loadedInput
			for _, pods := range tt.inputs {
				in := loadedInput{sources: map[string]reporthandling.Source{}, terraformLocations: map[string]cautils.SourceLocation{}}
				for _, pod := range pods {
					lw := localworkload.NewLocalWorkload(map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": pod.name}, "spec": map[string]any{"image": pod.image}})
					lw.SetPath(pod.path)
					in.sources[lw.GetID()] = reporthandling.Source{FileType: terraformFileType}
					in.workloads = append(in.workloads, lw)
				}
				inputs = append(inputs, in)
			}

			separateTerraformRenders(inputs)

			for i, in := range inputs {
				var paths, ids []string
				for _, w := range in.workloads {
					paths = append(paths, w.(*localworkload.LocalWorkload).GetPath())
					ids = append(ids, w.GetID())
				}
				slices.Sort(ids)
				assert.Equal(t, tt.want[i], paths, "input %d", i)
				assert.ElementsMatch(t, slices.Compact(ids), slices.Collect(maps.Keys(in.sources)), "input %d", i)
			}
		})
	}
}
