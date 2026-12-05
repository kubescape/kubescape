package cautils

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// moduleAppTerraform is a module that turns its inputs into one Deployment.
const moduleAppTerraform = `
variable "name" {
  type    = string
  default = "app"
}

variable "privileged" {
  type    = bool
  default = false
}

resource "kubernetes_deployment_v1" "app" {
  metadata {
    name = var.name
  }
  spec {
    selector {
      match_labels = { app = var.name }
    }
    template {
      metadata {
        labels = { app = var.name }
      }
      spec {
        container {
          name  = "app"
          image = "nginx:1.27.0"
          security_context {
            privileged = var.privileged
          }
        }
      }
    }
  }
}
`

func writeTerraformTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return dir
}

// privilegedByDeployment maps each Deployment's name to its container's
// securityContext.privileged value.
func privilegedByDeployment(t *testing.T, workloads map[string][]workloadinterface.IMetadata) map[string]interface{} {
	t.Helper()
	out := map[string]interface{}{}
	for _, list := range workloads {
		for _, w := range list {
			if w.GetKind() != "Deployment" {
				continue
			}
			spec := w.GetObject()["spec"].(map[string]interface{})["template"].(map[string]interface{})["spec"].(map[string]interface{})
			container := spec["containers"].([]interface{})[0].(map[string]interface{})
			sc, _ := container["securityContext"].(map[string]interface{})
			out[w.GetName()] = sc["privileged"]
		}
	}
	return out
}

func TestTerraformModuleCallPassesItsValues(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  source     = "./modules/app"
  name       = "web"
  privileged = true
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"web": true}, privilegedByDeployment(t, workloads),
		"the module is scanned with the values its caller passes, not on its own with its defaults")
}

func TestTerraformModuleCallFromASingleFileInput(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  source     = "./modules/app"
  name       = "web"
  privileged = true
}
`,
		"modules/app/main.tf": moduleAppTerraform,
		"examples/main.tf":    strings.Replace(moduleAppTerraform, `default = "app"`, `default = "example"`, 1),
	})

	workloads, _, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), filepath.Join(dir, "main.tf"), nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"web": true}, privilegedByDeployment(t, workloads),
		"scanning main.tf renders its module calls like scanning its directory does, and leaves out directories it doesn't call")
	moduleFile := filepath.Join(dir, "modules", "app", "main.tf")
	require.Contains(t, workloads, moduleFile)
	assert.Equal(t, 12, locations[moduleFile+":0"].Line, "the object points at the resource block in the module file")
}

func TestTerraformModuleCallWithARelativeInputPath(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"infra/main.tf": `
module "app" {
  source     = "./modules/app"
  name       = "web"
  privileged = true
}
`,
		"infra/modules/app/main.tf": moduleAppTerraform,
	})
	t.Chdir(dir)

	for _, input := range []string{"infra", filepath.Join("infra", "main.tf")} {
		workloads, err := LoadResourcesFromTerraform(context.Background(), input)
		require.NoError(t, err, input)
		assert.Equal(t, map[string]interface{}{"web": true}, privilegedByDeployment(t, workloads), input)
	}
}

func TestTerraformModuleCallWithSourceInOtherCase(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  source     = "./Modules/App"
  name       = "web"
  privileged = true
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})
	if _, err := os.Stat(filepath.Join(dir, "Modules", "App")); err != nil {
		t.Skip("file system is case-sensitive, so ./Modules/App is not modules/app")
	}

	for _, input := range []string{dir, filepath.Join(dir, "main.tf")} {
		workloads, err := LoadResourcesFromTerraform(context.Background(), input)
		require.NoError(t, err, input)
		assert.Equal(t, map[string]interface{}{"web": true}, privilegedByDeployment(t, workloads),
			"%s: the source names the module folder in other case, which this file system treats as the same folder", input)
	}
}

func TestTerraformModuleCallOutsideTheScanInputIsReported(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"envs/prod/main.tf": `
module "app" {
  for_each   = { api = true, web = false }
  source     = "../../modules/app"
  name       = each.key
  privileged = each.value
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	for _, input := range []string{
		filepath.Join(dir, "envs", "prod"),
		filepath.Join(dir, "envs", "prod", "main.tf"),
		filepath.Join(dir, "envs"),
	} {
		workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), input, nil)
		require.NoError(t, err, input)
		assert.Empty(t, privilegedByDeployment(t, workloads), input)
		require.Len(t, skips, 1, "%s: the module the scan can't reach must be reported once, not left out silently", input)
		assert.Equal(t, filepath.Join(dir, "modules", "app"), skips[0].Path, input)
		assert.Equal(t, terraformModuleOutsideInputReason, skips[0].Reason, input)
	}
}

func TestTerraformExcludedModuleCallIsNotReported(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  source     = "./modules/app"
  privileged = true
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})
	filter, err := NewPathFilter(dir, []string{"modules/"})
	require.NoError(t, err)

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, filter)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads))
	assert.Empty(t, skips, "a module the user excluded is left out on purpose")
}

func TestTerraformExcludedModuleCallUnderAGlobInputIsNotReported(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"infra/prod/main.tf": `
module "app" {
  source     = "../modules/app"
  privileged = true
}
`,
		"infra/modules/app/main.tf": moduleAppTerraform,
	})
	filter, err := NewPathFilter(filepath.Join(dir, "infra"), []string{"modules/"})
	require.NoError(t, err)

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), filepath.Join(dir, "infra", "*"), filter)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads))
	assert.Empty(t, skips, "the module is under the folder the glob walks, and the user excluded it")
}

func TestTerraformExcludedSymlinkedModuleCallIsNotReported(t *testing.T) {
	outside := writeTerraformTree(t, map[string]string{
		"app/main.tf": moduleAppTerraform,
	})
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  source     = "./modules/app"
  privileged = true
}
`,
	})
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "modules"), 0o750))
	if err := os.Symlink(filepath.Join(outside, "app"), filepath.Join(dir, "modules", "app")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	filter, err := NewPathFilter(dir, []string{"modules/"})
	require.NoError(t, err)

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, filter)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads))
	assert.Empty(t, skips, "the user excluded modules/, even though app links outside the input")
}

func TestTerraformModuleCallOutsideTheInputIsReportedOnceAcrossAliases(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"envs/prod/main.tf": `
module "app" {
  source     = "../../shared/app"
  privileged = true
}

module "alias" {
  source     = "../../shared/alias"
  privileged = true
}
`,
		"shared/app/main.tf": moduleAppTerraform,
	})
	if err := os.Symlink(filepath.Join(dir, "shared", "app"), filepath.Join(dir, "shared", "alias")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), filepath.Join(dir, "envs", "prod"), nil)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads))
	require.Len(t, skips, 1, "one folder reached through two paths is one skipped module")
	assert.Equal(t, filepath.Join(dir, "shared", "app"), skips[0].Path, "the path of the first call is reported")
}

func TestTerraformModuleCallOutsideTheInputIsReportedOnceAcrossCase(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"envs/prod/main.tf": `
module "app" {
  source     = "../../shared/app"
  privileged = true
}

module "upper" {
  source     = "../../SHARED/APP"
  privileged = true
}
`,
		"shared/app/main.tf": moduleAppTerraform,
	})
	if _, err := os.Stat(filepath.Join(dir, "SHARED", "APP")); err != nil {
		t.Skip("file system is case-sensitive, so SHARED/APP is not shared/app")
	}

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), filepath.Join(dir, "envs", "prod"), nil)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads))
	require.Len(t, skips, 1, "one folder named in two cases is one skipped module")
	assert.Equal(t, filepath.Join(dir, "shared", "app"), skips[0].Path, "the path of the first call is reported")
}

func TestTerraformModuleCallOutsideTheWorkspaceIsNotReported(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"workspace/envs/prod/main.tf": `
module "app" {
  source     = "../../../shared/app"
  privileged = true
}
`,
		"shared/app/main.tf": moduleAppTerraform,
	})
	workspace := filepath.Join(dir, "workspace")

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), filepath.Join(workspace, "envs", "prod"), nil, workspace)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads))
	assert.Empty(t, skips, "a folder outside the workspace root is neither read nor named in the report")
}

func TestTerraformModuleCallValuesFromRootVariablesAndLocals(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
variable "privileged" {
  type    = bool
  default = false
}

locals {
  name = "web-${var.env}"
}

variable "env" {
  type    = string
  default = "dev"
}

module "app" {
  source     = "./modules/app"
  name       = local.name
  privileged = var.privileged
}
`,
		"terraform.tfvars":    "privileged = true\nenv = \"prod\"\n",
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"web-prod": true}, privilegedByDeployment(t, workloads))
}

func TestTerraformModuleCalledTwiceGivesOneObjectPerCall(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "prod" {
  source     = "./modules/app"
  name       = "prod"
  privileged = true
}

module "dev" {
  source = "./modules/app"
  name   = "dev"
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, _, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"prod": true, "dev": false}, privilegedByDeployment(t, workloads))

	moduleFile := filepath.Join(dir, "modules", "app", "main.tf")
	var paths []string
	for _, list := range workloads {
		for _, w := range list {
			if lw, ok := w.(interface{ GetPath() string }); ok {
				paths = append(paths, lw.GetPath())
			}
		}
	}
	assert.ElementsMatch(t, []string{moduleFile + ":0", moduleFile + ":1"}, paths, "each call keeps its own workload path")
	for _, p := range paths {
		assert.Equal(t, 12, locations[p].Line, "both point at the resource block in the module")
	}
}

func TestTerraformModuleCallWithUnresolvedValueLeavesOutOnlyTheResourcesUsingIt(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
variable "privileged" {
  type = bool
}

module "app" {
  source     = "./modules/app"
  name       = "web"
  privileged = var.privileged
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Empty(t, privilegedByDeployment(t, workloads),
		"the module's default must not stand in for a value the caller passes")
	require.Len(t, skips, 1, "the resource left out is reported, so coverage is marked incomplete")
	assert.Equal(t, filepath.Join(dir, "modules", "app"), skips[0].Path)
	assert.Equal(t, []string{"kubernetes_deployment_v1.app"}, skips[0].Resources)
}

// deploymentCount counts the Deployments in workloads, to catch a module that
// is scanned twice.
func deploymentCount(workloads map[string][]workloadinterface.IMetadata) int {
	n := 0
	for _, list := range workloads {
		for _, w := range list {
			if w.GetKind() == "Deployment" {
				n++
			}
		}
	}
	return n
}

func TestTerraformModuleCallWithForEach(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  for_each   = { api = true, web = false }
  source     = "./modules/app"
  name       = each.key
  privileged = each.value
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"api": true, "web": false}, privilegedByDeployment(t, workloads))
}

func TestTerraformScanRootCalledByAnExampleIsScannedOnItsOwn(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": moduleAppTerraform,
		"examples/basic/main.tf": `
module "app" {
  source     = "../../"
  name       = "example"
  privileged = true
}
`,
	})

	t.Chdir(dir)
	for _, input := range []string{dir, "."} {
		workloads, err := LoadResourcesFromTerraform(context.Background(), input)
		require.NoError(t, err, input)
		assert.Equal(t, map[string]interface{}{"app": false}, privilegedByDeployment(t, workloads),
			"the directory the scan starts on is scanned as before, not through an example below it (input %q)", input)
		assert.Equal(t, 1, deploymentCount(workloads), input)
	}
}

func TestTerraformScanRootThatFailsToRenderFailsWithARelativePath(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf":             `resource "kubernetes_deployment_v1" "broken" {`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	t.Chdir(dir)
	for _, input := range []string{dir, "."} {
		_, err := LoadResourcesFromTerraform(context.Background(), input)
		require.Error(t, err, "the directory the scan starts on fails the scan when it can't be rendered (input %q)", input)
	}
}

func TestTerraformModuleFallbackWaitsForItsCaller(t *testing.T) {
	// modules/a sorts before modules/x, but x calls a: a must be rendered
	// through x's call once x is scanned on its own, not also on its own.
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
variable "replicas" {
  type = number
}

module "x" {
  count  = var.replicas
  source = "./modules/x"
}
`,
		"modules/x/main.tf": `
module "a" {
  source     = "../a"
  name       = "from-x"
  privileged = true
}
`,
		"modules/a/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"from-x": true}, privilegedByDeployment(t, workloads))
	assert.Equal(t, 1, deploymentCount(workloads))
}

func TestTerraformModuleFallbackWaitsForEveryCallerChain(t *testing.T) {
	// x is only called by a, and a is rendered through the root's call
	// first (with x turned off). z has count = 0, so it's scanned on its own
	// later and renders a again, this time with x on. x must wait for z too,
	// or it's scanned on its own as well as through that call.
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "a" {
  source   = "./modules/a"
  enable_x = false
}

module "z" {
  count  = 0
  source = "./modules/z"
}
`,
		"modules/a/main.tf": `
variable "enable_x" {
  type    = bool
  default = false
}

module "x" {
  count  = var.enable_x ? 1 : 0
  source = "../x"
  name   = "x-via-a"
}
`,
		"modules/z/main.tf": `
module "a" {
  source   = "../a"
  enable_x = true
}
`,
		"modules/x/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"x-via-a": false}, privilegedByDeployment(t, workloads))
	assert.Equal(t, 1, deploymentCount(workloads), "x is not also scanned on its own with its defaults")
}

func TestTerraformModuleCalledFromTwoRoots(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"prod/main.tf": `
module "app" {
  source     = "../modules/app"
  name       = "prod"
  privileged = true
}
`,
		"dev/main.tf": `
module "app" {
  source = "../modules/app"
  name   = "dev"
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"prod": true, "dev": false}, privilegedByDeployment(t, workloads))
	assert.Equal(t, 2, deploymentCount(workloads))
}

func TestTerraformModuleCallWithCount(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  count      = 2
  source     = "./modules/app"
  name       = "web-${count.index}"
  privileged = count.index == 1
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"web-0": false, "web-1": true}, privilegedByDeployment(t, workloads))
}

func TestTerraformModuleCallWithUnresolvedCountOrForEachIsReported(t *testing.T) {
	cases := map[string]string{
		"count from a variable without a value": `
variable "replicas" {
  type = number
}

module "app" {
  count      = var.replicas
  source     = "./modules/app"
  privileged = true
}
`,
		"for_each from a variable without a value": `
variable "apps" {
  type = map(string)
}

module "app" {
  for_each   = var.apps
  source     = "./modules/app"
  name       = each.key
  privileged = true
}
`,
		"count and for_each together": `
module "app" {
  count      = 1
  for_each   = { web = true }
  source     = "./modules/app"
  privileged = true
}
`,
	}
	for name, mainTF := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writeTerraformTree(t, map[string]string{
				"main.tf":             mainTF,
				"modules/app/main.tf": moduleAppTerraform,
			})
			workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
			require.NoError(t, err)
			assert.Equal(t, map[string]interface{}{"app": false}, privilegedByDeployment(t, workloads),
				"the module is scanned on its own with its defaults, as when its call fails to render")
			require.Len(t, skips, 1, "the call that wasn't rendered must be reported, not only logged")
			assert.Equal(t, filepath.Join(dir, "modules", "app"), skips[0].Path)
		})
	}
}

func TestTerraformNestedModuleCallsPassValuesDown(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "platform" {
  source     = "./modules/platform"
  privileged = true
}
`,
		"modules/platform/main.tf": `
variable "privileged" {
  type    = bool
  default = false
}

module "app" {
  source     = "../app"
  name       = "nested"
  privileged = var.privileged
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"nested": true}, privilegedByDeployment(t, workloads))
}

func TestTerraformCalledModuleIgnoresItsOwnTfvars(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "app" {
  source     = "./modules/app"
  privileged = true
}
`,
		"modules/app/main.tf":          moduleAppTerraform,
		"modules/app/terraform.tfvars": "privileged = false\nname = \"from-tfvars\"\n",
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"app": true}, privilegedByDeployment(t, workloads),
		"Terraform reads tfvars files for the root module only")
}

func TestTerraformUncalledModuleIsStillScannedOnItsOwn(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "remote" {
  source = "terraform-aws-modules/eks/aws"
}
`,
		"modules/app/main.tf": moduleAppTerraform,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"app": false}, privilegedByDeployment(t, workloads),
		"a module nothing calls by a local path is scanned with its defaults, as before")
}

func TestTerraformCalledModuleIsScannedOnItsOwnWhenItsCallerFails(t *testing.T) {
	parent := writeTerraformTree(t, map[string]string{
		"infra/main.tf": `
module "app" {
  source     = "../modules/app"
  privileged = true
}
`,
		"infra/broken.tf":     `resource "kubernetes_deployment_v1" "broken" {`,
		"modules/app/main.tf": moduleAppTerraform,
	})
	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), parent, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"app": false}, privilegedByDeployment(t, workloads),
		"when the caller can't be rendered, the module is scanned on its own as before rather than left out")
	require.Len(t, skips, 1)
	assert.Equal(t, filepath.Join(parent, "infra"), skips[0].Path)
}

func TestTerraformModuleCallLoopStops(t *testing.T) {
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "a" {
  source = "./modules/a"
}
`,
		"modules/a/main.tf": `
module "b" {
  source = "../b"
}
`,
		"modules/b/main.tf": `
module "a" {
  source = "../a"
}
` + strings.Replace(moduleAppTerraform, `default = "app"`, `default = "b"`, 1),
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"b": false}, privilegedByDeployment(t, workloads))
	assert.Equal(t, 1, deploymentCount(workloads))
}

func TestTerraformModuleLoopFallbackScansEachModuleOnce(t *testing.T) {
	// b, c and d call each other in a loop, and the root turns c off. a sorts
	// first but is only called by c, so the loop must be broken at c or d,
	// not at a, and the module scanned on its own must not be rendered again
	// through the loop.
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "b" {
  source   = "./modules/b"
  enable_c = false
}
`,
		"modules/a/main.tf": moduleAppTerraform,
		"modules/b/main.tf": `
variable "enable_c" {
  type    = bool
  default = true
}

module "c" {
  source = "../c"
  count  = var.enable_c ? 1 : 0
}
`,
		"modules/c/main.tf": `
module "a" {
  source     = "../a"
  name       = "from-c"
  privileged = true
}

module "d" {
  source = "../d"
  count  = 0
}
`,
		"modules/d/main.tf": `
module "b" {
  source   = "../b"
  enable_c = true
}
`,
	})

	workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"from-c": true}, privilegedByDeployment(t, workloads))
	assert.Equal(t, 1, deploymentCount(workloads))
}

func TestTerraformModuleLoopFallbackThatFailsOnItsOwnIsStillRenderedThroughACall(t *testing.T) {
	// Same loop, but c's own terraform.tfvars is broken. It's only read when
	// c is scanned on its own, so that fails, and c must still be rendered
	// later through d's call instead of being left out.
	dir := writeTerraformTree(t, map[string]string{
		"main.tf": `
module "b" {
  source   = "./modules/b"
  enable_c = false
}
`,
		"modules/a/main.tf": moduleAppTerraform,
		"modules/b/main.tf": `
variable "enable_c" {
  type    = bool
  default = true
}

module "c" {
  source = "../c"
  count  = var.enable_c ? 1 : 0
}
`,
		"modules/c/main.tf": `
module "a" {
  source     = "../a"
  name       = "from-c"
  privileged = true
}

module "d" {
  source = "../d"
  count  = 0
}
`,
		"modules/c/terraform.tfvars": `x = `,
		"modules/d/main.tf": `
module "b" {
  source   = "../b"
  enable_c = true
}
`,
	})

	workloads, _, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), dir, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"from-c": true}, privilegedByDeployment(t, workloads))
	assert.Equal(t, 1, deploymentCount(workloads))
}

var terraformModuleLoopFallbackBenchmarkSink int

// BenchmarkTerraformModuleLoopFallbackCountZeroCycle exercises the real
// Terraform load path on a cycle whose module calls are all disabled.
func BenchmarkTerraformModuleLoopFallbackCountZeroCycle(b *testing.B) {
	for _, moduleCount := range []int{50, 100, 200} {
		b.Run(fmt.Sprintf("modules=%d", moduleCount), func(b *testing.B) {
			dir := writeTerraformModuleCycleBenchmarkTree(b, moduleCount)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				workloads, err := LoadResourcesFromTerraform(context.Background(), dir)
				if err != nil {
					b.Fatal(err)
				}
				terraformModuleLoopFallbackBenchmarkSink = len(workloads)
			}
		})
	}
}

func writeTerraformModuleCycleBenchmarkTree(b *testing.B, moduleCount int) string {
	b.Helper()
	dir := b.TempDir()
	write := func(name, contents string) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			b.Fatal(err)
		}
	}

	write("main.tf", `module "entry" {
  source = "./modules/module-000"
  count  = 0
}
`)
	for i := 0; i < moduleCount; i++ {
		next := (i + 1) % moduleCount
		write(fmt.Sprintf("modules/module-%03d/main.tf", i), fmt.Sprintf(`module "next" {
  source = "../module-%03d"
  count  = 0
}
`, next))
	}
	return dir
}
