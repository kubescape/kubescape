package printer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const terraformAppModule = `variable "manifest" {}

resource "kubernetes_manifest" "app" {
  manifest = var.manifest
}
`

// terraformSARIFFingerprints scans main.tf in dir, which calls the module in
// app, with a control that fails on every Pod named web. It returns the
// fingerprints of the findings by name.
func terraformSARIFFingerprints(t *testing.T, dir, mainTF string) map[string][]string {
	t.Helper()
	fingerprints := map[string][]string{}
	for _, finding := range terraformSARIFFindings(t, dir, map[string]string{"main.tf": mainTF, "app/main.tf": terraformAppModule}) {
		for name, value := range finding {
			fingerprints[name] = append(fingerprints[name], value.(string))
		}
	}
	return fingerprints
}

// terraformSARIFFindings scans files and returns the fingerprints of each
// finding by the node of its Pod, which is in the text of the finding only.
func terraformSARIFFindings(t *testing.T, dir string, files map[string]string) map[string]map[string]any {
	t.Helper()
	for name, content := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o750))
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	}
	sources, _, locations, err := cautils.LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil, dir)
	require.NoError(t, err)

	session := sarifExceptionSession(t)
	session.AllResources = map[string]workloadinterface.IMetadata{}
	session.ResourcesResult = map[string]resourcesresults.Result{}
	session.TerraformSourceLocations = map[string]cautils.SourceLocation{}
	for file, workloads := range sources {
		relPath, err := filepath.Rel(dir, file)
		require.NoError(t, err)
		for _, workload := range workloads {
			id := workload.GetID()
			session.AllResources[id] = workload
			session.ResourceSource[id] = reporthandling.Source{Path: dir, RelativePath: relPath, FileType: "Terraform"}
			session.TerraformSourceLocations[id] = locations[workload.GetObject()["sourcePath"].(string)]
			if workload.GetName() == "web" {
				rule := failingRule("privileged", "spec.hostNetwork")
				rule.Paths[0].ReviewPath = "spec.nodeName"
				control := sarifExceptionControl(rule)
				session.ResourcesResult[id] = resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{control}}
			}
		}
	}

	raw := renderSARIF(t, NewSARIFPrinter(false), session)
	requireValidSARIF(t, raw)
	findings := map[string]map[string]any{}
	for _, result := range parseSARIFResults(t, raw) {
		node := regexp.MustCompile(`node-[\w-]+`).FindString(*result.Message.Text)
		require.NotEmpty(t, node, *result.Message.Text)
		require.NotContains(t, findings, node)
		findings[node] = result.PartialFingerprints
	}
	return findings
}

func podModuleCall(call, pod string) string {
	return moduleCall(call, "./app", "", pod, call)
}

func moduleCall(call, source, instances, pod, node string) string {
	return fmt.Sprintf(`
module %q {
  source   = %q
  %s
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = %q }, spec = { hostNetwork = true, nodeName = "node-%s" } }
}
`, call, source, instances, pod, node)
}

func TestTerraformFingerprintIgnoresEarlierResources(t *testing.T) {
	const v1, v2 = "kubescapeFindingFingerprint", "kubescapeFindingFingerprint/v2"
	web := podModuleCall("b", "web")
	dir := t.TempDir()
	alone := terraformSARIFFingerprints(t, dir, web)
	require.Len(t, alone[v1], 1)
	require.Len(t, alone[v2], 1)

	// The first version changes with the number of resources before this one.
	afterOther := terraformSARIFFingerprints(t, dir, podModuleCall("a", "other")+web)
	require.Len(t, afterOther[v2], 1)
	assert.NotEqual(t, alone[v1], afterOther[v1])
	assert.Equal(t, alone[v2], afterOther[v2])

	// Before #7300 this List took a number too, so the first version of the
	// finding changed with the upgrade.
	afterInvalid := terraformSARIFFingerprints(t, dir, "\nmodule \"a\" {\n  source   = \"./app\"\n  manifest = { apiVersion = \"v1\", kind = \"List\", items = \"text\" }\n}\n"+web)
	assert.Equal(t, alone, afterInvalid)

	// A remote repository is cloned to a new folder for every scan.
	otherFolder := terraformSARIFFingerprints(t, t.TempDir(), web)
	assert.NotEqual(t, alone[v1], otherFolder[v1])
	assert.Equal(t, alone[v2], otherFolder[v2])
}

func TestTerraformFingerprintKeepsModuleInstancesApart(t *testing.T) {
	const v2 = "kubescapeFindingFingerprint/v2"
	dir := t.TempDir()
	one := terraformSARIFFingerprints(t, dir, podModuleCall("a", "web"))
	two := terraformSARIFFingerprints(t, dir, podModuleCall("a", "web")+podModuleCall("b", "web"))
	three := terraformSARIFFingerprints(t, dir, podModuleCall("a", "web")+podModuleCall("b", "web")+podModuleCall("c", "web"))
	require.Len(t, one[v2], 1)
	require.Len(t, two[v2], 2)
	require.Len(t, three[v2], 3)

	assert.Len(t, slices.Compact(slices.Sorted(slices.Values(three[v2]))), 3)
	// Another instance adds one finding and changes no other.
	assert.Subset(t, two[v2], one[v2])
	assert.Subset(t, three[v2], two[v2])
}

// Findings that differ only in the instance they are on must not swap their
// fingerprints when another instance is added before or after them.
func TestTerraformFingerprintStaysWithItsInstance(t *testing.T) {
	call := func(name string) string { return podModuleCall(name, "web") }
	counted := func(n int) string {
		return moduleCall("a", "./app", fmt.Sprintf("count = %d", n), "web", "${count.index}")
	}
	forEach := func(keys string) string {
		return moduleCall("a", "./app", "for_each = toset(["+keys+"])", "web", "${each.key}")
	}
	resources := func(n int) map[string]string {
		return map[string]string{"main.tf": fmt.Sprintf(`
resource "kubernetes_manifest" "app" {
  count    = %d
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, spec = { hostNetwork = true, nodeName = "node-${count.index}" } }
}
`, n)}
	}
	app := func(mainTF string) map[string]string {
		return map[string]string{"main.tf": mainTF, "app/main.tf": terraformAppModule}
	}
	// Every environment calls the shared module under the same name.
	environments := func(names ...string) map[string]string {
		files := map[string]string{"app/main.tf": terraformAppModule}
		for _, name := range names {
			files[name+"/main.tf"] = moduleCall("app", "../app", "", "web", name)
		}
		return files
	}
	// The module that calls app is called itself.
	nested := func(names ...string) map[string]string {
		mainTF := ""
		for _, name := range names {
			mainTF += fmt.Sprintf("module %q {\n  source = \"./team\"\n  node   = %q\n}\n", name, name)
		}
		files := app(mainTF)
		files["team/main.tf"] = "variable \"node\" {}\n" + moduleCall("app", "../app", "", "web", "${var.node}")
		return files
	}

	for _, tc := range []struct {
		name          string
		before, after map[string]string
		shared        int
	}{
		{"call added before", app(call("b")), app(call("a") + call("b")), 1},
		{"call added after", app(call("b")), app(call("b") + call("c")), 1},
		{"calls added on both sides", app(call("c") + call("d")), app(call("a") + call("b") + call("c") + call("d") + call("e")), 2},
		{"calls reordered", app(call("a") + call("b") + call("c")), app(call("c") + call("a") + call("b")), 3},
		{"calls removed", app(call("a") + call("b") + call("c")), app(call("c")), 1},
		{"count of a call", app(counted(2)), app(counted(5)), 2},
		{"for_each of a call", app(forEach(`"b", "d"`)), app(forEach(`"a", "b", "c", "d"`)), 2},
		{"count of a resource", resources(2), resources(5), 2},
		{"another folder with the same call", environments("prod"), environments("dev", "prod", "test"), 1},
		{"nested calls", nested("b"), nested("a", "b", "c"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const v2 = "kubescapeFindingFingerprint/v2"
			before := terraformSARIFFindings(t, t.TempDir(), tc.before)
			after := terraformSARIFFindings(t, t.TempDir(), tc.after)
			shared := 0
			for node, finding := range before {
				if later, ok := after[node]; ok {
					assert.Equal(t, finding[v2], later[v2], node)
					shared++
				}
			}
			assert.Equal(t, tc.shared, shared)
			for _, findings := range []map[string]map[string]any{before, after} {
				seen := map[any]string{}
				for node, finding := range findings {
					require.NotEmpty(t, finding[v2])
					assert.Empty(t, seen[finding[v2]], node)
					seen[finding[v2]] = node
				}
			}
		})
	}
}

// The ID of an RBAC subject is made of the IDs of its binding and role.
func TestTerraformFingerprintOfRBACSubject(t *testing.T) {
	const relPath = "main.tf"
	location := locationresolver.Location{Line: 1, Column: 1}
	fingerprint := func(bindingHash, roleHash string, terraform bool) (string, bool) {
		subject := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
			"name": "reader", "namespace": "", "kind": "User", "apiVersion": "rbac.authorization.k8s.io",
			"relatedObjects": []any{
				localObject("ClusterRole", "main.tf:"+roleHash),
				localObject("ClusterRoleBinding", "main.tf:"+bindingHash),
			},
		})
		session := cautils.NewOPASessionObjMock()
		session.AllResources[subject.GetID()] = subject
		var related []string
		for _, object := range subject.GetRelatedObjects() {
			related = append(related, object.GetID())
			if terraform {
				if session.TerraformSourceLocations == nil {
					session.TerraformSourceLocations = map[string]cautils.SourceLocation{}
				}
				session.TerraformSourceLocations[object.GetID()] = cautils.SourceLocation{}
			}
		}
		control := resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0035",
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Name: "rule", Status: apis.StatusFailed, RelatedResourcesIDs: related},
			},
		}
		return newSARIFTerraformIDs(session).fingerprint(session, "C-0035", subject.GetID(), relPath, location, &control)
	}

	want, ok := fingerprint("0", "1", true)
	require.True(t, ok)
	for _, moved := range [][2]string{{"1", "2"}, {"1", "0"}, {"7", "3"}} {
		got, ok := fingerprint(moved[0], moved[1], true)
		require.True(t, ok)
		assert.Equal(t, want, got, moved)
	}

	_, ok = fingerprint("0", "1", false)
	assert.False(t, ok, "only Terraform findings have the second version")
}

// A Terraform RBAC subject is reported on line 1 wherever its binding is, so it
// has no second version.
func TestSARIFPrinter_TerraformRBACSubjectOnFallbackLine(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`
resource "kubernetes_manifest" "role" {
  manifest = { apiVersion = "rbac.authorization.k8s.io/v1", kind = "ClusterRole", metadata = { name = "reader" } }
}
resource "kubernetes_manifest" "binding" {
  manifest = { apiVersion = "rbac.authorization.k8s.io/v1", kind = "ClusterRoleBinding", metadata = { name = "reader" } }
}
`), 0o600))
	sources, _, locations, err := cautils.LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil, dir)
	require.NoError(t, err)

	session := sarifExceptionSession(t)
	session.AllResources = map[string]workloadinterface.IMetadata{}
	session.TerraformSourceLocations = map[string]cautils.SourceLocation{}
	var related []any
	var relatedIDs []string
	for file, workloads := range sources {
		relPath, err := filepath.Rel(dir, file)
		require.NoError(t, err)
		for _, workload := range workloads {
			id := workload.GetID()
			session.AllResources[id] = workload
			session.ResourceSource[id] = reporthandling.Source{Path: dir, RelativePath: relPath, FileType: "Terraform"}
			session.TerraformSourceLocations[id] = locations[workload.GetObject()["sourcePath"].(string)]
			related = append(related, workload.GetObject())
			relatedIDs = append(relatedIDs, id)
		}
	}
	require.Len(t, related, 2)
	subject := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"name": "jane", "namespace": "", "kind": "User", "apiVersion": "rbac.authorization.k8s.io",
		"relatedObjects": related,
	})
	control := sarifExceptionControl(failingRule("rbac", ""))
	control.ResourceAssociatedRules[0].Paths = nil
	control.ResourceAssociatedRules[0].RelatedResourcesIDs = relatedIDs
	session.AllResources[subject.GetID()] = subject
	session.ResourcesResult = map[string]resourcesresults.Result{
		subject.GetID(): {ResourceID: subject.GetID(), AssociatedControls: []resourcesresults.ResourceAssociatedControl{control}},
	}

	raw := renderSARIF(t, NewSARIFPrinter(false), session)
	requireValidSARIF(t, raw)
	results := parseSARIFResults(t, raw)
	require.Len(t, results, 1)
	location := results[0].Locations[0].PhysicalLocation
	require.Equal(t, "main.tf", *location.ArtifactLocation.URI)
	require.Equal(t, 1, *location.Region.StartLine)
	assert.Contains(t, results[0].PartialFingerprints, sarifFingerprintName)
	assert.NotContains(t, results[0].PartialFingerprints, sarifFingerprintNameV2)
}

func localObject(kind, sourcePath string) map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "sourcePath": sourcePath,
		"metadata": map[string]any{"name": "reader"},
	}
}

func TestTerraformFingerprintOverlappingInputs(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	require.NoError(t, os.Mkdir(app, 0750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`module "called" { source = "./app" }`), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(app, "main.tf"), []byte(`
resource "kubernetes_manifest" "app" {
 manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, spec = { hostNetwork = true } }
}
`), 0600))
	scan := func(inputs ...string) map[string]any {
		t.Helper()
		info := &cautils.ScanInfo{InputPatterns: inputs}
		match := reporthandling.RuleMatchObjects{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}}
		rule := reporthandling.PolicyRule{Match: []reporthandling.RuleMatchObjects{match}}
		framework := reporthandling.Framework{Controls: []reporthandling.Control{{Rules: []reporthandling.PolicyRule{rule}}}}
		session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, info, nil)
		_, resources, _, _, err := resourcehandler.NewFileResourceHandler().GetResources(context.Background(), session, info)
		require.NoError(t, err)
		require.Len(t, resources, 1)
		session.Report = sarifExceptionSession(t).Report
		session.AllResources = resources
		session.ResourcesResult = map[string]resourcesresults.Result{}
		for id := range resources {
			control := sarifExceptionControl(failingRule("privileged", "spec.hostNetwork"))
			session.ResourcesResult[id] = resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{control}}
		}
		raw := renderSARIF(t, NewSARIFPrinter(false), session)
		requireValidSARIF(t, raw)
		results := parseSARIFResults(t, raw)
		require.Len(t, results, 1)
		fp := results[0].PartialFingerprints
		require.NotEmpty(t, fp["kubescapeFindingFingerprint"])
		require.NotEmpty(t, fp["kubescapeFindingFingerprint/v2"])
		t.Logf("first=%s fingerprints=%v", filepath.Base(inputs[0]), fp)
		return fp
	}
	assert.Equal(t, scan(dir, app), scan(app, dir))
}
