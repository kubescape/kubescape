package printer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/plumbing/transport/server"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sarifFingerprintV2 = "kubescapeFindingFingerprint/v2"

// terraformSARIFScan loads inputs, folders of dir or links, as a scan does and
// reports a finding for every Pod. The related resources of a finding are those
// that are not a Pod and whose file is in relatedFiles.
type terraformSARIFScan struct {
	relatedFiles []string
	// suppressed are the nodes of the Pods with an exception.
	suppressed []string
}

// fingerprints returns those of each finding by the node of its Pod, which is in
// the text of the finding only.
func (s terraformSARIFScan) fingerprints(t *testing.T, dir string, inputs ...string) map[string]map[string]any {
	t.Helper()
	scanInfo := &cautils.ScanInfo{}
	for _, input := range inputs {
		if !strings.Contains(input, "://") {
			input = filepath.Join(dir, input)
		}
		scanInfo.InputPatterns = append(scanInfo.InputPatterns, input)
	}
	t.Cleanup(scanInfo.Cleanup)
	require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
	rule := reporthandling.PolicyRule{Match: []reporthandling.RuleMatchObjects{{
		APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods", "serviceaccounts"},
	}}}
	framework := reporthandling.Framework{Controls: []reporthandling.Control{{ControlID: sarifExceptionControlID, Rules: []reporthandling.PolicyRule{rule}}}}
	loaded := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
	_, resources, _, _, err := resourcehandler.NewFileResourceHandler().GetResources(context.Background(), loaded, scanInfo)
	require.NoError(t, err)

	session := sarifExceptionSession(t)
	session.AllResources = resources
	session.ResourceSource = loaded.ResourceSource
	session.TerraformSourceLocations = loaded.TerraformSourceLocations
	session.ResourcesResult = map[string]resourcesresults.Result{}
	var related []string
	for id, resource := range resources {
		for _, file := range s.relatedFiles {
			if resource.GetKind() != "Pod" && filepath.ToSlash(loaded.ResourceSource[id].RelativePath) == file {
				related = append(related, id)
			}
		}
	}
	for id, resource := range resources {
		if resource.GetKind() != "Pod" {
			continue
		}
		rule := failingRule("privileged", "spec.hostNetwork")
		node, _ := workloadinterface.InspectMap(resource.GetObject(), "spec", "nodeName")
		for _, suppressed := range s.suppressed {
			if node == suppressed {
				rule = failingRule("privileged", "spec.hostNetwork", disableException("accepted", nil))
			}
		}
		rule.Paths[0].ReviewPath = "spec.nodeName"
		rule.RelatedResourcesIDs = related
		session.ResourcesResult[id] = resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{sarifExceptionControl(rule)}}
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

func writeTerraformFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o750))
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	}
}

func terraformPod(block, node string) string {
	return fmt.Sprintf(`resource "kubernetes_manifest" %q {
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "web" }, spec = { hostNetwork = true, nodeName = %q } }
}
`, block, node)
}

func terraformServiceAccount(block string) string {
	return fmt.Sprintf(`resource "kubernetes_manifest" %q {
  manifest = { apiVersion = "v1", kind = "ServiceAccount", metadata = { name = "app" } }
}
`, block)
}

// The related resources are the evidence of a finding, so it is another finding
// when one of them goes away, also when the ones left look the same.
func TestTerraformFingerprintOfRelatedResources(t *testing.T) {
	both := terraformSARIFScan{relatedFiles: []string{"dev/sa.tf", "prod/sa.tf", "sa.tf"}}
	scan := func(t *testing.T, files map[string]string) any {
		dir := t.TempDir()
		files["main.tf"] = terraformPod("web", "node-a")
		writeTerraformFiles(t, dir, files)
		value := both.fingerprints(t, dir, "")["node-a"][sarifFingerprintV2]
		require.NotEmpty(t, value)
		return value
	}
	folders := scan(t, map[string]string{"dev/sa.tf": terraformServiceAccount("app"), "prod/sa.tf": terraformServiceAccount("app")})
	dev := scan(t, map[string]string{"dev/sa.tf": terraformServiceAccount("app")})
	prod := scan(t, map[string]string{"prod/sa.tf": terraformServiceAccount("app")})
	assert.NotEqual(t, folders, dev)
	assert.NotEqual(t, folders, prod)
	assert.NotEqual(t, dev, prod)

	blocks := scan(t, map[string]string{"sa.tf": terraformServiceAccount("a") + terraformServiceAccount("b")})
	b := scan(t, map[string]string{"sa.tf": terraformServiceAccount("b")})
	assert.NotEqual(t, blocks, b)

	// Moving the block that is left changes nothing.
	assert.Equal(t, b, scan(t, map[string]string{"sa.tf": "\n\n" + terraformServiceAccount("b")}))
}

// serveTerraformRepositories answers clones of repositories on GitHub without
// network. Each has a branch per entry of its map, with that main.tf.
func serveTerraformRepositories(t *testing.T, repositories map[string]map[string]string) {
	t.Helper()
	served := server.MapLoader{}
	for name, branches := range repositories {
		dir := t.TempDir()
		repository, err := git.PlainInit(dir, false)
		require.NoError(t, err)
		worktree, err := repository.Worktree()
		require.NoError(t, err)
		for branch, content := range branches {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(content), 0o600))
			_, err = worktree.Add("main.tf")
			require.NoError(t, err)
			hash, err := worktree.Commit(branch, &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(1, 0)}})
			require.NoError(t, err)
			require.NoError(t, repository.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName(branch), hash)))
		}
		served["https://github.com/"+name+".git"] = repository.Storer
	}
	client.InstallProtocol("https", server.NewServer(served))
	t.Cleanup(func() { client.InstallProtocol("https", githttp.DefaultClient) })
	// With a token, the clone doesn't ask GitHub first if the repository is public.
	t.Setenv("GITHUB_TOKEN", "test-token")
}

// Two inputs can have the same resource at the same place. No finding may get a
// fingerprint that another one had in an earlier report.
func TestTerraformFingerprintOfEqualInputs(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"one/main.tf": terraformPod("web", "node-one"),
		"two/main.tf": terraformPod("web", "node-two"),
	})
	serveTerraformRepositories(t, map[string]map[string]string{
		"shop/one": {"main": terraformPod("web", "node-one"), "next": terraformPod("web", "node-two")},
		"shop/two": {"main": terraformPod("web", "node-two")},
	})
	for _, inputs := range []struct {
		name, one, two string
		// unclear inputs can't be told apart in one report.
		unclear bool
	}{
		{name: "folders", one: "one", two: "two"},
		{name: "repositories", one: "https://github.com/shop/one/tree/main", two: "https://github.com/shop/two/tree/main"},
		{name: "branches", one: "https://github.com/shop/one/tree/main", two: "https://github.com/shop/one/tree/next", unclear: true},
	} {
		alone := map[string]any{}
		for node, input := range map[string]string{"node-one": inputs.one, "node-two": inputs.two} {
			alone[node] = terraformSARIFScan{}.fingerprints(t, dir, input)[node][sarifFingerprintV2]
			require.NotEmpty(t, alone[node])
		}
		if inputs.name == "repositories" {
			assert.NotEqual(t, alone["node-one"], alone["node-two"])
		}
		for _, tc := range []struct {
			name string
			scan terraformSARIFScan
		}{
			{"both reported", terraformSARIFScan{}},
			{"first suppressed", terraformSARIFScan{suppressed: []string{"node-one"}}},
			{"second suppressed", terraformSARIFScan{suppressed: []string{"node-two"}}},
		} {
			t.Run(inputs.name+"/"+tc.name, func(t *testing.T) {
				both := tc.scan.fingerprints(t, dir, inputs.one, inputs.two)
				require.Len(t, both, 2)
				for _, finding := range both {
					assert.NotEmpty(t, finding[sarifFingerprintName])
				}
				if inputs.unclear {
					assert.NotContains(t, both["node-one"], sarifFingerprintV2)
					assert.NotContains(t, both["node-two"], sarifFingerprintV2)
					return
				}
				assert.NotEqual(t, both["node-one"][sarifFingerprintV2], both["node-two"][sarifFingerprintV2])
				assert.NotEqual(t, alone["node-one"], both["node-two"][sarifFingerprintV2])
				assert.NotEqual(t, alone["node-two"], both["node-one"][sarifFingerprintV2])
				if inputs.name == "repositories" {
					assert.Equal(t, alone["node-one"], both["node-one"][sarifFingerprintV2])
					assert.Equal(t, alone["node-two"], both["node-two"][sarifFingerprintV2])
				}
			})
		}
	}
}

// A module that is also an input of its own renders the same resource twice. It
// is reported once, and scanning the module too doesn't make it another finding.
func TestTerraformFingerprintKeepsTheAddressWithTheCall(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"infra/main.tf":     "module \"web\" {\n  source = \"./web\"\n}\n",
		"infra/web/main.tf": terraformPod("web", "node-a"),
	})
	want := terraformSARIFScan{}.fingerprints(t, dir, "infra")["node-a"][sarifFingerprintV2]
	require.NotEmpty(t, want)
	for _, inputs := range [][]string{{"infra", "infra/web"}, {"infra/web", "infra"}} {
		findings := terraformSARIFScan{}.fingerprints(t, dir, inputs...)
		require.Len(t, findings, 1)
		assert.Equal(t, want, findings["node-a"][sarifFingerprintV2], strings.Join(inputs, ", "))
	}
}
