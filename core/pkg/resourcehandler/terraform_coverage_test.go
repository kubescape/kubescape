package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --fail-coverage-below compares the coverage score, which drops by five points
// for each entry in the report. Every module call that leaves out resources is
// one entry, whatever the other calls leave out.
func TestCoverageScoreCountsEachModuleCall(t *testing.T) {
	const (
		// A resource is left out when its variable is not set, and also when it
		// is 1, which makes the manifest a string.
		module = `
variable "name" {}
variable "a" {}
variable "b" {}

resource "kubernetes_manifest" "plain" {
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = var.name } }
}

resource "kubernetes_manifest" "a" {
  manifest = [{ apiVersion = "v1", kind = "Pod", metadata = { name = "${var.name}-a" } }, "text"][var.a]
}

resource "kubernetes_manifest" "b" {
  manifest = [{ apiVersion = "v1", kind = "Pod", metadata = { name = "${var.name}-b" } }, "text"][var.b]
}
`
		other = `
resource "kubernetes_manifest" "other" {
  manifest = { apiVersion = "v1", kind = "Pod", metadata = { name = "other" } }
}
`
		otherCall = "module \"other\" {\n  source = \"./other\"\n}\n"
	)
	call := func(name, a, b string) string {
		return "module \"" + name + "\" {\n  source = \"./app\"\n  name = \"" + name + "\"\n" + a + b + "}\n"
	}
	const aOK, bOK = "  a = 0\n", "  b = 0\n"

	for _, kind := range []struct{ name, a, b string }{
		{name: "unresolved"},
		{name: "invalid", a: "  a = 1\n", b: "  b = 1\n"},
	} {
		for _, tt := range []struct {
			name, main string
			want       float32
		}{
			{name: "nothing left out", main: call("one", aOK, bOK) + call("two", aOK, bOK), want: 100},
			{name: "one call leaves out a resource", main: call("one", kind.a, bOK) + call("two", aOK, bOK), want: 95},
			{name: "calls leave out one and two", main: call("one", kind.a, bOK) + call("two", kind.a, kind.b), want: 90},
			{name: "calls leave out the same resource", main: call("one", kind.a, bOK) + call("two", kind.a, bOK), want: 90},
			{name: "another module follows", main: call("one", kind.a, bOK) + call("two", kind.a, bOK) + otherCall, want: 90},
		} {
			t.Run(kind.name+"/"+tt.name, func(t *testing.T) {
				dir := t.TempDir()
				for name, content := range map[string]string{"main.tf": tt.main, "app/main.tf": module, "other/main.tf": other} {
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
				scanInfo := &cautils.ScanInfo{InputPatterns: []string{dir}}
				session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)

				require.NoError(t, CollectResources(context.Background(), NewFileResourceHandler(), session, scanInfo))
				session.ScanCoverage.ComputeCoverageScore(len(framework.Controls))
				assert.InDelta(t, tt.want, session.ScanCoverage.CoverageScore, 0.001, "%v", session.SkippedManifests)
			})
		}
	}
}
