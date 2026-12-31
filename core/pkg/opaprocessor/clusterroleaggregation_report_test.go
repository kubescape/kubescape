package opaprocessor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/scancache"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cache knows a ClusterRole by its own content, which does not change when
// a role it collects rules from does.
func TestAggregatedClusterRole_IncrementalScanMatchesAFullOne(t *testing.T) {
	control := rbacControl(`package armo_builtins
import rego.v1

deny contains msga if {
	role := input[_]
	role.kind == "ClusterRole"
	"secrets" in role.rules[_].resources
	msga := {"alertMessage": "", "packagename": "armo_builtins", "alertScore": 1,
		"failedPaths": [], "fixPaths": [], "alertObject": {"k8sApiObjects": [role]}}
}
`, nil)
	control.Rules[0].Match = []reporthandling.RuleMatchObjects{{APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: []string{"*"}}}
	require.True(t, ruleCacheEligible(&control, &control.Rules[0]))

	scan := func(store *scancache.Store, manifests ...string) []string {
		session := cautils.NewOPASessionObjMock()
		session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Directory
		session.K8SResources, session.AllResources = rbacResources(rbacObjects(t, manifests...))
		session.AllPolicies = cautils.NewPolicies()
		session.AllPolicies.Controls[control.ControlID] = control
		opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
		if store != nil {
			opap.SetIncrementalCache(store)
		}
		results, err := opap.processControl(context.Background(), &control, evaluationScope{})
		require.NoError(t, err)
		var failed []string
		for id, result := range results {
			if result.GetStatus(nil).IsFailed() {
				failed = append(failed, id)
			}
		}
		return failed
	}

	secrets := contributingRoleManifest
	pods := strings.Replace(secrets, `"secrets"`, `"pods"`, 1)
	unselected := strings.Replace(secrets, `aggregate-to-platform-ops: "true"`, `aggregate-to-platform-ops: "false"`, 1)
	for name, tt := range map[string]struct{ first, then []string }{
		"the contributor gains the permission": {
			first: []string{aggregatedRoleManifest, aggregatedBindingManifest, pods},
			then:  []string{aggregatedRoleManifest, aggregatedBindingManifest, secrets},
		},
		"the contributor loses the permission": {
			first: []string{aggregatedRoleManifest, aggregatedBindingManifest, secrets},
			then:  []string{aggregatedRoleManifest, aggregatedBindingManifest, pods},
		},
		"the contributor becomes selected": {
			first: []string{aggregatedRoleManifest, aggregatedBindingManifest, unselected},
			then:  []string{aggregatedRoleManifest, aggregatedBindingManifest, secrets},
		},
		"the contributor is no longer selected": {
			first: []string{aggregatedRoleManifest, aggregatedBindingManifest, secrets},
			then:  []string{aggregatedRoleManifest, aggregatedBindingManifest, unselected},
		},
	} {
		t.Run(name, func(t *testing.T) {
			want := scan(nil, tt.then...)
			dir := t.TempDir()
			primed, err := scancache.Load(dir, "v1")
			require.NoError(t, err)
			assert.ElementsMatch(t, scan(nil, tt.first...), scan(primed, tt.first...))
			require.NoError(t, primed.Flush())

			warm, err := scancache.Load(dir, "v1")
			require.NoError(t, err)
			assert.ElementsMatch(t, want, scan(warm, tt.then...))
		})
	}
}

// Like a scan, EvaluateRule reports only the enumerated ones of the objects that
// a rule returns in one response.
func TestEvaluateRule_LimitsEveryFailedObjectToTheEnumeratedOnes(t *testing.T) {
	const enumerator = `package armo_builtins
import rego.v1

deny contains msga if {
	account := input[_]
	account.metadata.name in %s
	msga := {"alertMessage": "", "packagename": "armo_builtins", "alertScore": 0,
		"failedPaths": [], "fixPaths": [], "alertObject": {"k8sApiObjects": [account]}}
}
`
	const grouped = `package armo_builtins
import rego.v1

deny contains msga if {
	accounts := [account | account := input[_]; account.kind == "ServiceAccount"]
	msga := {"alertMessage": "", "packagename": "armo_builtins", "alertScore": 1,
		"failedPaths": [], "fixPaths": [], "alertObject": {"k8sApiObjects": accounts},
		"relatedObjects": [{"object": accounts[_]}]}
}
`
	account := func(name string) string {
		return "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: " + name + "\n  namespace: ci\n"
	}
	for names, want := range map[string][]string{
		`["a"]`:      {"/v1/ci/ServiceAccount/a"},
		`["a", "b"]`: {"/v1/ci/ServiceAccount/a", "/v1/ci/ServiceAccount/b"},
		`["none"]`:   nil,
	} {
		t.Run(names, func(t *testing.T) {
			control := rbacControl(grouped, nil)
			control.Rules[0].ResourceEnumerator = fmt.Sprintf(enumerator, names)
			objects := func() []workloadinterface.IMetadata { return rbacObjects(t, account("a"), account("b")) }
			assert.ElementsMatch(t, want, failedRBACResults(scanRBAC(t, control, objects(), false)))

			opap := NewOPAProcessor(cautils.NewOPASessionObjMock(), resources.NewRegoDependenciesDataMock(), "", "", "", false, nil)
			responses, err := opap.EvaluateRule(context.Background(), &control.Rules[0], objects(), control.ControlID)
			require.NoError(t, err)
			failed := map[string]bool{}
			for _, response := range responses {
				assert.Len(t, response.RelatedObjects, 1, "the evidence is kept")
				for _, object := range objectsenvelopes.ListMapToMeta(response.GetFailedResources()) {
					failed[object.GetID()] = true
				}
			}
			var got []string
			for id := range failed {
				got = append(got, id)
			}
			assert.ElementsMatch(t, want, got)
		})
	}
}

// The finding of a subject has a copy of the collected rules. The values that
// are sensitive where the rule is declared must be masked there too.
func TestRedactTerraformValues_CollectedRules(t *testing.T) {
	const contributor = `
resource "kubernetes_cluster_role_v1" "contributor" {
  metadata {
    name   = "platform-ops-secrets"
    labels = { "example.com/aggregate-to-platform-ops" = "true" }
  }
  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["open-name", var.hidden]
    verbs          = ["list"]
  }
}
`
	const aggregated = `
variable "hidden" {
  default   = "value-to-hide"
  sensitive = true
}
resource "kubernetes_cluster_role_v1" "ops" {
  metadata { name = "platform-ops" }
  aggregation_rule {
    cluster_role_selectors { match_labels = { "example.com/aggregate-to-platform-ops" = "true" } }
  }
  rule {
    api_groups     = [""]
    resources      = ["configmaps"]
    resource_names = [var.hidden]
    verbs          = ["get"]
  }
}
`
	for name, enumerator := range map[string]string{
		"the scanned rules": "",
		// Like C-0053. What it returns is a copy.
		"a copy from an enumerator": `package armo_builtins
import rego.v1

deny contains msga if {
	subject := input[_]
	msga := {"alertMessage": "", "packagename": "armo_builtins", "alertScore": 0,
		"failedPaths": [], "fixPaths": [], "alertObject": {"k8sApiObjects": [], "externalObjects": subject}}
}
`,
	} {
		t.Run(name, func(t *testing.T) { testRedactCollectedRules(t, aggregated+contributor, enumerator, false) })
		// --include-kinds drops the role that declares the rule before the
		// values are masked.
		t.Run(name+", role filtered out", func(t *testing.T) { testRedactCollectedRules(t, aggregated+contributor, enumerator, true) })
	}
}

func testRedactCollectedRules(t *testing.T, mainTF, enumerator string, filtered bool) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(mainTF), 0o600))
	workloads, _, locations, err := cautils.LoadResourcesFromTerraformWithLocations(context.Background(), dir, nil)
	require.NoError(t, err)
	objects := rbacObjects(t, aggregatedBindingManifest)
	sources := map[string]cautils.SourceLocation{}
	for _, list := range workloads {
		for _, res := range list {
			sources[res.GetID()] = locations[res.(*localworkload.LocalWorkload).GetPath()]
			objects = append(objects, res)
		}
	}
	require.Len(t, sources, 2)

	control := rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: subjectAggregator})
	control.Rules[0].ResourceEnumerator = enumerator
	opap := scanRBAC(t, control, objects, false)
	opap.TerraformSourceLocations = sources
	if filtered {
		opap.KindFilterContext = map[string]struct{}{}
		for _, res := range objects {
			if res.GetName() == "platform-ops-secrets" {
				opap.KindFilterContext[res.GetID()] = struct{}{}
			}
		}
		require.Len(t, opap.KindFilterContext, 1)
		opap.dropKindFilterContext()
	}
	failed := failedRBACResults(opap)
	require.Len(t, failed, 1)
	RedactTerraformValues(opap.OPASessionObj)

	finding, ok := opap.GetResource(failed[0])
	require.True(t, ok)
	var rules []any
	for _, related := range objectAsJSON(t, finding.GetObject())["relatedObjects"].([]any) {
		if role := related.(map[string]any); role["kind"] == "ClusterRole" {
			rules = role["rules"].([]any)
		}
	}
	require.Len(t, rules, 3)
	assert.Equal(t, []any{redactedValue}, rules[0].(map[string]any)["resourceNames"])
	assert.Equal(t, []any{"pods"}, rules[1].(map[string]any)["resources"])
	assert.Equal(t, []any{"open-name", redactedValue}, rules[2].(map[string]any)["resourceNames"])
	assert.Equal(t, []any{"secrets"}, rules[2].(map[string]any)["resources"])

	opap.GetCatalog().ForEach(func(id string, res workloadinterface.IMetadata) bool {
		assert.NotContains(t, allStrings(objectAsJSON(t, res.GetObject())), "value-to-hide", id)
		return true
	})
}

// allStrings returns every string in value.
func allStrings(value any) []string {
	var out []string
	switch v := value.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, item := range v {
			out = append(out, allStrings(item)...)
		}
	case map[string]any:
		for _, item := range v {
			out = append(out, allStrings(item)...)
		}
	}
	return out
}
