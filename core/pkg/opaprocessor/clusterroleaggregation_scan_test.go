package opaprocessor

import (
	"context"
	"fmt"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// The tests in this file use only what existed before aggregated ClusterRoles
// were resolved, so they can also run on older code.

const (
	aggregatedRoleManifest = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        example.com/aggregate-to-platform-ops: "true"
rules: []
`
	contributingRoleManifest = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops-secrets
  labels:
    example.com/aggregate-to-platform-ops: "true"
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["list"]
`
	aggregatedBindingManifest = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: platform-ops
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform-ops
subjects:
  - kind: ServiceAccount
    name: deployer
    namespace: ci
`
	aggregatedServiceAccountManifest = `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: deployer
  namespace: ci
`

	aggregatedRoleID     = "rbac.authorization.k8s.io/v1//ClusterRole/platform-ops"
	aggregatedAccountID  = "/v1/ci/ServiceAccount/deployer"
	subjectAggregatorKey = "resourcesAggregator"
)

// Same shape as the RBAC controls: the aggregator pairs a subject with its
// binding and role.
const subjectAggregatorRule = `package armo_builtins
import rego.v1

deny contains msga if {
	subject := input[_]
	role := subject.relatedObjects[i]
	endswith(role.kind, "Role")
	rule := role.rules[p]
	"secrets" in rule.resources
	"list" in rule.verbs
	msga := {
		"alertMessage": "subject can list secrets",
		"packagename": "armo_builtins",
		"alertScore": 3,
		"reviewPaths": [sprintf("relatedObjects[%d].rules[%d]", [i, p])],
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [], "externalObjects": subject}
	}
}
`

// Same shape as C-0267 and C-0272: the rule joins the objects by itself.
const joiningRule = `package armo_builtins
import rego.v1

deny contains msga if {
	account := input[_]
	account.kind == "ServiceAccount"
	role := input[_]
	role.kind == "ClusterRole"
	rule := role.rules[_]
	"secrets" in rule.resources
	"list" in rule.verbs
	binding := input[_]
	endswith(binding.kind, "Binding")
	binding.roleRef.name == role.metadata.name
	binding.subjects[_].name == account.metadata.name
	msga := {
		"alertMessage": "account can list secrets",
		"packagename": "armo_builtins",
		"alertScore": 3,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [account]},
		"relatedObjects": [{"object": role}]
	}
}
`

func rbacObjects(t *testing.T, manifests ...string) []workloadinterface.IMetadata {
	t.Helper()
	objects := make([]workloadinterface.IMetadata, 0, len(manifests))
	for _, manifest := range manifests {
		var object map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(manifest), &object))
		resource := objectsenvelopes.NewObject(object)
		require.NotNil(t, resource)
		objects = append(objects, resource)
	}
	return objects
}

func rbacControl(rego string, attributes map[string]any) reporthandling.Control {
	control := reporthandling.Control{ControlID: "TEST-RBAC"}
	control.Name = "list secrets"
	control.Rules = []reporthandling.PolicyRule{{
		PortalBase:   armotypes.PortalBase{Name: "list-secrets", Attributes: attributes},
		Rule:         rego,
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{
			{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"ServiceAccount"}},
			{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRole", "ClusterRoleBinding"}},
		},
	}}
	return control
}

func rbacResources(objects []workloadinterface.IMetadata) (cautils.K8SResources, map[string]workloadinterface.IMetadata) {
	groups := map[string]string{
		"ServiceAccount":     "/v1/serviceaccounts",
		"ClusterRole":        "rbac.authorization.k8s.io/v1/clusterroles",
		"ClusterRoleBinding": "rbac.authorization.k8s.io/v1/clusterrolebindings",
	}
	k8sResources := cautils.K8SResources{}
	all := map[string]workloadinterface.IMetadata{}
	for _, object := range objects {
		group := groups[object.GetKind()]
		k8sResources[group] = append(k8sResources[group], object.GetID())
		all[object.GetID()] = object
	}
	return k8sResources, all
}

// scanRBAC evaluates the control on objects from files, eagerly or streamed.
func scanRBAC(t *testing.T, control reporthandling.Control, objects []workloadinterface.IMetadata, streaming bool) *OPAProcessor {
	t.Helper()
	return scanRBACTarget(t, control, objects, streaming, reporthandlingv2.Directory)
}

func scanRBACTarget(t *testing.T, control reporthandling.Control, objects []workloadinterface.IMetadata, streaming bool, target reporthandlingv2.ScanningTarget) *OPAProcessor {
	t.Helper()
	frameworks := []reporthandling.Framework{{Controls: []reporthandling.Control{control}}}
	policies := convertFrameworksToPolicies(frameworks, nil, reporthandling.ScopeCluster)
	k8sResources, all := rbacResources(objects)

	session := cautils.NewOPASessionObjMock()
	session.Policies = frameworks
	session.Metadata.ScanMetadata.ScanningTarget = target
	session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{}
	if !streaming {
		session.AllPolicies = policies
		session.K8SResources = k8sResources
		session.AllResources = all
		opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
		require.NoError(t, opap.Process(context.Background(), policies, nil))
		return opap
	}

	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
	resident, batches := cautils.PartitionResources(len(all), k8sResources, nil, all)
	batchChan := make(chan *cautils.ResourceBatch, len(batches)+1)
	errChan := make(chan error)
	close(errChan)
	batchChan <- resident
	for _, batch := range batches {
		batchChan <- batch
	}
	close(batchChan)
	require.NoError(t, opap.ProcessWithStreaming(context.Background(), batchChan, errChan, cautils.NewProgressHandler(""), len(batches)))
	return opap
}

func failedRBACResults(opap *OPAProcessor) []string {
	var failed []string
	for id, result := range opap.ResourcesResult {
		if result.GetStatus(nil).Status() == apis.StatusFailed {
			failed = append(failed, id)
		}
	}
	return failed
}

func TestAggregatedClusterRole_IsEvaluatedWithItsRules(t *testing.T) {
	controls := map[string]reporthandling.Control{
		"subject aggregator":      rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: "subject-role-rolebinding"}),
		"rule that joins objects": rbacControl(joiningRule, nil),
	}
	for name, control := range controls {
		for _, streaming := range []bool{false, true} {
			mode := "eager"
			if streaming {
				mode = "streaming"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Setenv("LARGE_CLUSTER_SIZE", "1")
				bound := scanRBAC(t, control, rbacObjects(t, aggregatedRoleManifest, contributingRoleManifest,
					aggregatedBindingManifest, aggregatedServiceAccountManifest), streaming)
				assert.Len(t, failedRBACResults(bound), 1, "the account can list secrets through the aggregated role")

				unmatched := scanRBAC(t, control, rbacObjects(t, aggregatedRoleManifest,
					aggregatedBindingManifest, aggregatedServiceAccountManifest), streaming)
				assert.Empty(t, failedRBACResults(unmatched), "no scanned ClusterRole adds the permission")

				unbound := scanRBAC(t, control, rbacObjects(t, aggregatedRoleManifest,
					contributingRoleManifest, aggregatedServiceAccountManifest), streaming)
				assert.Empty(t, failedRBACResults(unbound), "nobody is bound to the role")
			})
		}
	}
}

// The resolved rules are rule input only. The ClusterRole in the report stays
// as written, which is also what `kubescape fix` compares with the file.
func TestAggregatedClusterRole_ReportKeepsTheManifest(t *testing.T) {
	for name, control := range map[string]reporthandling.Control{
		"subject aggregator":      rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: "subject-role-rolebinding"}),
		"rule that joins objects": rbacControl(joiningRule, nil),
	} {
		t.Run(name, func(t *testing.T) {
			objects := rbacObjects(t, aggregatedRoleManifest, contributingRoleManifest,
				aggregatedBindingManifest, aggregatedServiceAccountManifest)
			opap := scanRBAC(t, control, objects, false)
			require.Len(t, failedRBACResults(opap), 1)

			role, ok := opap.AllResources[aggregatedRoleID]
			require.True(t, ok)
			assert.Empty(t, role.GetObject()["rules"])
			assert.Contains(t, role.GetObject(), "aggregationRule")
			assert.Empty(t, objects[0].GetObject()["rules"], "the loaded object is not changed")
		})
	}
}

// The finding holds the rules it is about, so its path leads to one.
func TestAggregatedClusterRole_FindingShowsTheResolvedRule(t *testing.T) {
	control := rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: "subject-role-rolebinding"})
	opap := scanRBAC(t, control, rbacObjects(t, aggregatedRoleManifest, contributingRoleManifest,
		aggregatedBindingManifest, aggregatedServiceAccountManifest), false)

	failed := failedRBACResults(opap)
	require.Len(t, failed, 1)
	result := opap.ResourcesResult[failed[0]]
	require.Len(t, result.AssociatedControls, 1)
	paths := result.AssociatedControls[0].ResourceAssociatedRules[0].Paths
	require.Len(t, paths, 1)
	assert.Equal(t, "relatedObjects[1].rules[0]", paths[0].ReviewPath)

	subject, ok := opap.AllResources[failed[0]]
	require.True(t, ok)
	related := objectsenvelopes.NewRegoResponseVectorObject(subject.GetObject()).GetRelatedObjects()
	require.Len(t, related, 2)
	assert.Equal(t, "platform-ops", related[1].GetName())
	assert.Equal(t, []any{map[string]any{
		"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"list"},
	}}, related[1].GetObject()["rules"])
}

// The rule testing harness evaluates a rule through EvaluateRule.
func TestAggregatedClusterRole_EvaluateRule(t *testing.T) {
	for name, control := range map[string]reporthandling.Control{
		"subject aggregator":      rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: "subject-role-rolebinding"}),
		"rule that joins objects": rbacControl(joiningRule, nil),
	} {
		t.Run(name, func(t *testing.T) {
			opap := NewOPAProcessor(cautils.NewOPASessionObjMock(), resources.NewRegoDependenciesDataMock(), "", "", "", false, nil)
			responses, err := opap.EvaluateRule(context.Background(), &control.Rules[0], rbacObjects(t, aggregatedRoleManifest,
				contributingRoleManifest, aggregatedBindingManifest, aggregatedServiceAccountManifest), control.ControlID)
			require.NoError(t, err)
			assert.Len(t, responses, 1)
		})
	}
}

// A cluster scan evaluates the rules the API server returned.
func TestAggregatedClusterRole_ClusterScanUsesTheReturnedRules(t *testing.T) {
	for name, control := range map[string]reporthandling.Control{
		"subject aggregator":      rbacControl(subjectAggregatorRule, map[string]any{subjectAggregatorKey: "subject-role-rolebinding"}),
		"rule that joins objects": rbacControl(joiningRule, nil),
	} {
		t.Run(name, func(t *testing.T) {
			opap := scanRBACTarget(t, control, rbacObjects(t, aggregatedRoleManifest, contributingRoleManifest,
				aggregatedBindingManifest, aggregatedServiceAccountManifest), false, reporthandlingv2.Cluster)
			assert.Empty(t, failedRBACResults(opap))
		})
	}
}

// An aggregator that returns the scanned objects themselves, like an unknown
// one, must not put the resolved role in the report.
func TestAggregatedClusterRole_OtherAggregatorKeepsTheManifest(t *testing.T) {
	for _, aggregator := range []string{"", "unknown"} {
		control := rbacControl(joiningRule, map[string]any{subjectAggregatorKey: aggregator})
		opap := scanRBAC(t, control, rbacObjects(t, aggregatedRoleManifest, contributingRoleManifest,
			aggregatedBindingManifest, aggregatedServiceAccountManifest), false)
		assert.Len(t, failedRBACResults(opap), 1)
		assert.Empty(t, opap.AllResources[aggregatedRoleID].GetObject()["rules"])
	}
}

// The enumerator can leave out the ClusterRoles that supply the rules.
func TestAggregatedClusterRole_EvaluateRuleWithEnumerator(t *testing.T) {
	control := rbacControl(joiningRule, nil)
	control.Rules[0].ResourceEnumerator = `package armo_builtins
import rego.v1

deny contains msga if {
	resource := input[_]
	resource.metadata.name != "platform-ops-secrets"
	msga := {"alertMessage": "", "packagename": "armo_builtins", "alertScore": 0,
		"failedPaths": [], "fixPaths": [], "alertObject": {"k8sApiObjects": [resource]}}
}
`
	opap := NewOPAProcessor(cautils.NewOPASessionObjMock(), resources.NewRegoDependenciesDataMock(), "", "", "", false, nil)
	responses, err := opap.EvaluateRule(context.Background(), &control.Rules[0], rbacObjects(t, aggregatedRoleManifest,
		contributingRoleManifest, aggregatedBindingManifest, aggregatedServiceAccountManifest), control.ControlID)
	require.NoError(t, err)
	assert.Len(t, responses, 1)
}

// An enumerator that selects by an inherited permission must select the same
// objects in a scan and in EvaluateRule, and the rule must see all of them.
func TestAggregatedClusterRole_EnumeratorSeesTheSameInScanAndEvaluateRule(t *testing.T) {
	const enumerator = `package armo_builtins
import rego.v1

deny contains msga if {
	account := input[_]
	account.kind == "ServiceAccount"
	role := input[_]
	role.kind == "ClusterRole"
	"secrets" in role.rules[_].resources
	binding := input[_]
	endswith(binding.kind, "Binding")
	binding.roleRef.name == role.metadata.name
	binding.subjects[_].name == account.metadata.name
	msga := {"alertMessage": "", "packagename": "armo_builtins", "alertScore": 0,
		"failedPaths": [], "fixPaths": [], "alertObject": {"k8sApiObjects": [%s]}}
}
`
	manifests := []string{aggregatedRoleManifest, contributingRoleManifest, aggregatedBindingManifest, aggregatedServiceAccountManifest}
	for name, tt := range map[string]struct {
		selected  string
		manifests []string
		findings  int
	}{
		"selects the account":          {selected: "account", manifests: manifests, findings: 1},
		"selects the role":             {selected: "role", manifests: manifests, findings: 0},
		"selects the account and role": {selected: "account, role", manifests: manifests, findings: 1},
		"no contributing role":         {selected: "account", manifests: append([]string{manifests[0]}, manifests[2:]...), findings: 0},
	} {
		t.Run(name, func(t *testing.T) {
			control := rbacControl(joiningRule, nil)
			control.Rules[0].ResourceEnumerator = fmt.Sprintf(enumerator, tt.selected)

			scan := scanRBAC(t, control, rbacObjects(t, tt.manifests...), false)
			var want []string
			if tt.findings > 0 {
				want = []string{aggregatedAccountID}
			}
			assert.Equal(t, want, failedRBACResults(scan))
			assert.Empty(t, scan.AllResources[aggregatedRoleID].GetObject()["rules"], "the report keeps the manifest")

			opap := NewOPAProcessor(cautils.NewOPASessionObjMock(), resources.NewRegoDependenciesDataMock(), "", "", "", false, nil)
			responses, err := opap.EvaluateRule(context.Background(), &control.Rules[0], rbacObjects(t, tt.manifests...), control.ControlID)
			require.NoError(t, err)
			assert.Len(t, responses, tt.findings)
		})
	}
}
