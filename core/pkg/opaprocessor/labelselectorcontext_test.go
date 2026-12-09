package opaprocessor

import (
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Shaped like the shipped C-0272 rule: a workload fails when its
// ServiceAccount is bound to cluster-admin. The verdict depends on a binding
// that does not carry the workload's labels.
const adminWorkloadRule = `package armo_builtins

deny[msga] {
	wl := input[_]
	wl.kind == "Deployment"
	binding := input[_]
	binding.kind == "ClusterRoleBinding"
	binding.roleRef.name == "cluster-admin"
	subject := binding.subjects[_]
	subject.kind == "ServiceAccount"
	subject.name == wl.spec.template.spec.serviceAccountName
	subject.namespace == wl.metadata.namespace

	msga := {
		"alertMessage": "workload can act as cluster admin",
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]}
	}
}
`

// Shaped like the shipped C-0260 rule: a workload fails when no
// NetworkPolicy in its namespace selects its pods.
const missingNetworkPolicyRule = `package armo_builtins

deny[msga] {
	wl := input[_]
	wl.kind == "Deployment"
	not selected(wl)

	msga := {
		"alertMessage": "no networkpolicy selects the workload",
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]}
	}
}

selected(wl) {
	policy := input[_]
	policy.kind == "NetworkPolicy"
	policy.metadata.namespace == wl.metadata.namespace
	count({k | policy.spec.podSelector.matchLabels[k] == wl.spec.template.metadata.labels[k]}) == count(policy.spec.podSelector.matchLabels)
}
`

// Shaped like the shipped RBAC subject rules (C-0035 and others): the
// subject-role-rolebinding aggregator joins each subject to its binding and
// role, and the failed resource is that vector.
const adminSubjectRule = `package armo_builtins

deny[msga] {
	subjectVector := input[_]
	role := subjectVector.relatedObjects[_]
	endswith(role.kind, "Role")
	role.metadata.name == "cluster-admin"

	msga := {
		"alertMessage": "subject is cluster admin",
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"externalObjects": subjectVector}
	}
}
`

func labelSelectorContextFrameworks() []reporthandling.Framework {
	match := []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"ServiceAccount"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRole", "ClusterRoleBinding"}},
		{APIGroups: []string{"networking.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"NetworkPolicy"}},
	}
	control := func(id, ruleName, rego string) reporthandling.Control {
		c := reporthandling.Control{ControlID: id, Rules: []reporthandling.PolicyRule{{Rule: rego, RuleLanguage: reporthandling.RegoLanguage, Match: match}}}
		c.Name = id
		c.Rules[0].Name = ruleName
		return c
	}
	subjects := control("C-0035", "admin-subject", adminSubjectRule)
	subjects.Rules[0].Match = []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRole", "ClusterRoleBinding"}},
	}
	subjects.Rules[0].Attributes = map[string]interface{}{"resourcesAggregator": "subject-role-rolebinding"}
	return []reporthandling.Framework{{Controls: []reporthandling.Control{
		control("C-0272", "admin-workload", adminWorkloadRule),
		control("C-0260", "missing-network-policy", missingNetworkPolicyRule),
		subjects,
	}}}
}

type labelSelectorFixture struct {
	deploy, sa, binding, role, netpol workloadinterface.IMetadata
}

func newLabelSelectorFixture() labelSelectorFixture {
	obj := func(o map[string]any) workloadinterface.IMetadata { return workloadinterface.NewWorkloadObj(o) }
	return labelSelectorFixture{
		deploy: obj(map[string]any{
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": map[string]any{"name": "web", "namespace": "team-a", "labels": map[string]any{"app": "web"}},
			"spec": map[string]any{"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
				"spec":     map[string]any{"serviceAccountName": "web-admin", "containers": []any{map[string]any{"name": "app", "image": "app"}}},
			}},
		}),
		sa: obj(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
			"metadata": map[string]any{"name": "web-admin", "namespace": "team-a"}}),
		binding: obj(map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "web-admin"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web-admin", "namespace": "team-a"}}}),
		role: obj(map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
			"metadata": map[string]any{"name": "cluster-admin"},
			"rules":    []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}),
		netpol: obj(map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": "restrict", "namespace": "team-a"},
			"spec":     map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}}),
	}
}

func (f labelSelectorFixture) all() []workloadinterface.IMetadata {
	return []workloadinterface.IMetadata{f.deploy, f.sa, f.binding, f.role, f.netpol}
}

func gvrOf(obj workloadinterface.IMetadata) string {
	switch obj.GetKind() {
	case "Deployment":
		return "apps/v1/deployments"
	case "ServiceAccount":
		return "/v1/serviceaccounts"
	case "ClusterRoleBinding":
		return "rbac.authorization.k8s.io/v1/clusterrolebindings"
	case "ClusterRole":
		return "rbac.authorization.k8s.io/v1/clusterroles"
	default:
		return "networking.k8s.io/v1/networkpolicies"
	}
}

func runLabelSelectorContext(t *testing.T, path string, f labelSelectorFixture, contextIDs map[string]struct{}) *OPAProcessor {
	t.Helper()
	frameworks := labelSelectorContextFrameworks()
	policies := convertFrameworksToPolicies(frameworks, nil, reporthandling.ScopeCluster)

	if path == "eager" {
		session := cautils.NewOPASessionObjMock()
		session.Policies = frameworks
		session.K8SResources = cautils.K8SResources{}
		for _, o := range f.all() {
			session.SetResource(o)
			session.K8SResources[gvrOf(o)] = append(session.K8SResources[gvrOf(o)], o.GetID())
		}
		session.KindFilterContext = contextIDs
		opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
		opap.AllPolicies = policies
		require.NoError(t, opap.ProcessRulesListener(context.Background(), cautils.NewProgressHandler("")))
		return opap
	}

	session := cautils.NewOPASessionObjMock()
	session.Policies = frameworks
	session.K8SResources = cautils.K8SResources{}
	session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{}
	resident := cautils.NewResourceBatch(cautils.ClusterScope)
	namespace := cautils.NewResourceBatch("team-a")
	for _, o := range f.all() {
		batch := namespace
		if o.GetNamespace() == "" {
			batch = resident
		}
		batch.AllResources[o.GetID()] = o
		batch.K8SResources[gvrOf(o)] = append(batch.K8SResources[gvrOf(o)], o.GetID())
		if _, ok := contextIDs[o.GetID()]; ok {
			if batch.KindFilterContext == nil {
				batch.KindFilterContext = map[string]struct{}{}
			}
			batch.KindFilterContext[o.GetID()] = struct{}{}
		}
	}
	batches := make(chan *cautils.ResourceBatch, 2)
	batches <- resident
	batches <- namespace
	close(batches)
	errs := make(chan error)
	close(errs)
	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
	opap.AllPolicies = policies
	require.NoError(t, opap.ProcessWithStreaming(context.Background(), batches, errs, cautils.NewProgressHandler(""), 1))
	return opap
}

func controlStatus(t *testing.T, opap *OPAProcessor, resourceID, controlID string) string {
	t.Helper()
	result, ok := opap.ResourcesResult[resourceID]
	require.True(t, ok, "%s must be in the results", resourceID)
	for _, c := range result.AssociatedControls {
		if c.ControlID == controlID {
			return string(c.GetStatus(nil).Status())
		}
	}
	t.Fatalf("%s has no result for %s", resourceID, controlID)
	return ""
}

// reportedVectors returns the result IDs that are none of the collected
// objects: the composite IDs of the RBAC subject vectors.
func reportedVectors(opap *OPAProcessor, f labelSelectorFixture) []string {
	collected := map[string]struct{}{}
	for _, o := range f.all() {
		collected[o.GetID()] = struct{}{}
	}
	var ids []string
	for id := range opap.ResourcesResult {
		if _, ok := collected[id]; !ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// With --label-selector app=web only the Deployment is a scan target; the
// ServiceAccount, binding, role and NetworkPolicy were collected as context
// because they carry no app=web label. The selected workload must get the
// verdicts an unfiltered scan gives it, and nothing built only from the
// context may reach the report.
func TestLabelSelectorContextKeepsVerdictsAndReport(t *testing.T) {
	for _, path := range []string{"eager", "streaming"} {
		t.Run(path, func(t *testing.T) {
			t.Run("unfiltered", func(t *testing.T) {
				f := newLabelSelectorFixture()
				opap := runLabelSelectorContext(t, path, f, nil)
				assert.Equal(t, "failed", controlStatus(t, opap, f.deploy.GetID(), "C-0272"))
				assert.Equal(t, "passed", controlStatus(t, opap, f.deploy.GetID(), "C-0260"))
				vectors := reportedVectors(opap, f)
				require.Len(t, vectors, 1, "an unfiltered scan reports the admin subject")
				assert.Contains(t, vectors[0], "ServiceAccount/web-admin")
			})

			t.Run("context not matched by the selector", func(t *testing.T) {
				f := newLabelSelectorFixture()
				contextIDs := map[string]struct{}{f.sa.GetID(): {}, f.binding.GetID(): {}, f.role.GetID(): {}, f.netpol.GetID(): {}}
				opap := runLabelSelectorContext(t, path, f, contextIDs)

				assert.Equal(t, "failed", controlStatus(t, opap, f.deploy.GetID(), "C-0272"),
					"the workload is bound to cluster-admin")
				assert.Equal(t, "passed", controlStatus(t, opap, f.deploy.GetID(), "C-0260"),
					"a NetworkPolicy selects the workload")

				for id := range contextIDs {
					assert.NotContains(t, opap.ResourcesResult, id, "context objects are not reported")
					_, inCatalog := opap.GetCatalog().Get(id)
					assert.False(t, inCatalog, "context objects are not in the report catalog")
				}
				assert.Empty(t, reportedVectors(opap, f),
					"a subject joined only to context bindings and roles is not reported")
			})

			t.Run("selected binding stays reported", func(t *testing.T) {
				f := newLabelSelectorFixture()
				// The binding carries the selector's label, so only the role is context.
				opap := runLabelSelectorContext(t, path, f, map[string]struct{}{f.role.GetID(): {}})
				vectors := reportedVectors(opap, f)
				require.Len(t, vectors, 1, "the subject of a selected binding is still reported")
				assert.Contains(t, vectors[0], "ServiceAccount/web-admin")
				assert.Contains(t, opap.ResourcesResult, f.binding.GetID())
			})
		})
	}
}
