package resourcehandler

import (
	"context"
	"sort"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

// Shaped like the shipped C-0272 rule: the workload fails when its
// ServiceAccount is bound to cluster-admin.
const e2eAdminWorkloadRule = `package armo_builtins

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

// Shaped like the shipped RBAC subject rules (C-0035 and others): the
// subject-role-rolebinding aggregator joins each subject to its binding and
// role, and the reported resource is that subject.
const e2eAdminSubjectRule = `package armo_builtins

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

func contextSubjectsFramework() reporthandling.Framework {
	workloadRule := mockRule("admin-workload", []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRoleBinding"}},
	}, e2eAdminWorkloadRule)
	workloadRule.RuleDependencies = nil
	subjectRule := mockRule("admin-subject", []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"ClusterRole", "ClusterRoleBinding"}},
	}, e2eAdminSubjectRule)
	subjectRule.RuleDependencies = nil
	subjectRule.Attributes = map[string]interface{}{"resourcesAggregator": "subject-role-rolebinding"}

	workloadControl := mockControl("admin-workload", []reporthandling.PolicyRule{workloadRule})
	workloadControl.ControlID = "C-0272"
	subjectControl := mockControl("admin-subject", []reporthandling.PolicyRule{subjectRule})
	subjectControl.ControlID = "C-0035"
	return *mockFramework("context-subjects", []reporthandling.Control{workloadControl, subjectControl})
}

// rbacContextAPIServer answers LIST requests like the API server, applying the
// request's label selector. Only the Deployment carries app=web, unless
// labelBinding is set, in which case the ClusterRoleBinding carries it too.
func rbacContextAPIServer(t *testing.T, labelBinding bool) k8stesting.ReactionFunc {
	t.Helper()
	var bindingLabels map[string]any
	if labelBinding {
		bindingLabels = map[string]any{"app": "web"}
	}
	deploy := labelledObject("apps/v1", "Deployment", "team-a", "web", map[string]any{"app": "web"}).GetObject()
	deploy["spec"] = map[string]any{"template": map[string]any{
		"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
		"spec":     map[string]any{"serviceAccountName": "web-admin", "containers": []any{map[string]any{"name": "app", "image": "app"}}},
	}}
	binding := labelledObject("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "web-admin", bindingLabels).GetObject()
	binding["roleRef"] = map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}
	binding["subjects"] = []any{map[string]any{"kind": "ServiceAccount", "name": "web-admin", "namespace": "team-a"}}
	role := labelledObject("rbac.authorization.k8s.io/v1", "ClusterRole", "", "cluster-admin", nil).GetObject()
	role["rules"] = []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}

	objects := map[string][]map[string]any{
		"deployments":         {deploy},
		"clusterrolebindings": {binding},
		"clusterroles":        {role},
	}
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		listAction, ok := action.(k8stesting.ListAction)
		require.True(t, ok)
		restriction := listAction.GetListRestrictions().Labels
		list := &unstructured.UnstructuredList{}
		for _, obj := range objects[action.GetResource().Resource] {
			u := unstructured.Unstructured{Object: obj}
			if restriction == nil || restriction.Matches(labels.Set(u.GetLabels())) {
				list.Items = append(list.Items, *u.DeepCopy())
			}
		}
		return true, list, nil
	}
}

func controlStatusOf(opap *opaprocessor.OPAProcessor, resourceID, controlID string) string {
	result, ok := opap.ResourcesResult[resourceID]
	if !ok {
		return ""
	}
	for _, c := range result.AssociatedControls {
		if c.ControlID == controlID {
			return string(c.GetStatus(nil).Status())
		}
	}
	return ""
}

// TestScanFiltersDropSubjectsBuiltOnlyFromContext collects through the real
// eager and streaming collectors and evaluates through the real OPA
// processor. --include-kinds and --label-selector both keep the RBAC objects
// behind a selected workload as evaluation context, so the workload's verdict
// is unchanged. An RBAC subject joined only to context bindings and roles is
// not reported, while the subject of a binding the filter selects still is.
func TestScanFiltersDropSubjectsBuiltOnlyFromContext(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()
	const deployID = "apps/v1/team-a/Deployment/web"
	const bindingID = "rbac.authorization.k8s.io/v1//ClusterRoleBinding/web-admin"

	for _, tt := range []struct {
		name          string
		includeKinds  string
		labelSelector string
		labelBinding  bool
		wantReported  []string
		wantSubject   bool
	}{
		// No rule here reports a ClusterRole on its own: the subject rule's
		// input is the aggregated subjects, so the role is never a result.
		{name: "no filter", wantReported: []string{"ClusterRoleBinding", "Deployment", "ServiceAccount"}, wantSubject: true},
		{name: "include-kinds without RBAC kinds", includeKinds: "Deployment", wantReported: []string{"Deployment"}},
		{name: "include-kinds selects the binding", includeKinds: "Deployment,ClusterRoleBinding", wantReported: []string{"ClusterRoleBinding", "Deployment", "ServiceAccount"}, wantSubject: true},
		{name: "label-selector matches only the workload", labelSelector: "app=web", wantReported: []string{"Deployment"}},
		{name: "label-selector matches the binding", labelSelector: "app=web", labelBinding: true, wantReported: []string{"ClusterRoleBinding", "Deployment", "ServiceAccount"}, wantSubject: true},
	} {
		for _, path := range []string{"eager", "streaming"} {
			t.Run(tt.name+" "+path, func(t *testing.T) {
				ctx := context.Background()
				handler := newHandlerWithReactor(t, rbacContextAPIServer(t, tt.labelBinding))
				// No InputPatterns: a cluster scan, as production pairs the live
				// collector with, so the session's cluster metadata exists before
				// streaming starts.
				scanInfo := &cautils.ScanInfo{
					IncludeKinds:  tt.includeKinds,
					LabelSelector: tt.labelSelector,
				}
				session := cautils.NewOPASessionObj(ctx, nil, nil, scanInfo, nil)
				session.Policies = []reporthandling.Framework{contextSubjectsFramework()}

				opap := opaprocessor.NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
				if path == "eager" {
					require.NoError(t, CollectResources(ctx, handler, session, scanInfo))
					require.NoError(t, opap.ProcessRulesListener(ctx, cautils.NewProgressHandler("")))
				} else {
					batches, errs, expected, err := handler.StreamResourcesBatches(ctx, session, scanInfo)
					require.NoError(t, err)
					require.NoError(t, opap.ProcessWithStreaming(ctx, batches, errs, cautils.NewProgressHandler(""), expected))
				}

				assert.Equal(t, "failed", controlStatusOf(opap, deployID, "C-0272"),
					"the workload is bound to cluster-admin whatever the filters report")

				var reported []string
				for id := range opap.ResourcesResult {
					obj, ok := opap.GetCatalog().Get(id)
					require.True(t, ok, "every reported result has a catalog object: %s", id)
					reported = append(reported, obj.GetKind())
				}
				sort.Strings(reported)
				assert.Equal(t, tt.wantReported, reported)

				subjectID := ""
				for id := range opap.ResourcesResult {
					if obj, _ := opap.GetCatalog().Get(id); obj != nil && obj.GetKind() == "ServiceAccount" {
						subjectID = id
					}
				}
				if tt.wantSubject {
					require.NotEmpty(t, subjectID, "the admin subject is reported")
					assert.Equal(t, "failed", controlStatusOf(opap, subjectID, "C-0035"))
					assert.Contains(t, subjectID, bindingID)
				} else {
					assert.Empty(t, subjectID, "a subject built only from context is not reported")
				}
			})
		}
	}
}
