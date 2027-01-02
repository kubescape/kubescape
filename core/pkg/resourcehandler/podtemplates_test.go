package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetResources_WorkloadsWithAPodTemplate(t *testing.T) {
	const rollout = `apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata: {name: web, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}
`
	const scaledJob = `apiVersion: keda.sh/v1alpha1
kind: ScaledJob
metadata: {name: batch, namespace: prod}
spec: {jobTargetRef: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}}
`
	pods := reporthandling.RuleMatchObjects{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}
	deployments := reporthandling.RuleMatchObjects{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}}
	framework := func(match ...reporthandling.RuleMatchObjects) []reporthandling.Framework {
		return []reporthandling.Framework{*mockFramework("test", []reporthandling.Control{
			mockControl("test", []reporthandling.PolicyRule{mockRule("test", match, "")}),
		})}
	}

	for name, tc := range map[string]struct {
		manifest string
		policies []reporthandling.Framework
		scan     cautils.ScanInfo
		loaded   bool
		skipped  int
		wantErr  error
	}{
		"a Pod rule checks it":     {manifest: rollout, policies: framework(pods, deployments), loaded: true},
		"selected with a Pod rule": {manifest: rollout, policies: framework(pods, deployments), scan: cautils.ScanInfo{ScanObject: scanObject("argoproj.io/v1alpha1", "Rollout", "prod", "web")}, loaded: true},
		"no rule checks Pods":      {manifest: rollout, policies: framework(deployments), skipped: 1},
		"template elsewhere":       {manifest: scaledJob, policies: framework(pods, deployments), skipped: 1},
		"kind excluded":            {manifest: rollout, policies: framework(pods, deployments), scan: cautils.ScanInfo{ExcludeKinds: "Rollout"}},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "workload.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.manifest), 0o600))
			scanInfo := tc.scan
			scanInfo.InputPatterns = []string{path}
			session := cautils.NewOPASessionObj(context.Background(), tc.policies, nil, &scanInfo, nil)
			k8sResources, allResources, _, excludedRules, err := NewFileResourceHandler().GetResources(context.Background(), session, &scanInfo)
			if !tc.loaded {
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				} else {
					require.NoError(t, err)
				}
				assert.Empty(t, allResources)
				assert.Len(t, session.SkippedManifests, tc.skipped)
				return
			}
			require.NoError(t, err)
			require.Len(t, allResources, 1)
			assert.Empty(t, session.SkippedManifests)
			assert.NotContains(t, excludedRules, "test", "the rule must be evaluated")
			ids := map[string]struct{}{}
			for _, group := range k8sResources {
				for _, id := range group {
					ids[id] = struct{}{}
				}
			}
			require.Len(t, ids, 1)
			for id := range allResources {
				assert.Contains(t, ids, id)
			}
		})
	}
}

func TestManifestGetResources_WorkloadWithAPodTemplate(t *testing.T) {
	const rollout = `apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata: {name: web, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}
`
	policies := []reporthandling.Framework{*mockFramework("test", []reporthandling.Control{
		mockControl("test", []reporthandling.PolicyRule{mockRule("test", []reporthandling.RuleMatchObjects{
			{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
			{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		}, "")}),
	})}
	scanInfo := &cautils.ScanInfo{}
	session := cautils.NewOPASessionObj(context.Background(), policies, nil, scanInfo, nil)
	k8sResources, allResources, _, _, err := NewManifestResourceHandler([]byte(rollout)).GetResources(context.Background(), session, scanInfo)
	require.NoError(t, err)
	require.Len(t, allResources, 1)
	var ids []string
	for _, group := range k8sResources {
		ids = append(ids, group...)
	}
	require.Len(t, ids, 1, "the rules must get the workload, once")
	assert.Contains(t, allResources, ids[0])
}

// Two workloads with only a generateName have the same identity otherwise, and
// the second one would take the place of the first.
func TestManifestGetResources_PodTemplatesWithAGeneratedName(t *testing.T) {
	const manifests = `apiVersion: v1
kind: ReplicationController
metadata: {generateName: web-, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}
---
apiVersion: v1
kind: ReplicationController
metadata: {generateName: web-, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27", securityContext: {privileged: true}}]}}}
`
	policies := []reporthandling.Framework{*mockFramework("test", []reporthandling.Control{
		mockControl("test", []reporthandling.PolicyRule{mockRule("test", []reporthandling.RuleMatchObjects{
			{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
			{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		}, "")}),
	})}
	scanInfo := &cautils.ScanInfo{}
	session := cautils.NewOPASessionObj(context.Background(), policies, nil, scanInfo, nil)
	k8sResources, allResources, _, _, err := NewManifestResourceHandler([]byte(manifests)).GetResources(context.Background(), session, scanInfo)
	require.NoError(t, err)
	assert.Len(t, allResources, 2)
	var ids []string
	for _, group := range k8sResources {
		ids = append(ids, group...)
	}
	assert.Len(t, ids, 2, "the rules must get both workloads")
}

func TestChecksPodTemplates_OnlyRulesThatRun(t *testing.T) {
	rule := mockRule("test", []reporthandling.RuleMatchObjects{
		{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
		{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
	}, "")
	check := func(rule reporthandling.PolicyRule, scope reporthandling.ScanningScopeType, excluded map[string]bool) bool {
		control := mockControl("test", []reporthandling.PolicyRule{rule})
		if scope != "" {
			control.ScanningScope = &reporthandling.ScanningScope{Matches: []reporthandling.ScanningScopeType{scope}}
		}
		return checksPodTemplates([]reporthandling.Framework{*mockFramework("test", []reporthandling.Control{control})}, excluded, reporthandling.ScopeFile)
	}
	assert.True(t, check(rule, "", nil))
	assert.True(t, check(rule, reporthandling.ScopeFile, nil))
	assert.False(t, check(rule, reporthandling.ScopeCluster, nil), "a control for clusters alone")
	assert.False(t, check(rule, "", map[string]bool{"test": false}), "an excluded rule")

	old := rule
	old.Attributes = map[string]any{"useUntilKubescapeVersion": "v1.0.0"}
	assert.False(t, check(old, "", nil), "a rule for older versions of Kubescape")
}

// A scan of a single resource must not report a workload next to it.
func TestGetResources_SelectedResourceLeavesOutOtherPodTemplates(t *testing.T) {
	const manifests = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}
---
apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata: {name: web, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}
---
apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata: {name: other, namespace: prod}
spec: {template: {spec: {containers: [{name: app, image: "nginx:1.27"}]}}}
`
	policies := []reporthandling.Framework{*mockFramework("test", []reporthandling.Control{
		mockControl("test", []reporthandling.PolicyRule{mockRule("test", []reporthandling.RuleMatchObjects{
			{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
			{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		}, "")}),
	})}
	path := filepath.Join(t.TempDir(), "app.yaml")
	require.NoError(t, os.WriteFile(path, []byte(manifests), 0o600))

	for name, handler := range map[string]IResourceHandler{"files": NewFileResourceHandler(), "in memory": NewManifestResourceHandler([]byte(manifests))} {
		for _, selected := range [][2]string{{"apps/v1", "Deployment"}, {"argoproj.io/v1alpha1", "Rollout"}} {
			t.Run(name+"/"+selected[1], func(t *testing.T) {
				scanInfo := &cautils.ScanInfo{InputPatterns: []string{path}, ScanObject: scanObject(selected[0], selected[1], "prod", "web")}
				session := cautils.NewOPASessionObj(context.Background(), policies, nil, scanInfo, nil)
				k8sResources, allResources, _, _, err := handler.GetResources(context.Background(), session, scanInfo)
				require.NoError(t, err)
				scanned := map[string]struct{}{}
				for _, group := range k8sResources {
					for _, id := range group {
						scanned[allResources[id].GetKind()+"/"+allResources[id].GetName()] = struct{}{}
					}
				}
				assert.Equal(t, map[string]struct{}{selected[1] + "/web": {}}, scanned)
			})
		}
	}
}

func TestKindForRule(t *testing.T) {
	pods := reporthandling.RuleMatchObjects{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}
	deployments := reporthandling.RuleMatchObjects{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}}
	podRule := mockRule("pods", []reporthandling.RuleMatchObjects{pods, deployments}, "")
	rolloutRule := mockRule("rollouts", []reporthandling.RuleMatchObjects{pods, deployments,
		{APIGroups: []string{"argoproj.io"}, APIVersions: []string{"*"}, Resources: []string{"rollouts"}}}, "")
	deploymentRule := mockRule("deployments", []reporthandling.RuleMatchObjects{deployments}, "")
	rollout := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout",
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "app"}}}}},
	})

	assert.Equal(t, "Deployment", kindForRule(rollout, &podRule, reporthandling.ScopeFile))
	assert.Equal(t, "Rollout", kindForRule(rollout, &deploymentRule, reporthandling.ScopeFile))
	assert.Equal(t, "Rollout", kindForRule(rollout, &rolloutRule, reporthandling.ScopeFile), "the rule names the kind")
	assert.Equal(t, "Rollout", kindForRule(rollout, &podRule, reporthandling.ScopeCluster), "its Pods are scanned")
}
