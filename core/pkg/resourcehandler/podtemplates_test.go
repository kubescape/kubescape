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

func TestKindForRule(t *testing.T) {
	pods := reporthandling.RuleMatchObjects{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}
	deployments := reporthandling.RuleMatchObjects{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}}
	podRule := mockRule("pods", []reporthandling.RuleMatchObjects{pods, deployments}, "")
	deploymentRule := mockRule("deployments", []reporthandling.RuleMatchObjects{deployments}, "")
	rollout := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout",
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "app"}}}}},
	})

	assert.Equal(t, "Deployment", kindForRule(rollout, &podRule, reporthandling.ScopeFile))
	assert.Equal(t, "Rollout", kindForRule(rollout, &deploymentRule, reporthandling.ScopeFile))
	assert.Equal(t, "Rollout", kindForRule(rollout, &podRule, reporthandling.ScopeCluster), "its Pods are scanned")
}
