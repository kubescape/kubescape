package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// preflightDryRunScan is a cluster dry run whose policy queries deployments,
// so preflight performs at least one access review.
func preflightDryRunScan(t *testing.T) (*cautils.ScanInfo, []cautils.PolicyIdentifier) {
	t.Helper()
	dir := t.TempDir()
	rule := reporthandling.PolicyRule{
		Rule: "package armo_builtins\n\ndeny[msga] { false }",
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"},
		}},
	}
	rule.Name = "queries-deployments"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{{ControlID: "C-LOCAL", Rules: []reporthandling.PolicyRule{rule}}}}
	framework.Name = "local-framework"
	frameworkBytes, err := json.Marshal(framework)
	require.NoError(t, err)
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		return path
	}
	scanInfo := &cautils.ScanInfo{
		UseFrom:        []string{write("framework.json", string(frameworkBytes))},
		ControlsInputs: write("controls-inputs.json", `{}`),
		UseExceptions:  write("exceptions.json", `[]`),
		AttackTracks:   write("attack-tracks.json", `[]`),
		Local:          true,
		FrameworkScan:  true,
		DryRun:         true,
		ScanType:       cautils.ScanTypeFramework,
	}
	scanInfo.Submit.SetBool(false)
	return scanInfo, []cautils.PolicyIdentifier{{Identifier: framework.Name, Kind: apisv1.KindFramework}}
}

func preflightCluster(t *testing.T, allowed bool) *fake.Clientset {
	t.Helper()
	clientset := fakeCluster(t)
	discovery, ok := clientset.Discovery().(*fakediscovery.FakeDiscovery)
	require.True(t, ok)
	discovery.Resources = []*metav1.APIResourceList{{
		GroupVersion: "apps/v1",
		APIResources: []metav1.APIResource{{Name: "deployments", Namespaced: true, Kind: "Deployment"}},
	}}
	clientset.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		review := &authorizationv1.SelfSubjectAccessReview{
			ObjectMeta: metav1.ObjectMeta{Name: "preflight"},
			Status:     authorizationv1.SubjectAccessReviewStatus{Allowed: allowed, Denied: !allowed},
		}
		return true, review, nil
	})
	return clientset
}

// TestScanWithOutcome_SuccessfulDryRunIsNotPartial pins that a dry run which
// passes preflight does not report ScanPartial: nothing was collected or
// evaluated, so it must not look like a finalized partial result.
func TestScanWithOutcome_SuccessfulDryRunIsNotPartial(t *testing.T) {
	preflightCluster(t, true)
	scanInfo, policies := preflightDryRunScan(t)

	outcome := NewKubescape(context.Background()).ScanWithOutcome(context.Background(), scanInfo, policies)

	require.NoError(t, outcome.Err)
	assert.Equal(t, ScanComplete, outcome.Completion)
	assert.Equal(t, ScanStage(""), outcome.Stage)
	assert.Nil(t, outcome.Results, "a successful dry run exposes no typed handler with data")

	legacy, err := NewKubescape(context.Background()).ScanContext(context.Background(), scanInfo, policies)
	require.NoError(t, err)
	require.NotNil(t, legacy)
	assert.NotNil(t, legacy.GetData(), "legacy ScanContext keeps the dry-run handler data")
}

// TestScanWithOutcome_DeniedDryRunIsFailed pins that a denied dry run is a
// failed outcome with no public handler and reports the preflight stage.
func TestScanWithOutcome_DeniedDryRunIsFailed(t *testing.T) {
	preflightCluster(t, false)
	scanInfo, policies := preflightDryRunScan(t)

	outcome := NewKubescape(context.Background()).ScanWithOutcome(context.Background(), scanInfo, policies)

	require.ErrorContains(t, outcome.Err, "dry-run:")
	assert.Equal(t, ScanFailed, outcome.Completion)
	assert.Equal(t, StagePreflight, outcome.Stage)
	assert.Nil(t, outcome.Results)

	legacy, err := NewKubescape(context.Background()).ScanContext(context.Background(), scanInfo, policies)
	require.ErrorContains(t, err, "dry-run:")
	require.NotNil(t, legacy)
	assert.NotNil(t, legacy.GetData(), "legacy ScanContext keeps the denied dry-run handler data")
}

// TestScanWithOutcome_InconclusiveDryRunIsFailed pins that a dry run whose
// access review could not be completed is not reported as a complete scan by
// the typed API, while legacy ScanContext keeps its non-fatal behavior.
func TestScanWithOutcome_InconclusiveDryRunIsFailed(t *testing.T) {
	clientset := preflightCluster(t, true)
	clientset.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver unavailable")
	})
	scanInfo, policies := preflightDryRunScan(t)

	outcome := NewKubescape(context.Background()).ScanWithOutcome(context.Background(), scanInfo, policies)

	require.ErrorContains(t, outcome.Err, "could not determine access")
	assert.Equal(t, ScanFailed, outcome.Completion)
	assert.Equal(t, StagePreflight, outcome.Stage)
	assert.Nil(t, outcome.Results)

	legacy, err := NewKubescape(context.Background()).ScanContext(context.Background(), scanInfo, policies)
	require.NoError(t, err, "legacy dry runs keep ignoring inconclusive access reviews")
	require.NotNil(t, legacy)
	assert.NotNil(t, legacy.GetData())
}

// TestScanWithOutcome_FailedOutcomeHidesLegacyHandler pins that the new API
// clears the handler on failure while ScanContext keeps its legacy return.
func TestScanWithOutcome_FailedOutcomeHidesLegacyHandler(t *testing.T) {
	fakeCluster(t)
	scanInfo, policies := localPolicyClusterScan(t)
	scanInfo.UseFrom = []string{filepath.Join(t.TempDir(), "missing-policy.json")}

	outcome := NewKubescape(context.Background()).ScanWithOutcome(context.Background(), scanInfo, policies)
	require.Error(t, outcome.Err)
	assert.Equal(t, ScanFailed, outcome.Completion)
	assert.Nil(t, outcome.Results)

	results, err := NewKubescape(context.Background()).ScanContext(context.Background(), scanInfo, policies)
	require.Error(t, err)
	assert.NotNil(t, results, "legacy ScanContext keeps returning its handler on failure")
}
