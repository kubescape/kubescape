package cautils

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildScanCoverage_EmptyInfoMap(t *testing.T) {
	coverage := BuildScanCoverage(nil, map[string][]string{"apps/v1/deployments": {"C-0001"}}, nil, nil, nil, nil)
	assert.Empty(t, coverage.FailedGVRPulls)
	assert.Empty(t, coverage.NotEvaluatedControls)
}

func TestBuildScanCoverage_NoFailedGVRs(t *testing.T) {
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {InnerStatus: apis.StatusPassed},
	}
	coverage := BuildScanCoverage(infoMap, map[string][]string{"networking.k8s.io/v1/networkpolicies": {"C-0001"}}, nil, nil, nil, nil)
	assert.Empty(t, coverage.FailedGVRPulls)
	assert.Empty(t, coverage.NotEvaluatedControls)
}

func TestBuildScanCoverage_MappedDiscoveryFailureIsNotEvaluated(t *testing.T) {
	const discoveryKey = "discovery:example.com/v1"
	coverage := BuildScanCoverage(
		nil,
		map[string][]string{discoveryKey: {"C-WIDGET"}},
		nil,
		[]PartialGVRPull{{GVR: discoveryKey, Selector: "discovery", Error: "forbidden"}},
		nil,
		nil)
	coverage.ComputeCoverageScore(1)

	assert.Empty(t, coverage.FailedGVRPulls, "the discovery error is already present in PartialGVRPulls")
	require.Len(t, coverage.PartialGVRPulls, 1)
	require.Len(t, coverage.NotEvaluatedControls, 1)
	assert.Equal(t, "C-WIDGET", coverage.NotEvaluatedControls[0].ControlID)
	assert.Equal(t, []string{discoveryKey}, coverage.NotEvaluatedControls[0].MissingGVRs)
	assert.Equal(t, 0, coverage.EvaluatedControls)
	assert.Zero(t, coverage.CoverageScore)
	assert.True(t, coverage.Degraded)
}

func TestBuildScanCoverage_DiscoveryFailureWithSuccessfulDependencyRemainsEvaluated(t *testing.T) {
	const discoveryKey = "discovery:example.com/v1"
	coverage := BuildScanCoverage(
		nil,
		map[string][]string{
			discoveryKey:           {"C-MIXED"},
			"other.com/v1/gadgets": {"C-MIXED"},
		},
		nil,
		[]PartialGVRPull{{GVR: discoveryKey, Selector: "discovery", Error: "forbidden"}},
		nil,
		nil)

	assert.Empty(t, coverage.NotEvaluatedControls)
	assert.Empty(t, coverage.FailedGVRPulls)
}

func TestBuildScanCoverage_UnmappedDiscoveryFailureDoesNotInventControlDependency(t *testing.T) {
	coverage := BuildScanCoverage(
		nil,
		map[string][]string{"other.com/v1/gadgets": {"C-GADGET"}},
		nil,
		[]PartialGVRPull{{GVR: "discovery:example.com/v1", Selector: "discovery", Error: "forbidden"}},
		nil,
		nil)

	assert.Empty(t, coverage.NotEvaluatedControls)
	assert.Empty(t, coverage.FailedGVRPulls)
}

func TestBuildScanCoverage_FailedGVRPopulated(t *testing.T) {
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {
			InnerStatus: apis.StatusSkipped,
			InnerInfo:   "RBAC denied",
		},
	}
	resourceToControlsMap := map[string][]string{
		"networking.k8s.io/v1/networkpolicies": {"C-0001"},
	}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)
	assert.Len(t, coverage.FailedGVRPulls, 1)
	assert.Equal(t, "networking.k8s.io/v1/networkpolicies", coverage.FailedGVRPulls[0].GVR)
	assert.Equal(t, "RBAC denied", coverage.FailedGVRPulls[0].Error)
	assert.Equal(t, []string{"C-0001"}, coverage.FailedGVRPulls[0].Controls)
}

func TestBuildScanCoverage_FailedGVRNamesInScopeControls(t *testing.T) {
	infoMap := map[string]apis.StatusInfo{
		"hostdata.kubescape.cloud/v1beta0/KubeletInfo": {InnerStatus: apis.StatusSkipped, InnerInfo: "operator only"},
	}
	resourceToControlsMap := map[string][]string{
		"hostdata.kubescape.cloud/v1beta0/KubeletInfo": {"C-0070", "C-0069", "C-0070", "C-0999"},
		"v1/pods": {"C-0057"},
	}
	inScope := map[string]struct{}{"C-0069": {}, "C-0070": {}, "C-0057": {}}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil, inScope)
	require.Len(t, coverage.FailedGVRPulls, 1)
	assert.Equal(t, []string{"C-0069", "C-0070"}, coverage.FailedGVRPulls[0].Controls, "sorted, unique, in scope only")
}

func TestBuildScanCoverage_NoResourceMap(t *testing.T) {
	// Without a resourceToControlsMap, we cannot distinguish GVR keys from
	// resource-id keys, so we return empty rather than risk false positives.
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {InnerStatus: apis.StatusSkipped},
	}
	coverage := BuildScanCoverage(infoMap, nil, nil, nil, nil, nil)
	assert.Empty(t, coverage.FailedGVRPulls)
}

func TestBuildScanCoverage_AllGVRsFailedControlNotEvaluated(t *testing.T) {
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies":      {InnerStatus: apis.StatusSkipped, InnerInfo: "RBAC denied"},
		"rbac.authorization.k8s.io/v1/clusterroles": {InnerStatus: apis.StatusSkipped, InnerInfo: "RBAC denied"},
	}
	resourceToControlsMap := map[string][]string{
		"networking.k8s.io/v1/networkpolicies":      {"C-0001", "C-0002"},
		"rbac.authorization.k8s.io/v1/clusterroles": {"C-0002"},
	}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)

	assert.Len(t, coverage.FailedGVRPulls, 2)

	// C-0001 depends on only networkpolicies which failed -> not evaluated
	// C-0002 depends on both which both failed -> not evaluated
	controlIDs := make(map[string][]string)
	for _, ne := range coverage.NotEvaluatedControls {
		controlIDs[ne.ControlID] = ne.MissingGVRs
	}
	assert.Contains(t, controlIDs, "C-0001")
	assert.Contains(t, controlIDs, "C-0002")
}

func TestBuildScanCoverage_IgnoresResourceLevelEvalSkips(t *testing.T) {
	// InfoMap is mixed-purpose: per-resource OPA eval skips use resource IDs
	// (e.g. "apps/v1/Deployment/default/my-app") as keys. These must NOT be
	// surfaced as failed GVR pulls.
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {InnerStatus: apis.StatusSkipped, InnerInfo: "RBAC denied"},
		"apps/v1/Deployment/default/my-app":    {InnerStatus: apis.StatusSkipped, InnerInfo: "rego eval failed"},
		"apps/v1/Deployment/default/other-app": {InnerStatus: apis.StatusSkipped, InnerInfo: "rego eval failed"},
	}
	resourceToControlsMap := map[string][]string{
		"networking.k8s.io/v1/networkpolicies": {"C-0001"},
		"apps/v1/deployments":                  {"C-0002"},
	}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)

	// Only the GVR-keyed entry should be in FailedGVRPulls
	assert.Len(t, coverage.FailedGVRPulls, 1)
	assert.Equal(t, "networking.k8s.io/v1/networkpolicies", coverage.FailedGVRPulls[0].GVR)

	// C-0001 should be flagged not-evaluated, C-0002 should not
	assert.Len(t, coverage.NotEvaluatedControls, 1)
	assert.Equal(t, "C-0001", coverage.NotEvaluatedControls[0].ControlID)
}

func TestBuildScanCoverage_DeterministicOrder(t *testing.T) {
	// Same input run multiple times should produce identical output order.
	infoMap := map[string]apis.StatusInfo{
		"z/v1/zthings": {InnerStatus: apis.StatusSkipped, InnerInfo: "denied"},
		"a/v1/athings": {InnerStatus: apis.StatusSkipped, InnerInfo: "denied"},
		"m/v1/mthings": {InnerStatus: apis.StatusSkipped, InnerInfo: "denied"},
	}
	resourceToControlsMap := map[string][]string{
		"z/v1/zthings": {"C-0003"},
		"a/v1/athings": {"C-0001"},
		"m/v1/mthings": {"C-0002"},
	}

	first := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)
	for range 10 {
		next := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)
		assert.Equal(t, first, next)
	}

	// FailedGVRPulls sorted by GVR
	assert.Equal(t, "a/v1/athings", first.FailedGVRPulls[0].GVR)
	assert.Equal(t, "m/v1/mthings", first.FailedGVRPulls[1].GVR)
	assert.Equal(t, "z/v1/zthings", first.FailedGVRPulls[2].GVR)
	// NotEvaluatedControls sorted by ControlID
	assert.Equal(t, "C-0001", first.NotEvaluatedControls[0].ControlID)
	assert.Equal(t, "C-0002", first.NotEvaluatedControls[1].ControlID)
	assert.Equal(t, "C-0003", first.NotEvaluatedControls[2].ControlID)
}

func TestBuildScanCoverage_PartialGVRFailureControlStillEvaluated(t *testing.T) {
	// C-0001 depends on two GVRs but only one failed -> should NOT appear in NotEvaluatedControls
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {InnerStatus: apis.StatusSkipped, InnerInfo: "RBAC denied"},
	}
	resourceToControlsMap := map[string][]string{
		"networking.k8s.io/v1/networkpolicies": {"C-0001"},
		"apps/v1/deployments":                  {"C-0001"},
	}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)

	assert.Len(t, coverage.FailedGVRPulls, 1)
	assert.Empty(t, coverage.NotEvaluatedControls)
}

func TestBuildScanCoverage_FailedGVRPullIsNotPhantomNotEvaluatedControl(t *testing.T) {
	// recordFailedQueryStatuses writes failed GVR pulls into InfoMap keyed by
	// GVR string using the same status pair as a timed-out control
	// (StatusSkipped + SubStatusNotEvaluated). Without resourceToControlsMap,
	// BuildScanCoverage must not surface this as a NotEvaluatedControl with the
	// GVR string as ControlID.
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {
			InnerStatus: apis.StatusSkipped,
			SubStatus:   apis.SubStatusNotEvaluated,
			InnerInfo:   "failed to list resources",
		},
	}
	coverage := BuildScanCoverage(infoMap, nil, nil, nil, nil, nil)

	for _, ne := range coverage.NotEvaluatedControls {
		assert.NotEqual(t, "networking.k8s.io/v1/networkpolicies", ne.ControlID)
	}
	assert.Empty(t, coverage.NotEvaluatedControls)
}

func TestComputeCoverageScore_FullCoverage(t *testing.T) {
	c := ScanCoverage{}
	c.ComputeCoverageScore(20)
	assert.Equal(t, float32(100), c.CoverageScore)
	assert.Equal(t, 20, c.EvaluatedControls)
	assert.Equal(t, 20, c.TotalControls)
	assert.False(t, c.Degraded)
}

func TestComputeCoverageScore_NotEvaluatedControlsReduceScore(t *testing.T) {
	c := ScanCoverage{
		NotEvaluatedControls: []NotEvaluatedControl{
			{ControlID: "C-0001"},
			{ControlID: "C-0002"},
		},
	}
	c.ComputeCoverageScore(10)
	assert.Equal(t, float32(80), c.CoverageScore)
	assert.Equal(t, 8, c.EvaluatedControls)
	assert.True(t, c.Degraded)
}

func TestComputeCoverageScore_PartialPullDiscount(t *testing.T) {
	c := ScanCoverage{
		PartialGVRPulls: []PartialGVRPull{
			{GVR: "/v1/pods", Selector: "metadata.namespace==prod"},
			{GVR: "core/v1/secrets", Selector: "metadata.name==s"},
		},
	}
	c.ComputeCoverageScore(10)
	// full control coverage minus 2 partial pulls * 2pp
	assert.Equal(t, float32(96), c.CoverageScore)
	assert.True(t, c.Degraded)
}

func TestComputeCoverageScore_PolicyDegradationDiscount(t *testing.T) {
	c := ScanCoverage{
		PolicyDegradations: []PolicyDegradation{
			{Component: "controlInputs", Reason: "network error"},
		},
	}
	c.ComputeCoverageScore(10)
	// full control coverage minus 1 degradation * 5pp
	assert.Equal(t, float32(95), c.CoverageScore)
	assert.True(t, c.Degraded)
}

func TestComputeCoverageScore_CombinedDiscountsClampedToZero(t *testing.T) {
	c := ScanCoverage{
		NotEvaluatedControls: []NotEvaluatedControl{{ControlID: "C-0001"}},
		PartialGVRPulls: []PartialGVRPull{
			{GVR: "/v1/pods", Selector: "a"},
		},
		PolicyDegradations: []PolicyDegradation{
			{Component: "exceptions", Reason: "forbidden"},
		},
	}
	c.ComputeCoverageScore(2)
	// 1/2 evaluated = 50, minus 2pp (partial) minus 5pp (degradation) = 43
	assert.Equal(t, float32(43), c.CoverageScore)
	assert.True(t, c.Degraded)
}

func TestComputeCoverageScore_ZeroControls(t *testing.T) {
	c := ScanCoverage{}
	c.ComputeCoverageScore(0)
	assert.Equal(t, float32(0), c.CoverageScore)
	assert.Equal(t, 0, c.EvaluatedControls)
	assert.True(t, c.Degraded)
}

func TestComputeCoverageScore_ZeroControlsWithPenalties(t *testing.T) {
	c := ScanCoverage{
		PolicyDegradations: []PolicyDegradation{
			{Component: "controlInputs", Reason: "network error"},
		},
	}
	c.ComputeCoverageScore(0)
	// 0 controls → base score 0, penalties cannot push it below 0
	assert.Equal(t, float32(0), c.CoverageScore)
	assert.True(t, c.Degraded)
}

func TestComputeCoverageScore_SilentFailedGVRReducesScore(t *testing.T) {
	// networkpolicies failed entirely, but C-0001 also depends on deployments
	// which succeeded, so it stays evaluated and is NOT in NotEvaluatedControls.
	// The failed GVR is therefore silent and must still reduce the score.
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {InnerStatus: apis.StatusSkipped, InnerInfo: "RBAC denied"},
	}
	resourceToControlsMap := map[string][]string{
		"networking.k8s.io/v1/networkpolicies": {"C-0001"},
		"apps/v1/deployments":                  {"C-0001"},
	}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)
	assert.Len(t, coverage.FailedGVRPulls, 1)
	assert.Empty(t, coverage.NotEvaluatedControls)

	coverage.ComputeCoverageScore(10)
	assert.Less(t, coverage.CoverageScore, float32(100))
	assert.True(t, coverage.Degraded)
}

func TestComputeCoverageScore_MixedDependencyFailedGVRIsCharged(t *testing.T) {
	// networkpolicies feeds C-0001 (alone) and C-0002 (alongside deployments).
	// networkpolicies fails: C-0001 is NotEvaluated (only GVR failed), while
	// C-0002 still evaluates via deployments. The failure is therefore silent
	// for C-0002 and must incur the 3pp penalty, not just the ratio loss from
	// C-0001 being NotEvaluated.
	infoMap := map[string]apis.StatusInfo{
		"networking.k8s.io/v1/networkpolicies": {InnerStatus: apis.StatusSkipped, InnerInfo: "RBAC denied"},
	}
	resourceToControlsMap := map[string][]string{
		"networking.k8s.io/v1/networkpolicies": {"C-0001", "C-0002"},
		"apps/v1/deployments":                  {"C-0002"},
	}
	coverage := BuildScanCoverage(infoMap, resourceToControlsMap, nil, nil, nil, nil)

	assert.Len(t, coverage.FailedGVRPulls, 1)
	assert.Len(t, coverage.NotEvaluatedControls, 1)
	assert.Equal(t, "C-0001", coverage.NotEvaluatedControls[0].ControlID)
	assert.Equal(t, 1, coverage.SilentFailedGVRCount)

	coverage.ComputeCoverageScore(10)
	// 9/10 evaluated = 90, minus 3pp for the silent failure on C-0002 = 87.
	assert.Equal(t, float32(87), coverage.CoverageScore)
	assert.True(t, coverage.Degraded)
}

func TestBuildScanCoverage_PartialGVRPullsPassedThrough(t *testing.T) {
	// Partial failures (GVR has some data, specific selector failed) must flow
	// into ScanCoverage.PartialGVRPulls so consumers can detect incomplete scans
	// without marking controls as NotEvaluated (the GVR still has partial data).
	partials := []PartialGVRPull{
		{GVR: "/v1/pods", Selector: "metadata.namespace==prod", Error: "RBAC denied for prod"},
		{GVR: "core/v1/secrets", Selector: "metadata.name==prod-secret", Error: "forbidden"},
	}
	coverage := BuildScanCoverage(nil, nil, nil, partials, nil, nil)

	assert.Len(t, coverage.PartialGVRPulls, 2)
	assert.Equal(t, "/v1/pods", coverage.PartialGVRPulls[0].GVR)
	assert.Equal(t, "metadata.namespace==prod", coverage.PartialGVRPulls[0].Selector)
	assert.Contains(t, coverage.PartialGVRPulls[0].Error, "RBAC denied")
	assert.Empty(t, coverage.FailedGVRPulls)
	assert.Empty(t, coverage.NotEvaluatedControls)
}

func TestBuildScanCoverage_HostSensorConversionPartial(t *testing.T) {
	// A host-sensor conversion gap (some node envelopes unreadable) must
	// surface as partialGVRPulls — never as a total pull failure and never
	// as a not-evaluated control, since the readable subset was evaluated.
	partials := []PartialGVRPull{
		{GVR: "hostdata.kubescape.io/v1beta0/kubeletinfos", Selector: "conversion", Error: "node-agent reported 2 KubeletInfo but only 1 could be read"},
	}
	coverage := BuildScanCoverage(nil, map[string][]string{
		"hostdata.kubescape.io/v1beta0/kubeletinfos": {"C-0267"},
	}, nil, partials, nil, nil)

	require.Len(t, coverage.PartialGVRPulls, 1)
	assert.Equal(t, "conversion", coverage.PartialGVRPulls[0].Selector)
	assert.Empty(t, coverage.FailedGVRPulls)
	assert.Empty(t, coverage.NotEvaluatedControls)
}

func TestBuildScanCoverage_SortsPartialGVRPullsWithoutMutatingInput(t *testing.T) {
	partials := []PartialGVRPull{
		{GVR: "apps/v1/deployments", Selector: "metadata.namespace==b", Error: "z error"},
		{GVR: "apps/v1/deployments", Selector: "metadata.namespace==b", Error: "a error"},
		{GVR: "apps/v1/deployments", Selector: "metadata.namespace==a", Error: "forbidden"},
		{GVR: "/v1/pods", Selector: "metadata.namespace==z", Error: "denied"},
	}
	original := append([]PartialGVRPull(nil), partials...)

	coverage := BuildScanCoverage(nil, nil, nil, partials, nil, nil)

	assert.Equal(t, []PartialGVRPull{
		{GVR: "/v1/pods", Selector: "metadata.namespace==z", Error: "denied"},
		{GVR: "apps/v1/deployments", Selector: "metadata.namespace==a", Error: "forbidden"},
		{GVR: "apps/v1/deployments", Selector: "metadata.namespace==b", Error: "a error"},
		{GVR: "apps/v1/deployments", Selector: "metadata.namespace==b", Error: "z error"},
	}, coverage.PartialGVRPulls)
	assert.Equal(t, original, partials)
}

func TestComputeCoverageScore_Float32PrecisionLoss(t *testing.T) {
	// 53 out of 100 evaluated controls: float32(53)/float32(100)*100
	// evaluates to 52.999996 internally, but Float32ToIntFloor snaps it
	// back to 53 so the displayed score is correct.
	c := ScanCoverage{
		NotEvaluatedControls: makeNotEvaluatedControls(47),
	}
	c.ComputeCoverageScore(100)
	assert.Equal(t, 53, Float32ToIntFloor(c.CoverageScore))
}

func makeNotEvaluatedControls(n int) []NotEvaluatedControl {
	ne := make([]NotEvaluatedControl, n)
	for i := range ne {
		ne[i] = NotEvaluatedControl{ControlID: string(rune('A' + i))}
	}
	return ne
}

func irrelevantControl(id string) reportsummary.ControlSummary {
	return reportsummary.ControlSummary{
		ControlID: id,
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusPassed,
			SubStatus:   apis.SubStatusIrrelevant,
		},
	}
}

func evaluatedControl(id string) reportsummary.ControlSummary {
	c := reportsummary.ControlSummary{
		ControlID: id,
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusFailed,
		},
	}
	c.ResourceIDs.Append(apis.StatusFailed, "resource-1")
	return c
}

// irrelevantControlWithResources carries the Irrelevant sub-status but still
// lists a matched resource, the shape a passed-and-irrelevant control cannot
// actually take in a real report. It exists to prove DetectVacuousFrameworks
// checks the resource count in addition to the sub-status.
func irrelevantControlWithResources(id string) reportsummary.ControlSummary {
	c := irrelevantControl(id)
	c.ResourceIDs.Append(apis.StatusPassed, "resource-1")
	return c
}

func TestDetectVacuousFrameworks_AllControlsIrrelevant(t *testing.T) {
	frameworks := []reportsummary.FrameworkSummary{
		{
			Name: "istio-security",
			Controls: reportsummary.ControlSummaries{
				"C-ISTIO-1": irrelevantControl("C-ISTIO-1"),
				"C-ISTIO-2": irrelevantControl("C-ISTIO-2"),
			},
		},
	}
	assert.Equal(t, []string{"istio-security"}, DetectVacuousFrameworks(frameworks))
}

func TestDetectVacuousFrameworks_MixedControlsNotFlagged(t *testing.T) {
	frameworks := []reportsummary.FrameworkSummary{
		{
			Name: "nsa",
			Controls: reportsummary.ControlSummaries{
				"C-0001": irrelevantControl("C-0001"),
				"C-0002": evaluatedControl("C-0002"),
			},
		},
	}
	assert.Empty(t, DetectVacuousFrameworks(frameworks))
}

func TestDetectVacuousFrameworks_IrrelevantWithResourcesNotFlagged(t *testing.T) {
	frameworks := []reportsummary.FrameworkSummary{
		{
			Name: "istio-security",
			Controls: reportsummary.ControlSummaries{
				"C-ISTIO-1": irrelevantControlWithResources("C-ISTIO-1"),
			},
		},
		{
			Name: "nsa",
			Controls: reportsummary.ControlSummaries{
				"C-0001": irrelevantControl("C-0001"),
			},
		},
	}
	assert.Equal(t, []string{"nsa"}, DetectVacuousFrameworks(frameworks))
}

func TestDetectVacuousFrameworks_EmptyFrameworkNotFlagged(t *testing.T) {
	frameworks := []reportsummary.FrameworkSummary{
		{Name: "empty", Controls: reportsummary.ControlSummaries{}},
	}
	assert.Empty(t, DetectVacuousFrameworks(frameworks))
}

func TestDetectVacuousFrameworks_OnlyVacuousFrameworksReturned(t *testing.T) {
	frameworks := []reportsummary.FrameworkSummary{
		{
			Name: "istio-security",
			Controls: reportsummary.ControlSummaries{
				"C-ISTIO-1": irrelevantControl("C-ISTIO-1"),
			},
		},
		{
			Name: "nsa",
			Controls: reportsummary.ControlSummaries{
				"C-0001": evaluatedControl("C-0001"),
			},
		},
	}
	assert.Equal(t, []string{"istio-security"}, DetectVacuousFrameworks(frameworks))
}

func TestNotEvaluatedControl_ReasonString(t *testing.T) {
	tests := []struct {
		name     string
		control  NotEvaluatedControl
		expected string
	}{
		{
			name: "explicit reason has precedence",
			control: NotEvaluatedControl{
				ControlID:   "C-0261",
				Reason:      "whole-cluster control C-0261 skipped by execution policy (policy: skip)",
				MissingGVRs: []string{"apps/v1/deployments"},
			},
			expected: "whole-cluster control C-0261 skipped by execution policy (policy: skip)",
		},
		{
			name: "missing GVRs formatted when reason empty",
			control: NotEvaluatedControl{
				ControlID:   "C-0001",
				MissingGVRs: []string{"apps/v1/deployments", "v1/pods"},
			},
			expected: "missing: apps/v1/deployments, v1/pods",
		},
		{
			name: "empty when neither is set",
			control: NotEvaluatedControl{
				ControlID: "C-0002",
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, tt.control.ReasonString())
		})
	}
}

func TestFilterResourceToControlsMap(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string][]string
		inScope  map[string]struct{}
		expected map[string][]string
	}{
		{
			name:     "nil input",
			input:    nil,
			inScope:  map[string]struct{}{"C-0001": {}},
			expected: nil,
		},
		{
			name:     "empty inScope returns input as-is",
			input:    map[string][]string{"/v1/pods": {"C-0001"}},
			inScope:  nil,
			expected: map[string][]string{"/v1/pods": {"C-0001"}},
		},
		{
			name: "filters out-of-scope controls and prunes empty GVRs",
			input: map[string][]string{
				"/v1/pods":                {"C-0001", "C-EXCLUDED"},
				"example.com/v1/crontabs": {"C-EXCLUDED"},
				"apps/v1/deployments":     {"C-0002"},
			},
			inScope: map[string]struct{}{
				"C-0001": {},
			},
			expected: map[string][]string{
				"/v1/pods": {"C-0001"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FilterResourceToControlsMap(tt.input, tt.inScope)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestBuildScanCoverage_ScopedToActiveControls(t *testing.T) {
	infoMap := map[string]apis.StatusInfo{
		"custom.io/v1/widgets": {
			InnerStatus: apis.StatusSkipped,
			InnerInfo:   "connection refused",
		},
	}
	resourceToControlsMap := map[string][]string{
		"/v1/pods":             {"C-PASS"},
		"custom.io/v1/widgets": {"C-EXCLUDED"},
	}
	timedOutControls := map[string]string{
		"C-TIMEOUT-EXCLUDED": "exceeded timeout",
	}

	t.Run("unconstrained includes all failures", func(t *testing.T) {
		coverage := BuildScanCoverage(infoMap, resourceToControlsMap, timedOutControls, nil, nil, nil)
		require.Len(t, coverage.FailedGVRPulls, 1)
		assert.Equal(t, "custom.io/v1/widgets", coverage.FailedGVRPulls[0].GVR)
		require.Len(t, coverage.NotEvaluatedControls, 2)
		assert.Equal(t, "C-EXCLUDED", coverage.NotEvaluatedControls[0].ControlID)
		assert.Equal(t, "C-TIMEOUT-EXCLUDED", coverage.NotEvaluatedControls[1].ControlID)
	})

	t.Run("scoped to passing control ignores excluded dependency and timeout failures", func(t *testing.T) {
		inScope := map[string]struct{}{
			"C-PASS": {},
		}
		coverage := BuildScanCoverage(infoMap, resourceToControlsMap, timedOutControls, nil, nil, nil, inScope)
		assert.Empty(t, coverage.FailedGVRPulls)
		assert.Empty(t, coverage.NotEvaluatedControls)

		coverage.ComputeCoverageScore(1)
		assert.Equal(t, 1, coverage.TotalControls)
		assert.Equal(t, 1, coverage.EvaluatedControls)
		assert.Equal(t, float32(100), coverage.CoverageScore)
		assert.False(t, coverage.Degraded)
	})

	t.Run("scoped to failing control captures its failure", func(t *testing.T) {
		inScope := map[string]struct{}{
			"C-EXCLUDED": {},
		}
		coverage := BuildScanCoverage(infoMap, resourceToControlsMap, timedOutControls, nil, nil, nil, inScope)
		require.Len(t, coverage.FailedGVRPulls, 1)
		assert.Equal(t, "custom.io/v1/widgets", coverage.FailedGVRPulls[0].GVR)
		require.Len(t, coverage.NotEvaluatedControls, 1)
		assert.Equal(t, "C-EXCLUDED", coverage.NotEvaluatedControls[0].ControlID)

		coverage.ComputeCoverageScore(1)
		assert.Equal(t, 1, coverage.TotalControls)
		assert.Equal(t, 0, coverage.EvaluatedControls)
		assert.Equal(t, float32(0), coverage.CoverageScore)
		assert.True(t, coverage.Degraded)
	})

	t.Run("filters partial pulls for excluded controls while preserving in-scope and unmapped", func(t *testing.T) {
		partialPulls := []PartialGVRPull{
			{GVR: "custom.io/v1/widgets", Selector: "app=widget", Error: "timeout"},
			{GVR: "/v1/pods", Selector: "tier=frontend", Error: "forbidden"},
			{GVR: "unmapped.io/v1/clusters", Selector: "", Error: "server error"},
		}

		inScope := map[string]struct{}{
			"C-PASS": {},
		}
		coverage := BuildScanCoverage(nil, resourceToControlsMap, nil, partialPulls, nil, nil, inScope)

		// custom.io/v1/widgets belongs only to C-EXCLUDED, so it must be dropped.
		// /v1/pods belongs to C-PASS (in-scope), so it must be preserved.
		// unmapped.io/v1/clusters has no mapped control, so it must be preserved.
		require.Len(t, coverage.PartialGVRPulls, 2)
		assert.Equal(t, "/v1/pods", coverage.PartialGVRPulls[0].GVR)
		assert.Equal(t, "unmapped.io/v1/clusters", coverage.PartialGVRPulls[1].GVR)

		// 2 partial pulls * 2 penalty = 4 points deducted from 100 -> 96
		coverage.ComputeCoverageScore(1)
		assert.Equal(t, float32(96), coverage.CoverageScore)
		assert.True(t, coverage.Degraded)
	})

	t.Run("partial pull for excluded control alone does not degrade scan", func(t *testing.T) {
		partialPulls := []PartialGVRPull{
			{GVR: "custom.io/v1/widgets", Selector: "app=widget", Error: "timeout"},
		}

		inScope := map[string]struct{}{
			"C-PASS": {},
		}
		coverage := BuildScanCoverage(nil, resourceToControlsMap, nil, partialPulls, nil, nil, inScope)
		assert.Empty(t, coverage.PartialGVRPulls)

		coverage.ComputeCoverageScore(1)
		assert.Equal(t, float32(100), coverage.CoverageScore)
		assert.False(t, coverage.Degraded)
	})
}

func TestFrameworkControlIDs(t *testing.T) {
	frameworks := []reportsummary.FrameworkSummary{
		{Name: "NSA", Controls: reportsummary.ControlSummaries{"C-0003": {}, "C-0001": {}}},
		{Name: "custom-rules", Controls: reportsummary.ControlSummaries{"C-0003": {}}},
		{Name: "custom-rules", Controls: reportsummary.ControlSummaries{"rule": {}}},
	}
	assert.Equal(t, [][]string{{"C-0001", "C-0003"}, {"C-0003"}, {"rule"}}, FrameworkControlIDs(frameworks))
}

func TestScanCoverage_SplitByControls(t *testing.T) {
	scope := func(ids ...string) map[string]struct{} {
		set := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			set[id] = struct{}{}
		}
		return set
	}
	// C-0001 only reads clusterroles, which could not be listed. C-0002 reads
	// them too, but was still evaluated through pods.
	coverage := BuildScanCoverage(
		map[string]apis.StatusInfo{
			"rbac.authorization.k8s.io/v1/clusterroles": {InnerStatus: apis.StatusSkipped, InnerInfo: "forbidden"},
		},
		map[string][]string{
			"rbac.authorization.k8s.io/v1/clusterroles": {"C-0001", "C-0002"},
			"/v1/pods": {"C-0002", "C-0003", "C-0004"},
		},
		nil, nil, nil, nil)
	coverage.ComputeCoverageScore(4)
	require.Equal(t, 3, coverage.EvaluatedControls)
	require.Equal(t, 1, coverage.SilentFailedGVRCount)

	t.Run("each set only counts the gaps that concern it", func(t *testing.T) {
		parts := coverage.SplitByControls([]map[string]struct{}{
			scope("C-0001", "C-0003"), scope("C-0002", "C-0003"), scope("C-0003", "C-0004"),
		})
		require.Len(t, parts, 3)

		unevaluated := parts[0]
		assert.Equal(t, 2, unevaluated.TotalControls)
		assert.Equal(t, 1, unevaluated.EvaluatedControls)
		assert.Zero(t, unevaluated.SilentFailedGVRCount, "the unevaluated control already accounts for the failed pull")
		assert.Equal(t, float32(50), unevaluated.CoverageScore)
		assert.True(t, unevaluated.Degraded)

		silent := parts[1]
		assert.Equal(t, 2, silent.EvaluatedControls)
		assert.Equal(t, 1, silent.SilentFailedGVRCount)
		assert.Equal(t, float32(97), silent.CoverageScore)
		assert.True(t, silent.Degraded)

		complete := parts[2]
		assert.Equal(t, 2, complete.TotalControls)
		assert.Equal(t, 2, complete.EvaluatedControls)
		assert.Equal(t, float32(100), complete.CoverageScore)
		assert.False(t, complete.Degraded)
		assert.Empty(t, complete.NotEvaluatedControls)
		assert.Empty(t, complete.FailedGVRPulls)
	})

	t.Run("a set of every control has the scan's own coverage", func(t *testing.T) {
		all := scope("C-0001", "C-0002", "C-0003", "C-0004")
		assert.Equal(t, []ScanCoverage{coverage}, coverage.SplitByControls([]map[string]struct{}{all}))
	})

	t.Run("a failed pull that concerns no set counts in every set", func(t *testing.T) {
		outside := coverage
		outside.NotEvaluatedControls = nil
		outside.FailedGVRPulls = []FailedGVRPull{{GVR: "/v1/secrets", Controls: []string{"C-0005"}}}
		for _, part := range outside.SplitByControls([]map[string]struct{}{scope("C-0001"), scope("C-0003")}) {
			assert.Equal(t, outside.FailedGVRPulls, part.FailedGVRPulls)
			assert.Equal(t, 1, part.EvaluatedControls)
			assert.Equal(t, float32(97), part.CoverageScore)
			assert.True(t, part.Degraded)
		}
	})

	t.Run("scan-wide gaps count in every set", func(t *testing.T) {
		withSkip := coverage
		withSkip.SkippedManifests = []SkippedManifest{{Path: "bad.yaml"}}
		parts := withSkip.SplitByControls([]map[string]struct{}{scope("C-0001", "C-0003"), scope("C-0003", "C-0004")})
		assert.Equal(t, float32(45), parts[0].CoverageScore)
		assert.Equal(t, float32(95), parts[1].CoverageScore)
		assert.True(t, parts[1].Degraded)
	})
}
