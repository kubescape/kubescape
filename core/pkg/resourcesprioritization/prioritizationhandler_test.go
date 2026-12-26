package resourcesprioritization

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain keeps this package's tests away from the developer's own cache.
// NewResourcesPrioritizationHandler caches the attack tracks it loads in
// getter.DefaultLocalStore, ~/.kubescape by default, so without this every run
// replaced a real attack-tracks.json with the mock tracks below.
func TestMain(m *testing.M) {
	store, err := os.MkdirTemp("", "kubescape-resourcesprioritization-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	getter.DefaultLocalStore = store
	code := m.Run()
	_ = os.RemoveAll(store)
	os.Exit(code)
}

// useTempLocalStore points the shared policy cache at an empty directory for
// the rest of the test and returns that directory.
func useTempLocalStore(t *testing.T) string {
	t.Helper()
	original := getter.DefaultLocalStore
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() { getter.DefaultLocalStore = original })
	return getter.DefaultLocalStore
}

type AttackTracksGetterMock struct{}

func (mock *AttackTracksGetterMock) GetAttackTracks() ([]v1alpha1.AttackTrack, error) {
	mock_1 := v1alpha1.GetAttackTrackMock(v1alpha1.AttackTrackStep{
		Name: "A",
		SubSteps: []v1alpha1.AttackTrackStep{
			{
				Name: "B",
				SubSteps: []v1alpha1.AttackTrackStep{
					{
						Name: "C",
					},
					{
						Name: "D",
					},
				},
			},
			{
				Name: "E",
			},
		},
	})

	mock_2 := v1alpha1.GetAttackTrackMock(v1alpha1.AttackTrackStep{
		Name: "Z",
	})
	mock_3 := v1alpha1.GetAttackTrackMock(v1alpha1.AttackTrackStep{})
	m1 := mock_1.(*v1alpha1.AttackTrack)
	m2 := mock_2.(*v1alpha1.AttackTrack)
	m3 := mock_3.(*v1alpha1.AttackTrack)
	m2.Metadata["name"] = "TestAttackTrack_2"
	m3.Metadata["name"] = "TestAttackTrack_3"
	return []v1alpha1.AttackTrack{*m1, *m2, *m3}, nil
}

func ControlMock(id string, baseScore float32, tags, categories []string) reporthandling.Control {
	return ControlMockForAttackTrack(id, baseScore, tags, "TestAttackTrack", categories)
}

// ControlMockForAttackTrack is ControlMock with the attack track name
// parameterized, so a test can build a control that maps into a DIFFERENT
// attack track than the hardcoded "TestAttackTrack" every other mock control
// uses -- needed to exercise a resource matching more than one attack track
// at once (see TestResourcesPrioritizationHandler_PrioritizeResources_MultipleAttackTracks).
func ControlMockForAttackTrack(id string, baseScore float32, tags []string, attackTrack string, categories []string) reporthandling.Control {
	return reporthandling.Control{
		ControlID: id,
		BaseScore: baseScore,
		PortalBase: armotypes.PortalBase{
			Attributes: map[string]any{
				"controlTypeTags": tags,
				"attackTracks": []reporthandling.AttackTrackCategories{
					{
						AttackTrack: attackTrack,
						Categories:  categories,
					},
				},
			},
		},
	}
}

func OPASessionObjMock(allPoliciesControls map[string]reporthandling.Control, mockResults map[string]resourcesresults.Result, mockControlsSummary map[string]reportsummary.ControlSummary, mockAllResources map[string]workloadinterface.IMetadata) *cautils.OPASessionObj {
	mock := cautils.NewOPASessionObjMock()
	mock.Report.SummaryDetails.Controls = mockControlsSummary
	mock.ResourcesResult = mockResults
	mock.AllResources = mockAllResources
	mock.AllPolicies = cautils.NewPolicies()
	mock.AllPolicies.Controls = allPoliciesControls

	return mock
}

func WorkloadMockWithKind(kind string) workloadinterface.IMetadata {
	raw := fmt.Sprintf(`{"apiVersion":"v1","kind":"%s","metadata":{"name":"mock-%s"}}`, kind, kind)
	w, err := workloadinterface.NewWorkload([]byte(raw))
	if err != nil {
		panic(fmt.Sprintf("failed to create workload mock: %v", err))
	}
	return w
}

func DeploymentWorkloadMock(replicas int) workloadinterface.IMetadata {
	var deploymentMock = fmt.Sprintf(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"privileged-deployment","labels":{"app":"nginx"}},"spec":{"replicas":%v,"selector":{"matchLabels":{"app":"nginx"}},"template":{"metadata":{"labels":{"app":"nginx"}},"spec":{"containers":[{"name":"nginx","image":"nginx:1.18.0","ports":[{"containerPort":80}],"securityContext":{"privileged":true}}]}}}}`, replicas)
	w, err := workloadinterface.NewWorkload([]byte(deploymentMock))
	if err != nil {
		panic(fmt.Sprintf("failed to create deployment workload mock: %v", err))
	}
	return w
}

func ResourceAssociatedControlMock(controlID string, status apis.ScanningStatus) resourcesresults.ResourceAssociatedControl {
	control := resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Name: "Test", Status: status},
		},
	}
	control.SetStatus(reporthandling.Control{})
	return control
}

func TestNewResourcesPrioritizationHandler(t *testing.T) {
	handler, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)
	assert.NoError(t, err)
	assert.Len(t, handler.attackTracks, 3)
	assert.Equal(t, handler.attackTracks[0].GetName(), "TestAttackTrack")
	assert.Equal(t, handler.attackTracks[1].GetName(), "TestAttackTrack_2")
	assert.Equal(t, handler.attackTracks[2].GetName(), "TestAttackTrack_3")
	assert.True(t, handler.GetPodTemplateFallback())
	assert.Equal(t, DefaultSupportedKinds(), handler.GetSupportedKinds())
}

// The attack-tracks file of an artifacts directory (--use-artifacts-from) is
// read through a LoadPolicy, which opts out of the shared disk fallback the
// same way it does for frameworks and controls. The scan still uses the file's
// tracks, but the fallback a later offline scan reads must stay as it was.
func TestNewResourcesPrioritizationHandler_LocalSourcePreservesSharedFallback(t *testing.T) {
	cachePath := filepath.Join(useTempLocalStore(t), cautils.LocalAttackTracksFilename)
	rollingFallback := []byte(`[{"metadata":{"name":"rolling-fallback"}}]`)
	require.NoError(t, os.WriteFile(cachePath, rollingFallback, 0o600))

	tracks, err := (&AttackTracksGetterMock{}).GetAttackTracks()
	require.NoError(t, err)
	localFile := filepath.Join(t.TempDir(), cautils.LocalAttackTracksFilename)
	require.NoError(t, getter.SaveInFile(tracks, localFile))

	handler, err := NewResourcesPrioritizationHandler(context.Background(), getter.NewLoadPolicy([]string{localFile}), false)
	require.NoError(t, err)
	assert.Len(t, handler.attackTracks, 3, "the current scan must still use the local attack tracks")

	after, err := os.ReadFile(cachePath)
	require.NoError(t, err)
	assert.Equal(t, string(rollingFallback), string(after),
		"a local attack-tracks file must not replace the shared rolling fallback")
}

// A source that does not opt out, such as the latest release or the cloud
// backend, keeps refreshing the fallback.
func TestNewResourcesPrioritizationHandler_DefaultSourceRefreshesSharedFallback(t *testing.T) {
	cachePath := filepath.Join(useTempLocalStore(t), cautils.LocalAttackTracksFilename)

	_, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)
	require.NoError(t, err)

	cached, err := getter.NewLoadPolicy([]string{cachePath}).GetAttackTracks()
	require.NoError(t, err, "the attack tracks must still be cached for a later offline scan")
	assert.Len(t, cached, 3)
}

func TestResourcesPrioritizationHandler_PrioritizeResources(t *testing.T) {
	tests := []struct {
		name                     string
		allPoliciesControls      map[string]reporthandling.Control
		results                  map[string]resourcesresults.Result
		controls                 map[string]reportsummary.ControlSummary
		resources                map[string]workloadinterface.IMetadata
		expectedScores           map[string]float64
		expectedSeverity         map[string]int
		expectedControlsInVector map[string][]string
	}{
		{
			name: "non-empty report",
			allPoliciesControls: map[string]reporthandling.Control{
				"C-001": ControlMock("C-001", 3, []string{"security"}, []string{"D"}),
				"C-002": ControlMock("C-002", 4, []string{"security"}, []string{"B", "C"}),
				"C-003": ControlMock("C-003", 10, []string{"security", "compliance"}, []string{"E"}),
			},
			results: map[string]resourcesresults.Result{
				"resource1": {
					AssociatedControls: []resourcesresults.ResourceAssociatedControl{
						ResourceAssociatedControlMock("C-001", apis.StatusFailed),
						ResourceAssociatedControlMock("C-002", apis.StatusFailed),
					},
				},
				"resource2": {
					AssociatedControls: []resourcesresults.ResourceAssociatedControl{
						ResourceAssociatedControlMock("C-001", apis.StatusFailed),
						ResourceAssociatedControlMock("C-002", apis.StatusFailed),
						ResourceAssociatedControlMock("C-003", apis.StatusPassed),
					},
				},
				"resource3": {
					AssociatedControls: []resourcesresults.ResourceAssociatedControl{
						ResourceAssociatedControlMock("C-001", apis.StatusPassed),
						ResourceAssociatedControlMock("C-002", apis.StatusPassed),
						ResourceAssociatedControlMock("C-003", apis.StatusFailed),
					},
				},
			},
			controls: map[string]reportsummary.ControlSummary{
				"C-001": {
					ControlID:   "C-001",
					ScoreFactor: 3,
				},
				"C-002": {
					ControlID:   "C-002",
					ScoreFactor: 4,
				},
				"C-003": {
					ControlID:   "C-003",
					ScoreFactor: 10,
				},
			},
			resources: map[string]workloadinterface.IMetadata{
				"resource1": DeploymentWorkloadMock(20),
				"resource2": DeploymentWorkloadMock(1),
				"resource3": DeploymentWorkloadMock(1),
			},
			expectedScores: map[string]float64{
				"resource1": float64(84),
				"resource2": float64(30.8),
				"resource3": float64(11),
			},
			expectedSeverity: map[string]int{
				"resource1": apis.SeverityMedium,
				"resource2": apis.SeverityMedium,
				"resource3": apis.SeverityCritical,
			},
			expectedControlsInVector: map[string][]string{
				"resource1": {"C-002", "C-002", "C-002", "C-001"},
				"resource2": {"C-002", "C-002", "C-002", "C-001"},
				"resource3": {"C-003"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, _ := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)
			sessionObj := OPASessionObjMock(tt.allPoliciesControls, tt.results, tt.controls, tt.resources)
			err := handler.PrioritizeResources(sessionObj)
			assert.NoError(t, err, "expected to have no errors in PrioritizeResources()")

			assert.Equalf(t, len(tt.results), len(sessionObj.ResourcesPrioritized), "expected prioritized resources to be not empty")
			for rId, resource := range sessionObj.ResourcesPrioritized {
				expectedScore := tt.expectedScores[rId]
				assert.InDeltaf(t, expectedScore, resource.GetScore(), 0.01, "expected score of resourceID '%s' to be '%v', got '%v'", rId, expectedScore, resource.GetScore())

				expectedSeverity := tt.expectedSeverity[rId]
				assert.Equalf(t, expectedSeverity, resource.GetSeverity(), "expected severity of resourceID '%s' to be '%v', got '%v'", rId, expectedSeverity, resource.GetSeverity())

				expectedControlIDs := tt.expectedControlsInVector[rId]
				assert.ElementsMatchf(t, expectedControlIDs, resource.ListControlsIDs(), "expected controls of resourceID '%s' to be '%v', got '%v'", rId, expectedControlIDs, resource.ListControlsIDs())
			}
		})
	}
}

// TestResourcesPrioritizationHandler_PriorityVectorOrderIsStable pins the order
// of a resource's priority vectors. Several failed controls sharing one attack
// track step each become a vector, listed in the order the failed control IDs
// reach the attack track lookup. Those IDs come from a map, so without sorting
// them the vectors came out in a different order from one identical scan to
// the next, and so did the priorityVector of the JSON and SARIF reports.
func TestResourcesPrioritizationHandler_PriorityVectorOrderIsStable(t *testing.T) {
	ids := []string{"C-007", "C-002", "C-005", "C-001", "C-006", "C-003", "C-004"}
	policies := make(map[string]reporthandling.Control, len(ids))
	summaries := make(map[string]reportsummary.ControlSummary, len(ids))
	associated := make([]resourcesresults.ResourceAssociatedControl, 0, len(ids))
	for _, id := range ids {
		policies[id] = ControlMock(id, 5, []string{"security"}, []string{"E"})
		summaries[id] = reportsummary.ControlSummary{ControlID: id, ScoreFactor: 5}
		associated = append(associated, ResourceAssociatedControlMock(id, apis.StatusFailed))
	}
	want := []string{"C-001", "C-002", "C-003", "C-004", "C-005", "C-006", "C-007"}

	for run := range 20 {
		handler, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)
		require.NoError(t, err)
		sessionObj := OPASessionObjMock(policies,
			map[string]resourcesresults.Result{"resource": {AssociatedControls: slices.Clone(associated)}},
			summaries,
			map[string]workloadinterface.IMetadata{"resource": DeploymentWorkloadMock(1)})
		require.NoError(t, handler.PrioritizeResources(sessionObj))

		prioritized, ok := sessionObj.ResourcesPrioritized["resource"]
		require.True(t, ok)
		require.Equalf(t, want, prioritized.ListControlsIDs(), "run %d: priority vectors are not in control ID order", run)
	}
}

// TestResourcesPrioritizationHandler_PrioritizeResources_MultipleAttackTracks
// is the direct regression test for the bug this fixes: a resource whose
// failed controls span TWO different attack tracks ("TestAttackTrack" and
// "TestAttackTrack_2") must have both attack tracks recorded in
// ResourceAttackTracks, not just whichever one handler.attackTracks happened
// to visit last. The resource's score already correctly aggregated
// contributions from every matching attack track before this fix -- only the
// map used to build the printed --print-attack-tree output silently dropped
// all but one.
func TestResourcesPrioritizationHandler_PrioritizeResources_MultipleAttackTracks(t *testing.T) {
	allPoliciesControls := map[string]reporthandling.Control{
		// Maps into "TestAttackTrack" category "D", same as the other tests.
		"C-001": ControlMock("C-001", 3, []string{"security"}, []string{"D"}),
		// Maps into "TestAttackTrack_2", whose only step is named "Z".
		"C-100": ControlMockForAttackTrack("C-100", 5, []string{"security"}, "TestAttackTrack_2", []string{"Z"}),
	}
	results := map[string]resourcesresults.Result{
		"resource1": {
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedControlMock("C-001", apis.StatusFailed),
				ResourceAssociatedControlMock("C-100", apis.StatusFailed),
			},
		},
	}
	controls := map[string]reportsummary.ControlSummary{
		"C-001": {ControlID: "C-001", ScoreFactor: 3},
		"C-100": {ControlID: "C-100", ScoreFactor: 5},
	}
	resources := map[string]workloadinterface.IMetadata{
		"resource1": DeploymentWorkloadMock(1),
	}

	// buildResourcesMap: true is required to populate ResourceAttackTracks at
	// all -- every other test in this file passes false and never touches
	// this map.
	handler, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, true)
	assert.NoError(t, err)

	sessionObj := OPASessionObjMock(allPoliciesControls, results, controls, resources)
	err = handler.PrioritizeResources(sessionObj)
	assert.NoError(t, err)

	tracks, ok := sessionObj.ResourceAttackTracks["resource1"]
	if !assert.True(t, ok, "resource1 must have an entry in ResourceAttackTracks") {
		return
	}
	if !assert.Len(t, tracks, 2, "resource1 matched two distinct attack tracks and both must be recorded, not just the last one visited") {
		return
	}

	names := []string{tracks[0].GetName(), tracks[1].GetName()}
	assert.ElementsMatch(t, []string{"TestAttackTrack", "TestAttackTrack_2"}, names)
}

func RolloutWorkloadMock(replicas int) workloadinterface.IMetadata {
	var rolloutMock = fmt.Sprintf(`{"apiVersion":"argoproj.io/v1alpha1","kind":"Rollout","metadata":{"name":"vulnerable-rollout","namespace":"default"},"spec":{"replicas":%v,"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.18.0","securityContext":{"privileged":true}}]}}}}`, replicas)
	w, err := workloadinterface.NewWorkload([]byte(rolloutMock))
	if err != nil {
		panic(fmt.Sprintf("failed to create rollout workload mock: %v", err))
	}
	return w
}

func TestResourcesPrioritizationHandler_isSupportedKind(t *testing.T) {
	handler := &ResourcesPrioritizationHandler{}
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Deployment")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Pod")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Node")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("DaemonSet")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("StatefulSet")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Job")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("CronJob")))
	assert.False(t, handler.isSupportedKind(nil))
	assert.False(t, handler.isSupportedKind(WorkloadMockWithKind("ConfigMap")))
	assert.False(t, handler.isSupportedKind(WorkloadMockWithKind("ServiceAccount")))
}

func TestResourcesPrioritizationHandler_ConfigurableSupportedKinds(t *testing.T) {
	handler := &ResourcesPrioritizationHandler{}

	// Default supported kinds check (unset slice)
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Deployment")))
	assert.False(t, handler.isSupportedKind(WorkloadMockWithKind("MyCustomKind")))

	// Add supported kind onto zero-value handler seeds DefaultSupportedKinds
	handler.AddSupportedKinds("MyCustomKind")
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("MyCustomKind")))
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Deployment")), "Deployment should remain supported after AddSupportedKinds on zero-value handler")

	// Override supported kinds
	handler.SetSupportedKinds([]string{"Rollout"})
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Rollout")))
	assert.Contains(t, handler.GetSupportedKinds(), "Rollout")

	// Defensive copy verification on GetSupportedKinds
	kinds := handler.GetSupportedKinds()
	kinds[0] = "MODIFIED"
	assert.NotEqual(t, "MODIFIED", handler.GetSupportedKinds()[0])

	defaultKinds := DefaultSupportedKinds()
	defaultKinds[0] = "MODIFIED"
	assert.NotEqual(t, "MODIFIED", DefaultSupportedKinds()[0])
}

func TestResourcesPrioritizationHandler_DynamicPodTemplateSpecFallback(t *testing.T) {
	handler := &ResourcesPrioritizationHandler{
		podTemplateFallback: true,
	}

	// ArgoCD Rollout with spec.template.spec.containers (not in supportedKinds list)
	rolloutWorkload := RolloutWorkloadMock(2)
	assert.True(t, handler.isSupportedKind(rolloutWorkload), "ArgoCD Rollout manifest with pod template spec should be dynamically detected")

	// Direct spec.containers branch for Pod-shaped custom workload
	podSpecRaw := `{"apiVersion":"v1","kind":"CustomPod","metadata":{"name":"custom-pod"},"spec":{"containers":[{"name":"app","image":"nginx"}]}}`
	customPod, err := workloadinterface.NewWorkload([]byte(podSpecRaw))
	assert.NoError(t, err)
	assert.True(t, handler.isSupportedKind(customPod), "Custom workload with direct spec.containers should be dynamically detected")

	// ConfigMap workload without pod template spec
	configMapYAML := `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"test-cm"},"data":{"key":"val"}}`
	cmWorkload, err := workloadinterface.NewWorkload([]byte(configMapYAML))
	assert.NoError(t, err)
	assert.False(t, handler.isSupportedKind(cmWorkload), "ConfigMap should not be detected as supported workload")
}

func TestResourcesPrioritizationHandler_PodTemplateFallbackKnobAndScope(t *testing.T) {
	handler := &ResourcesPrioritizationHandler{
		podTemplateFallback: true,
	}

	// Dynamic fallback runs when fallback is enabled
	rolloutWorkload := RolloutWorkloadMock(1)
	assert.True(t, handler.isSupportedKind(rolloutWorkload))

	// Narrow scope with SetSupportedKinds to only "Deployment"
	handler.SetSupportedKinds([]string{"Deployment"})

	// While fallback is true, Rollout is still prioritized due to pod template spec
	assert.True(t, handler.isSupportedKind(rolloutWorkload))

	// Turn fallback off
	handler.SetPodTemplateFallback(false)
	assert.False(t, handler.GetPodTemplateFallback())
	assert.False(t, handler.isSupportedKind(rolloutWorkload), "Rollout should be rejected when fallback is false and not in configured kinds")
	assert.True(t, handler.isSupportedKind(WorkloadMockWithKind("Deployment")), "Deployment should still be supported")

	// Explicitly empty supportedKinds with fallback off
	handler.SetSupportedKinds([]string{})
	assert.False(t, handler.isSupportedKind(WorkloadMockWithKind("Deployment")), "explicitly empty supported kinds should match no kind")
	assert.Empty(t, handler.GetSupportedKinds())

	// Reset to nil (unset -> default kinds)
	handler.SetSupportedKinds(nil)
	assert.Equal(t, DefaultSupportedKinds(), handler.GetSupportedKinds())
}

func TestResourcesPrioritizationHandler_PrioritizeCustomWorkload(t *testing.T) {
	handler, _ := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)

	allPoliciesControls := map[string]reporthandling.Control{
		"C-001": ControlMock("C-001", 3, []string{"security"}, []string{"D"}),
		"C-002": ControlMock("C-002", 4, []string{"security"}, []string{"B", "C"}),
	}
	results := map[string]resourcesresults.Result{
		"rollout1": {
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedControlMock("C-001", apis.StatusFailed),
				ResourceAssociatedControlMock("C-002", apis.StatusFailed),
			},
		},
	}
	controls := map[string]reportsummary.ControlSummary{
		"C-001": {ControlID: "C-001", ScoreFactor: 3},
		"C-002": {ControlID: "C-002", ScoreFactor: 4},
	}
	resources := map[string]workloadinterface.IMetadata{
		"rollout1": RolloutWorkloadMock(1),
	}

	sessionObj := OPASessionObjMock(allPoliciesControls, results, controls, resources)
	err := handler.PrioritizeResources(sessionObj)
	assert.NoError(t, err)
	assert.Len(t, sessionObj.ResourcesPrioritized, 1, "custom rollout workload should be prioritized")
	assert.Contains(t, sessionObj.ResourcesPrioritized, "rollout1")
}

// Reproduces the real scan pipeline where opaprocessor.removePodData calls
// workload.GetContainers() and writes []corev1.Container back via SetInMap
// before ResourcesPrioritizationHandler.PrioritizeResources runs.
func TestResourcesPrioritizationHandler_PrioritizeAfterTypedContainerCleanup(t *testing.T) {
	handler, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, true)
	require.NoError(t, err)

	rcRaw := `{"apiVersion":"v1","kind":"ReplicationController","metadata":{"name":"web-rc","namespace":"default"},"spec":{"replicas":2,"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}}}`
	rc, err := workloadinterface.NewWorkload([]byte(rcRaw))
	require.NoError(t, err)

	rollout := RolloutWorkloadMock(2)

	// Simulate opaprocessor.removePodData storing []corev1.Container into GetObject().
	for _, item := range []workloadinterface.IMetadata{rc, rollout} {
		wl := workloadinterface.NewWorkloadObj(item.GetObject())
		require.NotNil(t, wl)
		containers, cerr := wl.GetContainers()
		require.NoError(t, cerr)
		require.NotEmpty(t, containers)
		workloadinterface.SetInMap(wl.GetObject(), workloadinterface.PodSpec(wl.GetKind()), "containers", containers)
	}

	allPoliciesControls := map[string]reporthandling.Control{
		"C-001": ControlMock("C-001", 3, []string{"security"}, []string{"D"}),
	}
	results := map[string]resourcesresults.Result{
		rc.GetID(): {
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedControlMock("C-001", apis.StatusFailed),
			},
		},
		rollout.GetID(): {
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedControlMock("C-001", apis.StatusFailed),
			},
		},
	}
	controls := map[string]reportsummary.ControlSummary{
		"C-001": {ControlID: "C-001", ScoreFactor: 3},
	}
	resources := map[string]workloadinterface.IMetadata{
		rc.GetID():      rc,
		rollout.GetID(): rollout,
	}

	sessionObj := OPASessionObjMock(allPoliciesControls, results, controls, resources)
	require.NoError(t, handler.PrioritizeResources(sessionObj))

	assert.Contains(t, sessionObj.ResourcesPrioritized, rc.GetID(), "ReplicationController must remain prioritized after typed container slice cleanup")
	assert.Contains(t, sessionObj.ResourcesPrioritized, rollout.GetID(), "Rollout must remain prioritized after typed container slice cleanup")
	assert.Contains(t, sessionObj.ResourceAttackTracks, rc.GetID(), "ReplicationController must appear in attack tracks")
	assert.Contains(t, sessionObj.ResourceAttackTracks, rollout.GetID(), "Rollout must appear in attack tracks")
}

type AttackTrackControlsLookupMock struct {
	lookup map[string]map[string][]v1alpha1.IAttackTrackControl
}

func (mock *AttackTrackControlsLookupMock) GetAssociatedControls(attackTrack, category string) []v1alpha1.IAttackTrackControl {
	return mock.lookup[attackTrack][category]
}

func (mock *AttackTrackControlsLookupMock) HasAssociatedControls(attackTrack string) bool {
	return len(mock.lookup[attackTrack]) > 0
}

type AttackTrackControlMock struct {
	id         string
	baseScore  float64
	categories []string
}

func (mock *AttackTrackControlMock) GetControlId() string {
	return mock.id
}

func (mock *AttackTrackControlMock) GetScore() float64 {
	return mock.baseScore
}

func (mock *AttackTrackControlMock) GetAttackTrackCategories(attackTrack string) []string {
	return mock.categories
}

func (mock *AttackTrackControlMock) GetControlTypeTags() []string {
	return []string{"security"}
}

func (mock *AttackTrackControlMock) GetSeverity() int {
	return 0
}

func NewAttackTrackControlsLookupMock() *AttackTrackControlsLookupMock {
	return &AttackTrackControlsLookupMock{
		lookup: map[string]map[string][]v1alpha1.IAttackTrackControl{
			"A": {
				"security": {
					&AttackTrackControlMock{id: "C-001", baseScore: 3, categories: []string{"D"}},
					&AttackTrackControlMock{id: "C-002", baseScore: 4, categories: []string{"B", "C"}},
				},
				"compliance": {
					&AttackTrackControlMock{id: "C-003", baseScore: 10, categories: []string{"E"}},
				},
			},
		},
	}
}

func TestResourcesPrioritizationHandler_copyAttackTrack(t *testing.T) {
	handler := &ResourcesPrioritizationHandler{}
	type args struct {
		attackTrack v1alpha1.IAttackTrack
		lookup      v1alpha1.IAttackTrackControlsLookup
	}
	tests := []struct {
		name string
		args args
		want v1alpha1.IAttackTrack
	}{
		{
			name: "copy attack track",
			args: args{
				attackTrack: v1alpha1.GetAttackTrackMock(v1alpha1.AttackTrackStep{
					Name: "A",
					SubSteps: []v1alpha1.AttackTrackStep{
						{
							Name: "B",
							SubSteps: []v1alpha1.AttackTrackStep{
								{
									Name: "C",
								},
								{
									Name: "D",
								},
							},
						},
						{
							Name: "E",
						},
					},
				}),
				lookup: NewAttackTrackControlsLookupMock(),
			},
			want: v1alpha1.GetAttackTrackMock(v1alpha1.AttackTrackStep{
				Name: "A",
				SubSteps: []v1alpha1.AttackTrackStep{
					{
						Name: "B",
						SubSteps: []v1alpha1.AttackTrackStep{
							{
								Name:     "C",
								Controls: []v1alpha1.IAttackTrackControl{},
							},
							{
								Name:     "D",
								Controls: []v1alpha1.IAttackTrackControl{},
							},
						},
					},
					{
						Name:     "E",
						Controls: []v1alpha1.IAttackTrackControl{},
					},
				},
			}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := handler.copyAttackTrack(tt.args.attackTrack, tt.args.lookup); got == tt.want {
				t.Errorf("ResourcesPrioritizationHandler.copyAttackTrack() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestResourcesPrioritizationHandler_PrioritizeResources_NilReport(t *testing.T) {
	handler, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)
	assert.NoError(t, err)

	allPoliciesControls := map[string]reporthandling.Control{
		"C-001": ControlMock("C-001", 3, []string{"security"}, []string{"D"}),
	}
	results := map[string]resourcesresults.Result{
		"resource1": {
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				ResourceAssociatedControlMock("C-001", apis.StatusFailed),
			},
		},
	}
	resources := map[string]workloadinterface.IMetadata{
		"resource1": DeploymentWorkloadMock(1),
	}

	sessionObj := OPASessionObjMock(allPoliciesControls, results, nil, resources)
	sessionObj.Report = nil

	assert.NotPanics(t, func() {
		err = handler.PrioritizeResources(sessionObj)
	})
	assert.NoError(t, err)
	assert.NotEmpty(t, sessionObj.ResourcesPrioritized)
}

func TestResourcesPrioritizationHandler_PrioritizeResources_NilSession(t *testing.T) {
	handler, err := NewResourcesPrioritizationHandler(context.Background(), &AttackTracksGetterMock{}, false)
	assert.NoError(t, err)

	assert.NotPanics(t, func() {
		err = handler.PrioritizeResources(nil)
	})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expected sessionObj to not be nil")
}

func TestFrameworkScopedPrioritization(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mitreControl string
		want         bool
	}{
		{name: "NSA only"},
		{name: "partial coverage", mitreControl: "C-0034", want: true},
		{name: "unrelated framework", mitreControl: "C-0286"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := ResourceAssociatedControlMock("C-0034", apis.StatusFailed)
			control.ResourceAssociatedRules[0].Exception = []armotypes.PostureExceptionPolicy{{PosturePolicies: []armotypes.PosturePolicy{{FrameworkName: "NSA", ControlID: "C-0034", RuleName: "Test"}}}}
			summary := reportsummary.ControlSummaries{"C-0034": {ControlID: "C-0034", ScoreFactor: 10}}
			session := OPASessionObjMock(map[string]reporthandling.Control{"C-0034": ControlMock("C-0034", 10, []string{"security"}, []string{"E"})}, map[string]resourcesresults.Result{"resource": {AssociatedControls: []resourcesresults.ResourceAssociatedControl{control}}}, summary, map[string]workloadinterface.IMetadata{"resource": DeploymentWorkloadMock(1)})
			session.Report.SummaryDetails.Frameworks = []reportsummary.FrameworkSummary{{Name: "NSA", Controls: summary}}
			if tc.mitreControl != "" {
				session.Report.SummaryDetails.Frameworks = append(session.Report.SummaryDetails.Frameworks, reportsummary.FrameworkSummary{Name: "MITRE", Controls: reportsummary.ControlSummaries{tc.mitreControl: {ControlID: tc.mitreControl}}})
			}
			handler := &ResourcesPrioritizationHandler{attackTracks: []v1alpha1.IAttackTrack{v1alpha1.GetAttackTrackMock(v1alpha1.AttackTrackStep{Name: "E"})}, resourceToAttackTracks: make(map[string][]v1alpha1.IAttackTrack), buildResourcesMap: true}
			assert.NoError(t, handler.PrioritizeResources(session))
			if tc.want {
				assert.NotEmpty(t, session.ResourcesPrioritized)
				assert.NotEmpty(t, session.ResourceAttackTracks)
			} else {
				assert.Empty(t, session.ResourcesPrioritized)
				assert.Empty(t, session.ResourceAttackTracks)
			}
			assert.Equal(t, apis.StatusFailed, session.ResourcesResult["resource"].AssociatedControls[0].ResourceAssociatedRules[0].Status)
		})
	}
}
