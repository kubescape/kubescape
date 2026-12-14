package controller

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	controllerv1 "github.com/kubescape/kubescape/v4/core/pkg/controller/apis/v1"
)

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, controllerv1.AddToScheme(scheme))
	require.NoError(t, corev1.AddToScheme(scheme))
	return scheme
}

func newRequest(name string, spec controllerv1.ScanRequestSpec) *controllerv1.ScanRequest {
	return &controllerv1.ScanRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubescape", Generation: 1},
		Spec:       spec,
	}
}

func newReconciler(t *testing.T, scheme *runtime.Scheme, limiter *ScanLimiter, executor ScanExecutor, objects ...runtime.Object) (*ScanRequestReconciler, *fake.ClientBuilder) {
	t.Helper()
	builder := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&controllerv1.ScanRequest{}, &controllerv1.ScanResult{}).
		WithRuntimeObjects(objects...)
	return &ScanRequestReconciler{Scheme: scheme, Executor: executor, Limiter: limiter}, builder
}

func reconcileOnce(t *testing.T, r *ScanRequestReconciler, builder *fake.ClientBuilder, name string) ctrl.Result {
	t.Helper()
	r.Client = builder.Build()
	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "kubescape", Name: name}})
	require.NoError(t, err)
	return result
}

func TestScanRequestReconciler_RecordsSucceededScan(t *testing.T) {
	request := newRequest("daily", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	executor := ExecutorFunc(func(_ context.Context, _ *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{
			Summary: controllerv1.ScanResultSummary{FailedControls: 2, PassedControls: 30, TotalControls: 32, ComplianceScore: 93.75},
			Report:  []byte(`{"summary":"ok"}`),
		}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 2), executor, request)
	reconcileOnce(t, r, builder, "daily")

	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "daily"}, &stored))
	assert.Equal(t, controllerv1.ScanPhaseSucceeded, stored.Status.Phase)
	condition := meta.FindStatusCondition(stored.Status.Conditions, ConditionCompleted)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionTrue, condition.Status)
	assert.Equal(t, reasonSucceeded, condition.Reason)
	require.NotNil(t, stored.Status.ResultRef)
	assert.Equal(t, "daily", stored.Status.ResultRef.Name)

	var result controllerv1.ScanResult
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "daily"}, &result))
	assert.Equal(t, int32(2), result.Spec.Summary.FailedControls)
	assert.Equal(t, controllerv1.ScanPhaseSucceeded, result.Spec.Phase)
	require.NotNil(t, result.Spec.RequestRef)
	assert.Equal(t, "daily", result.Spec.RequestRef.Name)

	require.NotNil(t, result.Spec.ReportConfigMapRef, "the result must point at the stored report")
	var report corev1.ConfigMap
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("daily", 1, 0)}, &report))
	assert.Equal(t, `{"summary":"ok"}`, report.Data["report.json"])
	assert.Equal(t, "1", report.Data["chunkCount"])
	assert.Equal(t, scanRequestIdentity("daily"), report.Labels[scanRequestLabel])
	assert.Equal(t, managedByValue, report.Labels[managedByLabel])
	assert.Zero(t, r.Limiter.InUse(), "the scan slot must be released")
}

func TestScanRequestReconciler_PartialScanSaysSo(t *testing.T) {
	request := newRequest("partial", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{Partial: true, PartialReason: "resource collection failed for pods", Report: []byte("{}")}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "partial")

	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "partial"}, &stored))
	assert.Equal(t, controllerv1.ScanPhaseSucceeded, stored.Status.Phase, "a usable partial report is recorded, not discarded")
	condition := meta.FindStatusCondition(stored.Status.Conditions, ConditionCompleted)
	require.NotNil(t, condition)
	assert.Equal(t, reasonPartial, condition.Reason)
	assert.Equal(t, "resource collection failed for pods", condition.Message)
}

func TestScanRequestReconciler_RecordsFailedScan(t *testing.T) {
	request := newRequest("broken", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{}, errors.New("policy download failed")
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "broken")

	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "broken"}, &stored))
	assert.Equal(t, controllerv1.ScanPhaseFailed, stored.Status.Phase)
	condition := meta.FindStatusCondition(stored.Status.Conditions, ConditionCompleted)
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
	assert.Equal(t, reasonFailed, condition.Reason)
	assert.Contains(t, condition.Message, "policy download failed")

	var result controllerv1.ScanResult
	err := r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "broken"}, &result)
	assert.Error(t, err, "a failed scan must not leave a result object behind")
	assert.Zero(t, r.Limiter.InUse())
}

func TestScanRequestReconciler_RejectsEmptyTargetsWithoutScanning(t *testing.T) {
	request := newRequest("empty", controllerv1.ScanRequestSpec{})
	var calls atomic.Int32
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		calls.Add(1)
		return ExecutionResult{}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "empty")

	assert.Zero(t, calls.Load(), "an invalid request must not occupy a scan slot")
	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "empty"}, &stored))
	assert.Equal(t, controllerv1.ScanPhaseFailed, stored.Status.Phase)
	condition := meta.FindStatusCondition(stored.Status.Conditions, ConditionCompleted)
	require.NotNil(t, condition)
	assert.Equal(t, reasonInvalid, condition.Reason)
	assert.Contains(t, condition.Message, "spec.targets is empty")
}

func TestScanRequestReconciler_RequeuesWhenNoSlotIsFree(t *testing.T) {
	request := newRequest("queued", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	limiter := mustLimiter(t, 1)
	require.True(t, limiter.TryAcquire(), "occupy the only slot")
	defer limiter.Release()

	var calls atomic.Int32
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		calls.Add(1)
		return ExecutionResult{}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), limiter, executor, request)
	result := reconcileOnce(t, r, builder, "queued")

	assert.Zero(t, calls.Load())
	assert.Positive(t, result.RequeueAfter, "a request without a slot is retried, not dropped")
	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "queued"}, &stored))
	assert.Empty(t, stored.Status.Phase)
}

func TestScanRequestReconciler_TerminalRequestIsNotRescanned(t *testing.T) {
	request := newRequest("done", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	request.Status.Phase = controllerv1.ScanPhaseSucceeded
	request.Status.ObservedGeneration = request.Generation

	var calls atomic.Int32
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		calls.Add(1)
		return ExecutionResult{}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "done")
	assert.Zero(t, calls.Load())
}

func mustLimiter(t *testing.T, limit int) *ScanLimiter {
	t.Helper()
	limiter, err := NewScanLimiter(limit)
	require.NoError(t, err)
	return limiter
}

func TestScanLimiter_BoundsConcurrency(t *testing.T) {
	limiter := mustLimiter(t, 2)
	require.NoError(t, limiter.Acquire(context.Background()))
	require.True(t, limiter.TryAcquire())
	assert.Equal(t, 2, limiter.InUse())
	assert.False(t, limiter.TryAcquire(), "a full limiter must not admit another scan")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.Error(t, limiter.Acquire(ctx), "a cancelled wait must not take a slot")

	limiter.Release()
	limiter.Release()
	assert.Zero(t, limiter.InUse())
	assert.True(t, limiter.TryAcquire())
}

func TestNewScanLimiter_RejectsNonPositiveLimit(t *testing.T) {
	_, err := NewScanLimiter(0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be at least 1")
}

func TestScanRequestReconciler_ChunksLargeReports(t *testing.T) {
	request := newRequest("big", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	report := bytes.Repeat([]byte("x"), reportChunkSize+10)
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{Report: report}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "big")

	var result controllerv1.ScanResult
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "big"}, &result))
	require.NotNil(t, result.Spec.ReportConfigMapRef)

	var reassembled []byte
	for i := 0; i < 2; i++ {
		var chunk corev1.ConfigMap
		require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("big", 1, i)}, &chunk))
		assert.Equal(t, "2", chunk.Data["chunkCount"])
		reassembled = append(reassembled, chunk.Data["report.json"]...)
	}
	assert.Equal(t, report, reassembled, "the chunks must reassemble to the report")
}

func TestScanRequestReconciler_PrunesStaleChunks(t *testing.T) {
	request := newRequest("shrinking", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	stale := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      reportConfigMapName("shrinking", 1, 3),
			Namespace: "kubescape",
			Labels: map[string]string{
				managedByLabel:   managedByValue,
				scanRequestLabel: scanRequestIdentity("shrinking"),
			},
		},
		Data: map[string]string{"report.json": "stale"},
	}
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{Report: []byte("{}")}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request, stale)
	reconcileOnce(t, r, builder, "shrinking")

	var leftover corev1.ConfigMap
	err := r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("shrinking", 1, 3)}, &leftover)
	assert.Error(t, err, "a chunk beyond the current report is removed")
	var chunk corev1.ConfigMap
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("shrinking", 1, 0)}, &chunk))
}

func TestScanRequestReconciler_RefusesToReplaceAForeignConfigMap(t *testing.T) {
	request := newRequest("taken", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	foreign := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: reportConfigMapName("taken", 1, 0), Namespace: "kubescape"},
		Data:       map[string]string{"app": "someone else"},
	}
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{Report: []byte("{}")}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request, foreign)
	r.Client = builder.Build()
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "kubescape", Name: "taken"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not owned by this controller")

	var stored corev1.ConfigMap
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("taken", 1, 0)}, &stored))
	assert.Equal(t, "someone else", stored.Data["app"], "the other object's data must survive")
}

func TestScanRequestReconciler_ClearsResultRefWhenANewerGenerationFails(t *testing.T) {
	request := newRequest("rerun", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	request.Generation = 2
	request.Status.Phase = controllerv1.ScanPhaseSucceeded
	request.Status.ObservedGeneration = 1
	request.Status.ResultRef = &controllerv1.ScanResultReference{Name: "rerun", Namespace: "kubescape"}
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{}, errors.New("policy download failed")
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "rerun")

	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "rerun"}, &stored))
	assert.Equal(t, controllerv1.ScanPhaseFailed, stored.Status.Phase)
	assert.Nil(t, stored.Status.ResultRef, "a failed generation must not point at the previous generation's result")
}

func TestScanRequestReconciler_RerunsARequestLeftRunning(t *testing.T) {
	request := newRequest("stuck", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	request.Status.Phase = controllerv1.ScanPhaseRunning
	request.Status.ObservedGeneration = request.Generation

	var calls atomic.Int32
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		calls.Add(1)
		return ExecutionResult{Summary: controllerv1.ScanResultSummary{TotalControls: 1}}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request)
	reconcileOnce(t, r, builder, "stuck")

	assert.Equal(t, int32(1), calls.Load(), "an abandoned Running request must recover")
	var stored controllerv1.ScanRequest
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: "stuck"}, &stored))
	assert.Equal(t, controllerv1.ScanPhaseSucceeded, stored.Status.Phase)
}

func TestReportConfigMapName_ReservesTheSuffix(t *testing.T) {
	long := strings.Repeat("a", 250)
	name := reportConfigMapName(long, 7, 12)
	assert.LessOrEqual(t, len(name), maxConfigMapNameLength)
	assert.True(t, strings.HasSuffix(name, "-g7-report-12"))
}

func TestScanRequestIdentity_IsLabelSafe(t *testing.T) {
	long := strings.Repeat("a", 253)
	identity := scanRequestIdentity(long)
	assert.LessOrEqual(t, len(identity), 63, "a label value is limited to 63 characters")
	assert.NotEqual(t, scanRequestIdentity("other"), identity)
	assert.Equal(t, identity, scanRequestIdentity(long), "the identity must be deterministic")
}

func TestParseReportChunkName(t *testing.T) {
	generation, index, ok := parseReportChunkName(reportConfigMapName("daily", 3, 4))
	require.True(t, ok)
	assert.Equal(t, int64(3), generation)
	assert.Equal(t, 4, index)
	_, _, ok = parseReportChunkName("daily-report")
	assert.False(t, ok, "a name without a generation is not a chunk")
}

// A chunk boundary must not split a multibyte character: ConfigMap data is a
// string, and a broken rune corrupts the report when it is serialized.
func TestChunkReport_KeepsRunesWhole(t *testing.T) {
	report := []byte(strings.Repeat("é", 5))
	chunks := chunkReport(report, 4)
	require.Len(t, chunks, 3)
	for i, chunk := range chunks {
		assert.True(t, utf8.Valid(chunk), "chunk %d splits a rune", i)
	}
	var joined []byte
	for _, chunk := range chunks {
		joined = append(joined, chunk...)
	}
	assert.Equal(t, report, joined)
}

func TestScanRequestReconciler_PrunesEarlierGenerations(t *testing.T) {
	request := newRequest("regenerated", controllerv1.ScanRequestSpec{Targets: []string{"cluster"}})
	request.Generation = 2
	old := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      reportConfigMapName("regenerated", 1, 0),
			Namespace: "kubescape",
			Labels: map[string]string{
				managedByLabel:   managedByValue,
				scanRequestLabel: scanRequestIdentity("regenerated"),
			},
		},
		Data: map[string]string{"report.json": "old"},
	}
	executor := ExecutorFunc(func(context.Context, *controllerv1.ScanRequest) (ExecutionResult, error) {
		return ExecutionResult{Report: []byte("{}")}, nil
	})
	r, builder := newReconciler(t, newTestScheme(t), mustLimiter(t, 1), executor, request, old)
	reconcileOnce(t, r, builder, "regenerated")

	var leftover corev1.ConfigMap
	err := r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("regenerated", 1, 0)}, &leftover)
	assert.Error(t, err, "the previous generation's chunk is removed once the new set is stored")
	var current corev1.ConfigMap
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName("regenerated", 2, 0)}, &current))
}

// A chunk size smaller than one rune must still make progress without losing
// bytes: the adjusted end is where the next chunk starts.
func TestChunkReport_SizeSmallerThanRune(t *testing.T) {
	report := []byte("aéx")
	chunks := chunkReport(report, 2)
	var joined []byte
	for i, chunk := range chunks {
		assert.True(t, utf8.Valid(chunk), "chunk %d splits a rune", i)
		joined = append(joined, chunk...)
	}
	assert.Equal(t, report, joined)
	assert.Equal(t, [][]byte{[]byte("a"), []byte("é"), []byte("x")}, chunks)
}
