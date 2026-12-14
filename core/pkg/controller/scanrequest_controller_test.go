package controller

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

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

	var report corev1.ConfigMap
	require.NoError(t, r.Get(context.Background(), types.NamespacedName{Namespace: "kubescape", Name: reportConfigMapName(&stored)}, &report))
	assert.Equal(t, `{"summary":"ok"}`, report.Data["report.json"])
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
