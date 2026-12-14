package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	controllerv1 "github.com/kubescape/kubescape/v4/core/pkg/controller/apis/v1"
)

const (
	// ConditionCompleted is the condition that reports how a request ended.
	ConditionCompleted = "Completed"

	reasonSucceeded    = "ScanSucceeded"
	reasonPartial      = "PartialScan"
	reasonFailed       = "ScanFailed"
	reasonInvalid      = "InvalidRequest"
	reasonRunning      = "ScanRunning"
	defaultRequeueWait = 15 * time.Second
)

// ScanRequestReconciler runs the scans ScanRequests ask for. It owns the
// request's status lifecycle and records each outcome as a ScanResult.
type ScanRequestReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Executor runs the scan. It is required.
	Executor ScanExecutor
	// Limiter bounds concurrent scans. It is required.
	Limiter *ScanLimiter
	// RequeueAfter is how long to wait before retrying a request that found
	// no free scan slot. Zero means defaultRequeueWait.
	RequeueAfter time.Duration
}

// Reconcile drives one ScanRequest to a terminal phase.
func (r *ScanRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var request controllerv1.ScanRequest
	if err := r.Get(ctx, req.NamespacedName, &request); err != nil {
		// A deleted request has nothing to run; its result, if any, stands.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if isTerminal(&request) {
		return ctrl.Result{}, nil
	}
	// A request picked up by a previous reconcile whose status write failed
	// must not be scanned twice: the Running phase with this generation means
	// a scan is in flight or its outcome was lost, and re-running a scan costs
	// a cluster-wide query.
	if request.Status.Phase == controllerv1.ScanPhaseRunning && request.Status.ObservedGeneration == request.Generation {
		return ctrl.Result{}, nil
	}

	if err := validateScanRequest(&request); err != nil {
		return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseFailed, reasonInvalid, err.Error(), nil, nil)
	}

	if !r.Limiter.TryAcquire() {
		// Requeue instead of holding this worker for the length of someone
		// else's scan.
		wait := r.RequeueAfter
		if wait == 0 {
			wait = defaultRequeueWait
		}
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	defer r.Limiter.Release()

	request.Status.Phase = controllerv1.ScanPhaseRunning
	request.Status.ObservedGeneration = request.Generation
	meta.SetStatusCondition(&request.Status.Conditions, metav1.Condition{
		Type:               ConditionCompleted,
		Status:             metav1.ConditionFalse,
		Reason:             reasonRunning,
		Message:            "the scan is running",
		ObservedGeneration: request.Generation,
	})
	if err := r.Status().Update(ctx, &request); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to record the running phase for %s/%s: %w", request.Namespace, request.Name, err)
	}

	execution, execErr := r.Executor.Execute(ctx, &request)
	if execErr != nil {
		return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseFailed, reasonFailed, execErr.Error(), nil, nil)
	}
	if execution.CompletedAt.IsZero() {
		execution.CompletedAt = time.Now()
	}
	return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseSucceeded, reasonSucceeded, "", &execution, nil)
}

// finish records the terminal phase, writes the ScanResult, and links it from
// the request. A failed scan gets no ScanResult: an object that says "failed"
// carries nothing a reader can act on, and the reason is on the request.
func (r *ScanRequestReconciler) finish(ctx context.Context, request *controllerv1.ScanRequest, phase controllerv1.ScanPhase, reason, message string, execution *ExecutionResult, _ error) error {
	request.Status.Phase = phase
	request.Status.ObservedGeneration = request.Generation

	condition := metav1.Condition{
		Type:               ConditionCompleted,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		ObservedGeneration: request.Generation,
	}
	if phase == controllerv1.ScanPhaseFailed {
		condition.Status = metav1.ConditionFalse
		if message == "" {
			message = "the scan failed"
		}
		condition.Message = message
	} else if execution != nil && execution.Partial {
		condition.Reason = reasonPartial
		condition.Message = "the scan stopped early; the report is usable but incomplete"
		if execution.PartialReason != "" {
			condition.Message = execution.PartialReason
		}
	} else {
		condition.Message = "the scan completed"
	}
	meta.SetStatusCondition(&request.Status.Conditions, condition)

	if execution != nil {
		result := &controllerv1.ScanResult{
			ObjectMeta: metav1.ObjectMeta{
				Name:      request.Name,
				Namespace: request.Namespace,
			},
			Spec: controllerv1.ScanResultSpec{
				RequestRef: &controllerv1.ScanResultReference{Name: request.Name, Namespace: request.Namespace},
				Phase:      phase,
				Summary:    execution.Summary,
			},
			Status: controllerv1.ScanResultStatus{
				ObservedGeneration: request.Generation,
			},
		}
		meta.SetStatusCondition(&result.Status.Conditions, condition)
		if err := r.upsertResult(ctx, result); err != nil {
			return err
		}
		request.Status.ResultRef = &controllerv1.ScanResultReference{Name: result.Name, Namespace: result.Namespace}
		if len(execution.Report) > 0 {
			if err := r.writeReportConfigMap(ctx, request, execution.Report); err != nil {
				return err
			}
			request.Status.ResultRef = &controllerv1.ScanResultReference{Name: result.Name, Namespace: result.Namespace}
		}
	}

	if err := r.Status().Update(ctx, request); err != nil {
		return fmt.Errorf("failed to record the %s phase for %s/%s: %w", phase, request.Namespace, request.Name, err)
	}
	return nil
}

// upsertResult creates the result, or updates the one a previous attempt
// wrote: a reconcile that failed between writing the result and the request
// status must be able to finish, not collide with its own work.
func (r *ScanRequestReconciler) upsertResult(ctx context.Context, result *controllerv1.ScanResult) error {
	var existing controllerv1.ScanResult
	err := r.Get(ctx, types.NamespacedName{Namespace: result.Namespace, Name: result.Name}, &existing)
	if apierrors.IsNotFound(err) {
		if err := r.Create(ctx, result); err != nil {
			return fmt.Errorf("failed to create scan result %s/%s: %w", result.Namespace, result.Name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read scan result %s/%s: %w", result.Namespace, result.Name, err)
	}
	existing.Spec = result.Spec
	existing.Status = result.Status
	if err := r.Update(ctx, &existing); err != nil {
		return fmt.Errorf("failed to update scan result %s/%s: %w", existing.Namespace, existing.Name, err)
	}
	return nil
}

// reportConfigMapName is where a request's report JSON is stored. The name is
// derived from the request so the ConfigMap is rewritten, not duplicated, when
// a request is retried.
func reportConfigMapName(request *controllerv1.ScanRequest) string {
	return request.Name + "-report"
}

func (r *ScanRequestReconciler) writeReportConfigMap(ctx context.Context, request *controllerv1.ScanRequest, report []byte) error {
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      reportConfigMapName(request),
			Namespace: request.Namespace,
		},
		Data: map[string]string{"report.json": string(report)},
	}
	var existing corev1.ConfigMap
	err := r.Get(ctx, types.NamespacedName{Namespace: configMap.Namespace, Name: configMap.Name}, &existing)
	if apierrors.IsNotFound(err) {
		if err := r.Create(ctx, configMap); err != nil {
			return fmt.Errorf("failed to store the scan report for %s/%s: %w", request.Namespace, request.Name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read the scan report for %s/%s: %w", request.Namespace, request.Name, err)
	}
	existing.Data = configMap.Data
	if err := r.Update(ctx, &existing); err != nil {
		return fmt.Errorf("failed to update the scan report for %s/%s: %w", request.Namespace, request.Name, err)
	}
	return nil
}

// isTerminal reports whether the request already reached a phase the
// reconciler must not change.
func isTerminal(request *controllerv1.ScanRequest) bool {
	switch request.Status.Phase {
	case controllerv1.ScanPhaseSucceeded, controllerv1.ScanPhaseFailed:
		return request.Status.ObservedGeneration == request.Generation
	}
	return false
}

// SetupWithManager registers the reconciler with mgr.
func (r *ScanRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Executor == nil {
		return fmt.Errorf("ScanRequestReconciler needs a ScanExecutor")
	}
	if r.Limiter == nil {
		return fmt.Errorf("ScanRequestReconciler needs a ScanLimiter")
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&controllerv1.ScanRequest{}).
		Owns(&controllerv1.ScanResult{}).
		Complete(r)
}
