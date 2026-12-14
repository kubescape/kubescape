package controller

import (
	"context"
	"fmt"
	"time"

	controllerv1 "github.com/kubescape/kubescape/v4/core/pkg/controller/apis/v1"
)

// ExecutionResult is what a scan produced. Phase is the phase the request
// ends in: Succeeded for a complete scan, Failed for one that produced
// nothing usable. A scan that produced a usable partial report is recorded
// as Succeeded with Partial set, so a reader cannot mistake it for a clean
// pass by looking at the phase alone.
type ExecutionResult struct {
	Summary controllerv1.ScanResultSummary
	// Report is the full report JSON, when the executor produced one. The
	// reconciler stores it outside the ScanResult because etcd objects are
	// size-limited.
	Report []byte
	// Partial marks a scan whose report is usable but incomplete.
	Partial bool
	// PartialReason says why the scan was incomplete.
	PartialReason string
	// CompletedAt is when the scan finished.
	CompletedAt time.Time
}

// ScanExecutor runs one scan. It is an interface so the reconciler can be
// tested without a cluster, and so the scan pipeline can be replaced without
// touching the reconciliation logic.
type ScanExecutor interface {
	Execute(ctx context.Context, request *controllerv1.ScanRequest) (ExecutionResult, error)
}

// ExecutorFunc adapts a function to ScanExecutor.
type ExecutorFunc func(ctx context.Context, request *controllerv1.ScanRequest) (ExecutionResult, error)

// Execute calls f.
func (f ExecutorFunc) Execute(ctx context.Context, request *controllerv1.ScanRequest) (ExecutionResult, error) {
	return f(ctx, request)
}

// validateScanRequest rejects a request the executor cannot run. It runs
// before the request is marked Running, so an unusable request fails with a
// reason instead of occupying a scan slot.
func validateScanRequest(request *controllerv1.ScanRequest) error {
	if len(request.Spec.Targets) == 0 {
		return fmt.Errorf("spec.targets is empty: name at least one scan target")
	}
	for i, target := range request.Spec.Targets {
		if target == "" {
			return fmt.Errorf("spec.targets[%d] is empty", i)
		}
	}
	return nil
}
