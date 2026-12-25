package controller

import (
	"context"
	"fmt"
)

// ScanLimiter bounds how many scans run at once. A reconciler that let every
// ScanRequest run immediately would start one scan per request on a cluster
// that has hundreds of them, and each scan is CPU- and memory-hungry: the
// bound is the difference between a queue and an outage.
type ScanLimiter struct {
	slots chan struct{}
}

// NewScanLimiter returns a limiter that admits at most limit scans at once.
func NewScanLimiter(limit int) (*ScanLimiter, error) {
	if limit < 1 {
		return nil, fmt.Errorf("scan concurrency limit must be at least 1, got %d", limit)
	}
	return &ScanLimiter{slots: make(chan struct{}, limit)}, nil
}

// Acquire waits for a free slot, or returns ctx's error if the wait is
// cancelled. A caller that gets nil must call Release exactly once.
func (l *ScanLimiter) Acquire(ctx context.Context) error {
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("waiting for a free scan slot: %w", ctx.Err())
	}
}

// TryAcquire takes a free slot without waiting. It reports false when the
// limiter is full, which lets a reconciler requeue instead of blocking a
// worker goroutine for the length of someone else's scan.
func (l *ScanLimiter) TryAcquire() bool {
	select {
	case l.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release frees a slot taken by Acquire or TryAcquire.
func (l *ScanLimiter) Release() {
	<-l.slots
}

// InUse reports how many slots are currently taken.
func (l *ScanLimiter) InUse() int { return len(l.slots) }
