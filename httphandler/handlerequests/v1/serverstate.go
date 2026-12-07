package v1

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

var (
	errShuttingDown  = errors.New("server is shutting down")
	errScanQueueFull = errors.New("scan queue is full; retry the request later")
	// errMetricsScanInFlight rejects a scrape while another metrics scan holds
	// the single metrics admission slot.
	errMetricsScanInFlight = errors.New("a metrics scan is already running; retry the request later")
)

type scanEntry struct {
	cancel    context.CancelFunc
	cancelled bool
}

// Terminal outcomes of a scan, as /v1/status reports them once the scan is no
// longer busy. The operator completes a CRD-triggered scan only on
// scanOutcomeSucceeded for its own scan ID.
const (
	scanOutcomeSucceeded = "succeeded"
	scanOutcomeFailed    = "failed"
	scanOutcomeCancelled = "cancelled"
	// scanOutcomeUnknown is reported for an ID the server has no outcome for:
	// it never ran here, or its outcome was evicted or lost in a restart.
	scanOutcomeUnknown = "unknown"
)

// maxScanOutcomes bounds how many finished scans keep their outcome. Callers
// poll a scan shortly after it finishes, so only recent outcomes are needed.
const maxScanOutcomes = 100

type scanOutcome struct {
	outcome string
	// err is the redacted error message of a failed or cancelled scan.
	err string
}

type serverState struct {
	shuttingDown      bool
	statusID          map[string]*scanEntry
	latestID          string
	latestUserScanID  string
	runningUserScanID string
	// outcomes holds the outcome of the most recent finished scans, oldest
	// first in outcomeOrder.
	outcomes     map[string]scanOutcome
	outcomeOrder []string
	mtx          sync.RWMutex
}

// isBusy is server busy with ID, if id is empty will check for latest ID
func (s *serverState) isBusy(id string) bool {
	s.mtx.RLock()
	if id == "" {
		id = s.latestID
	}
	_, busy := s.statusID[id]
	s.mtx.RUnlock()
	return busy
}

func (s *serverState) setBusy(id string, cancel context.CancelFunc) {
	s.mtx.Lock()
	s.statusID[id] = &scanEntry{cancel: cancel}
	s.latestID = id
	s.mtx.Unlock()
}

// admitScan serializes registration, enqueueing and latest-user bookkeeping
// with shutdown. enqueue must not block and is never called after shutdown.
// Keeping enqueue and latestUserScanID under one lock preserves acceptance
// order. A full queue rolls back busy state but retains the historical latestID
// behavior; only an accepted user scan advances latestUserScanID.
func (s *serverState) admitScan(id string, cancel context.CancelFunc, userScan bool, enqueue func() bool) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if s.shuttingDown {
		return errShuttingDown
	}
	s.statusID[id] = &scanEntry{cancel: cancel}
	s.latestID = id
	if !enqueue() {
		delete(s.statusID, id)
		return errScanQueueFull
	}
	if userScan {
		s.latestUserScanID = id
	}
	return nil
}

// beginShutdown closes admission and the queue under the same lock as all
// producers. No sender can race with closeQueue.
func (s *serverState) beginShutdown(closeQueue func()) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if !s.shuttingDown {
		s.shuttingDown = true
		closeQueue()
	}
}

// cancelAll retains busy entries until the worker actually finishes them.
func (s *serverState) cancelAll() {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	for id := range s.statusID {
		s.releaseLocked(id)
	}
}

func (s *serverState) setNotBusy(id string) {
	s.mtx.Lock()
	s.setNotBusyLocked(id)
	s.mtx.Unlock()
}

func (s *serverState) setNotBusyLocked(id string) {
	delete(s.statusID, id)
	if s.runningUserScanID == id {
		s.runningUserScanID = ""
	}
}

// finish records the outcome of scan id and marks it not busy, under one lock,
// so Status never sees a finished scan that is neither busy nor recorded.
func (s *serverState) finish(id, outcome, errMsg string) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if s.outcomes == nil {
		s.outcomes = make(map[string]scanOutcome)
	}
	if _, seen := s.outcomes[id]; !seen {
		s.outcomeOrder = append(s.outcomeOrder, id)
	}
	s.outcomes[id] = scanOutcome{outcome: outcome, err: errMsg}
	for len(s.outcomeOrder) > maxScanOutcomes {
		delete(s.outcomes, s.outcomeOrder[0])
		s.outcomeOrder = s.outcomeOrder[1:]
	}
	s.setNotBusyLocked(id)
}

// outcome returns the recorded outcome of a finished scan.
func (s *serverState) outcome(id string) (scanOutcome, bool) {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	o, ok := s.outcomes[id]
	return o, ok
}

func (s *serverState) getLatestID() string {
	s.mtx.RLock()
	id := s.latestID
	s.mtx.RUnlock()
	return id
}

// setLatestUserScanID records id as the most recent scan accepted from the Scan
// handler. latestUserScanID is the user-scan counterpart of latestID: it is
// deliberately never cleared, so Status and the offline Results fallback can
// still resolve "latest" after the scan finishes, and Metrics never writes it,
// which is what keeps a /v1/metrics scrape from hijacking those two endpoints.
//
// Request handling must not call this directly -- admitScan writes the
// field as part of the admission critical section, and updating it separately
// is exactly the race that serialization exists to prevent. It remains for
// tests that need to seed an already-accepted user scan.
func (s *serverState) setLatestUserScanID(id string) {
	s.mtx.Lock()
	s.latestUserScanID = id
	s.mtx.Unlock()
}

func (s *serverState) getLatestUserScanID() string {
	s.mtx.RLock()
	id := s.latestUserScanID
	s.mtx.RUnlock()
	return id
}

// setRunningUserScanID records id as the scan currently executing on behalf of
// the Scan handler (not Metrics). watchForScan calls this when it dequeues a
// user-submitted request, so it always reflects the scan actually running, not
// merely the last one accepted into the queue -- which is what CancelScan needs
// to target. setNotBusy clears it when that scan stops running.
func (s *serverState) setRunningUserScanID(id string) {
	s.mtx.Lock()
	s.runningUserScanID = id
	s.mtx.Unlock()
}

func (s *serverState) getRunningUserScanID() string {
	s.mtx.RLock()
	id := s.runningUserScanID
	s.mtx.RUnlock()
	return id
}

func (s *serverState) len() int {
	s.mtx.RLock()
	l := len(s.statusID)
	s.mtx.RUnlock()
	return l
}

func (s *serverState) removeAllIfIdle(removeFn func()) error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if len(s.statusID) > 0 {
		return fmt.Errorf("cannot delete all results while a scan is in progress")
	}
	removeFn()
	return nil
}

// releaseLocked invokes the CancelFunc for id and marks it cancelled, if
// present. Must be called with mtx held. It never removes the entry --
// setNotBusy owns removal, so isBusy/isCancelled stay accurate until the
// scan has actually stopped running.
func (s *serverState) releaseLocked(id string) bool {
	entry, ok := s.statusID[id]
	if !ok {
		return false
	}
	entry.cancelled = true
	entry.cancel()
	return true
}

// cancel invokes the CancelFunc stored for id and marks it cancelled. It
// returns false if id has no in-flight scan, either because it is unknown or
// the scan has already finished.
func (s *serverState) cancel(id string) bool {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return s.releaseLocked(id)
}

// releaseCancel invokes the CancelFunc for id, if present, without regard to
// whether it was already cancelled. executeScan calls this on every
// completion path (success, failure, or cancellation) so a scan's cancel
// func is always released once it stops running.
func (s *serverState) releaseCancel(id string) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	s.releaseLocked(id)
}

// isCancelled reports whether id was cancelled while still queued or while
// running. It stays true after cancel() until setNotBusy removes the entry.
func (s *serverState) isCancelled(id string) bool {
	s.mtx.RLock()
	defer s.mtx.RUnlock()
	entry, ok := s.statusID[id]
	if !ok {
		return false
	}
	return entry.cancelled
}

func newServerState() *serverState {
	return &serverState{
		statusID: make(map[string]*scanEntry),
		outcomes: make(map[string]scanOutcome),
		mtx:      sync.RWMutex{},
	}
}
