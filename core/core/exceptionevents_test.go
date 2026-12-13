package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

// fakeClientWithEventsAccess returns a fake clientset whose access reviews
// answer with status(verb), or fail with reviewErr when it is set. It records
// the attributes of every review.
func fakeClientWithEventsAccess(status func(verb string) authorizationv1.SubjectAccessReviewStatus, reviewErr error, seen *[]authorizationv1.ResourceAttributes) *fake.Clientset {
	client := fake.NewClientset()
	client.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		if reviewErr != nil {
			return true, nil, reviewErr
		}
		review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview)
		attrs := review.Spec.ResourceAttributes
		if seen != nil && attrs != nil {
			*seen = append(*seen, *attrs)
		}
		review.Status = status(attrs.Verb)
		return true, review, nil
	})
	return client
}

func allowAll(string) authorizationv1.SubjectAccessReviewStatus {
	return authorizationv1.SubjectAccessReviewStatus{Allowed: true}
}

// pollUntil waits up to timeout for cond to return true.
func pollUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

const (
	broadcasterLoopFrame = "k8s.io/apimachinery/pkg/watch.(*Broadcaster).loop"
	eventWatcherFrame    = "k8s.io/client-go/tools/record.(*eventBroadcasterImpl).StartEventWatcher"
)

// countStackGoroutines counts active goroutines whose stack trace contains
// frame. Unlike runtime.NumGoroutine(), it ignores unrelated goroutines
// started or winding down in other tests within the same package process.
func countStackGoroutines(frame string) int {
	buf := make([]byte, 1<<18)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), frame)
		}
		buf = make([]byte, len(buf)*2)
	}
}

// TestSecurityExceptionEventRecorderShutdownStopsWatcher verifies that the
// event broadcaster created by newSecurityExceptionEventRecorderWithClient is
// shut down when the caller invokes the returned shutdown closure. Before the
// shutdown closure existed, the broadcaster's StartEventWatcher and
// Broadcaster.loop goroutines were leaked on every scan against a live cluster,
// growing unbounded in long-running modes like httphandler.
//
// The assertions observe both sink writes and scoped goroutine stacks rather
// than process-wide runtime.NumGoroutine(), so unrelated goroutines left over
// from earlier tests cannot flake the count, while still catching partial
// cleanup that stops only the sink watcher without shutting down the
// broadcaster's distribution loop.
func TestSecurityExceptionEventRecorderShutdownStopsWatcher(t *testing.T) {
	baselineBroadcasters := countStackGoroutines(broadcasterLoopFrame)
	baselineWatchers := countStackGoroutines(eventWatcherFrame)

	client := fakeClientWithEventsAccess(allowAll, nil, nil)

	recorder, shutdown := newSecurityExceptionEventRecorderWithClient(context.Background(), client)
	require.NotNil(t, recorder, "a recorder must be returned for a valid client")
	require.NotNil(t, shutdown, "a shutdown closure must be returned for a valid client")

	// Events reach the fake client only after the broadcaster's watcher
	// goroutine consumes them, so a write proves the watcher is running.
	eventWrites := func() int {
		writes := 0
		for _, action := range client.Actions() {
			if action.GetResource().Resource != "events" {
				continue
			}
			if verb := action.GetVerb(); verb == "create" || verb == "patch" {
				writes++
			}
		}
		return writes
	}

	recorder.Eventf(&corev1.ObjectReference{}, corev1.EventTypeWarning, "TestReason", "a test event")

	require.True(t, pollUntil(2*time.Second, func() bool {
		return eventWrites() > 0 &&
			countStackGoroutines(broadcasterLoopFrame) > baselineBroadcasters &&
			countStackGoroutines(eventWatcherFrame) > baselineWatchers
	}), "both the broadcaster distribution loop and event watcher goroutines must be running")

	shutdown()

	require.True(t, pollUntil(2*time.Second, func() bool {
		return countStackGoroutines(broadcasterLoopFrame) <= baselineBroadcasters
	}), "the broadcaster distribution goroutine must stop after shutdown")
	require.True(t, pollUntil(2*time.Second, func() bool {
		return countStackGoroutines(eventWatcherFrame) <= baselineWatchers
	}), "the event watcher goroutine must stop after shutdown")

	// A watcher that was not stopped would still deliver the next event.
	writesAtShutdown := eventWrites()
	recorder.Eventf(&corev1.ObjectReference{}, corev1.EventTypeWarning, "AfterShutdown", "an event after shutdown")
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		require.Equal(t, writesAtShutdown, eventWrites(), "the event watcher goroutine must stop after shutdown")
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSecurityExceptionEventRecorderWithNilClient(t *testing.T) {
	recorder, shutdown := newSecurityExceptionEventRecorderWithClient(context.Background(), nil)
	require.Nil(t, recorder)
	require.Nil(t, shutdown)
}

func TestScanExceptionRecorderWithNilScanInfo(t *testing.T) {
	recorder, shutdown := scanExceptionRecorder(context.Background(), nil)
	require.Nil(t, recorder)
	require.Nil(t, shutdown)
}

// TestSecurityExceptionEventRecorderReviewsClusterWideEventWrite verifies the
// recorder is built when events may be created and patched in every namespace,
// and that it asks for exactly that.
func TestSecurityExceptionEventRecorderReviewsClusterWideEventWrite(t *testing.T) {
	var seen []authorizationv1.ResourceAttributes
	recorder, shutdown := newSecurityExceptionEventRecorderWithClient(context.Background(), fakeClientWithEventsAccess(allowAll, nil, &seen))
	require.NotNil(t, recorder)
	require.NotNil(t, shutdown)
	shutdown()

	require.Equal(t, []authorizationv1.ResourceAttributes{
		{Verb: "create", Version: "v1", Resource: "events"},
		{Verb: "patch", Version: "v1", Resource: "events"},
	}, seen)
}

// TestSecurityExceptionEventRecorderDisabledWithoutEventAccess verifies that no
// recorder is returned when the identity may not create or may not patch
// events, or when the access review cannot reach a decision.
func TestSecurityExceptionEventRecorderDisabledWithoutEventAccess(t *testing.T) {
	denyVerb := func(denied string) func(string) authorizationv1.SubjectAccessReviewStatus {
		return func(verb string) authorizationv1.SubjectAccessReviewStatus {
			return authorizationv1.SubjectAccessReviewStatus{Allowed: verb != denied}
		}
	}
	tests := []struct {
		name      string
		status    func(string) authorizationv1.SubjectAccessReviewStatus
		reviewErr error
		wantErr   bool
	}{
		{name: "create denied", status: denyVerb("create")},
		{name: "patch denied", status: denyVerb("patch")},
		{name: "explicitly denied with evaluation error", status: func(string) authorizationv1.SubjectAccessReviewStatus {
			return authorizationv1.SubjectAccessReviewStatus{Denied: true, EvaluationError: "webhook said no"}
		}},
		{name: "evaluation error without a decision", wantErr: true, status: func(string) authorizationv1.SubjectAccessReviewStatus {
			return authorizationv1.SubjectAccessReviewStatus{EvaluationError: "webhook timeout"}
		}},
		{name: "review error", wantErr: true, reviewErr: errors.New("connection refused")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := fakeClientWithEventsAccess(tt.status, tt.reviewErr, nil)

			allowed, _, err := canWriteEvents(context.Background(), client)
			require.False(t, allowed)
			if tt.wantErr {
				require.Error(t, err, "a review without a decision must be reported as a failed check, not a denial")
			} else {
				require.NoError(t, err)
			}

			recorder, shutdown := newSecurityExceptionEventRecorderWithClient(context.Background(), client)
			require.Nil(t, recorder)
			require.Nil(t, shutdown)
		})
	}
}

// TestSecurityExceptionEventRecorderDisabledWhenAccessReviewHangs verifies that
// an API server that never answers the access review cannot hold up the scan:
// the review is abandoned after eventsAccessReviewTimeout and no recorder is
// returned.
func TestSecurityExceptionEventRecorderDisabledWhenAccessReviewHangs(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)

	client, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
	require.NoError(t, err)

	previous := eventsAccessReviewTimeout
	eventsAccessReviewTimeout = 50 * time.Millisecond
	defer func() { eventsAccessReviewTimeout = previous }()

	start := time.Now()
	recorder, shutdown := newSecurityExceptionEventRecorderWithClient(context.Background(), client)
	require.Nil(t, recorder)
	require.Nil(t, shutdown)
	require.Less(t, time.Since(start), 5*time.Second, "the access review must be bounded by eventsAccessReviewTimeout")
}
