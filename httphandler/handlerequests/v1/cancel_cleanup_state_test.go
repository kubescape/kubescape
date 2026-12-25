package v1

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setRemoveResultsHook(t *testing.T, fn func(string) error) {
	t.Helper()
	prev := removeResultsFileFn
	removeResultsFileFn = fn
	t.Cleanup(func() { removeResultsFileFn = prev })
}

func setRemoveResultDirsHook(t *testing.T, fn func() error) {
	t.Helper()
	prev := removeResultDirsFn
	removeResultDirsFn = fn
	t.Cleanup(func() { removeResultDirsFn = prev })
}

func TestFailedCancellationCleanupBlocksOnlyAffectedResults(t *testing.T) {
	s := newServerState()
	const affected = "affected"
	cleanupErr := errors.New("cleanup failed")
	assert.Equal(t, scanOutcomeCancelled, s.finish(affected, scanOutcomeCancelled, "", func() error {
		return cleanupErr
	}).outcome)
	assert.False(t, s.isBusy(affected))
	assert.True(t, s.blocksResults(affected))

	const cleaned = "cleaned"
	s.finish(cleaned, scanOutcomeCancelled, "", func() error { return nil })
	assert.False(t, s.blocksResults(cleaned))

	for i := range maxScanOutcomes {
		id := strconv.Itoa(i)
		s.finish(id, scanOutcomeSucceeded, "", nil)
		assert.False(t, s.blocksResults(id))
	}
	_, known := s.outcome(affected)
	assert.False(t, known)
	assert.True(t, s.blocksResults(affected), "status eviction must not make a retained artifact eligible")
}

func TestGetResultsAfterFailedCancellationCleanup(t *testing.T) {
	out := withTempOutputDirs(t)
	h := newResultsHandler(false)
	cancelled, control := uuid.NewString(), uuid.NewString()
	// Identical empty reports ensure that only the cancellation state differs.
	for _, id := range []string{cancelled, control} {
		require.NoError(t, os.WriteFile(filepath.Join(out, id+printer.JsonOutputExt), []byte("{}"), 0o600))
	}
	h.state.finish(control, scanOutcomeSucceeded, "", nil)
	h.state.finish(cancelled, scanOutcomeCancelled, "", func() error { return errors.New("cleanup failed") })

	checkResults := func(t *testing.T) {
		for _, tc := range []struct {
			id     string
			status int
		}{{cancelled, http.StatusNoContent}, {control, http.StatusOK}} {
			w := httptest.NewRecorder()
			h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+tc.id+"&keep=true", nil))
			require.Equal(t, tc.status, w.Code)
			resp := decodeResultsResponse(t, w)
			assert.Equal(t, tc.id == control, resp.Type == utilsapisv1.ResultsV1ScanResponseType)
			require.FileExists(t, filepath.Join(out, tc.id+printer.JsonOutputExt))
		}
		assert.True(t, h.state.blocksResults(cancelled), "read-only keep=true GET must preserve suppression")
	}

	_, known := h.state.outcome(cancelled)
	require.True(t, known)
	t.Run("before eviction", checkResults)
	for i := range maxScanOutcomes {
		h.state.finish(strconv.Itoa(i), scanOutcomeSucceeded, "", nil)
	}
	_, known = h.state.outcome(cancelled)
	require.False(t, known)
	t.Run("after eviction", checkResults)
}

func TestRetrySuppressedCancelledResultCleanupOnGet(t *testing.T) {
	for _, tc := range []struct {
		name      string
		method    string
		queryTail string
		uppercase bool
	}{
		{name: "default GET retries cleanup without exposing report", method: http.MethodGet, queryTail: ""},
		{name: "HEAD without keep retries cleanup without exposing report", method: http.MethodHead, queryTail: ""},
		{name: "uppercase UUID GET matches canonical suppression and retires entry", method: http.MethodGet, queryTail: "", uppercase: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := withTempOutputDirs(t)
			h := newResultsHandler(false)
			id := uuid.NewString()
			reportPath := filepath.Join(out, id+printer.JsonOutputExt)
			sidecarPath := filepath.Join(out, id+printer.YamlOutputExt)
			require.NoError(t, os.WriteFile(reportPath, []byte(`{"secret":"cancelled"}`), 0o600))
			require.NoError(t, os.WriteFile(sidecarPath, []byte("secret: cancelled\n"), 0o600))

			h.state.finish(id, scanOutcomeCancelled, "", func() error { return errors.New("initial cleanup failed") })
			require.True(t, h.state.blocksResults(id))

			reqID := id
			if tc.uppercase {
				reqID = strings.ToUpper(id)
			}

			// First request while storage is still failing: suppresses report and keeps entry.
			setRemoveResultsHook(t, func(string) error { return errors.New("still failing") })
			wFail := httptest.NewRecorder()
			h.GetResults(wFail, httptest.NewRequest(tc.method, "/v1/results?id="+reqID+tc.queryTail, nil))
			require.Equal(t, http.StatusNoContent, wFail.Code)
			assert.NotContains(t, wFail.Body.String(), "secret")
			require.FileExists(t, reportPath)
			require.FileExists(t, sidecarPath)
			assert.True(t, h.state.blocksResults(id))

			// Storage recovers: subsequent removing request retries cleanup, deletes
			// report and sidecars, retires suppression, and still returns 204.
			setRemoveResultsHook(t, removeResultsFile)
			wRecover := httptest.NewRecorder()
			h.GetResults(wRecover, httptest.NewRequest(tc.method, "/v1/results?id="+reqID+tc.queryTail, nil))
			require.Equal(t, http.StatusNoContent, wRecover.Code)
			assert.NotContains(t, wRecover.Body.String(), "secret")
			require.NoFileExists(t, reportPath, "recovered removing GET must remove the retained cancelled artifact")
			require.NoFileExists(t, sidecarPath, "recovered removing GET must remove retained sidecars")
			assert.False(t, h.state.blocksResults(id), "confirmed cleanup must retire the blockedResults entry")

			// Simulate a server restart with a fresh in-memory state pointing at the same OutputDir.
			restarted := newResultsHandler(false)
			wRestart := httptest.NewRecorder()
			restarted.GetResults(wRestart, httptest.NewRequest(http.MethodGet, "/v1/results?id="+reqID, nil))
			require.Equal(t, http.StatusNoContent, wRestart.Code)
			assert.NotContains(t, wRestart.Body.String(), "secret")
		})
	}

	t.Run("read-only requests never initiate deletion of suppressed artifacts", func(t *testing.T) {
		out := withTempOutputDirs(t)
		h := newResultsHandler(true)
		id := uuid.NewString()
		reportPath := filepath.Join(out, id+printer.JsonOutputExt)
		sidecarPath := filepath.Join(out, id+printer.YamlOutputExt)
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"secret":"cancelled"}`), 0o600))
		require.NoError(t, os.WriteFile(sidecarPath, []byte("secret: cancelled\n"), 0o600))

		h.state.setLatestUserScanID(id)
		h.state.finish(id, scanOutcomeCancelled, "", func() error { return errors.New("initial cleanup failed") })
		require.True(t, h.state.blocksResults(id))

		var removeCalls atomic.Int32
		setRemoveResultsHook(t, func(fileID string) error {
			removeCalls.Add(1)
			return removeResultsFile(fileID)
		})

		for _, tc := range []struct {
			name   string
			method string
			target string
		}{
			{name: "GET keep=true", method: http.MethodGet, target: "/v1/results?id=" + id + "&keep=true"},
			{name: "GET keep=1", method: http.MethodGet, target: "/v1/results?id=" + id + "&keep=1"},
			{name: "HEAD keep=true", method: http.MethodHead, target: "/v1/results?id=" + id + "&keep=true"},
			{name: "GET latest-scan fallback", method: http.MethodGet, target: "/v1/results"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := httptest.NewRecorder()
				h.GetResults(w, httptest.NewRequest(tc.method, tc.target, nil))
				require.Equal(t, http.StatusNoContent, w.Code)
				assert.NotContains(t, w.Body.String(), "secret")
				assert.Zero(t, removeCalls.Load(), "read-only request must never invoke removeResultsFileFn")
				require.FileExists(t, reportPath)
				require.FileExists(t, sidecarPath)
				assert.True(t, h.state.blocksResults(id))
			})
		}
	})
}

func TestRetireBlockedResultOnExplicitDeleteAndDeleteAll(t *testing.T) {
	t.Run("single-ID DELETE retires entry only when removal succeeds", func(t *testing.T) {
		out := withTempOutputDirs(t)
		h := newResultsHandler(false)
		id := uuid.NewString()
		reportPath := filepath.Join(out, id+printer.JsonOutputExt)
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"secret":"cancelled"}`), 0o600))
		h.state.finish(id, scanOutcomeCancelled, "", func() error { return errors.New("cleanup failed") })

		// Failing DELETE must keep the entry suppressed.
		setRemoveResultsHook(t, func(string) error { return errors.New("permission denied") })
		wDelFail := httptest.NewRecorder()
		h.DeleteResults(wDelFail, httptest.NewRequest(http.MethodDelete, "/v1/results?id="+strings.ToUpper(id), nil))
		require.Equal(t, http.StatusInternalServerError, wDelFail.Code)
		resp := decodeResultsResponse(t, wDelFail)
		assert.Equal(t, utilsapisv1.ErrorScanResponseType, resp.Type)
		assert.Equal(t, "failed to delete scan results", resp.Response)
		require.FileExists(t, reportPath)
		assert.True(t, h.state.blocksResults(id), "failed DELETE must not retire suppression")

		// Succeeding DELETE deletes the artifact and retires the entry.
		setRemoveResultsHook(t, removeResultsFile)
		wDelOK := httptest.NewRecorder()
		h.DeleteResults(wDelOK, httptest.NewRequest(http.MethodDelete, "/v1/results?id="+strings.ToUpper(id), nil))
		require.Equal(t, http.StatusOK, wDelOK.Code)
		require.NoFileExists(t, reportPath)
		assert.False(t, h.state.blocksResults(id), "confirmed DELETE must retire suppression")

		// After restart, artifact remains absent and unreadable.
		restarted := newResultsHandler(false)
		wGet := httptest.NewRecorder()
		restarted.GetResults(wGet, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
		require.Equal(t, http.StatusNoContent, wGet.Code)
	})

	t.Run("DELETE all=true propagates errors and clears blocked entries only when cleanup succeeds", func(t *testing.T) {
		out := withTempOutputDirs(t)
		h := newResultsHandler(false)
		id1, id2 := uuid.NewString(), uuid.NewString()
		for _, id := range []string{id1, id2} {
			require.NoError(t, os.WriteFile(filepath.Join(out, id+printer.JsonOutputExt), []byte("{}"), 0o600))
			h.state.finish(id, scanOutcomeCancelled, "", func() error { return errors.New("cleanup failed") })
		}

		// Failing removeResultDirs returns an error and keeps all suppression entries intact.
		setRemoveResultDirsHook(t, func() error { return errors.New("disk error") })
		wFail := httptest.NewRecorder()
		h.DeleteResults(wFail, httptest.NewRequest(http.MethodDelete, "/v1/results?all=true", nil))
		require.Equal(t, http.StatusInternalServerError, wFail.Code)
		respFail := decodeResultsResponse(t, wFail)
		assert.Equal(t, utilsapisv1.ErrorScanResponseType, respFail.Type)
		assert.True(t, h.state.blocksResults(id1))
		assert.True(t, h.state.blocksResults(id2))

		// Succeeding removeResultDirs deletes files and clears suppression entries.
		setRemoveResultDirsHook(t, removeResultDirs)
		wOK := httptest.NewRecorder()
		h.DeleteResults(wOK, httptest.NewRequest(http.MethodDelete, "/v1/results?all=true", nil))
		require.Equal(t, http.StatusOK, wOK.Code)
		assert.False(t, h.state.blocksResults(id1))
		assert.False(t, h.state.blocksResults(id2))
		require.NoFileExists(t, filepath.Join(out, id1+printer.JsonOutputExt))
		require.NoFileExists(t, filepath.Join(out, id2+printer.JsonOutputExt))
	})
}

func TestConcurrentGetResultsDuringSuppressedCleanup(t *testing.T) {
	for _, tc := range []struct {
		name        string
		trigger     string // "get" or "delete"
		failCleanup bool
	}{
		{name: "concurrent GET during succeeding GET retry", trigger: "get", failCleanup: false},
		{name: "concurrent GET during failing GET retry", trigger: "get", failCleanup: true},
		{name: "concurrent GET during succeeding DELETE", trigger: "delete", failCleanup: false},
		{name: "concurrent GET during failing DELETE", trigger: "delete", failCleanup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := withTempOutputDirs(t)
			h := newResultsHandler(false)
			id := uuid.NewString()
			reportPath := filepath.Join(out, id+printer.JsonOutputExt)
			require.NoError(t, os.WriteFile(reportPath, []byte(`{"secret":"cancelled"}`), 0o600))
			h.state.finish(id, scanOutcomeCancelled, "", func() error { return errors.New("initial cleanup failed") })

			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			setRemoveResultsHook(t, func(fileID string) error {
				once.Do(func() {
					close(entered)
					<-release
				})
				if tc.failCleanup {
					return errors.New("cleanup still failing")
				}
				return removeResultsFile(fileID)
			})

			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				w := httptest.NewRecorder()
				if tc.trigger == "delete" {
					h.DeleteResults(w, httptest.NewRequest(http.MethodDelete, "/v1/results?id="+id, nil))
					want := http.StatusOK
					if tc.failCleanup {
						want = http.StatusInternalServerError
					}
					assert.Equal(t, want, w.Code)
				} else {
					h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
					assert.Equal(t, http.StatusNoContent, w.Code)
					assert.NotContains(t, w.Body.String(), "secret")
				}
			}()

			// Wait until cleanup is actively running while the file is still on disk.
			<-entered
			require.FileExists(t, reportPath)

			const readers = 8
			statuses := make([]int, readers)
			bodies := make([]string, readers)
			for i := range readers {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					w := httptest.NewRecorder()
					target := "/v1/results?id=" + id + "&keep=true"
					if idx%2 == 1 {
						target = "/v1/results?id=" + id
					}
					h.GetResults(w, httptest.NewRequest(http.MethodGet, target, nil))
					statuses[idx] = w.Code
					bodies[idx] = w.Body.String()
				}(i)
			}

			close(release)
			wg.Wait()

			for i := range readers {
				assert.Equal(t, http.StatusNoContent, statuses[i], "concurrent reader %d must never read a cancelled report", i)
				assert.NotContains(t, bodies[i], "secret")
			}
			if tc.failCleanup {
				require.FileExists(t, reportPath)
				assert.True(t, h.state.blocksResults(id))
			} else {
				require.NoFileExists(t, reportPath)
				assert.False(t, h.state.blocksResults(id))
			}
		})
	}

	t.Run("stalled suppressed cleanup does not block unrelated scans", func(t *testing.T) {
		out := withTempOutputDirs(t)
		h := newResultsHandler(false)
		suppressedID := uuid.NewString()
		controlID := uuid.NewString()
		otherID := uuid.NewString()
		reportPath := filepath.Join(out, suppressedID+printer.JsonOutputExt)
		controlPath := filepath.Join(out, controlID+printer.JsonOutputExt)
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"secret":"cancelled"}`), 0o600))
		require.NoError(t, os.WriteFile(controlPath, []byte(`{"ok":true}`), 0o600))
		h.state.finish(controlID, scanOutcomeSucceeded, "", nil)
		h.state.finish(suppressedID, scanOutcomeCancelled, "", func() error { return errors.New("initial cleanup failed") })

		entered := make(chan struct{})
		release := make(chan struct{})
		setRemoveResultsHook(t, func(fileID string) error {
			if strings.EqualFold(fileID, suppressedID) {
				close(entered)
				<-release
			}
			return removeResultsFile(fileID)
		})

		cleanupDone := make(chan struct{})
		go func() {
			defer close(cleanupDone)
			w := httptest.NewRecorder()
			h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+suppressedID, nil))
			assert.Equal(t, http.StatusNoContent, w.Code)
		}()

		<-entered

		// Unrelated state operations and reads must complete while suppressed
		// cleanup is stalled in filesystem I/O.
		unrelatedDone := make(chan struct{})
		go func() {
			defer close(unrelatedDone)
			_, cancel := context.WithCancel(context.Background())
			require.NoError(t, h.state.admitScan(otherID, cancel, true, func() bool { return true }))
			assert.True(t, h.state.isBusy(otherID))
			assert.True(t, h.state.cancel(otherID))
			h.state.finish(otherID, scanOutcomeCancelled, "", nil)
			assert.False(t, h.state.isBusy(otherID))

			wControl := httptest.NewRecorder()
			h.GetResults(wControl, httptest.NewRequest(http.MethodGet, "/v1/results?id="+controlID+"&keep=true", nil))
			assert.Equal(t, http.StatusOK, wControl.Code)

			wSuppressedRead := httptest.NewRecorder()
			h.GetResults(wSuppressedRead, httptest.NewRequest(http.MethodGet, "/v1/results?id="+suppressedID+"&keep=true", nil))
			assert.Equal(t, http.StatusNoContent, wSuppressedRead.Code)
			assert.NotContains(t, wSuppressedRead.Body.String(), "secret")
		}()

		select {
		case <-unrelatedDone:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("unrelated scan operations blocked on stalled suppressed cleanup")
		}

		close(release)
		<-cleanupDone
		require.NoFileExists(t, reportPath)
		assert.False(t, h.state.blocksResults(suppressedID))
	})
}
