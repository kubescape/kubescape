package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/fleet"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestFleetWorkerPool(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		count, parallel          int
		cancel, alreadyCancelled bool
	}{
		{name: "ordered", count: 12, parallel: 3},
		{name: "queued cancellation", count: 256, parallel: 3, cancel: true},
		{name: "already cancelled", count: 5, parallel: 3, alreadyCancelled: true},
		{name: "one context", count: 1, parallel: 8},
		{name: "empty", parallel: 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if tc.alreadyCancelled {
				cancel()
			}
			contexts := make([]string, tc.count)
			for i := range contexts {
				contexts[i] = fmt.Sprintf("context-%d", i)
			}
			entered := make(chan string, tc.count+1)
			release := make(chan struct{})
			oldCommand, oldInvocation := fleetChildCommand, fleetInvocation
			t.Cleanup(func() { fleetChildCommand, fleetInvocation = oldCommand, oldInvocation })
			fleetInvocation = fleetCommandLine{cmd: &cobra.Command{Use: "scan"}}
			fleetChildCommand = func(ctx context.Context, args []string) (*exec.Cmd, error) {
				for _, arg := range args {
					if name, ok := strings.CutPrefix(arg, "--kube-contexts="); ok {
						entered <- name
					}
				}
				select {
				case <-ctx.Done():
					return nil, interruptedError{err: ctx.Err()}
				case <-release:
					return nil, errors.New("fixture child finished")
				}
			}
			baseline := runtime.NumGoroutine()
			done := make(chan []fleetOutcome, 1)
			go func() {
				done <- scanFleetInProcesses(ctx, &cautils.ScanInfo{KubeContexts: contexts, KubeContextParallel: tc.parallel}, nil)
			}()
			// Always join the scheduler before restoring the process hook.
			var outcomes []fleetOutcome
			defer func() {
				cancel()
				if outcomes == nil {
					<-done
				}
			}()
			seen := make(map[string]int)
			if !tc.alreadyCancelled {
				for range min(tc.count, tc.parallel) {
					select {
					case name := <-entered:
						seen[name]++
					case <-ctx.Done():
						t.Fatal("scheduler did not fill available slots")
					}
				}
			}
			if tc.cancel {
				// Keep the active launches blocked while the scheduler settles.
				time.Sleep(20 * time.Millisecond)
				require.LessOrEqual(t, runtime.NumGoroutine()-baseline, tc.parallel+2)
				require.Empty(t, entered)
				cancel()
			}
			close(release)
			outcomes = <-done
			require.Len(t, outcomes, tc.count)
			for i, outcome := range outcomes {
				require.Equal(t, contexts[i], outcome.cluster.Context)
				if (tc.cancel && seen[contexts[i]] == 0) || tc.alreadyCancelled {
					require.ErrorIs(t, outcome.err, context.Canceled)
					require.Equal(t, fleet.ClusterCancelled, outcome.cluster.Status)
					require.Zero(t, outcome.attempts)
				}
			}
			for len(entered) > 0 {
				seen[<-entered]++
			}
			switch {
			case tc.cancel:
				require.Len(t, seen, tc.parallel)
			case tc.alreadyCancelled:
				require.Empty(t, seen)
			default:
				require.Len(t, seen, tc.count)
			}
			for _, count := range seen {
				require.Equal(t, 1, count)
			}
		})
	}
}

func TestFleetWorkerPoolCapsSubprocesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	executable, err := os.Executable()
	require.NoError(t, err)
	input, release, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = input.Close(); _ = release.Close() }()

	dir := t.TempDir()
	oldCommand, oldInvocation := fleetChildCommand, fleetInvocation
	t.Cleanup(func() { fleetChildCommand, fleetInvocation = oldCommand, oldInvocation })
	fleetInvocation = fleetCommandLine{cmd: &cobra.Command{Use: "scan"}}
	fleetChildCommand = func(ctx context.Context, args []string) (*exec.Cmd, error) {
		for _, arg := range args {
			if name, ok := strings.CutPrefix(arg, "--kube-contexts="); ok {
				command := exec.CommandContext(ctx, executable, "-test.run=^TestFleetWorkerSubprocessHelper$")
				command.Env = append(os.Environ(), "KUBESCAPE_TEST_READY_FILE="+filepath.Join(dir, name))
				command.Stdin = input
				return command, nil
			}
		}
		return nil, errors.New("missing child context")
	}

	contexts := []string{"alpha", "beta", "gamma", "delta"}
	done := make(chan []fleetOutcome, 1)
	go func() {
		done <- scanFleetInProcesses(ctx, &cautils.ScanInfo{KubeContexts: contexts, KubeContextParallel: 2}, nil)
	}()
	var outcomes []fleetOutcome
	defer func() {
		cancel()
		if outcomes == nil {
			<-done
		}
	}()
	require.Eventually(t, func() bool {
		files, _ := os.ReadDir(dir)
		return len(files) >= 2
	}, 5*time.Second, 10*time.Millisecond)
	require.Never(t, func() bool {
		files, _ := os.ReadDir(dir)
		return len(files) > 2
	}, 50*time.Millisecond, 5*time.Millisecond)
	require.NoError(t, release.Close())
	outcomes = <-done
	require.Len(t, outcomes, len(contexts))
	for i, outcome := range outcomes {
		require.Equal(t, contexts[i], outcome.cluster.Context)
		require.FileExists(t, filepath.Join(dir, contexts[i]))
	}
}

func TestFleetWorkerSubprocessHelper(t *testing.T) {
	path := os.Getenv("KUBESCAPE_TEST_READY_FILE")
	if path == "" {
		t.Skip("subprocess fixture")
	}
	require.NoError(t, os.WriteFile(path, nil, 0o600)) //nolint:gosec // G703: the parent test supplies a path inside its own temporary directory.
	_, err := io.Copy(io.Discard, os.Stdin)
	require.NoError(t, err)
}
