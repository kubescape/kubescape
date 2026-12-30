package cautils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	giturl "github.com/kubescape/go-git-url"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetRepoWorkspaceState(t *testing.T) {
	t.Helper()
	tmpDirPathsMu.Lock()
	paths := make([]string, 0, len(tmpDirPaths))
	for _, path := range tmpDirPaths {
		paths = append(paths, path)
	}
	tmpDirPaths = make(map[string]string)
	tmpDirRefs = make(map[string]int)
	inflightClones = make(map[string]*inflightClone)
	tmpDirPathsMu.Unlock()
	for _, path := range paths {
		require.NoError(t, os.RemoveAll(path))
	}
}

func useFakeCloneContext(t *testing.T, clone func(context.Context, string, bool, *git.CloneOptions) (*git.Repository, error)) {
	t.Helper()
	original := plainCloneContext
	plainCloneContext = clone
	t.Cleanup(func() {
		plainCloneContext = original
		resetRepoWorkspaceState(t)
	})
}

func useFakeClone(t *testing.T, clone func(string, bool, *git.CloneOptions) (*git.Repository, error)) {
	t.Helper()
	useFakeCloneContext(t, func(_ context.Context, path string, isBare bool, options *git.CloneOptions) (*git.Repository, error) {
		return clone(path, isBare, options)
	})
}

func authenticatedGitURL(t *testing.T, rawURL string) giturl.IGitAPI {
	t.Helper()
	parsed, err := giturl.NewGitAPI(rawURL)
	require.NoError(t, err)
	parsed.SetToken("test-token")
	return parsed
}

func initializeCloneWorkspace(path string, options *git.CloneOptions) (*git.Repository, error) {
	repository, err := git.PlainInit(path, false)
	if err != nil {
		return nil, err
	}
	worktree, err := repository.Worktree()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(path, "manifest.yaml"), []byte("kind: ConfigMap\n"), 0o600); err != nil {
		return nil, err
	}
	if _, err := worktree.Add("manifest.yaml"); err != nil {
		return nil, err
	}
	signature := &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(1, 0)}
	if _, err := worktree.Commit("initial commit", &git.CommitOptions{Author: signature, Committer: signature}); err != nil {
		return nil, err
	}
	if _, err := repository.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{options.URL}}); err != nil {
		return nil, err
	}
	return repository, nil
}

func TestCloneRepoDeduplicatesConcurrentClonesAndReferenceCountsUsers(t *testing.T) {
	resetRepoWorkspaceState(t)
	var cloneCalls atomic.Int32
	cloneStarted := make(chan struct{})
	releaseClone := make(chan struct{})
	var startOnce sync.Once
	useFakeClone(t, func(path string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		cloneCalls.Add(1)
		startOnce.Do(func() { close(cloneStarted) })
		<-releaseClone
		return &git.Repository{}, nil
	})

	const users = 8
	results := make(chan string, users)
	errors := make(chan error, users)
	for i := 0; i < users; i++ {
		parsed := authenticatedGitURL(t, "https://github.com/example/project")
		go func(gitURL giturl.IGitAPI) {
			path, err := cloneRepo(context.Background(), gitURL)
			results <- path
			errors <- err
		}(parsed)
	}
	<-cloneStarted
	close(releaseClone)

	var workspace string
	for i := 0; i < users; i++ {
		require.NoError(t, <-errors)
		path := <-results
		if workspace == "" {
			workspace = path
		}
		assert.Equal(t, workspace, path)
	}
	assert.Equal(t, int32(1), cloneCalls.Load())

	for i := 0; i < users-1; i++ {
		require.NoError(t, ReleaseClonedRepo("https://github.com/example/project"))
		assert.DirExists(t, workspace)
	}
	require.NoError(t, ReleaseClonedRepo("https://github.com/example/project"))
	assert.NoDirExists(t, workspace)
	assert.Empty(t, GetClonedPath("https://github.com/example/project"))
}

func TestCloneRepoClonesDifferentRepositoriesConcurrently(t *testing.T) {
	resetRepoWorkspaceState(t)
	const repositories = 4
	cloneStarted := make(chan struct{}, repositories)
	releaseClones := make(chan struct{})
	useFakeClone(t, func(_ string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		cloneStarted <- struct{}{}
		<-releaseClones
		return &git.Repository{}, nil
	})

	errs := make(chan error, repositories)
	urls := make([]string, repositories)
	for i := range repositories {
		urls[i] = fmt.Sprintf("https://github.com/example/project-%d", i)
		gitURL := authenticatedGitURL(t, urls[i])
		go func() {
			_, err := cloneRepo(context.Background(), gitURL)
			errs <- err
		}()
	}

	for range repositories {
		<-cloneStarted
	}
	close(releaseClones)
	for range repositories {
		require.NoError(t, <-errs)
	}
	for _, url := range urls {
		require.NoError(t, ReleaseClonedRepo(url))
	}
}

func TestCloneRepoDoesNotPublishOrLeakFailedWorkspace(t *testing.T) {
	resetRepoWorkspaceState(t)
	var attemptedPath string
	useFakeClone(t, func(path string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		attemptedPath = path
		return nil, errors.New("clone interrupted")
	})

	_, err := cloneRepo(context.Background(), authenticatedGitURL(t, "https://github.com/example/broken"))
	require.ErrorContains(t, err, "clone interrupted")
	assert.NotEmpty(t, attemptedPath)
	assert.NoDirExists(t, attemptedPath)
	assert.Empty(t, GetClonedPath("https://github.com/example/broken"))
}

func TestCloneRepoKeepsBranchesInSeparateWorkspaces(t *testing.T) {
	resetRepoWorkspaceState(t)
	var cloneCalls atomic.Int32
	useFakeClone(t, func(path string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		cloneCalls.Add(1)
		return &git.Repository{}, nil
	})

	mainURL := "https://github.com/example/project/tree/main"
	featureURL := "https://github.com/example/project/tree/feature"
	mainPath, err := cloneRepo(context.Background(), authenticatedGitURL(t, mainURL))
	require.NoError(t, err)
	featurePath, err := cloneRepo(context.Background(), authenticatedGitURL(t, featureURL))
	require.NoError(t, err)

	assert.NotEqual(t, mainPath, featurePath)
	assert.Equal(t, int32(2), cloneCalls.Load())
	assert.Equal(t, mainPath, GetClonedPath(mainURL))
	assert.Equal(t, featurePath, GetClonedPath(featureURL))

	require.NoError(t, ReleaseClonedRepo(mainURL))
	assert.NoDirExists(t, mainPath)
	assert.DirExists(t, featurePath)
	require.NoError(t, ReleaseClonedRepo(featureURL))
	assert.NoDirExists(t, featurePath)
}

func TestGetClonedPathEvictsDeletedWorkspace(t *testing.T) {
	resetRepoWorkspaceState(t)
	workspace := t.TempDir()
	url := "https://github.com/example/stale.git"
	key := hashRepoURL(url)
	tmpDirPathsMu.Lock()
	tmpDirPaths[key] = workspace
	tmpDirRefs[key] = 1
	tmpDirPathsMu.Unlock()
	require.NoError(t, os.RemoveAll(workspace))

	assert.Empty(t, getDirPath(url))
	tmpDirPathsMu.Lock()
	defer tmpDirPathsMu.Unlock()
	assert.NotContains(t, tmpDirPaths, key)
	assert.NotContains(t, tmpDirRefs, key)
}

func TestScanningContextClonesAndCleansEveryRemoteInput(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")
	var cloneCalls atomic.Int32
	useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		cloneCalls.Add(1)
		return initializeCloneWorkspace(path, options)
	})

	inputs := []string{
		"https://github.com/example/first",
		"https://github.com/example/second",
	}
	scanInfo := &ScanInfo{InputPatterns: inputs}
	require.Equal(t, ContextGitRemote, scanInfo.GetScanningContext())
	assert.Equal(t, int32(0), cloneCalls.Load())

	require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
	assert.Equal(t, int32(2), cloneCalls.Load())

	workspaces := make([]string, 0, len(inputs))
	for _, input := range inputs {
		workspace := GetClonedPath(input)
		require.NotEmpty(t, workspace)
		assert.DirExists(t, workspace)
		workspaces = append(workspaces, workspace)
	}

	scanInfo.Cleanup()
	for i, input := range inputs {
		assert.Empty(t, GetClonedPath(input))
		assert.NoDirExists(t, workspaces[i])
	}
}

func TestScanningContextClonesTrailingRemoteInputAfterLocalInput(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")
	var cloneCalls atomic.Int32
	useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		cloneCalls.Add(1)
		return initializeCloneWorkspace(path, options)
	})

	remoteInput := "https://github.com/example/remote"
	scanInfo := &ScanInfo{InputPatterns: []string{t.TempDir(), remoteInput}}
	require.Equal(t, ContextDir, scanInfo.GetScanningContext())
	assert.Equal(t, int32(0), cloneCalls.Load())

	require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
	assert.Equal(t, int32(1), cloneCalls.Load())

	workspace := GetClonedPath(remoteInput)
	require.NotEmpty(t, workspace)
	assert.DirExists(t, workspace)

	scanInfo.Cleanup()
	assert.Empty(t, GetClonedPath(remoteInput))
	assert.NoDirExists(t, workspace)
}

func TestMaterializeRemoteInputsPropagatesError(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")
	useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		return nil, errors.New("authentication failed: 401 Unauthorized")
	})

	remoteInput := "https://github.com/example/private-repo"
	scanInfo := &ScanInfo{InputPatterns: []string{remoteInput}}
	require.Equal(t, ContextGitRemote, scanInfo.GetScanningContext())

	err := scanInfo.MaterializeRemoteInputs(context.Background())
	require.Error(t, err)
	assert.ErrorContains(t, err, "failed to clone remote git repository")
	assert.ErrorContains(t, err, "401 Unauthorized")
	assert.Empty(t, GetClonedPath(remoteInput))
}

func TestScanInfoInitPropagatesCloneError(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")
	useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		return nil, errors.New("repository not found")
	})

	remoteInput := "https://github.com/example/nonexistent-repo"
	scanInfo := &ScanInfo{InputPatterns: []string{remoteInput}}
	err := scanInfo.Init(context.Background(), nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "failed to clone remote git repository")
	assert.ErrorContains(t, err, "repository not found")
}

// TestMaterializeRemoteInputsPreCloneCancellation verifies that a cancelled
// context prevents any clone from starting.
func TestMaterializeRemoteInputsPreCloneCancellation(t *testing.T) {
	resetRepoWorkspaceState(t)
	var cloneCalls atomic.Int32
	useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		cloneCalls.Add(1)
		return initializeCloneWorkspace(path, options)
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	scanInfo := &ScanInfo{InputPatterns: []string{"https://github.com/example/repo"}}
	err := scanInfo.MaterializeRemoteInputs(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), cloneCalls.Load())
}

// TestCloneRepoContextCancellationCleansWorkspace verifies that cancelling the
// context during an in-flight clone immediately aborts the operation and cleans up
// the partial workspace from disk without leaking reservations.
func TestCloneRepoContextCancellationCleansWorkspace(t *testing.T) {
	resetRepoWorkspaceState(t)
	cloneStarted := make(chan struct{})
	var attemptedPath string
	useFakeCloneContext(t, func(ctx context.Context, path string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		attemptedPath = path
		close(cloneStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	repoURL := "https://github.com/example/cancellable"
	gitURL := authenticatedGitURL(t, repoURL)

	errCh := make(chan error, 1)
	go func() {
		_, err := cloneRepo(ctx, gitURL)
		errCh <- err
	}()

	<-cloneStarted
	assert.DirExists(t, attemptedPath)

	cancel()

	err := <-errCh
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	require.Eventually(t, func() bool {
		_, statErr := os.Stat(attemptedPath)
		return os.IsNotExist(statErr)
	}, 2*time.Second, 5*time.Millisecond)
	assert.Empty(t, GetClonedPath(repoURL))
}

// TestMaterializeRemoteInputsMidCloneCancellation verifies that cancelling the
// context while a clone is actively in progress aborts MaterializeRemoteInputs,
// returns the context error, and removes the workspace.
func TestMaterializeRemoteInputsMidCloneCancellation(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")
	cloneStarted := make(chan struct{})
	var attemptedPath string
	useFakeCloneContext(t, func(ctx context.Context, path string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		attemptedPath = path
		close(cloneStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	remoteURL := "https://github.com/example/mid-cancel"
	scanInfo := &ScanInfo{InputPatterns: []string{remoteURL}}

	errCh := make(chan error, 1)
	go func() {
		errCh <- scanInfo.MaterializeRemoteInputs(ctx)
	}()

	<-cloneStarted
	assert.DirExists(t, attemptedPath)

	cancel()

	err := <-errCh
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	require.Eventually(t, func() bool {
		_, statErr := os.Stat(attemptedPath)
		return os.IsNotExist(statErr)
	}, 2*time.Second, 5*time.Millisecond)
	assert.Empty(t, GetClonedPath(remoteURL))
}

// TestScanInfoCleanupSequentialIdempotency verifies that cleanup hooks are
// consumed on first call, so repeated sequential calls are safe. This matters
// because MaterializeRemoteInputs calls Cleanup() on failure to roll back
// partial clones, and the outer scan lifecycle calls it again via defer.
// Note: this is sequential idempotency, not concurrent safety.
func TestScanInfoCleanupSequentialIdempotency(t *testing.T) {
	var count int
	scanInfo := &ScanInfo{}
	scanInfo.AddCleanup(func() {
		count++
	})
	scanInfo.Cleanup()
	assert.Equal(t, 1, count)
	scanInfo.Cleanup()
	assert.Equal(t, 1, count)
}

func TestMaterializeRemoteInputsForwardsGitCloneDepth(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	tests := []struct {
		name      string
		depth     *int
		wantDepth int
	}{
		{
			name:      "zero value scanInfo with nil depth defaults to 0",
			depth:     nil,
			wantDepth: 0,
		},
		{
			name:      "explicit default depth 0",
			depth:     intPtr(DefaultGitCloneDepth),
			wantDepth: 0,
		},
		{
			name:      "opt-in shallow depth 1",
			depth:     intPtr(1),
			wantDepth: 1,
		},
		{
			name:      "custom depth 4",
			depth:     intPtr(4),
			wantDepth: 4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetRepoWorkspaceState(t)
			t.Setenv("GITHUB_TOKEN", "test-token")
			var capturedOpts *git.CloneOptions
			useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
				capturedOpts = options
				return initializeCloneWorkspace(path, options)
			})

			remoteURL := "https://github.com/example/repo"
			scanInfo := &ScanInfo{
				InputPatterns: []string{remoteURL},
				GitCloneDepth: tt.depth,
			}
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			t.Cleanup(scanInfo.Cleanup)

			require.NotNil(t, capturedOpts)
			assert.Equal(t, tt.wantDepth, capturedOpts.Depth)
			assert.Equal(t, tt.wantDepth > 0, capturedOpts.SingleBranch)
		})
	}
}

func TestMaterializeRemoteInputsConcurrentDifferentDepths(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")
	useFakeClone(t, func(path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		return initializeCloneWorkspace(path, options)
	})

	remoteURL := "https://github.com/example/shared-repo"
	intPtr := func(v int) *int { return &v }

	// Scan 1: shallow clone (depth 1)
	scan1 := &ScanInfo{
		InputPatterns: []string{remoteURL},
		GitCloneDepth: intPtr(1),
	}
	require.NoError(t, scan1.MaterializeRemoteInputs(context.Background()))
	dir1 := GetClonedPath(remoteURL, 1)
	require.NotEmpty(t, dir1)
	assert.DirExists(t, dir1)

	// Scan 2: full history clone (depth 0) on the same repository URL
	scan2 := &ScanInfo{
		InputPatterns: []string{remoteURL},
		GitCloneDepth: intPtr(0),
	}
	require.NoError(t, scan2.MaterializeRemoteInputs(context.Background()))
	dir2 := GetClonedPath(remoteURL, 0)
	require.NotEmpty(t, dir2)
	assert.DirExists(t, dir2)
	assert.NotEqual(t, dir1, dir2, "concurrent scans with different depths must isolate workspaces")

	// Cleaning up scan1 must delete ONLY dir1 and must not touch dir2
	scan1.Cleanup()
	assert.NoDirExists(t, dir1)
	assert.Empty(t, GetClonedPath(remoteURL, 1))
	assert.DirExists(t, dir2, "cleaning up depth 1 scan must not delete active depth 0 workspace")
	assert.Equal(t, dir2, GetClonedPath(remoteURL, 0))

	// Cleaning up scan2 releases dir2 cleanly
	scan2.Cleanup()
	assert.NoDirExists(t, dir2)
	assert.Empty(t, GetClonedPath(remoteURL, 0))
}

func TestCloneRepoSharedCancellationDoesNotAbortActiveWaiter(t *testing.T) {
	resetRepoWorkspaceState(t)
	cloneStarted := make(chan struct{})
	releaseClone := make(chan struct{})
	var startOnce sync.Once
	var cloneCalls atomic.Int32

	useFakeCloneContext(t, func(ctx context.Context, path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		cloneCalls.Add(1)
		startOnce.Do(func() { close(cloneStarted) })
		select {
		case <-releaseClone:
			return initializeCloneWorkspace(path, options)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})

	repoURL := "https://github.com/example/shared-cancel"
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB := context.Background()

	type result struct {
		path string
		err  error
	}
	resA := make(chan result, 1)
	resB := make(chan result, 1)

	go func() {
		p, err := cloneRepo(ctxA, authenticatedGitURL(t, repoURL))
		resA <- result{path: p, err: err}
	}()
	<-cloneStarted

	go func() {
		p, err := cloneRepo(ctxB, authenticatedGitURL(t, repoURL))
		resB <- result{path: p, err: err}
	}()

	// Wait until caller B has joined the in-flight clone.
	require.Eventually(t, func() bool {
		tmpDirPathsMu.Lock()
		defer tmpDirPathsMu.Unlock()
		for _, flight := range inflightClones {
			if flight.waiters == 2 {
				return true
			}
		}
		return false
	}, 2*time.Second, 5*time.Millisecond)

	// Cancelling caller A must unblock A immediately without cancelling the shared clone for B.
	cancelA()
	gotA := <-resA
	require.ErrorIs(t, gotA.err, context.Canceled)
	assert.Empty(t, gotA.path)

	close(releaseClone)
	gotB := <-resB
	require.NoError(t, gotB.err)
	require.NotEmpty(t, gotB.path)
	assert.DirExists(t, gotB.path)
	assert.Equal(t, int32(1), cloneCalls.Load())

	// Releasing B's single remaining reference must delete the workspace.
	require.NoError(t, ReleaseClonedRepo(repoURL))
	assert.NoDirExists(t, gotB.path)
	assert.Empty(t, GetClonedPath(repoURL))
}

func TestCloneRepoSharedAllWaitersCancelledCleansUp(t *testing.T) {
	resetRepoWorkspaceState(t)
	cloneStarted := make(chan struct{})
	cloneCancelled := make(chan struct{})
	var attemptedPath string

	useFakeCloneContext(t, func(ctx context.Context, path string, _ bool, _ *git.CloneOptions) (*git.Repository, error) {
		attemptedPath = path
		close(cloneStarted)
		<-ctx.Done()
		close(cloneCancelled)
		return nil, ctx.Err()
	})

	repoURL := "https://github.com/example/shared-all-cancel"
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())

	errA := make(chan error, 1)
	errB := make(chan error, 1)

	go func() {
		_, err := cloneRepo(ctxA, authenticatedGitURL(t, repoURL))
		errA <- err
	}()
	<-cloneStarted

	go func() {
		_, err := cloneRepo(ctxB, authenticatedGitURL(t, repoURL))
		errB <- err
	}()

	require.Eventually(t, func() bool {
		tmpDirPathsMu.Lock()
		defer tmpDirPathsMu.Unlock()
		for _, flight := range inflightClones {
			if flight.waiters == 2 {
				return true
			}
		}
		return false
	}, 2*time.Second, 5*time.Millisecond)

	cancelA()
	require.ErrorIs(t, <-errA, context.Canceled)

	select {
	case <-cloneCancelled:
		t.Fatal("shared clone should not be cancelled while caller B is still waiting")
	case <-time.After(20 * time.Millisecond):
	}

	cancelB()
	require.ErrorIs(t, <-errB, context.Canceled)
	<-cloneCancelled

	require.Eventually(t, func() bool {
		_, err := os.Stat(attemptedPath)
		return os.IsNotExist(err)
	}, 2*time.Second, 5*time.Millisecond)
	assert.Empty(t, GetClonedPath(repoURL))

	tmpDirPathsMu.Lock()
	defer tmpDirPathsMu.Unlock()
	assert.Empty(t, tmpDirPaths)
	assert.Empty(t, tmpDirRefs)
	assert.Empty(t, inflightClones)
}

func TestCloneRepoNilReturnWithCancelledContextDoesNotPublish(t *testing.T) {
	resetRepoWorkspaceState(t)
	cloneStarted := make(chan struct{})
	proceedReturn := make(chan struct{})
	var attemptedPath string

	useFakeCloneContext(t, func(_ context.Context, path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		attemptedPath = path
		close(cloneStarted)
		<-proceedReturn
		// Simulate go-git v5.19.3 returning nil error when cancelled during checkout.
		return initializeCloneWorkspace(path, options)
	})

	repoURL := "https://github.com/example/nil-return-cancel"
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		_, err := cloneRepo(ctx, authenticatedGitURL(t, repoURL))
		errCh <- err
	}()

	<-cloneStarted
	cancel()
	require.ErrorIs(t, <-errCh, context.Canceled)
	close(proceedReturn)

	require.Eventually(t, func() bool {
		_, err := os.Stat(attemptedPath)
		return os.IsNotExist(err)
	}, 2*time.Second, 5*time.Millisecond)
	assert.Empty(t, GetClonedPath(repoURL))

	tmpDirPathsMu.Lock()
	defer tmpDirPathsMu.Unlock()
	assert.Empty(t, tmpDirPaths)
	assert.Empty(t, tmpDirRefs)
}

func TestMaterializeRemoteInputsNilReturnCancellation(t *testing.T) {
	resetRepoWorkspaceState(t)
	t.Setenv("GITHUB_TOKEN", "test-token")

	ctx, cancel := context.WithCancel(context.Background())
	returnFromClone := make(chan struct{})
	var attemptedPath string
	useFakeCloneContext(t, func(_ context.Context, path string, _ bool, options *git.CloneOptions) (*git.Repository, error) {
		attemptedPath = path
		repo, err := initializeCloneWorkspace(path, options)
		if err != nil {
			return nil, err
		}
		// Cancel during checkout while PlainCloneContext returns nil error.
		cancel()
		// Hold the worker until the caller has observed cancellation.
		<-returnFromClone
		return repo, nil
	})

	remoteURL := "https://github.com/example/checkout-cancel"
	scanInfo := &ScanInfo{InputPatterns: []string{remoteURL}}
	err := scanInfo.MaterializeRemoteInputs(ctx)
	close(returnFromClone)
	require.ErrorIs(t, err, context.Canceled)
	require.NotEmpty(t, attemptedPath)
	require.Eventually(t, func() bool {
		_, err := os.Stat(attemptedPath)
		return os.IsNotExist(err)
	}, 2*time.Second, 5*time.Millisecond)
	assert.Empty(t, GetClonedPath(remoteURL))
}
