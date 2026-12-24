package cautils

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	nethttp "net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/http"
	giturl "github.com/kubescape/go-git-url"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
)

const (
	gitVisibilityCheckTimeout = 10 * time.Second

	// DefaultGitCloneDepth is the default clone depth for remote Git repository scans
	// (0 = full commit history to preserve per-file commit attribution; set > 0 e.g. 1 for shallow CI runs).
	DefaultGitCloneDepth = 0
)

var (
	tmpDirPaths       = make(map[string]string)
	tmpDirRefs        = make(map[string]int)
	inflightClones    = make(map[string]*inflightClone)
	tmpDirPathsMu     sync.Mutex
	plainCloneContext = git.PlainCloneContext
	gitTransportOnce  sync.Once
	hexShaRegex       = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

type inflightClone struct {
	done      chan struct{}
	path      string
	err       error
	waiters   int
	cancelled bool
	cancel    context.CancelFunc
}

// isCommitSHA checks whether a string is a 40-character hexadecimal Git commit SHA.
func isCommitSHA(s string) bool {
	return hexShaRegex.MatchString(s)
}

// extractCommitSHA extracts the target commit SHA from a giturl API object, if present.
func extractCommitSHA(gitURL giturl.IGitAPI) string {
	if gitURL.GetBranchName() == "commit" && isCommitSHA(gitURL.GetPath()) {
		return gitURL.GetPath()
	}
	if isCommitSHA(gitURL.GetBranchName()) {
		return gitURL.GetBranchName()
	}
	return ""
}

// GitURLTag returns the tag named by a URL that marks its ref as a tag, such
// as an Azure DevOps ?version=GT<tag> link, or "" for any other URL. IGitURL
// has no tag getter, so the parsers that read tags expose it on their own.
func GitURLTag(gitURL giturl.IGitAPI) string {
	if tagged, ok := gitURL.(interface{ GetTag() string }); ok {
		return tagged.GetTag()
	}
	return ""
}

// hashRepoURL returns a hex-encoded SHA-256 digest of the given repository URL.
func hashRepoURL(repoURL string) string {
	h := sha256.New()
	h.Write([]byte(repoURL))
	return hex.EncodeToString(h.Sum(nil))
}

// repoBaseKey returns a hash key identifying the repository URL and branch, tag or commit SHA.
func repoBaseKey(gitURL giturl.IGitAPI) string {
	cloneURL := gitURL.GetHttpCloneURL()
	if commitSHA := extractCommitSHA(gitURL); commitSHA != "" {
		return hashRepoURL(cloneURL + "\x00" + commitSHA)
	}
	if gitURL.GetBranchName() == "" {
		if tag := GitURLTag(gitURL); tag != "" {
			// A branch may be named refs/tags/<tag>, and no ref name holds a
			// NUL, so the extra field keeps tag keys apart from branch keys.
			return hashRepoURL(cloneURL + "\x00tag\x00" + tag)
		}
		return hashRepoURL(cloneURL)
	}
	return hashRepoURL(cloneURL + "\x00" + gitURL.GetBranchName())
}

// repoWorkspaceKey returns a hash key identifying the repository, branch/commit, and effective clone depth.
func repoWorkspaceKey(gitURL giturl.IGitAPI, depthOpt ...int) string {
	depth := DefaultGitCloneDepth
	if len(depthOpt) > 0 {
		depth = depthOpt[0]
	}
	if extractCommitSHA(gitURL) != "" {
		depth = 0
	} else if depth < 0 {
		depth = DefaultGitCloneDepth
	}
	baseKey := repoBaseKey(gitURL)
	return hashRepoURL(fmt.Sprintf("%s\x00depth:%d", baseKey, depth))
}

// getDirPath returns the path of a cached workspace by repository URL, or empty if not present.
func getDirPath(repoURL string) string {
	return getDirPathByKey(hashRepoURL(repoURL))
}

// getDirPathByKey returns the path of a cached workspace by its key, or empty if not present or stale.
func getDirPathByKey(key string) string {
	tmpDirPathsMu.Lock()
	defer tmpDirPathsMu.Unlock()

	path := tmpDirPaths[key]
	if path == "" {
		return ""
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		delete(tmpDirPaths, key)
		delete(tmpDirRefs, key)
		return ""
	}
	return path
}

// releaseWorkspaceByKey decrements the reference count for key and removes the
// workspace if no owners remain.
func releaseWorkspaceByKey(key string) {
	tmpDirPathsMu.Lock()
	if tmpDirRefs[key] > 1 {
		tmpDirRefs[key]--
		tmpDirPathsMu.Unlock()
		return
	}
	delete(tmpDirRefs, key)
	workspace := tmpDirPaths[key]
	delete(tmpDirPaths, key)
	tmpDirPathsMu.Unlock()

	if workspace != "" {
		_ = os.RemoveAll(workspace)
	}
}

// releaseCancelledWaiter detaches a cancelled caller from an in-flight clone,
// cancelling the shared operation only when no waiters remain and cleaning up
// any workspace published right as the last waiter left.
func releaseCancelledWaiter(key string, flight *inflightClone) {
	tmpDirPathsMu.Lock()
	flight.waiters--
	shouldCancel := flight.waiters == 0
	if shouldCancel {
		flight.cancelled = true
		if inflightClones[key] == flight {
			delete(inflightClones, key)
		}
	}
	var orphanWorkspace string
	if tmpDirRefs[key] <= 1 {
		delete(tmpDirRefs, key)
		if p := tmpDirPaths[key]; p != "" {
			orphanWorkspace = p
			delete(tmpDirPaths, key)
		}
	} else {
		tmpDirRefs[key]--
	}
	tmpDirPathsMu.Unlock()

	if shouldCancel {
		flight.cancel()
	}
	if orphanWorkspace != "" {
		_ = os.RemoveAll(orphanWorkspace)
	}
}

// createTempDir creates an unregistered workspace. A path is published only
// after the clone succeeds, so callers can never observe a partial repository.
func createTempDir() (string, error) {
	// create temp directory
	tmpDir, err := os.MkdirTemp("", "kubescape-git-*")
	if err != nil {
		return "", fmt.Errorf("failed to create temporary directory: %w", err)
	}
	return tmpDir, nil
}

// isGitRepoPublic checks if the repository is publicly accessible without authentication.
// Cancellation and deadline errors from ctx are returned so callers do not misreport
// a cancelled probe as a missing provider token.
func isGitRepoPublic(ctx context.Context, u string) (bool, error) {
	req, err := nethttp.NewRequestWithContext(ctx, nethttp.MethodGet, u, nil)
	if err != nil {
		return false, nil
	}
	client := &nethttp.Client{Timeout: gitVisibilityCheckTimeout}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false, err
		}
		return false, nil
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	// if the status code is 200, our get request is successful.
	// It only happens when the repository is public.
	return resp.StatusCode == nethttp.StatusOK, nil
}

// isGitTokenPresent checks if an authentication token is configured for the git URL.
func isGitTokenPresent(gitURL giturl.IGitAPI) bool {
	if token := gitURL.GetToken(); token == "" {
		return false
	}
	return true
}

// getProviderError returns an appropriate missing token error for the git provider.
func getProviderError(gitURL giturl.IGitAPI) error {
	switch gitURL.GetProvider() {
	case "github":
		return fmt.Errorf("%w", errors.New("GITHUB_TOKEN is not present"))
	case "gitlab":
		return fmt.Errorf("%w", errors.New("GITLAB_TOKEN is not present"))
	case "azure":
		return fmt.Errorf("%w", errors.New("AZURE_TOKEN is not present"))
	case "bitbucket":
		return fmt.Errorf("%w", errors.New("BITBUCKET_TOKEN is not present"))
	}
	return fmt.Errorf("%w", errors.New("unable to find the host name"))
}

// executeClone performs the actual git clone, optional commit-SHA fallback fetch,
// and checkout into a new temporary directory using ctx.
func executeClone(ctx context.Context, gitURL giturl.IGitAPI, cloneURL, commitSHA string, effectiveDepth int) (string, error) {
	tmpDir, err := createTempDir()
	if err != nil {
		return "", err
	}
	keepWorkspace := false
	defer func() {
		if !keepWorkspace {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	// Declare the authentication variable required for cloneOptions
	var auth transport.AuthMethod
	if isGitTokenPresent(gitURL) {
		auth = &http.BasicAuth{
			Username: "x-token-auth",
			Password: gitURL.GetToken(),
		}
	} else {
		// If the repository is public, no authentication is needed
		public, err := isGitRepoPublic(ctx, cloneURL)
		if err != nil {
			return "", err
		}
		if !public {
			return "", getProviderError(gitURL)
		}
	}

	// Clone option
	cloneOpts := git.CloneOptions{URL: cloneURL, Auth: auth}
	if commitSHA != "" {
		// Raw commit SHAs cannot be fetched via branch references (refs/heads/<sha>).
		// Fall back to a full clone (Depth = 0) and check out the commit SHA in the worktree.
		cloneOpts.Depth = 0
	} else {
		cloneOpts.Depth = effectiveDepth
		if cloneOpts.Depth > 0 {
			cloneOpts.SingleBranch = true
		}
		if gitURL.GetBranchName() != "" {
			cloneOpts.ReferenceName = plumbing.NewBranchReferenceName(gitURL.GetBranchName())
			cloneOpts.SingleBranch = true
		} else if tag := GitURLTag(gitURL); tag != "" {
			cloneOpts.ReferenceName = plumbing.NewTagReferenceName(tag)
			cloneOpts.SingleBranch = true
		}
	}

	// Actual clone
	repo, err := plainCloneContext(ctx, tmpDir, false, &cloneOpts)
	if errors.Is(err, git.NoMatchingRefSpecError{}) && cloneOpts.ReferenceName.IsBranch() && ctx.Err() == nil {
		// A /tree/<ref> URL does not say whether the ref is a branch or a tag.
		// The failed clone left tmpDir empty, so it can be cloned into again.
		cloneOpts.ReferenceName = plumbing.NewTagReferenceName(gitURL.GetBranchName())
		repo, err = plainCloneContext(ctx, tmpDir, false, &cloneOpts)
		if errors.Is(err, git.NoMatchingRefSpecError{}) {
			return "", fmt.Errorf("failed to clone %s: no branch or tag %q: %w", gitURL.GetRepoName(), gitURL.GetBranchName(), err)
		}
	}
	if err != nil {
		return "", fmt.Errorf("failed to clone %s: %w", gitURL.GetRepoName(), err)
	}
	// go-git v5.19.3 applies context only to transport operations, so PlainCloneContext
	// can return nil error even when ctx was cancelled during checkout.
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("failed to clone %s: %w", gitURL.GetRepoName(), err)
	}

	if commitSHA != "" && repo != nil {
		hash := plumbing.NewHash(commitSHA)
		if _, err := repo.CommitObject(hash); err != nil {
			rem, remErr := repo.Remote("origin")
			if remErr != nil {
				return "", fmt.Errorf("failed to get origin remote for %s: %w", gitURL.GetRepoName(), remErr)
			}
			fetchErr := rem.FetchContext(ctx, &git.FetchOptions{
				Auth:     auth,
				RefSpecs: []config.RefSpec{config.RefSpec(fmt.Sprintf("%s:%s", commitSHA, commitSHA))},
			})
			if fetchErr != nil && !errors.Is(fetchErr, git.NoErrAlreadyUpToDate) {
				return "", fmt.Errorf("failed to fetch commit %s in %s: %w", commitSHA, gitURL.GetRepoName(), fetchErr)
			}
		}

		wt, err := repo.Worktree()
		if err != nil {
			return "", fmt.Errorf("failed to get worktree for %s: %w", gitURL.GetRepoName(), err)
		}
		if err := wt.Checkout(&git.CheckoutOptions{Hash: hash}); err != nil {
			return "", fmt.Errorf("failed to checkout commit %s in %s: %w", commitSHA, gitURL.GetRepoName(), err)
		}
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("failed to checkout commit %s in %s: %w", commitSHA, gitURL.GetRepoName(), err)
		}
	}

	keepWorkspace = true
	return tmpDir, nil
}

// cloneRepo clones a repository to a local temporary directory and returns the directory.
// depthOpt optionally specifies the clone depth (defaults to DefaultGitCloneDepth = 0 for full history; set > 0 e.g. 1 for shallow tip-only clones).
func cloneRepo(ctx context.Context, gitURL giturl.IGitAPI, depthOpt ...int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	depth := DefaultGitCloneDepth
	if len(depthOpt) > 0 {
		depth = depthOpt[0]
	}
	// This is a process-wide go-git setting. Configure it once before any
	// clone starts so different repositories can be cloned concurrently
	// without racing on transport.UnsupportedCapabilities.
	gitTransportOnce.Do(func() {
		transport.UnsupportedCapabilities = []capability.Capability{
			capability.ThinPack,
		}
	})

	cloneURL := gitURL.GetHttpCloneURL()
	commitSHA := extractCommitSHA(gitURL)
	effectiveDepth := depth
	if commitSHA != "" {
		effectiveDepth = 0
	} else if effectiveDepth < 0 {
		effectiveDepth = DefaultGitCloneDepth
	}

	key := repoWorkspaceKey(gitURL, effectiveDepth)

	tmpDirPathsMu.Lock()
	if path := tmpDirPaths[key]; path != "" {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			tmpDirRefs[key]++
			tmpDirPathsMu.Unlock()
			return path, nil
		}
		delete(tmpDirPaths, key)
		delete(tmpDirRefs, key)
	}

	flight := inflightClones[key]
	startClone := false
	var cloneCtx context.Context
	var flightCancel context.CancelFunc
	if flight == nil {
		cloneCtx, flightCancel = context.WithCancel(context.Background())
		flight = &inflightClone{
			done:    make(chan struct{}),
			waiters: 1,
			cancel:  flightCancel,
		}
		inflightClones[key] = flight
		startClone = true
	} else {
		flight.waiters++
	}
	tmpDirRefs[key]++
	tmpDirPathsMu.Unlock()

	if startClone {
		go func() {
			defer flightCancel()
			tmpDir, err := executeClone(cloneCtx, gitURL, cloneURL, commitSHA, effectiveDepth)

			publish := false
			tmpDirPathsMu.Lock()
			if inflightClones[key] == flight {
				delete(inflightClones, key)
			}
			if err != nil {
				flight.err = err
			} else if flight.cancelled || flight.waiters == 0 || tmpDirRefs[key] == 0 {
				flight.err = context.Canceled
			} else {
				tmpDirPaths[key] = tmpDir
				flight.path = tmpDir
				publish = true
			}
			tmpDirPathsMu.Unlock()

			if !publish && tmpDir != "" {
				_ = os.RemoveAll(tmpDir)
			}
			close(flight.done)
		}()
	}

	select {
	case <-flight.done:
		if flight.err != nil {
			releaseWorkspaceByKey(key)
			return "", flight.err
		}
		if err := ctx.Err(); err != nil {
			releaseWorkspaceByKey(key)
			return "", err
		}
		return flight.path, nil
	case <-ctx.Done():
		releaseCancelledWaiter(key, flight)
		return "", ctx.Err()
	}
}

// ReleaseClonedRepo releases one scan's ownership of a cloned repository. The
// workspace is deleted only after the last scan using it has finished.
func ReleaseClonedRepo(path string, depthOpt ...int) error {
	gitURL, err := giturl.NewGitAPI(path)
	if err != nil {
		return err
	}

	depth := DefaultGitCloneDepth
	if len(depthOpt) > 0 {
		depth = depthOpt[0]
	}

	tmpDirPathsMu.Lock()
	key := repoWorkspaceKey(gitURL, depth)
	if tmpDirPaths[key] == "" && len(depthOpt) == 0 {
		baseKey := repoBaseKey(gitURL)
		if tmpDirPaths[baseKey] != "" {
			key = baseKey
		}
	}

	workspace := tmpDirPaths[key]
	if workspace == "" {
		tmpDirPathsMu.Unlock()
		return nil
	}
	if tmpDirRefs[key] > 1 {
		tmpDirRefs[key]--
		tmpDirPathsMu.Unlock()
		return nil
	}
	delete(tmpDirPaths, key)
	delete(tmpDirRefs, key)
	tmpDirPathsMu.Unlock()

	if err := os.RemoveAll(workspace); err != nil {
		return fmt.Errorf("failed to remove cloned repository %s: %w", workspace, err)
	}
	return nil
}

// CheckInputURL returns an error for an HTTP(S) URL that is no repository
// Kubescape can clone. Such an input would be read as a local path, and the
// errors about that path repeat the URL with its credentials.
func CheckInputURL(input string) error {
	if !isHTTPURL(strings.ToLower(input)) {
		return nil
	}
	if _, err := giturl.NewGitURL(input); err != nil {
		return fmt.Errorf("%q is not a link to a repository on GitHub, GitLab, Bitbucket or Azure DevOps", DisplayInput(input))
	}
	return nil
}

// DisplayInputs returns DisplayInput of every input.
func DisplayInputs(inputs []string) []string {
	display := make([]string, len(inputs))
	for i, input := range inputs {
		display[i] = DisplayInput(input)
	}
	return display
}

// IsInputHidden reports whether DisplayInput left out more of an input than its
// credentials. Such an input can be printed, but not scanned.
func IsInputHidden(display string) bool {
	_, rest, isURL := strings.Cut(display, "://")
	return isURL && (rest == hiddenInput || strings.HasPrefix(rest, hiddenInput+"@"))
}

// displayCloneURL is DisplayInput for the address a repository is cloned from.
// The address has no user info any more, which DisplayInput needs to tell a
// password from a folder such as @scope. It has no folders either, so an '@' in
// its path is taken for the end of a password with a raw '/'.
func displayCloneURL(cloneURL string) string {
	display := DisplayInput(cloneURL)
	scheme, rest, _ := strings.Cut(display, "://")
	if at := strings.LastIndex(rest, "@"); at > strings.Index(rest, "/") {
		return scheme + "://" + hiddenInput + rest[at:]
	}
	return display
}

// urlInErrorPattern matches the URLs in an error text. Go quotes a URL with %q
// when it can contain spaces.
var urlInErrorPattern = regexp.MustCompile(`(?i)"https?://(?:[^"\\]|\\.)*"|https?://[^\s"]+`)

// cloneError is an error of a clone with a text that has no credentials. The
// original error can only be compared with errors.Is, so that nothing prints it.
type cloneError struct {
	text string
	err  error
}

func (e *cloneError) Error() string { return e.text }

func (e *cloneError) Is(target error) bool { return errors.Is(e.err, target) }

// hideCredentialsInCloneError returns err, an error of cloneRepo for input, with
// a text to print. go-git and net/http repeat the address of the clone in many
// kinds of errors, and not all of them can be unwrapped, so the text is changed
// and not the errors.
func hideCredentialsInCloneError(err error, input string, gitURL giturl.IGitAPI) error {
	if !IsInputHidden(DisplayInput(input)) {
		return &cloneError{err: err, text: urlInErrorPattern.ReplaceAllStringFunc(err.Error(), func(address string) string {
			if unquoted, unquoteErr := strconv.Unquote(address); unquoteErr == nil {
				return strconv.Quote(displayCloneURL(unquoted))
			}
			return displayCloneURL(address)
		})}
	}
	// It is not clear where the user info of the link ends. The names of the
	// repository and the branch, which errors have as well, can be a part of the
	// password, so only reasons with a fixed text are shown.
	for _, reason := range []error{
		getProviderError(gitURL),
		context.Canceled,
		context.DeadlineExceeded,
		transport.ErrRepositoryNotFound,
		transport.ErrEmptyRemoteRepository,
		transport.ErrAuthenticationRequired,
		transport.ErrAuthorizationFailed,
	} {
		if errors.Is(err, reason) || err.Error() == reason.Error() {
			return &cloneError{err: err, text: reason.Error()}
		}
	}
	return &cloneError{err: err, text: "the reason is not shown, because it can contain a part of the password in the link"}
}

// CloneGitRepoContext clones a git repository using the provided context and optional depth.
func CloneGitRepoContext(ctx context.Context, path *string, depthOpt ...int) (string, error) {
	depth := DefaultGitCloneDepth
	if len(depthOpt) > 0 {
		depth = depthOpt[0]
	}
	var clonedDir string

	gitURL, err := giturl.NewGitAPI(*path)
	if err != nil {
		return "", err
	}

	// GetURL has no user info, but the host and path can hold it when a password
	// has a raw '/'.
	repoURL := displayCloneURL(gitURL.GetURL().String())
	if display := DisplayInput(*path); IsInputHidden(display) {
		repoURL = display
	}

	// Clone git repository if needed
	logger.L().Start("cloning", helpers.String("repository url", repoURL))

	clonedDir, err = cloneRepo(ctx, gitURL, depth)
	if err != nil {
		err = hideCredentialsInCloneError(err, *path, gitURL)
		logger.L().StopError("failed to clone git repo", helpers.String("url", repoURL), helpers.Error(err))
		return "", fmt.Errorf("failed to clone git repo '%s',  %w", repoURL, err)
	}
	*path = clonedDir

	logger.L().StopSuccess("Done accessing remote repo")

	return clonedDir, nil
}

// CloneGitRepo clone git repository with optional depth (defaults to DefaultGitCloneDepth = 0 for full commit history).
// Set depth > 0 (e.g. 1) for shallow tip-only clones.
func CloneGitRepo(path *string, depthOpt ...int) (string, error) {
	return CloneGitRepoContext(context.Background(), path, depthOpt...)
}

// GetClonedPath returns the temporary workspace directory for a cloned repository URL.
func GetClonedPath(path string, depthOpt ...int) string {
	gitURL, err := giturl.NewGitAPI(path)
	if err != nil {
		return ""
	}

	depth := DefaultGitCloneDepth
	if len(depthOpt) > 0 {
		depth = depthOpt[0]
	}
	key := repoWorkspaceKey(gitURL, depth)

	tmpDirPathsMu.Lock()
	defer tmpDirPathsMu.Unlock()

	p := tmpDirPaths[key]
	if p == "" && (len(depthOpt) == 0 || depth == DefaultGitCloneDepth) {
		baseKey := repoBaseKey(gitURL)
		if candidate := tmpDirPaths[baseKey]; candidate != "" {
			key = baseKey
			p = candidate
		} else if candidate := tmpDirPaths[hashRepoURL(path)]; candidate != "" {
			key = hashRepoURL(path)
			p = candidate
		}
	}

	if p == "" {
		return ""
	}
	if info, err := os.Stat(p); err != nil || !info.IsDir() {
		delete(tmpDirPaths, key)
		delete(tmpDirRefs, key)
		return ""
	}
	return p
}

// ClonedInputPath returns the local path a cloned repository URL points at:
// the folder or file the URL names inside the clone, such as web/guestbook for
// https://github.com/kubernetes/examples/tree/master/web/guestbook, or the
// clone itself when the URL names no path. It returns "" when the URL was not
// cloned, and an error when the named path is not in the clone or leads out
// of it.
func ClonedInputPath(input string, depthOpt ...int) (string, error) {
	clonedRepo := GetClonedPath(input, depthOpt...)
	if clonedRepo == "" {
		return "", nil
	}
	gitURL, err := giturl.NewGitAPI(input)
	if err != nil {
		return clonedRepo, nil
	}
	subPath := gitURLSubPath(gitURL)
	if subPath == "" {
		return clonedRepo, nil
	}
	// The input can carry credentials, as user info or in its query. Errors name
	// the repository by its parsed URL, which has neither.
	repoURL := gitURL.GetURL().String()
	// Clean the path first, so that the containment check and the loader see
	// the same path. Checked as written, link/../.. follows the symlink before
	// going up, while filepath.Join drops link/.. without looking at it.
	rel := filepath.Clean(filepath.FromSlash(subPath))
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q in %s: %w", subPath, repoURL, pathcontainment.ErrPathEscapesWorkspace)
	}
	if _, err := pathcontainment.ResolveContainedPath(clonedRepo, rel); err != nil {
		return "", fmt.Errorf("path %q in %s: %w", subPath, repoURL, err)
	}
	// The clone's own spelling of its path is kept, since the loader computes
	// relative paths against it.
	target := filepath.Join(clonedRepo, rel)
	if _, err := os.Stat(target); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("path %q is not in the repository %s", subPath, repoURL)
		}
		return "", fmt.Errorf("path %q in %s: %w", subPath, repoURL, err)
	}
	return target, nil
}

// gitURLSubPath returns the folder or file a repository URL names, relative to
// the repository root, or "" when it names the whole repository. A commit link
// carries its SHA where other links carry a path, so it names no path.
func gitURLSubPath(gitURL giturl.IGitAPI) string {
	if gitURL.GetBranchName() == "commit" && isCommitSHA(gitURL.GetPath()) {
		return ""
	}
	return strings.Trim(gitURL.GetPath(), "/")
}
