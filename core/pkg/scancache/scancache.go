package scancache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gofrs/flock"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/mitchellh/copystructure"
)

const cacheFileName = "incremental-scan-cache.json"

// Retry contended locks until the scan context ends.
const cacheLockRetryInterval = 50 * time.Millisecond

type Entry struct {
	Hash    string                                     `json:"hash"`
	Verdict resourcesresults.ResourceAssociatedControl `json:"verdict"`
}

// Store is keyed by "<controlsConfigVersion>|<controlID>|<resourceID>".
type Store struct {
	path    string
	version string // controls-config version; a mismatch invalidates everything
	mu      sync.RWMutex
	data    map[string]Entry
	pending map[string]Entry
	dirty   bool
}

func Load(cacheDir, controlsConfigVersion string) (*Store, error) {
	return LoadContext(context.Background(), cacheDir, controlsConfigVersion)
}

// LoadContext loads the cache and stops waiting for its file lock when ctx ends.
func LoadContext(ctx context.Context, cacheDir, controlsConfigVersion string) (*Store, error) {
	path := filepath.Join(cacheDir, cacheFileName)
	s := &Store{
		path:    path,
		version: controlsConfigVersion,
		data:    map[string]Entry{},
		pending: map[string]Entry{},
	}

	// Do not create either the cache directory or its sidecar lock for a read
	// that has nothing to load. Besides keeping Load side-effect free, this
	// preserves Delete's historical idempotence for a missing cache directory.
	if _, err := os.Stat(cacheDir); os.IsNotExist(err) {
		return s, nil
	} else if err != nil {
		return nil, fmt.Errorf("inspect incremental scan cache directory: %w", err)
	}

	// A Windows reader keeps the destination file open while readCache runs.
	// Atomic replacement uses MoveFileEx, which can fail with a sharing
	// violation unless that read is coordinated with the publisher. The shared
	// sidecar lock also gives every platform one read/merge/write contract.
	fileLock := flock.New(path + ".lock")
	if _, err := fileLock.TryRLockContext(ctx, cacheLockRetryInterval); err != nil {
		return nil, fmt.Errorf("read-lock incremental scan cache: %w", err)
	}
	defer func() { _ = fileLock.Unlock() }()

	onDisk, err := readCache(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		if isInvalidCache(err) {
			return s, nil // corrupt cache: treat as empty rather than fail the scan
		}
		return nil, err
	}
	if onDisk.Version != controlsConfigVersion {
		return s, nil // controls-config bumped: automatic invalidation
	}
	if onDisk.Entries != nil {
		s.data = onDisk.Entries
	}
	return s, nil
}

type diskCache struct {
	Version string           `json:"version"`
	Entries map[string]Entry `json:"entries"`
}

type invalidCacheError struct {
	err error
}

func (e *invalidCacheError) Error() string {
	return "invalid incremental scan cache: " + e.err.Error()
}

func (e *invalidCacheError) Unwrap() error {
	return e.err
}

var (
	// ErrCacheNotRegular is returned when a scan cache file is not a regular file.
	ErrCacheNotRegular = errors.New("scan cache file is not a regular file")
	// ErrCacheTooLarge is returned when a scan cache file exceeds the maximum allowed size.
	ErrCacheTooLarge = errors.New("scan cache file exceeds maximum size limit")
)

func isInvalidCache(err error) bool {
	var target *invalidCacheError
	return errors.As(err, &target) || errors.Is(err, ErrCacheTooLarge)
}

func getMaxCacheSize() int64 {
	if v, ok := os.LookupEnv(cautils.MaxFileSizeEnvVar); ok {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			if parsed, err := strconv.ParseInt(trimmed, 10, 64); err == nil && parsed > 0 && parsed != math.MaxInt64 {
				return parsed
			}
			logger.L().Warning("invalid KUBESCAPE_MAX_FILE_SIZE, using default", helpers.String("value", v), helpers.Int("default", int(cautils.DefaultMaxFileSize)))
		}
	}
	return cautils.DefaultMaxFileSize
}

// openCacheFile opens path for reading and rejects anything but a regular file.
// A pre-open stat check prevents opening device nodes (e.g. character devices).
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and descriptor-based
// validation ensures a path swapped after stat cannot slip past.
func openCacheFile(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	cleaned := filepath.Clean(path)
	statInfo, err := os.Stat(cleaned)
	if err != nil {
		return nil, err
	}
	if statInfo.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrCacheNotRegular)
	}
	if !statInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrCacheNotRegular, path)
	}

	file, err := os.OpenFile(cleaned, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrCacheNotRegular)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("%w: %q", ErrCacheNotRegular, path)
	}
	return file, nil
}

// readCacheFile returns the contents of the cache file at path, reading at most
// getMaxCacheSize() bytes (configurable via KUBESCAPE_MAX_FILE_SIZE, defaulting to
// cautils.DefaultMaxFileSize) so that reading remains bounded.
func readCacheFile(path string) ([]byte, error) {
	file, err := openCacheFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	limit := getMaxCacheSize()

	info, err := file.Stat()
	if err == nil && info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrCacheTooLarge, path, limit)
	}

	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrCacheTooLarge, path, limit)
	}
	return data, nil
}

func readCache(path string) (diskCache, error) {
	raw, err := readCacheFile(path)
	if err != nil {
		return diskCache{}, err
	}
	var onDisk diskCache
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		return diskCache{}, &invalidCacheError{err: err}
	}
	return onDisk, nil
}

func (s *Store) key(controlID, resourceID string) string {
	return controlID + "|" + resourceID
}

func (s *Store) Get(controlID, resourceID, hash string) (resourcesresults.ResourceAssociatedControl, bool) {
	if hash == "" {
		return resourcesresults.ResourceAssociatedControl{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.data[s.key(controlID, resourceID)]
	if !ok || e.Hash != hash {
		return resourcesresults.ResourceAssociatedControl{}, false
	}
	verdict, err := cloneVerdict(e.Verdict)
	if err != nil {
		return resourcesresults.ResourceAssociatedControl{}, false
	}
	return verdict, true
}

// cloneVerdict keeps the cache's mutable rule tree private. Copy only that
// tree: copying the control through reflection would lose its unexported
// actionRequired state. The remaining control fields are value types.
func cloneVerdict(verdict resourcesresults.ResourceAssociatedControl) (resourcesresults.ResourceAssociatedControl, error) {
	rules, err := copystructure.Copy(verdict.ResourceAssociatedRules)
	if err != nil {
		return resourcesresults.ResourceAssociatedControl{}, err
	}
	verdict.ResourceAssociatedRules = rules.([]resourcesresults.ResourceAssociatedRule)
	return verdict, nil
}

func (s *Store) Put(controlID, resourceID, hash string, verdict resourcesresults.ResourceAssociatedControl) {
	if hash == "" {
		return
	}
	verdict, err := cloneVerdict(verdict)
	if err != nil {
		logger.L().Warning("incremental scan cache: unable to copy verdict, skipping cache", helpers.Error(err))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = map[string]Entry{}
	}
	if s.pending == nil {
		s.pending = map[string]Entry{}
	}
	key := s.key(controlID, resourceID)
	entry := Entry{Hash: hash, Verdict: verdict}
	s.data[key] = entry
	s.pending[key] = entry
	s.dirty = true
}

func (s *Store) Flush() error {
	return s.FlushContext(context.Background())
}

// FlushContext publishes pending changes and stops waiting for the file lock when ctx ends.
func (s *Store) FlushContext(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}

	// Store instances are process-local, but the cache path is shared by CLI
	// invocations. Serialize the read-merge-write transaction so two scans that
	// finish together do not silently discard each other's new verdicts.
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return fmt.Errorf("create incremental scan cache directory: %w", err)
	}
	fileLock := flock.New(s.path + ".lock")
	if _, err := fileLock.TryLockContext(ctx, cacheLockRetryInterval); err != nil {
		return fmt.Errorf("lock incremental scan cache: %w", err)
	}
	defer func() { _ = fileLock.Unlock() }()

	merged := make(map[string]Entry, len(s.data)+len(s.pending))
	onDisk, readErr := readCache(s.path)
	switch {
	case readErr == nil && onDisk.Version == s.version:
		for key, entry := range onDisk.Entries {
			merged[key] = entry
		}
	case readErr == nil:
		// A different policy context owns the file. Start a fresh generation.
	case os.IsNotExist(readErr):
	case isInvalidCache(readErr):
		// Replace an incomplete or malformed generation with a valid one.
	default:
		return fmt.Errorf("reload incremental scan cache: %w", readErr)
	}
	for key, entry := range s.pending {
		merged[key] = entry
	}

	b, err := json.Marshal(diskCache{Version: s.version, Entries: merged})
	if err != nil {
		return err
	}
	if limit := getMaxCacheSize(); int64(len(b)) > limit {
		return fmt.Errorf("%w: cache generation is %d bytes, limit is %d", ErrCacheTooLarge, len(b), limit)
	}
	if err := cautils.WriteFileAtomically(s.path, b, 0o600); err != nil {
		return err
	}
	s.data = merged
	clear(s.pending)
	s.dirty = false
	return nil
}

// ResourceHash hashes the whole object except status.
// Rules that read status are kept out of the cache by ruleCacheEligible, so
// stripping it here cannot hide an input change. Metadata must remain in the
// hash: custom policies may inspect resourceVersion or managedFields, even if
// those values are volatile from the scanner's perspective. Everything else is included,
// so a change to any evaluation-relevant field — including root-level fields
// like RoleBinding.roleRef/subjects or Role.rules — cannot be missed.
func ResourceHash(obj map[string]any) string {
	stripped := make(map[string]any, len(obj))
	for k, v := range obj {
		stripped[k] = v
	}
	delete(stripped, "status")

	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode(stripped); err != nil {
		logger.L().Warning("ResourceHash: failed to encode resource for hashing, skipping cache",
			helpers.Error(err))
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// VersionKey builds a stable content hash from the given byte slices (e.g.
// the resolved policy frameworks, optionally combined with local
// controls-config file bytes) for use as the cache's invalidation version.
// Unlike a raw pinned-version flag (empty when the user didn't pin one),
// this changes whenever the actual policy/config content changes, so
// "latest" resolutions still invalidate correctly.
func VersionKey(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func Delete(cacheDir string) error {
	path := filepath.Join(cacheDir, cacheFileName)
	if _, err := os.Stat(cacheDir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect incremental scan cache directory for deletion: %w", err)
	}

	fileLock := flock.New(path + ".lock")
	if err := fileLock.Lock(); err != nil {
		if os.IsNotExist(err) {
			// A concurrent Delete may have removed the directory after the Stat.
			return nil
		}
		return fmt.Errorf("lock incremental scan cache for deletion: %w", err)
	}
	defer func() { _ = fileLock.Unlock() }()

	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
