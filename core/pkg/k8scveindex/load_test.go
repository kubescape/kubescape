package k8scveindex

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_LocalPathValid(t *testing.T) {
	dir := t.TempDir()
	feedPath := filepath.Join(dir, "feed.json")
	err := os.WriteFile(feedPath, []byte(testFeed), 0o600)
	require.NoError(t, err)

	ix, src, err := Load(context.Background(), Options{LocalPath: feedPath})
	require.NoError(t, err)
	assert.Equal(t, SourceLocal, src)
	assert.NotNil(t, ix)
	assert.Equal(t, Applicable, ix.Lookup("CVE-2024-3177", "kube-apiserver", "v1.29.1", "linux"))
}

func TestLoad_LocalPathDirectoryRejected(t *testing.T) {
	dir := t.TempDir()

	ix, src, err := Load(context.Background(), Options{LocalPath: dir})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrFeedNotRegular), "expected ErrFeedNotRegular, got %v", err)
	assert.Nil(t, ix)
	assert.Empty(t, src)
}

func TestLoad_LocalPathNonRegularRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping device node test on windows")
	}

	ix, src, err := Load(context.Background(), Options{LocalPath: "/dev/null"})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrFeedNotRegular), "expected ErrFeedNotRegular for /dev/null, got %v", err)
	assert.Nil(t, ix)
	assert.Empty(t, src)
}

func TestLoad_LocalPathOversizedRejected(t *testing.T) {
	dir := t.TempDir()
	oversizedPath := filepath.Join(dir, "large_feed.json")

	f, err := os.Create(oversizedPath)
	require.NoError(t, err)
	// Create sparse oversized file
	_, err = f.WriteAt([]byte("}"), maxFeedSize+10)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	ix, src, err := Load(context.Background(), Options{LocalPath: oversizedPath})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrFeedTooLarge), "expected ErrFeedTooLarge, got %v", err)
	assert.Nil(t, ix)
	assert.Empty(t, src)
}

func TestFetch_OversizedRejected(t *testing.T) {
	chunk := make([]byte, 64*1024)
	for i := range chunk {
		chunk[i] = ' '
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Stream more than maxFeedSize bytes
		total := 0
		target := int(maxFeedSize + 1024)
		for total < target {
			n, writeErr := w.Write(chunk)
			if writeErr != nil {
				return
			}
			total += n
		}
	}))
	defer srv.Close()

	ix, err := fetch(context.Background(), Options{
		URL:    srv.URL,
		Client: srv.Client(),
	})
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrFeedTooLarge), "expected ErrFeedTooLarge, got %v", err)
	assert.Nil(t, ix)
}

func TestLoad_NonExistentPath(t *testing.T) {
	ix, src, err := Load(context.Background(), Options{LocalPath: filepath.Join(t.TempDir(), "does-not-exist.json")})
	assert.Error(t, err)
	assert.Nil(t, ix)
	assert.Empty(t, src)
}

func TestLoad_PreservesSymlinkSemantics(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping symlink test on windows")
	}

	dir := t.TempDir()
	realDir := filepath.Join(dir, "target", "nested")
	require.NoError(t, os.MkdirAll(realDir, 0o700))

	feedPath := filepath.Join(realDir, "feed.json")
	require.NoError(t, os.WriteFile(feedPath, []byte(testFeed), 0o600))

	linkDir := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(realDir, linkDir))

	// link/../nested/feed.json resolves via the symlink destination (target/nested/feed.json)
	traversalPath := linkDir + "/../nested/feed.json"
	ix, src, err := Load(context.Background(), Options{LocalPath: traversalPath})
	require.NoError(t, err)
	assert.Equal(t, SourceLocal, src)
	assert.NotNil(t, ix)
}

func TestLoad_PropagatesContextErrorOnRefreshFailure(t *testing.T) {
	t.Run("canceled context before fetch", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("server should not be contacted with a canceled context")
		}))
		defer srv.Close()

		ix, src, err := Load(ctx, Options{URL: srv.URL, Client: srv.Client()})
		assert.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, ix)
		assert.Empty(t, src)
	})

	t.Run("canceled context during fetch", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cancel()
			<-r.Context().Done()
		}))
		defer srv.Close()

		ix, src, err := Load(ctx, Options{URL: srv.URL, Client: srv.Client()})
		assert.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, ix)
		assert.Empty(t, src)
	})

	t.Run("deadline exceeded context", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer srv.Close()

		ix, src, err := Load(ctx, Options{URL: srv.URL, Client: srv.Client()})
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Nil(t, ix)
		assert.Empty(t, src)
	})

	t.Run("client timeout still falls back to embedded feed", func(t *testing.T) {
		var (
			calls        int
			hasDeadline  bool
			transportErr error
		)
		// Wait on r.Context().Done() instead of delegating to *http.Transport:
		// wrapping *http.Transport makes net/http's setRequestCancel also set
		// req.Cancel, which can race with the deadline and return plain
		// "net/http: request canceled" rather than a net.Error.
		client := &http.Client{
			Timeout: 20 * time.Millisecond,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				_, hasDeadline = r.Context().Deadline()
				<-r.Context().Done()
				transportErr = r.Context().Err()
				return nil, transportErr
			}),
		}

		ix, src, err := Load(context.Background(), Options{URL: "http://example.invalid/feed.json", Client: client})
		require.NoError(t, err)
		assert.Equal(t, 1, calls)
		assert.True(t, hasDeadline, "expected client timeout to set a request deadline")
		var netErr net.Error
		require.ErrorAs(t, transportErr, &netErr)
		assert.True(t, netErr.Timeout(), "expected timeout error, got %v", transportErr)
		assert.Equal(t, SourceEmbedded, src)
		assert.NotNil(t, ix)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
