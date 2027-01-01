package imagescan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCtxDistributionClient_LatestRejectsOversizedResponse(t *testing.T) {
	const oversizedLen = 5 << 20 // 5 MiB (> 4 MiB limit)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"active","archive":{"description":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", oversizedLen)))
		_, _ = w.Write([]byte(`"}}`))
	}))
	defer srv.Close()

	client, err := newCtxDistributionClient(context.Background(), distribution.Config{
		LatestURL: srv.URL + "/latest.json",
	})
	require.NoError(t, err)

	doc, err := client.Latest()
	require.Error(t, err)
	assert.Nil(t, doc)
	assert.Contains(t, err.Error(), "exceeds maximum allowed size")
}

func TestCtxDistributionClient_LatestResponseSize(t *testing.T) {
	const (
		listing = `{"status":"active"}`
		limit   = 4 << 20
	)
	for _, tt := range []struct {
		name string
		size int
	}{
		{"exactly 4 MiB", limit},
		{"one byte over", limit + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, listing)
				w.(http.Flusher).Flush() // Send a complete value before the chunked padding.
				_, _ = io.WriteString(w, strings.Repeat(" ", tt.size-len(listing)))
			}))
			defer srv.Close()

			client, err := newCtxDistributionClient(t.Context(), distribution.Config{LatestURL: srv.URL})
			require.NoError(t, err)
			doc, err := client.Latest()
			if tt.size > limit {
				require.ErrorContains(t, err, "exceeds maximum allowed size")
				assert.Nil(t, doc)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, doc)
			assert.Equal(t, distribution.StatusActive, doc.Status)
		})
	}
}

func TestCtxDistributionClient_LatestDefaultTimeout(t *testing.T) {
	client, err := newCtxDistributionClient(t.Context(), distribution.Config{})
	require.NoError(t, err)
	assert.Equal(t, 30*time.Second, client.(*ctxDistributionClient).latestClient.Timeout)
}

func TestCtxDistributionClient_LatestStalledResponse(t *testing.T) {
	flushed := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"active"}`)
		assert.NoError(t, http.NewResponseController(w).Flush())
		close(flushed)
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := newCtxDistributionClient(ctx, distribution.Config{
		LatestURL:    srv.URL,
		CheckTimeout: 500 * time.Millisecond,
	})
	require.NoError(t, err)
	doc, err := client.Latest()
	select {
	case <-flushed:
	default:
		t.Fatal("mirror did not send the listing before the timeout")
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NoError(t, ctx.Err(), "the check timeout should fire before the parent deadline")
	assert.Nil(t, doc)
}
