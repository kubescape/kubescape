package imagescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
