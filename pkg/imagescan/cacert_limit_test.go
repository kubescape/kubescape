package imagescan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCtxDistributionClient_RejectsOversizedAndNonRegularCACert(t *testing.T) {
	t.Run("oversized CA cert file", func(t *testing.T) {
		t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "64")
		oversized := filepath.Join(t.TempDir(), "ca.pem")
		require.NoError(t, os.WriteFile(oversized, []byte(strings.Repeat("A", 128)), 0o600))

		client, err := newCtxDistributionClient(context.Background(), distribution.Config{
			LatestURL: "https://example.invalid/latest.json",
			CACert:    oversized,
		})
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "CA certificate file exceeds maximum allowed size")
	})

	t.Run("non-regular CA cert path (directory)", func(t *testing.T) {
		dir := t.TempDir()
		client, err := newCtxDistributionClient(context.Background(), distribution.Config{
			LatestURL: "https://example.invalid/latest.json",
			CACert:    dir,
		})
		require.Error(t, err)
		assert.Nil(t, client)
		assert.Contains(t, err.Error(), "CA certificate path is not a regular file")
	})
}
