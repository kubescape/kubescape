package scancache

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/require"
)

func TestFlushHonorsCacheReadLimit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		headroom int
	}{
		{name: "below limit", headroom: 1},
		{name: "exactly at limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := Load(dir, "v1")
			require.NoError(t, err)
			store.Put("C-1", "resource-a", "hash-a", cacheVerdict("C-1"))
			generation, err := json.Marshal(diskCache{Version: store.version, Entries: store.data})
			require.NoError(t, err)
			t.Setenv(cautils.MaxFileSizeEnvVar, strconv.Itoa(len(generation)+tc.headroom))

			require.NoError(t, store.Flush())
			reloaded, err := Load(dir, "v1")
			require.NoError(t, err)
			_, hit := reloaded.Get("C-1", "resource-a", "hash-a")
			require.True(t, hit)
		})
	}
}

func TestFlushPreservesReadableGenerationWhenOverLimit(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(cautils.MaxFileSizeEnvVar, "1024")
	store, err := Load(dir, "v1")
	require.NoError(t, err)
	verdict := cacheVerdict("C-1")
	store.Put("C-1", "resource-a", "hash-a", verdict)
	require.NoError(t, store.Flush())
	original, err := os.ReadFile(cachePath(dir))
	require.NoError(t, err)
	t.Setenv(cautils.MaxFileSizeEnvVar, strconv.Itoa(len(original)))

	store.Put("C-1", "resource-b", "hash-b", verdict)
	require.ErrorIs(t, store.Flush(), ErrCacheTooLarge)
	current, err := os.ReadFile(cachePath(dir))
	require.NoError(t, err)
	require.Equal(t, original, current)
	reloaded, err := Load(dir, "v1")
	require.NoError(t, err)
	_, hit := reloaded.Get("C-1", "resource-a", "hash-a")
	require.True(t, hit)
	_, hit = reloaded.Get("C-1", "resource-b", "hash-b")
	require.False(t, hit)

	// A failed publication must leave the pending entry available for a retry.
	t.Setenv(cautils.MaxFileSizeEnvVar, "1024")
	require.NoError(t, store.Flush())
	reloaded, err = Load(dir, "v1")
	require.NoError(t, err)
	_, hit = reloaded.Get("C-1", "resource-b", "hash-b")
	require.True(t, hit)
}
