package scancache

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/flock"
	"github.com/stretchr/testify/require"
)

// observedLockContext signals when flock is about to wait after trying the lock.
type observedLockContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (ctx *observedLockContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.waiting) })
	return ctx.Context.Done()
}

func TestCacheLockWaitRespectsCancellation(t *testing.T) {
	for _, operation := range []string{"load", "flush"} {
		t.Run(operation, func(t *testing.T) {
			dir := t.TempDir()
			store, err := Load(dir, "v1")
			require.NoError(t, err)
			verdict := cacheVerdict("C-1")
			store.Put("C-1", "resource-a", "hash-a", verdict)
			require.NoError(t, store.Flush())
			original, err := os.ReadFile(cachePath(dir))
			require.NoError(t, err)
			store.Put("C-1", "resource-b", "hash-b", verdict)

			competing := flock.New(cachePath(dir) + ".lock")
			if operation == "load" {
				require.NoError(t, competing.Lock())
			} else {
				require.NoError(t, competing.RLock())
			}
			t.Cleanup(func() { _ = competing.Unlock() })

			baseCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx := &observedLockContext{Context: baseCtx, waiting: make(chan struct{})}
			finished := make(chan struct{})
			var operationErr error
			go func() {
				defer close(finished)
				if operation == "load" {
					_, operationErr = LoadContext(ctx, dir, "v1")
				} else {
					operationErr = store.FlushContext(ctx)
				}
			}()
			defer func() {
				_ = competing.Unlock()
				<-finished
			}()

			select {
			case <-ctx.waiting:
				cancel()
			case <-finished:
				t.Fatalf("cache operation returned before the held lock was released: %v", operationErr)
			case <-time.After(2 * time.Second):
				t.Fatal("cache operation never began a context-aware lock wait")
			}
			select {
			case <-finished:
				require.ErrorIs(t, operationErr, context.Canceled)
			case <-time.After(2 * time.Second):
				t.Fatal("cache operation did not return while the competing lock was held")
			}

			unchanged, err := os.ReadFile(cachePath(dir))
			require.NoError(t, err)
			require.Equal(t, original, unchanged)
			require.NoError(t, competing.Unlock())
			healthy, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if operation == "flush" {
				require.NoError(t, store.FlushContext(healthy))
			}
			reloaded, err := LoadContext(healthy, dir, "v1")
			require.NoError(t, err)
			_, hit := reloaded.Get("C-1", "resource-a", "hash-a")
			require.True(t, hit)
			_, hit = reloaded.Get("C-1", "resource-b", "hash-b")
			require.Equal(t, operation == "flush", hit)
		})
	}
}
