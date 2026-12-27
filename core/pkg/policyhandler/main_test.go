package policyhandler

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/stretchr/testify/require"
)

// TestMain keeps this package's tests away from the developer's own cache.
// downloadScanPolicies caches every framework and control it receives in
// getter.DefaultLocalStore, ~/.kubescape by default, so without this every run
// replaced a real nsa.json with a mock framework that has one control and no
// rules, and left the other mocks beside it.
func TestMain(m *testing.M) {
	store, err := os.MkdirTemp("", "kubescape-policyhandler-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	getter.DefaultLocalStore = store
	code := m.Run()
	_ = os.RemoveAll(store)
	os.Exit(code)
}

// TestLocalStoreIsNotTheUsersCache fails if the tests of this package would
// write the policies they receive into the user's ~/.kubescape.
func TestLocalStoreIsNotTheUsersCache(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home directory: %v", err)
	}
	require.NotEqual(t, filepath.Join(home, ".kubescape"), getter.DefaultLocalStore)
}
