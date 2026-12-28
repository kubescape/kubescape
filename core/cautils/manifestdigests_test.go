package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManifestSnapshotAndAcceptedInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(path, []byte("first"), 0600))
	data, mapped, err := loadManifestFile(path, true)
	require.NoError(t, err)
	require.False(t, mapped)
	require.NoError(t, os.WriteFile(path, []byte("later"), 0600))
	require.Equal(t, "first", string(data))

	session, first, later := ManifestDigests{}, ManifestDigests{}, ManifestDigests{}
	first.record(path, data)
	session.Merge(first)
	later.record(path, []byte("later"))
	require.NoError(t, session.Check(path, data), "unaccepted input is isolated")
	session.Merge(later)
	require.Error(t, session.Check(path, data))
	require.Error(t, session.Check(path, []byte("later")))
}

func TestMalformedManifestDoesNotRecordDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(path, []byte("apiVersion: [broken"), 0600))
	digests := ManifestDigests{}
	_, _, errs := digests.loadFiles(dir, []string{path})
	require.NotEmpty(t, errs)
	require.False(t, digests.Has(path))
}

func TestPartialManifestLocationsAreUnreliable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "partial.yaml")
	data := []byte("apiVersion: v1\nkind: Pod\nmetadata: {name: retained}\n---\napiVersion: [broken\n")
	require.NoError(t, os.WriteFile(path, data, 0600))

	digests := ManifestDigests{}
	workloads, _, errs := digests.loadFiles(dir, []string{path})
	require.NotEmpty(t, errs)
	require.Len(t, workloads[path], 1)
	require.Error(t, digests.Check(path, data))
}
