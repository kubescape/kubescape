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

// A schema error leaves no object of a JSON file out, so its bytes still vouch
// for the document indices. Any omitted object keeps them unreliable.
func TestSchemaErrorKeepsJSONManifestDigest(t *testing.T) {
	const (
		badReplicas = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"bad"},"spec":{"replicas":"x"}}`
		typoKind    = `{"apiVersion":"apps/v1","kind":"Deplyment","metadata":{"name":"typo"}}`
		noKind      = `{"apiVersion":"v1","metadata":{"name":"no-kind"}}`
	)
	for _, tt := range []struct {
		name      string
		content   string
		workloads int
		complete  bool
	}{
		{"object", badReplicas, 1, true},
		{"array", "[" + badReplicas + "," + typoKind + "]", 2, true},
		{"nested array", "[[" + badReplicas + "]," + typoKind + "]", 2, true},
		{"List", `{"apiVersion":"v1","kind":"List","items":[` + badReplicas + "," + typoKind + "]}", 2, true},
		{"omitted array item", "[" + badReplicas + "," + noKind + "]", 1, false},
		{"omitted List among schema errors", "[" + typoKind + `,{"apiVersion":"v1","kind":"List","items":[` + badReplicas + "," + noKind + "]}]", 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeManifestFixture(t, dir, "app.json", tt.content)
			logs := captureFilterWarnings(t)
			digests := ManifestDigests{}
			workloads, skips, errs := digests.loadFiles(dir, []string{path})
			require.Len(t, workloads[path], tt.workloads)
			require.True(t, digests.Has(path))
			require.ErrorIs(t, digests.Check(path, []byte(tt.content+"\n")), ErrManifestChanged, "stale bytes")
			if tt.complete {
				require.Empty(t, errs)
				require.Empty(t, skips)
				require.NoError(t, digests.Check(path, []byte(tt.content)))
				require.Contains(t, logs(), "manifest does not match the Kubernetes schema")
				return
			}
			require.Len(t, errs, 1)
			require.Len(t, skips, 1)
			require.Contains(t, skips[0].Reason, "not a valid Kubernetes object")
			require.ErrorIs(t, digests.Check(path, []byte(tt.content)), ErrManifestChanged)
		})
	}
}
