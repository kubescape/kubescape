//go:build windows

package pathcontainment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// shortName returns the 8.3 spelling of the existing path. It skips the test on
// a volume that does not keep short names.
func shortName(t *testing.T, path string) string {
	t.Helper()
	long, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(long, &buffer[0], windows.MAX_LONG_PATH)
	require.NoError(t, err)
	short := windows.UTF16ToString(buffer[:n])
	if strings.EqualFold(short, path) {
		t.Skipf("the volume keeps no short name for %q", path)
	}
	return short
}

// shortNameTree makes a workspace and a file beside it, with names long enough
// to be given short ones.
func shortNameTree(t *testing.T) (workspace, manifest, outside string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	workspace = filepath.Join(root, "workspace-with-a-long-name")
	manifest = filepath.Join(workspace, "manifests-directory", "deployment-manifest.yaml")
	outside = filepath.Join(root, "outside-with-a-long-name", "secret-manifest.yaml")
	for _, file := range []string{manifest, outside} {
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	}
	return workspace, manifest, outside
}

func TestResolveContainedPathShortNames(t *testing.T) {
	workspace, manifest, _ := shortNameTree(t)
	shortWorkspace := shortName(t, workspace)
	shortManifest := shortName(t, manifest)
	missing := filepath.Join(filepath.Dir(manifest), "not-yet-written.yaml")

	for _, tc := range []struct {
		name   string
		base   string
		target string
		want   string
	}{
		{name: "short target", base: workspace, target: shortManifest, want: manifest},
		{name: "short base and target", base: shortWorkspace, target: shortManifest, want: manifest},
		{name: "short base", base: shortWorkspace, target: manifest, want: manifest},
		{name: "short parent of a missing file", base: workspace, target: filepath.Join(filepath.Dir(shortManifest), "not-yet-written.yaml"), want: missing},
		{name: "short base and relative target", base: shortWorkspace, target: filepath.Join("manifests-directory", "deployment-manifest.yaml"), want: manifest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveContainedPath(tc.base, tc.target)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestResolveContainedPathOtherCase verifies case-only canonicalization without
// relying on 8.3 short-name aliases, so it runs even on volumes where 8.3
// short-name generation is disabled.
func TestResolveContainedPathOtherCase(t *testing.T) {
	workspace, manifest, outside := shortNameTree(t)
	missing := filepath.Join(filepath.Dir(manifest), "not-yet-written.yaml")

	for _, tc := range []struct {
		name   string
		base   string
		target string
		want   string
	}{
		{name: "other case target", base: workspace, target: strings.ToUpper(manifest), want: manifest},
		{name: "other case base", base: strings.ToUpper(workspace), target: manifest, want: manifest},
		{name: "other case base and target", base: strings.ToUpper(workspace), target: strings.ToUpper(manifest), want: manifest},
		{name: "other case parent of a missing file", base: workspace, target: filepath.Join(strings.ToUpper(filepath.Dir(manifest)), "not-yet-written.yaml"), want: missing},
		{name: "other case base and relative target", base: strings.ToUpper(workspace), target: filepath.Join("MANIFESTS-DIRECTORY", "DEPLOYMENT-MANIFEST.YAML"), want: manifest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveContainedPath(tc.base, tc.target)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("other case target outside rejected", func(t *testing.T) {
		_, err := ResolveContainedPath(strings.ToUpper(workspace), strings.ToUpper(outside))

		assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
	})
}

func TestResolveContainedPathRejectsShortNamesOutsideTheBase(t *testing.T) {
	workspace, _, outside := shortNameTree(t)
	shortWorkspace := shortName(t, workspace)
	shortOutside := shortName(t, outside)

	for _, tc := range []struct {
		name   string
		base   string
		target string
	}{
		{name: "short target outside", base: workspace, target: shortOutside},
		{name: "short base, target outside", base: shortWorkspace, target: outside},
		{name: "parent traversal out of a short base", base: workspace, target: shortWorkspace + `\..\outside-with-a-long-name\secret-manifest.yaml`},
		{name: "missing file in a short directory outside", base: workspace, target: filepath.Join(filepath.Dir(shortOutside), "not-yet-written.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveContainedPath(tc.base, tc.target)

			assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
		})
	}
}
