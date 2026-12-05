//go:build windows

package pathcontainment

import (
	"os"
	"os/exec"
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

// junction makes link a directory junction to target, as "mklink /J" does
// without administrator rights.
func junction(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	require.NoError(t, err, string(out))
}

// junctionTree makes a workspace with a chart directory, a directory beside
// the workspace, and a junction in the workspace to each of them.
func junctionTree(t *testing.T) (workspace, chart, outside string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	workspace = filepath.Join(root, "workspace")
	chart = filepath.Join(workspace, "charts", "app")
	outside = filepath.Join(root, "outside")
	for _, file := range []string{filepath.Join(chart, "values.yaml"), filepath.Join(outside, "secret.yaml")} {
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	}
	junction(t, filepath.Join(workspace, "app-link"), chart)
	junction(t, filepath.Join(workspace, "outside-link"), outside)
	return workspace, chart, outside
}

func TestResolveContainedPathJunctions(t *testing.T) {
	workspace, chart, _ := junctionTree(t)

	for _, tc := range []struct {
		name   string
		target string
		want   string
	}{
		{name: "file behind a junction", target: filepath.Join("app-link", "values.yaml"), want: filepath.Join(chart, "values.yaml")},
		{name: "the junction itself", target: filepath.Join(workspace, "app-link"), want: chart},
		{name: "missing file behind a junction", target: filepath.Join("app-link", "new.yaml"), want: filepath.Join(chart, "new.yaml")},
		// ".." after a junction leaves its target, not the junction.
		{name: "parent of the junction target", target: `app-link\..\app\values.yaml`, want: filepath.Join(chart, "values.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveContainedPath(workspace, tc.target)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestResolveContainedPathRejectsJunctionsOutsideTheBase(t *testing.T) {
	workspace, _, _ := junctionTree(t)

	for _, tc := range []struct {
		name   string
		target string
	}{
		{name: "file behind the junction", target: filepath.Join("outside-link", "secret.yaml")},
		{name: "the junction itself", target: filepath.Join(workspace, "outside-link")},
		{name: "missing file behind the junction", target: filepath.Join("outside-link", "new.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveContainedPath(workspace, tc.target)

			assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
		})
	}
}

func TestIsPathContainedJunctions(t *testing.T) {
	workspace, _, _ := junctionTree(t)

	assert.True(t, IsPathContained(workspace, filepath.Join(workspace, "app-link", "values.yaml")))
	assert.True(t, IsPathContained(workspace, filepath.Join(workspace, "app-link")))
	assert.False(t, IsPathContained(workspace, filepath.Join(workspace, "outside-link", "secret.yaml")))
	assert.False(t, IsPathContained(workspace, filepath.Join(workspace, "outside-link")))
}

func TestResolveContainedPathBaseBehindAJunction(t *testing.T) {
	workspace, chart, _ := junctionTree(t)
	base := filepath.Join(workspace, "app-link")

	got, err := ResolveContainedPath(base, "values.yaml")

	require.NoError(t, err)
	assert.Equal(t, filepath.Join(chart, "values.yaml"), got)
}

func TestResolveContainedPathJunctionLoop(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	junction(t, first, second)
	junction(t, second, first)

	_, err = ResolveContainedPath(root, filepath.Join("first", "file.yaml"))

	require.ErrorContains(t, err, "too many junctions")
	assert.Less(t, len(err.Error()), 1024)
}
