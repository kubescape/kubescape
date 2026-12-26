//go:build windows

package pathcontainment

import (
	"errors"
	"fmt"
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

	require.ErrorContains(t, err, "too many links")
	assert.Less(t, len(err.Error()), 1024)
}

// symlink makes link a symlink to target, skipping the test where creating
// symlinks needs a privilege the test does not have.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks: %v", err)
	}
}

// A symlink whose destination passes through a junction resolves through
// both, wherever the junction is in the destination.
func TestResolveContainedPathMixedLinkChains(t *testing.T) {
	workspace, chart, _ := junctionTree(t)
	junction(t, filepath.Join(workspace, "charts-link"), filepath.Dir(chart))
	symlink(t, filepath.Join(workspace, "app-link"), filepath.Join(workspace, "to-junction"))
	symlink(t, filepath.Join(workspace, "charts-link", "app"), filepath.Join(workspace, "through-junction"))
	symlink(t, "app-link", filepath.Join(workspace, "relative-to-junction"))
	symlink(t, filepath.Join(workspace, "outside-link"), filepath.Join(workspace, "to-outside-junction"))

	for _, tc := range []struct {
		name   string
		target string
		want   string
	}{
		{name: "symlink to a junction", target: filepath.Join("to-junction", "values.yaml"), want: filepath.Join(chart, "values.yaml")},
		{name: "symlink through a junction", target: filepath.Join("through-junction", "values.yaml"), want: filepath.Join(chart, "values.yaml")},
		{name: "relative symlink to a junction", target: filepath.Join("relative-to-junction", "values.yaml"), want: filepath.Join(chart, "values.yaml")},
		{name: "the symlink itself", target: "through-junction", want: chart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveContainedPath(workspace, tc.target)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.True(t, IsPathContained(workspace, filepath.Join(workspace, tc.target)))
		})
	}

	t.Run("symlink to a junction outside", func(t *testing.T) {
		_, err := ResolveContainedPath(workspace, filepath.Join("to-outside-junction", "secret.yaml"))

		assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
		assert.False(t, IsPathContained(workspace, filepath.Join(workspace, "to-outside-junction", "secret.yaml")))
	})
}

// Junctions whose targets name the previous junction twice would need 2^n
// reads to resolve; the limit counts every read, not only nested ones.
func TestResolveContainedPathBoundsRepeatedJunctionTargets(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	junction(t, filepath.Join(root, "j0"), root)
	for i := 1; i <= 20; i++ {
		previous := fmt.Sprintf("j%d", i-1)
		junction(t, filepath.Join(root, fmt.Sprintf("j%d", i)), filepath.Join(root, previous, previous))
	}
	reads := 0
	stubReadlink(t, func(name string) (string, error) {
		reads++
		return os.Readlink(name)
	})

	_, err = ResolveContainedPath(root, filepath.Join("j20", "file.yaml"))

	require.ErrorContains(t, err, "too many links")
	assert.LessOrEqual(t, reads, maxLinks)
}

func stubReadlink(t *testing.T, stub func(string) (string, error)) {
	t.Helper()
	original := readlink
	readlink = stub
	t.Cleanup(func() { readlink = original })
}

func stubReparseTag(t *testing.T, stub func(string) (uint32, error)) {
	t.Helper()
	original := reparseTag
	reparseTag = stub
	t.Cleanup(func() { reparseTag = original })
}

// A junction is told apart from other irregular entries by its reparse tag,
// and a junction whose destination cannot be established is an error, not a
// plain directory.
func TestResolveContainedPathReparsePointClassification(t *testing.T) {
	workspace, _, _ := junctionTree(t)
	link := filepath.Join(workspace, "app-link")
	target := filepath.Join("app-link", "values.yaml")

	t.Run("a junction is a name surrogate", func(t *testing.T) {
		tag, err := reparseTag(link)

		require.NoError(t, err)
		assert.Equal(t, uint32(windows.IO_REPARSE_TAG_MOUNT_POINT), tag)
		assert.NotZero(t, tag&reparseTagNameSurrogate)
	})

	t.Run("a plain directory is no reparse point", func(t *testing.T) {
		tag, err := reparseTag(filepath.Join(workspace, "charts"))

		require.NoError(t, err)
		assert.Zero(t, tag)
	})

	t.Run("an entry holding its own data is used as it is", func(t *testing.T) {
		// The tag of a cloud file placeholder, which is no name surrogate.
		stubReparseTag(t, func(string) (uint32, error) { return 0x9000601A, nil })

		got, err := ResolveContainedPath(workspace, target)

		require.NoError(t, err)
		assert.Equal(t, filepath.Join(link, "values.yaml"), got)
	})

	t.Run("an unreadable reparse tag is an error", func(t *testing.T) {
		failure := errors.New("tag unavailable")
		stubReparseTag(t, func(string) (uint32, error) { return 0, failure })

		_, err := ResolveContainedPath(workspace, target)

		require.ErrorIs(t, err, failure)
		assert.ErrorContains(t, err, "failed to inspect reparse point")
		assert.False(t, IsPathContained(workspace, filepath.Join(workspace, target)))
	})

	t.Run("an unreadable junction destination is an error", func(t *testing.T) {
		failure := errors.New("reparse data unavailable")
		stubReadlink(t, func(string) (string, error) { return "", failure })

		_, err := ResolveContainedPath(workspace, target)

		require.ErrorIs(t, err, failure)
		assert.ErrorContains(t, err, "failed to resolve junction")
		assert.False(t, IsPathContained(workspace, filepath.Join(workspace, target)))
	})
}

// A relative base names the working directory, which may itself be a
// junction; it resolves like a target reached through that junction.
func TestResolveContainedPathWorkingDirectoryJunction(t *testing.T) {
	workspace, chart, outside := junctionTree(t)
	link := filepath.Join(workspace, "app-link")
	t.Chdir(link)

	for _, tc := range []struct {
		name   string
		target string
		want   string
	}{
		{name: "the junction itself", target: link, want: chart},
		{name: "absolute target through the junction", target: filepath.Join(link, "values.yaml"), want: filepath.Join(chart, "values.yaml")},
		{name: "relative target", target: "values.yaml", want: filepath.Join(chart, "values.yaml")},
		{name: "real location", target: filepath.Join(chart, "values.yaml"), want: filepath.Join(chart, "values.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveContainedPath(".", tc.target)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.True(t, IsPathContained(".", tc.target))
		})
	}

	t.Run("target outside", func(t *testing.T) {
		_, err := ResolveContainedPath(".", filepath.Join(outside, "secret.yaml"))

		assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
		assert.False(t, IsPathContained(".", filepath.Join(outside, "secret.yaml")))
	})
}

func TestExtendedLengthPath(t *testing.T) {
	long := strings.Repeat(`\directory-name`, 20)

	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{name: "short local path", path: `C:\workspace\link`, want: `C:\workspace\link`},
		{name: "long local path", path: `C:` + long, want: `\\?\C:` + long},
		{name: "long UNC path", path: `\\server\share` + long, want: `\\?\UNC\server\share` + long},
		{name: "already extended", path: `\\?\C:` + long, want: `\\?\C:` + long},
		{name: "device path", path: `\\.\C:` + long, want: `\\.\C:` + long},
		{name: "long relative path", path: long[1:], want: long[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, extendedLengthPath(tc.path))
		})
	}
}

// A junction deeper than MAX_PATH is inspected and resolved like any other.
func TestResolveContainedPathLongPathJunction(t *testing.T) {
	workspace, chart, _ := junctionTree(t)
	deep := workspace
	for len(deep) < 300 {
		deep = filepath.Join(deep, strings.Repeat("d", 40))
	}
	require.NoError(t, os.MkdirAll(deep, 0o700))
	// mklink cannot create a junction at a long path, so make it at a short
	// one and move its directory into place.
	short := filepath.Join(workspace, "short")
	require.NoError(t, os.Mkdir(short, 0o700))
	junction(t, filepath.Join(short, "app-link"), chart)
	require.NoError(t, os.Rename(short, filepath.Join(deep, "short")))
	link := filepath.Join(deep, "short", "app-link")

	tag, err := reparseTag(link)
	require.NoError(t, err)
	assert.Equal(t, uint32(windows.IO_REPARSE_TAG_MOUNT_POINT), tag)

	got, err := ResolveContainedPath(workspace, filepath.Join(link, "values.yaml"))

	require.NoError(t, err)
	assert.Equal(t, filepath.Join(chart, "values.yaml"), got)
}

func TestIsPathContained_DriveRootedPath(t *testing.T) {
	root := t.TempDir()
	vol := filepath.VolumeName(root)
	require.NotEmpty(t, vol)

	base := filepath.Join(root, "base")
	sub := filepath.Join(base, "sub")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(sub, 0o755))
	require.NoError(t, os.MkdirAll(outsideDir, 0o755))

	insideFile := filepath.Join(base, "inside.txt")
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(insideFile, []byte("inside"), 0o644))
	require.NoError(t, os.WriteFile(outsideFile, []byte("outside"), 0o644))

	driveRootedInside := insideFile[len(vol):]
	driveRootedOutside := outsideFile[len(vol):]

	// Create a decoy file at sub + driveRootedOutside so that resolving a
	// drive-rooted path relative to cwd would falsely match inside base.
	decoy := filepath.Join(sub, driveRootedOutside)
	require.NoError(t, os.MkdirAll(filepath.Dir(decoy), 0o755))
	require.NoError(t, os.WriteFile(decoy, []byte("decoy"), 0o644))

	t.Chdir(sub)

	assert.True(t, IsPathContained(base, driveRootedInside))
	assert.False(t, IsPathContained(base, driveRootedOutside))
}

func missingDrive(t *testing.T) string {
	t.Helper()
	for r := 'Z'; r >= 'D'; r-- {
		drive := string(r) + `:`
		if _, err := os.Stat(drive + `\`); os.IsNotExist(err) {
			return drive
		}
	}
	t.Skip("no unused Windows drive letter available")
	return ""
}

func TestResolveContainedPath_DriveRootedAndDriveRelative(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	vol := filepath.VolumeName(root)
	require.NotEmpty(t, vol)

	base := filepath.Join(root, "base")
	sub := filepath.Join(base, "sub")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(sub, 0o755))
	require.NoError(t, os.MkdirAll(outsideDir, 0o755))

	insideFile := filepath.Join(base, "inside.txt")
	inSubFile := filepath.Join(sub, "in-sub.txt")
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(insideFile, []byte("inside"), 0o644))
	require.NoError(t, os.WriteFile(inSubFile, []byte("in-sub"), 0o644))
	require.NoError(t, os.WriteFile(outsideFile, []byte("outside"), 0o644))

	driveRootedInside := insideFile[len(vol):]
	driveRootedOutside := outsideFile[len(vol):]
	otherDrive := missingDrive(t)

	// Place a decoy under base so resolving a drive-rooted path relative to
	// base would falsely succeed instead of resolving from the drive root.
	decoy := filepath.Join(base, driveRootedOutside)
	require.NoError(t, os.MkdirAll(filepath.Dir(decoy), 0o755))
	require.NoError(t, os.WriteFile(decoy, []byte("decoy"), 0o644))

	t.Run("drive-rooted paths", func(t *testing.T) {
		t.Chdir(sub)

		got, err := ResolveContainedPath(base, driveRootedInside)
		require.NoError(t, err)
		assert.Equal(t, insideFile, got)

		_, err = ResolveContainedPath(base, driveRootedOutside)
		assert.ErrorIs(t, err, ErrPathEscapesWorkspace)

		_, err = ResolveContainedPath(base, filepath.ToSlash(driveRootedOutside))
		assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
	})

	t.Run("drive-relative path inside base", func(t *testing.T) {
		t.Chdir(sub)

		target := vol + "in-sub.txt"
		assert.True(t, IsPathContained(base, target))

		got, err := ResolveContainedPath(base, target)
		require.NoError(t, err)
		assert.Equal(t, inSubFile, got)
	})

	t.Run("drive-relative path outside base", func(t *testing.T) {
		t.Chdir(outsideDir)

		target := vol + "secret.txt"
		assert.False(t, IsPathContained(base, target))

		_, err := ResolveContainedPath(base, target)
		assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
	})

	t.Run("drive-relative path on nonexistent drive", func(t *testing.T) {
		t.Chdir(sub)

		for _, target := range []string{
			otherDrive + "secret.txt",
			otherDrive + filepath.Join("..", "secret.txt"),
		} {
			assert.False(t, IsPathContained(base, target))

			_, err := ResolveContainedPath(base, target)
			assert.ErrorIs(t, err, ErrPathEscapesWorkspace)
		}
	})
}

func TestResolveBaseDir_DriveRelative(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	vol := filepath.VolumeName(root)
	require.NotEmpty(t, vol)

	base := filepath.Join(root, "base")
	sub := filepath.Join(base, "sub")
	require.NoError(t, os.MkdirAll(sub, 0o755))

	t.Chdir(base)

	got, err := ResolveBaseDir(vol + "sub")
	require.NoError(t, err)
	assert.Equal(t, sub, got)
}

func TestLinkTargetPath_DriveRelative(t *testing.T) {
	link := `C:\workspace\link`
	assert.Equal(t, `C:target`, linkTargetPath(link, `C:target`))
	assert.Equal(t, `D:sub\file.yaml`, linkTargetPath(link, `D:sub\file.yaml`))
	assert.Equal(t, `C:\other\dir`, linkTargetPath(link, `\other\dir`))
	assert.Equal(t, `C:\workspace\rel`, linkTargetPath(link, `rel`))
}
