package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// symlinkTestDir returns a temporary directory with its own symlinks resolved,
// since t.TempDir can sit under a symlink, such as /var on macOS.
func symlinkTestDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
}

func TestRejectSymlinkInPath(t *testing.T) {
	base := symlinkTestDir(t)
	realDir := filepath.Join(base, "real")
	require.NoError(t, os.Mkdir(realDir, 0o700))
	realFile := filepath.Join(realDir, "summary.md")
	require.NoError(t, os.WriteFile(realFile, nil, 0o600))
	symlinkOrSkip(t, realDir, filepath.Join(base, "dirlink"))
	symlinkOrSkip(t, realFile, filepath.Join(realDir, "filelink.md"))

	tests := []struct {
		name    string
		path    string
		wantErr string
		// userSymlinkDir marks a path through a directory symlink this test
		// creates, which is only rejected when the test does not run as root.
		userSymlinkDir bool
	}{
		{name: "existing file", path: realFile},
		{name: "file not created yet", path: filepath.Join(realDir, "new.md")},
		{name: "directories not created yet", path: filepath.Join(realDir, "a", "b", "new.md")},
		{name: "relative path", path: "summary.md"},
		{name: "system temporary directory", path: filepath.Join(t.TempDir(), "summary.md")},
		{name: "parent directory reference", path: realDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "summary.md", wantErr: `".."`},
		{name: "parent directory reference through a symlinked directory", path: filepath.Join(base, "dirlink") + string(filepath.Separator) + ".." + string(filepath.Separator) + "summary.md", wantErr: `".."`},
		{name: "relative parent directory reference", path: ".." + string(filepath.Separator) + "summary.md", wantErr: `".."`},
		{name: "a name that only starts with two dots", path: filepath.Join(realDir, "..summary.md")},
		// U+012F truncated to a byte is '/', which would turn "į..į" into a ".." component.
		{name: "non-ASCII name around two dots", path: filepath.Join(realDir, "build\u012f..\u012fcache", "summary.md")},
		{name: "symlinked file", path: filepath.Join(realDir, "filelink.md"), wantErr: "filelink.md"},
		{name: "file under a symlinked directory", path: filepath.Join(base, "dirlink", "summary.md"), wantErr: "dirlink", userSymlinkDir: true},
		{name: "new file under a symlinked directory", path: filepath.Join(base, "dirlink", "new.md"), wantErr: "dirlink", userSymlinkDir: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.userSymlinkDir && os.Geteuid() == 0 {
				t.Skip("directory symlinks created by root are accepted")
			}
			err := RejectSymlinkInPath(tt.path)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			if tt.wantErr != `".."` {
				assert.Contains(t, err.Error(), "symlink")
			}
		})
	}
}

// os.Getwd returns $PWD when it names the working directory, and $PWD can spell
// it through a symlink followed by "..". filepath.Abs then removes the ".."
// lexically and points at another directory, so a relative path must also be
// checked from the real working directory, where a writer opens it.
func TestRejectSymlinkInPathChecksRelativePathFromTheRealWorkingDirectory(t *testing.T) {
	base := symlinkTestDir(t)
	workDir := filepath.Join(base, "dir")
	require.NoError(t, os.MkdirAll(filepath.Join(workDir, "sub"), 0o700))
	symlinkOrSkip(t, filepath.Join(workDir, "sub"), filepath.Join(base, "alias"))
	outside := filepath.Join(base, "outside.md")
	require.NoError(t, os.WriteFile(outside, nil, 0o600))
	symlinkOrSkip(t, outside, filepath.Join(workDir, "summary.md"))

	t.Chdir(workDir)
	// base/alias/.. is base/dir to the kernel, but base to filepath.Clean.
	t.Setenv("PWD", filepath.Join(base, "alias")+string(filepath.Separator)+"..")
	abs, err := filepath.Abs("summary.md")
	require.NoError(t, err)
	if abs == filepath.Join(workDir, "summary.md") {
		t.Skip("os.Getwd did not take the working directory from $PWD here")
	}

	err = RejectSymlinkInPath("summary.md")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")
}
