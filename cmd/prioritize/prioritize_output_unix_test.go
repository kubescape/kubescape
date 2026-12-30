//go:build unix

package prioritize

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNonRegularOutputDestinationsAreRefused(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "report.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	link := filepath.Join(dir, "report-link.fifo")
	require.NoError(t, os.Symlink(fifo, link))

	for _, path := range []string{fifo, link} {
		_, _, _, err := runCommand(t, sampleAnswer, nil, "-o", path)
		require.ErrorContains(t, err, "non-regular file")
		info, statErr := os.Lstat(path)
		require.NoError(t, statErr)
		if path == fifo {
			require.NotZero(t, info.Mode()&os.ModeNamedPipe, "the FIFO must remain in place")
		} else {
			require.NotZero(t, info.Mode()&os.ModeSymlink, "the symlink must remain in place")
		}
	}
}

func TestOutputParentValidationPreservesSymlinkDotDotResolution(t *testing.T) {
	for _, tc := range []struct {
		name    string
		missing bool
		wantErr bool
	}{
		{name: "existing resolved parent"},
		{name: "missing resolved parent", missing: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			other := filepath.Join(base, "other")
			child := filepath.Join(other, "child")
			require.NoError(t, os.MkdirAll(child, 0o700))
			require.NoError(t, os.MkdirAll(filepath.Join(base, "missing"), 0o700))
			if !tc.missing {
				require.NoError(t, os.MkdirAll(filepath.Join(other, "valid"), 0o700))
			}
			link := filepath.Join(base, "link")
			if err := os.Symlink(child, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}

			component := "valid"
			if tc.missing {
				component = "missing"
			}
			path := base + string(os.PathSeparator) + "link" +
				string(os.PathSeparator) + ".." +
				string(os.PathSeparator) + component +
				string(os.PathSeparator) + "report.json"
			_, _, _, err := runCommand(t, sampleAnswer, nil, "-o", path)
			if !tc.wantErr {
				require.NoError(t, err)
				_, statErr := os.Stat(filepath.Join(other, "valid", "report.json"))
				require.NoError(t, statErr)
				return
			}
			var pathErr *os.PathError
			require.ErrorAs(t, err, &pathErr)
			require.Equal(t, path, pathErr.Path)
			_, statErr := os.Stat(filepath.Join(other, "missing"))
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestOutputReplacementPreservesExistingGroup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, []byte("previous report"), 0o600))
	origInfo, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := origInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok, "Unix file info must expose numeric ownership")

	targetGID := -1
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, gid := range groups {
		if gid != int(stat.Gid) {
			targetGID = gid
			break
		}
	}
	if targetGID < 0 {
		t.Skip("no alternate supplementary group available")
	}
	if err := os.Chown(path, -1, targetGID); err != nil {
		t.Skipf("cannot change fixture group: %v", err)
	}
	origInfo, err = os.Stat(path)
	require.NoError(t, err)
	origStat, ok := origInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok)

	_, _, _, err = runCommand(t, sampleAnswer, nil, "-o", path)
	require.NoError(t, err)

	newInfo, err := os.Stat(path)
	require.NoError(t, err)
	require.False(t, os.SameFile(origInfo, newInfo), "atomic replacement creates a new inode")
	newStat, ok := newInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.Equal(t, origStat.Uid, newStat.Uid, "replacement must preserve the owner")
	require.Equal(t, origStat.Gid, newStat.Gid, "replacement must preserve the group")
	report, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(report), "RANK")
}
