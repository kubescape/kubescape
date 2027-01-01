package predict

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
}

// Creating a missing parent must not make a later symlink to a directory
// unusable. alias points into another directory, so ".." after it leads to
// store and not to the directory that holds the link.
func TestWriteOutput_FollowsParentSymlinkAfterMissingDirectory(t *testing.T) {
	for name, tc := range map[string]struct {
		output []string
		want   string
	}{
		"parent of the link target":       {[]string{"new", "..", "alias", "..", "out.json"}, "store/out.json"},
		"missing directory in the target": {[]string{"new", "..", "alias", "nested", "out.json"}, "store/real/nested/out.json"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "store", "real"), 0o750))
			symlinkOrSkip(t, filepath.Join("store", "real"), filepath.Join(dir, "alias"))

			output := rawJoinPath(append([]string{dir}, tc.output...)...)
			require.NoError(t, writeOutput(sampleResult(), "json", output, false))

			data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.want)))
			require.NoError(t, err)
			assert.NotEmpty(t, data)
			assert.NoFileExists(t, filepath.Join(dir, "out.json"))
		})
	}
}

// A path that goes through a file can never be opened, so it is rejected
// before any directory is created.
func TestWriteOutput_RejectsFileAsParentBeforeCreatingDirectory(t *testing.T) {
	for _, component := range []string{"pod.yaml", "alias", "viaNew"} {
		for _, rest := range [][]string{{"..", "out.json"}, {"out.json"}, {"nested", "out.json"}} {
			t.Run(rawJoinPath(append([]string{component}, rest...)...), func(t *testing.T) {
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte("keep me"), 0o600))
				switch component {
				case "alias":
					symlinkOrSkip(t, "pod.yaml", filepath.Join(dir, "alias"))
				case "viaNew":
					symlinkOrSkip(t, rawJoinPath("new", "..", "pod.yaml"), filepath.Join(dir, "viaNew"))
				}

				output := rawJoinPath(append([]string{dir, "new", "..", component}, rest...)...)
				require.Error(t, writeOutput(sampleResult(), "json", output, false))

				assert.NoDirExists(t, filepath.Join(dir, "new"), "rejected output must not create directories")
				data, err := os.ReadFile(filepath.Join(dir, "pod.yaml"))
				require.NoError(t, err)
				assert.Equal(t, "keep me", string(data))
			})
		}
	}
}

// The path is writable now, so the guard has to see through it to the input.
func TestValidatePSSOutput_RejectsInputBehindParentSymlinkAfterMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "store", "real"), 0o750))
	input := filepath.Join(dir, "store", "pod.yaml")
	require.NoError(t, os.WriteFile(input, []byte("keep me"), 0o600))
	symlinkOrSkip(t, filepath.Join("store", "real"), filepath.Join(dir, "alias"))

	_, err := validatePSSOutput(rawJoinPath(dir, "new", "..", "alias", "..", "pod.yaml"), []string{input}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "would overwrite input manifest")
	assert.NoDirExists(t, filepath.Join(dir, "new"))
}
