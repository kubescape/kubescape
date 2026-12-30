package cautils

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// On Windows, \dir\file.yaml starts at the root of the current drive and
// C:dir\file.yaml at drive C's current directory. Neither is absolute, but
// both name a real file, so a scan of either must find it rather than look
// for it under the working directory.
func TestScanInputResolvesWindowsRootedAndDriveRelativePaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rooted and drive-relative paths exist only on Windows")
	}
	dir := t.TempDir()
	manifests := filepath.Join(dir, "manifests")
	require.NoError(t, os.Mkdir(manifests, 0o755))
	file := filepath.Join(manifests, "app.yaml")
	require.NoError(t, os.WriteFile(file, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n"), 0o600))
	t.Chdir(dir)
	volume := filepath.VolumeName(dir)

	tests := []struct {
		name, input, want string
		context           ScanningContext
		files             []string
	}{
		{"file rooted on the current drive", strings.TrimPrefix(file, volume), file, ContextFile, []string{file}},
		{"directory rooted on the current drive", strings.TrimPrefix(manifests, volume), manifests, ContextDir, []string{file}},
		{"file relative to the drive's current directory", volume + filepath.Join("manifests", "app.yaml"), file, ContextFile, []string{file}},
		{"directory relative to the drive's current directory", volume + "manifests", manifests, ContextDir, []string{file}},
		{"relative file", filepath.Join("manifests", "app.yaml"), file, ContextFile, []string{file}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, getAbsPath(tc.input))
			assert.Equal(t, tc.context, (&ScanInfo{}).getScanningContext(tc.input))
			files, errs := listFiles(tc.input, nil)
			assert.Empty(t, errs)
			assert.Equal(t, tc.files, files)
		})
	}
}
