//go:build linux

package scan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateFleetReportPath_RejectsBindMountedParentAlias(t *testing.T) {
	dir := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Mkdir(alias, 0o750))
	if err := syscall.Mount(dir, alias, "", syscall.MS_BIND, ""); err != nil {
		t.Skipf("bind mounts are not available: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(alias, 0) })

	err := validateFleetReportPath(
		filepath.Join(alias, "report.prod.json"),
		map[string]string{"prod": filepath.Join(dir, "report.prod.json")},
		[]string{"json"},
		false,
	)

	require.ErrorContains(t, err, `per-context report for "prod"`)
}
