//go:build unix

package scan

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/stretchr/testify/require"
)

func TestValidateContractCommand_RejectsNonNullSpecialFiles(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	dir := t.TempDir()
	contractPath := filepath.Join(dir, "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	t.Run("rejects FIFO output target", func(t *testing.T) {
		fifoPath := filepath.Join(dir, "out.fifo")
		require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", fifoPath})
		require.ErrorContains(t, cmd.Execute(), "refusing to write validation output to non-regular file")
	})

	if info, err := os.Lstat("/dev/zero"); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		t.Run("rejects non-null character device /dev/zero", func(t *testing.T) {
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", "/dev/zero"})
			require.ErrorContains(t, cmd.Execute(), "refusing to write validation output to non-regular file")
		})
	}
}
