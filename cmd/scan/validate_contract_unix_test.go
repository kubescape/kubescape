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

func TestValidateContractCommand_WriteOnlyExistingInputSARIFCannotBeOverwritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses write-only file permissions")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	t.Run("same path write-only input refuses overwrite", func(t *testing.T) {
		directory := t.TempDir()
		contractPath := filepath.Join(directory, "kubescape.yaml")
		original := []byte("preserve write-only contract\n")
		require.NoError(t, os.WriteFile(contractPath, original, 0o200))
		t.Cleanup(func() { _ = os.Chmod(contractPath, 0o600) })

		dotAlias := directory + "/./kubescape.yaml"
		require.NotEqual(t, contractPath, dotAlias)
		for _, outputPath := range []string{contractPath, dotAlias} {
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "sarif", "--output", outputPath})
			err := cmd.Execute()
			require.ErrorContains(t, err, "would overwrite input contract")
		}

		require.NoError(t, os.Chmod(contractPath, 0o600))
		actual, readErr := os.ReadFile(contractPath)
		require.NoError(t, readErr)
		require.Equal(t, original, actual)
	})

	t.Run("distinct existing regular output receives sarif while input is write-only", func(t *testing.T) {
		directory := t.TempDir()
		contractPath := filepath.Join(directory, "kubescape.yaml")
		reportPath := filepath.Join(directory, "report.sarif")
		original := []byte("preserve write-only contract\n")
		require.NoError(t, os.WriteFile(contractPath, original, 0o200))
		t.Cleanup(func() { _ = os.Chmod(contractPath, 0o600) })
		require.NoError(t, os.WriteFile(reportPath, []byte("stale"), 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "sarif", "--output", reportPath})
		err := cmd.Execute()
		require.Error(t, err)
		require.NotContains(t, err.Error(), "would overwrite input contract")

		report, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		require.Contains(t, string(report), `"runs"`)

		require.NoError(t, os.Chmod(contractPath, 0o600))
		actual, readErr := os.ReadFile(contractPath)
		require.NoError(t, readErr)
		require.Equal(t, original, actual)
	})

	t.Run("missing input still writes sarif to existing regular file", func(t *testing.T) {
		directory := t.TempDir()
		missingInput := filepath.Join(directory, "missing.yaml")
		reportPath := filepath.Join(directory, "report.sarif")
		require.NoError(t, os.WriteFile(reportPath, []byte("stale"), 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", missingInput, "--format", "sarif", "--output", reportPath})
		err := cmd.Execute()
		require.Error(t, err)
		require.NotContains(t, err.Error(), "would overwrite input contract")

		report, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		require.Contains(t, string(report), `"runs"`)
	})

	t.Run("unsearchable input parent directory refuses replacing existing output", func(t *testing.T) {
		directory := t.TempDir()
		lockedDir := filepath.Join(directory, "locked")
		require.NoError(t, os.Mkdir(lockedDir, 0o700))
		t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })

		lockedInput := filepath.Join(lockedDir, "kubescape.yaml")
		require.NoError(t, os.WriteFile(lockedInput, []byte("locked"), 0o600))
		require.NoError(t, os.Chmod(lockedDir, 0o000))

		reportPath := filepath.Join(directory, "existing.sarif")
		sentinel := []byte("keep existing output\n")
		require.NoError(t, os.WriteFile(reportPath, sentinel, 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", lockedInput, "--format", "sarif", "--output", reportPath})
		err := cmd.Execute()
		require.ErrorContains(t, err, "cannot verify whether validation output")

		actual, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		require.Equal(t, sentinel, actual)
	})
}

func TestValidateContractCommand_RefusesOverwritingReadOnlyOutputFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses read-only file permissions")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	t.Run("read-only existing report refuses overwrite", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			format  string
			invalid bool
		}{
			{name: "valid contract json", format: "json"},
			{name: "invalid contract sarif", format: "sarif", invalid: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				directory := t.TempDir()
				contractPath := filepath.Join(directory, "kubescape.yaml")
				contractBytes := []byte(commandContract)
				if tc.invalid {
					contractBytes = bytes.Replace(contractBytes, []byte("frameworks"), []byte("frameworkz"), 1)
				}
				require.NoError(t, os.WriteFile(contractPath, contractBytes, 0o600))

				reportPath := filepath.Join(directory, "readonly-report.out")
				original := []byte("preserve read-only report\n")
				require.NoError(t, os.WriteFile(reportPath, original, 0o400))
				t.Cleanup(func() { _ = os.Chmod(reportPath, 0o600) })

				cmd := GetScanCommand(core.NewKubescape(context.Background()))
				cmd.SetOut(io.Discard)
				cmd.SetErr(io.Discard)
				cmd.SetArgs([]string{"validate-contract", contractPath, "--format", tc.format, "--output", reportPath})
				err := cmd.Execute()
				require.ErrorIs(t, err, os.ErrPermission)

				actual, readErr := os.ReadFile(reportPath)
				require.NoError(t, readErr)
				require.Equal(t, original, actual)
			})
		}
	})

	t.Run("writable existing report is replaced", func(t *testing.T) {
		directory := t.TempDir()
		contractPath := filepath.Join(directory, "kubescape.yaml")
		require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

		reportPath := filepath.Join(directory, "writable-report.json")
		require.NoError(t, os.WriteFile(reportPath, []byte("stale"), 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", reportPath})
		require.NoError(t, cmd.Execute())

		actual, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		require.Contains(t, string(actual), `"contractName"`)
	})

	t.Run("new destination file is created", func(t *testing.T) {
		directory := t.TempDir()
		contractPath := filepath.Join(directory, "kubescape.yaml")
		require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

		reportPath := filepath.Join(directory, "new-report.json")
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", reportPath})
		require.NoError(t, cmd.Execute())

		actual, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		require.Contains(t, string(actual), `"contractName"`)
	})
}
