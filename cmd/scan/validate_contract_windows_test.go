//go:build windows

package scan

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// mapTempDrive binds an unused drive letter (e.g. "Z:") to targetDir for the
// duration of the test via DefineDosDevice so drive-root and multi-drive tests
// remain isolated from system drives.
func mapTempDrive(t *testing.T, targetDir string) (string, bool) {
	t.Helper()
	resolvedTarget, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return "", false
	}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return "", false
	}
	targetPtr, err := windows.UTF16PtrFromString(resolvedTarget)
	if err != nil {
		return "", false
	}

	for letter := 'Z'; letter >= 'D'; letter-- {
		if mask&(1<<uint(letter-'A')) != 0 {
			continue
		}
		drive := string(letter) + ":"
		devPtr, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		if err := windows.DefineDosDevice(0, devPtr, targetPtr); err != nil {
			continue
		}
		t.Cleanup(func() {
			_ = windows.DefineDosDevice(windows.DDD_REMOVE_DEFINITION, devPtr, nil)
		})
		return drive, true
	}
	return "", false
}

func isWindowsSymlinkPrivilegeErr(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)
}

func TestWindowsValidateContractCommandCurrentDriveRootedOutput(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	t.Run("rooted temp path resolves from current drive root not working directory", func(t *testing.T) {
		tempRoot, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		vol := filepath.VolumeName(tempRoot)
		require.NotEmpty(t, vol)

		cwd := filepath.Join(tempRoot, "work", "kubescape")
		require.NoError(t, os.MkdirAll(cwd, 0o750))
		t.Chdir(cwd)

		contractPath := filepath.Join(cwd, "kubescape.yaml")
		require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

		// Build a current-drive-rooted path (leading '\', no volume) targeting tempRoot\out.json.
		rootedOut := tempRoot[len(vol):] + `\out.json`
		require.True(t, strings.HasPrefix(rootedOut, `\`))
		require.Empty(t, filepath.VolumeName(rootedOut))
		require.False(t, filepath.IsAbs(rootedOut))

		// Create a sentinel file at the unintended cwd-relative location.
		cwdDecoy := filepath.Join(cwd, strings.TrimLeft(rootedOut, `\/`))
		require.NoError(t, os.MkdirAll(filepath.Dir(cwdDecoy), 0o750))
		const sentinel = "keep cwd-relative decoy untouched"
		require.NoError(t, os.WriteFile(cwdDecoy, []byte(sentinel), 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", rootedOut})
		require.NoError(t, cmd.Execute())

		intendedOut := filepath.Join(tempRoot, "out.json")
		written, err := os.ReadFile(intendedOut)
		require.NoError(t, err)
		assert.Contains(t, string(written), `"contractName": "developer"`)

		decoyGot, err := os.ReadFile(cwdDecoy)
		require.NoError(t, err)
		assert.Equal(t, sentinel, string(decoyGot))
	})

	t.Run("virtual drive root handles backslash output and input alias safely", func(t *testing.T) {
		tempRoot := t.TempDir()
		drive, ok := mapTempDrive(t, tempRoot)
		if !ok {
			t.Skip("no free drive letter or permission to map isolated virtual drive via DefineDosDevice")
		}

		cwd := drive + `\work\kubescape`
		require.NoError(t, os.MkdirAll(cwd, 0o750))
		t.Chdir(cwd)

		contractPath := filepath.Join(cwd, "kubescape.yaml")
		require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

		cwdDecoy := filepath.Join(cwd, "output.yaml")
		const decoySentinel = "keep cwd output untouched"
		require.NoError(t, os.WriteFile(cwdDecoy, []byte(decoySentinel), 0o600))

		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", `\output.yaml`})
		require.NoError(t, cmd.Execute())

		rootOut := drive + `\output.yaml`
		written, err := os.ReadFile(rootOut)
		require.NoError(t, err)
		assert.Contains(t, string(written), `"contractName": "developer"`)

		decoyGot, err := os.ReadFile(cwdDecoy)
		require.NoError(t, err)
		assert.Equal(t, decoySentinel, string(decoyGot))

		// Rooted path aliasing an input contract at drive root must be rejected.
		rootContract := drive + `\contract.yaml`
		require.NoError(t, os.WriteFile(rootContract, []byte(commandContract), 0o600))
		cwdContract := filepath.Join(cwd, "contract.yaml")
		require.NoError(t, os.WriteFile(cwdContract, []byte(decoySentinel), 0o600))

		aliasCmd := GetScanCommand(core.NewKubescape(context.Background()))
		aliasCmd.SetOut(io.Discard)
		aliasCmd.SetErr(io.Discard)
		aliasCmd.SetArgs([]string{"validate-contract", rootContract, "--format", "json", "--output", `\contract.yaml`})
		err = aliasCmd.Execute()
		require.ErrorContains(t, err, "would overwrite input contract")

		rootContents, err := os.ReadFile(rootContract)
		require.NoError(t, err)
		assert.Equal(t, commandContract, string(rootContents))

		cwdContractGot, err := os.ReadFile(cwdContract)
		require.NoError(t, err)
		assert.Equal(t, decoySentinel, string(cwdContractGot))

		// Symlink parent traversal from drive root preserves real parent target.
		targetDir := drive + `\target`
		childDir := targetDir + `\child`
		require.NoError(t, os.MkdirAll(childDir, 0o750))
		linkDir := drive + `\link`
		if err := os.Symlink(childDir, linkDir); err != nil {
			if isWindowsSymlinkPrivilegeErr(err) {
				t.Skipf("symlink creation requires elevated privilege on this Windows host: %v", err)
			}
			require.NoError(t, err)
		}

		lexicalRootDecoy := drive + `\sym-out.json`
		require.NoError(t, os.WriteFile(lexicalRootDecoy, []byte(decoySentinel), 0o600))

		symCmd := GetScanCommand(core.NewKubescape(context.Background()))
		symCmd.SetOut(io.Discard)
		symCmd.SetErr(io.Discard)
		symCmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", `\link\..\sym-out.json`})
		require.NoError(t, symCmd.Execute())

		physicalOut, err := os.ReadFile(targetDir + `\sym-out.json`)
		require.NoError(t, err)
		assert.Contains(t, string(physicalOut), `"contractName": "developer"`)

		lexicalGot, err := os.ReadFile(lexicalRootDecoy)
		require.NoError(t, err)
		assert.Equal(t, decoySentinel, string(lexicalGot))
	})
}

func TestWindowsValidateContractCommandDriveRelativeOutput(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	driveRoot := t.TempDir()
	targetDrive, ok := mapTempDrive(t, driveRoot)
	if !ok {
		t.Skip("no free drive letter or permission to map isolated virtual drive via DefineDosDevice")
	}

	subDir := filepath.Join(driveRoot, "sub")
	require.NoError(t, os.MkdirAll(subDir, 0o750))

	processCwd, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NotEqual(t, strings.ToUpper(targetDrive), strings.ToUpper(filepath.VolumeName(processCwd)),
		"virtual drive must be distinct from the process working directory drive")
	t.Chdir(processCwd)

	contractPath := filepath.Join(processCwd, "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	// Configure targetDrive's per-drive working directory to <targetDrive>\sub.
	t.Setenv("="+targetDrive, targetDrive+`\sub`)

	const cwdSentinel = "keep process cwd file untouched"
	cwdDecoy := filepath.Join(processCwd, "output.yaml")
	require.NoError(t, os.WriteFile(cwdDecoy, []byte(cwdSentinel), 0o600))

	const rootSentinel = "keep drive root file untouched"
	driveRootDecoy := filepath.Join(driveRoot, "output.yaml")
	require.NoError(t, os.WriteFile(driveRootDecoy, []byte(rootSentinel), 0o600))

	// Drive-relative path (e.g. Z:output.yaml) must resolve against Z:'s cwd (Z:\sub).
	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", targetDrive + "output.yaml"})
	require.NoError(t, cmd.Execute())

	intendedOut := filepath.Join(subDir, "output.yaml")
	written, err := os.ReadFile(intendedOut)
	require.NoError(t, err)
	assert.Contains(t, string(written), `"contractName": "developer"`)

	cwdGot, err := os.ReadFile(cwdDecoy)
	require.NoError(t, err)
	assert.Equal(t, cwdSentinel, string(cwdGot))

	rootGot, err := os.ReadFile(driveRootDecoy)
	require.NoError(t, err)
	assert.Equal(t, rootSentinel, string(rootGot))

	// Drive-relative traversal to an input contract on targetDrive rejects the overwrite.
	driveContract := filepath.Join(driveRoot, "contract.yaml")
	require.NoError(t, os.WriteFile(driveContract, []byte(commandContract), 0o600))

	aliasCmd := GetScanCommand(core.NewKubescape(context.Background()))
	aliasCmd.SetOut(io.Discard)
	aliasCmd.SetErr(io.Discard)
	aliasCmd.SetArgs([]string{"validate-contract", driveContract, "--format", "json", "--output", targetDrive + `..\contract.yaml`})
	require.ErrorContains(t, aliasCmd.Execute(), "would overwrite input contract")

	driveContractGot, err := os.ReadFile(driveContract)
	require.NoError(t, err)
	assert.Equal(t, commandContract, string(driveContractGot))

	// Bare drive-relative root ("Z:") names a directory and must be rejected.
	bareCmd := GetScanCommand(core.NewKubescape(context.Background()))
	bareCmd.SetOut(io.Discard)
	bareCmd.SetErr(io.Discard)
	bareCmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", targetDrive})
	require.ErrorContains(t, bareCmd.Execute(), "is a directory, not a file")

	// Retain coverage for ordinary relative and fully qualified paths alongside drive-relative.
	relOut := filepath.Join(processCwd, "rel-out.json")
	relCmd := GetScanCommand(core.NewKubescape(context.Background()))
	relCmd.SetOut(io.Discard)
	relCmd.SetErr(io.Discard)
	relCmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", "rel-out.json"})
	require.NoError(t, relCmd.Execute())
	assert.FileExists(t, relOut)

	absOut := filepath.Join(driveRoot, "abs-out.json")
	absCmd := GetScanCommand(core.NewKubescape(context.Background()))
	absCmd.SetOut(io.Discard)
	absCmd.SetErr(io.Discard)
	absCmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", targetDrive + `\abs-out.json`})
	require.NoError(t, absCmd.Execute())
	assert.FileExists(t, absOut)

	// Drive-relative symlink parent traversal resolves symlinks before "..".
	t.Run("drive-relative symlink parent traversal", func(t *testing.T) {
		symTarget := filepath.Join(subDir, "target")
		symChild := filepath.Join(symTarget, "child")
		require.NoError(t, os.MkdirAll(symChild, 0o750))
		symLink := filepath.Join(subDir, "link")
		if err := os.Symlink(symChild, symLink); err != nil {
			if isWindowsSymlinkPrivilegeErr(err) {
				t.Skipf("symlink creation requires elevated privilege on this Windows host: %v", err)
			}
			require.NoError(t, err)
		}

		lexicalSubDecoy := filepath.Join(subDir, "sym-out.json")
		require.NoError(t, os.WriteFile(lexicalSubDecoy, []byte(cwdSentinel), 0o600))

		symCmd := GetScanCommand(core.NewKubescape(context.Background()))
		symCmd.SetOut(io.Discard)
		symCmd.SetErr(io.Discard)
		symCmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", targetDrive + `link\..\sym-out.json`})
		require.NoError(t, symCmd.Execute())

		physicalGot, err := os.ReadFile(filepath.Join(symTarget, "sym-out.json"))
		require.NoError(t, err)
		assert.Contains(t, string(physicalGot), `"contractName": "developer"`)

		decoyGot, err := os.ReadFile(lexicalSubDecoy)
		require.NoError(t, err)
		assert.Equal(t, cwdSentinel, string(decoyGot))
	})
}
