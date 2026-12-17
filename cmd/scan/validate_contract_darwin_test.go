//go:build darwin

package scan

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateContractCommand_PreservesReportACLOnDarwin(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	dir := t.TempDir()
	contractPath := filepath.Join(dir, "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte("old report"), 0o600))
	require.NoError(t, os.Chmod(reportPath, 0o640))

	out, err := exec.Command("chmod", "+a", "everyone allow read", reportPath).CombinedOutput()
	if err != nil {
		t.Skipf("chmod +a unavailable on test filesystem: %v (%s)", err, string(out))
	}

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", reportPath})
	require.NoError(t, cmd.Execute())

	got, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	assert.Contains(t, string(got), `"contractName"`)

	lsOut, err := exec.Command("ls", "-le", reportPath).CombinedOutput()
	require.NoError(t, err)
	assert.Contains(t, string(lsOut), "group:everyone allow read")
}
