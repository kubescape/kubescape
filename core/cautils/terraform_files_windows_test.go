package cautils

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A path on a share is refused by its name. Looking at it would make Windows
// connect to a host that the scanned module names, and send it a login.
func TestTerraformFiles_NetworkPathIsNotAccessed(t *testing.T) {
	dir := resolvedTempDir(t)
	start := time.Now()
	for _, expression := range []string{
		`file("//192.0.2.1/share/payload")`, `fileexists("//192.0.2.1/share/payload")`,
		`file("\\\\192.0.2.1\\share\\payload")`, `file("//?/UNC/192.0.2.1/share/payload")`, `file("//./pipe/payload")`,
	} {
		_, unresolved, _ := evaluateWithFiles(t, dir, expression, nil)
		assert.True(t, unresolved, expression)
	}
	assert.Less(t, time.Since(start), 5*time.Second)
}

// A junction needs no rights to create, and filepath.EvalSymlinks doesn't
// follow it.
func TestTerraformFiles_JunctionToAnExcludedFolder(t *testing.T) {
	outside, dir := resolvedTempDir(t), resolvedTempDir(t)
	writeModuleFiles(t, outside, map[string]string{"token": "classified"})
	writeModuleFiles(t, dir, map[string]string{"secret/token": "classified", "conf/app.conf": "a=1"})
	for link, target := range map[string]string{"alias": filepath.Join(dir, "secret"), "out": outside, "inside": filepath.Join(dir, "conf")} {
		output, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, link), target).CombinedOutput() //nolint:gosec // paths of this test
		require.NoError(t, err, string(output))
	}
	for _, expression := range []string{`file("alias/token")`, `fileexists("alias/missing")`, `file("out/token")`, `fileexists("out/missing")`} {
		_, unresolved, _ := evaluateWithFiles(t, dir, expression, nil)
		assert.True(t, unresolved, expression)
	}
	val, _, diags := evaluateWithFiles(t, dir, `file("inside/app.conf")`, nil)
	require.False(t, diags.HasErrors(), diags)
	assert.Equal(t, "a=1", val.AsString())
}
