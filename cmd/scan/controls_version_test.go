package scan

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestControlsVersionStrictValidation(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	invalidTags := []struct {
		name string
		tag  string
	}{
		{name: "whitespace only", tag: "   "},
		{name: "dot", tag: "."},
		{name: "dot dot", tag: ".."},
		{name: "embedded dot dot", tag: "v2.0..1"},
		{name: "forward slash", tag: "v2.0.301/evil"},
		{name: "backslash", tag: `..\evil`},
		{name: "query", tag: "v2.0.301?foo=bar"},
		{name: "fragment", tag: "v2.0.301#frag"},
		{name: "percent escape", tag: "v2.0.301%2F.."},
		{name: "space", tag: "v2.0.301 bar"},
	}

	for _, tc := range invalidTags {
		t.Run("cli/"+tc.name, func(t *testing.T) {
			scanCmd := GetScanCommand(core.NewKubescape(context.Background()))
			root := &cobra.Command{Use: "kubescape", SilenceErrors: true, SilenceUsage: true}
			root.AddCommand(scanCmd)
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			root.SetArgs([]string{"scan", "--controls-version", tc.tag})

			err := root.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid --controls-version")
			assert.Contains(t, err.Error(), "invalid release tag")
		})

		t.Run("validate-contract/"+tc.name, func(t *testing.T) {
			contractPath := filepath.Join(t.TempDir(), "contract.yaml")
			yamlBody := "apiVersion: config.kubescape.io/v1alpha1\n" +
				"kind: ScanContract\n" +
				"metadata:\n  name: test\n" +
				"spec:\n  minimumKubescapeVersion: v4.0.0\n  defaultContract: ci\n" +
				"  contracts:\n    ci:\n      policy:\n        controlsVersion: " + quoteYAML(tc.tag) + "\n"
			require.NoError(t, os.WriteFile(contractPath, []byte(yamlBody), 0o600))

			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath})

			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "policy.controlsVersion")
		})
	}

	t.Run("cli trims valid padded release tag", func(t *testing.T) {
		scanCmd := GetScanCommand(core.NewKubescape(context.Background()))
		scanCmd.RunE = func(cmd *cobra.Command, args []string) error {
			return nil
		}
		root := &cobra.Command{Use: "kubescape", SilenceErrors: true, SilenceUsage: true}
		root.AddCommand(scanCmd)
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"scan", "--controls-version", "  v2.0.301-rc1+build.2  "})

		err := root.Execute()
		require.NoError(t, err)
	})
}

func quoteYAML(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
