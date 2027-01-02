package list

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListFromArtifacts(t *testing.T) {
	dir := t.TempDir()
	for name, contents := range map[string]string{
		"01.json":              `{"name":"NSA","controls":[{"controlID":"C-91010","name":"Offline network"},{"controlID":"C-9102","name":"Offline container"},{"controlID":"C-9102","name":"Duplicate"}]}`,
		"02.json":              `{"name":"Offline10","controls":[{"controlID":"C-9102","name":"Offline container"},{"controlID":"C-9103","name":"Offline storage"}]}`,
		"03.json":              "\xef\xbb\xbf" + `{"name":"Offline2","controls":null}`,
		"allcontrols.json":     `{"name":"AllControls","controls":[{"controlID":"C-9102","name":"Offline container"}]}`,
		"standalone.json":      `{"controlID":"C-9104","name":"Offline standalone","frameworkNames":["MITRE"]}`,
		"broken.json":          `{"name":"Broken","controls":[`,
		"unrelated.json":       `{"name":"Unrelated","kind":"Other"}`,
		"controls-inputs.json": `{"name":"Supporting file","controls":[]}`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600))
	}
	const shared = `{"id":"C-9102","name":"Offline container","frameworks":["NSA","Offline10"]}`
	tests := []struct {
		name   string
		target string
		flags  []string
		want   string
		json   bool
	}{
		{"frameworks", "Framework", []string{"-f", "json"}, `["AllControls","NSA","Offline2","Offline10"]`, true},
		{"controls", "Control", []string{"-f", "json"}, `[` + shared + `,{"id":"C-9103","name":"Offline storage","frameworks":["Offline10"]},{"id":"C-9104","name":"Offline standalone","frameworks":[]},{"id":"C-91010","name":"Offline network","frameworks":["NSA"]}]`, true},
		{"framework filter", "controls", []string{"--framework", "nSa", "-f", "json"}, `[` + shared + `,{"id":"C-91010","name":"Offline network","frameworks":["NSA"]}]`, true},
		{"combined filters", "controls", []string{"--framework", "nSa", "--search", "CONTAINER", "-f", "json"}, `[` + shared + `]`, true},
		{"no match", "controls", []string{"--search", "missing", "-f", "json"}, "[]", true},
		{"synthetic framework", "controls", []string{"--framework", "AllControls", "-f", "json"}, "[]", true},
		{"empty framework", "controls", []string{"--framework", "Offline2", "-f", "json"}, "[]", true},
		{"csv", "controls", []string{"--search", "container", "-f", "csv"}, "id,name,frameworks\nC-9102,Offline container,NSA;Offline10\n", false},
		{"yaml", "controls", []string{"--search", "container", "-f", "yaml"}, "- frameworks:\n  - NSA\n  - Offline10\n  id: C-9102\n  name: Offline container\n", false},
		{"pretty print", "controls", []string{"--search", "container"}, "Offline container", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := GetListCmd(core.NewKubescape(context.Background()))
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs(append([]string{tc.target, "--use-artifacts-from", dir}, tc.flags...))
			require.NoError(t, cmd.Execute())
			if tc.json {
				assert.JSONEq(t, tc.want, out.String())
			} else if tc.name == "pretty print" {
				assert.Contains(t, out.String(), tc.want)
				assert.NotContains(t, out.String(), "Offline network")
			} else {
				assert.Equal(t, tc.want, out.String())
			}
		})
	}
}

func TestListFromArtifactsValidation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "broken.json")
	require.NoError(t, os.WriteFile(file, []byte(`{"name":"Broken",`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "exceptions.json"), []byte(`{"name":"Excluded","controls":[]}`), 0o600))
	valid := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(valid, "local.json"), []byte(`{"name":"OnlyLocal","controls":[]}`), 0o600))
	tests := []struct {
		name   string
		target string
		path   string
		flags  []string
		err    string
	}{
		{"empty path", "controls", "", nil, "needs a directory path"},
		{"whitespace path", "controls", " \t ", nil, "needs a directory path"},
		{"missing directory", "controls", filepath.Join(dir, "missing"), nil, "failed to read files from directory"},
		{"regular file", "frameworks", file, nil, "failed to read files from directory"},
		{"empty directory", "frameworks", t.TempDir(), nil, "no usable framework"},
		{"malformed and supporting files only", "controls", dir, nil, "no usable framework or control"},
		{"framework absent from local catalog", "controls", valid, []string{"--framework", "MITRE"}, `unknown framework "MITRE"; use one of: OnlyLocal`},
		{"controls config", "control-inputs", dir, nil, "can only be used with"},
		{"exceptions", "exception", dir, nil, "can only be used with"},
		{"explicit account", "controls", dir, []string{"--account="}, "cannot be used with --account"},
		{"explicit access key", "frameworks", dir, []string{"--access-key=example"}, "cannot be used with --access-key"},
		{"controls config flag", "controls", dir, []string{"--controls-config="}, "can only be used with 'list controls-config'"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := GetListCmd(core.NewKubescape(context.Background()))
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs(append([]string{tc.target, "--use-artifacts-from", tc.path}, tc.flags...))
			require.ErrorContains(t, cmd.Execute(), tc.err)
			assert.Empty(t, out.String())
		})
	}
}

func TestListFromArtifactsWithStandaloneControl(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "control.json"),
		[]byte(`{"controlID":"C-9104","name":"Offline standalone"}`), 0o600))

	ks := core.NewKubescape(context.Background())
	cmd := GetListCmd(ks)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"controls", "--use-artifacts-from", dir, "-f", "json"})
	require.NoError(t, cmd.Execute())
	assert.JSONEq(t, `[{"id":"C-9104","name":"Offline standalone","frameworks":[]}]`, out.String())

	cmd = GetListCmd(ks)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{"frameworks", "--use-artifacts-from", dir})
	require.ErrorContains(t, cmd.Execute(), "no usable framework")
}

func TestListFromArtifactsPreservesDelimitedNames(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "team-prod.json"),
		[]byte(`{"name":"Team,Prod","controls":[{"controlID":"C-9102","name":"Check | verify"}]}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pipe.json"),
		[]byte(`{"name":"Ops|Blue","controls":[{"controlID":"C-9103","name":"Pipe check"}]}`), 0o600))

	t.Run("retains comma and pipe names", func(t *testing.T) {
		cmd := GetListCmd(core.NewKubescape(context.Background()))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"controls", "--use-artifacts-from", dir, "-f", "json"})
		require.NoError(t, cmd.Execute())
		assert.JSONEq(t, `[
			{"id":"C-9102","name":"Check | verify","frameworks":["Team,Prod"]},
			{"id":"C-9103","name":"Pipe check","frameworks":["Ops|Blue"]}
		]`, out.String())
	})

	for _, filter := range []string{"Team,Prod", "team,prod"} {
		t.Run("filters exact comma framework "+filter, func(t *testing.T) {
			cmd := GetListCmd(core.NewKubescape(context.Background()))
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"controls", "--use-artifacts-from", dir, "--framework", filter, "-f", "json"})
			require.NoError(t, cmd.Execute())
			assert.JSONEq(t, `[{"id":"C-9102","name":"Check | verify","frameworks":["Team,Prod"]}]`, out.String())
		})
	}

	t.Run("filters pipe framework", func(t *testing.T) {
		cmd := GetListCmd(core.NewKubescape(context.Background()))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"controls", "--use-artifacts-from", dir, "--framework", "Ops|Blue", "-f", "json"})
		require.NoError(t, cmd.Execute())
		assert.JSONEq(t, `[{"id":"C-9103","name":"Pipe check","frameworks":["Ops|Blue"]}]`, out.String())
	})

	t.Run("does not match split comma fragment", func(t *testing.T) {
		cmd := GetListCmd(core.NewKubescape(context.Background()))
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"controls", "--use-artifacts-from", dir, "--framework", "Team", "-f", "json"})
		require.ErrorContains(t, cmd.Execute(), `unknown framework "Team"; use one of: Ops|Blue, Team,Prod`)
		assert.Empty(t, out.String())
	})

	t.Run("csv quotes comma framework name", func(t *testing.T) {
		cmd := GetListCmd(core.NewKubescape(context.Background()))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"controls", "--use-artifacts-from", dir, "--framework", "Team,Prod", "-f", "csv"})
		require.NoError(t, cmd.Execute())
		assert.Equal(t, "id,name,frameworks\nC-9102,Check | verify,\"Team,Prod\"\n", out.String())
	})
}

func TestListFromArtifactsPreservesDirectoryWhitespace(t *testing.T) {
	cases := []struct {
		name        string
		trimmedName string
		spacedName  string
		skipWindows bool
	}{
		{name: "leading space", trimmedName: "artifacts", spacedName: " artifacts"},
		{name: "trailing space", trimmedName: "artifacts", spacedName: "artifacts ", skipWindows: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipWindows && runtime.GOOS == "windows" {
				t.Skip("Windows strips trailing spaces from directory names")
			}

			parent := t.TempDir()
			trimmedDir := filepath.Join(parent, tc.trimmedName)
			spacedDir := filepath.Join(parent, tc.spacedName)
			require.NoError(t, os.Mkdir(trimmedDir, 0o700))
			require.NoError(t, os.Mkdir(spacedDir, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(trimmedDir, "trimmed.json"),
				[]byte(`{"name":"TrimmedBundle","controls":[{"controlID":"C-9201","name":"Trimmed control"}]}`), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(spacedDir, "spaced.json"),
				[]byte(`{"name":"SpacedBundle","controls":[{"controlID":"C-9202","name":"Spaced control"}]}`), 0o600))

			cmd := GetListCmd(core.NewKubescape(context.Background()))
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"controls", "--use-artifacts-from", spacedDir, "-f", "json"})
			require.NoError(t, cmd.Execute())
			assert.JSONEq(t, `[{"id":"C-9202","name":"Spaced control","frameworks":["SpacedBundle"]}]`, out.String())

			cmd = GetListCmd(core.NewKubescape(context.Background()))
			out.Reset()
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"frameworks", "--use-artifacts-from", spacedDir, "-f", "json"})
			require.NoError(t, cmd.Execute())
			assert.JSONEq(t, `["SpacedBundle"]`, out.String())

			// Removing the spaced directory must fail instead of falling back to the trimmed sibling.
			require.NoError(t, os.RemoveAll(spacedDir))
			cmd = GetListCmd(core.NewKubescape(context.Background()))
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			out.Reset()
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"frameworks", "--use-artifacts-from", spacedDir, "-f", "json"})
			require.ErrorContains(t, cmd.Execute(), "failed to read files from directory")
			assert.Empty(t, out.String())
		})
	}
}

func TestListFromArtifactsRejectsUnreadableDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o700)) })
	if _, err := os.ReadDir(dir); !errors.Is(err, fs.ErrPermission) {
		t.Skip("directory permissions do not deny reads for this process")
	}

	cmd := GetListCmd(core.NewKubescape(context.Background()))
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{"frameworks", "--use-artifacts-from", dir})
	require.ErrorIs(t, cmd.Execute(), fs.ErrPermission)
}
