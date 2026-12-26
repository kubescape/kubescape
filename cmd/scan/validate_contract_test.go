package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/core/core"
	contractv1alpha1 "github.com/kubescape/kubescape/v4/core/pkg/scancontract/v1alpha1"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const commandContract = `
apiVersion: config.kubescape.io/v1alpha1
kind: ScanContract
metadata:
  name: example
spec:
  minimumKubescapeVersion: v4.0.0
  defaultContract: developer
  contracts:
    developer:
      policy:
        frameworks: [nsa]
      output:
        formats: [pretty-printer]
    ci:
      failure:
        severityAtLeast: high
        coverageBelow: 95
      output:
        formats: [json]
`

func TestValidateContractCommandRejectsNullNamespaces(t *testing.T) {
	path := writeScanContract(t, `
      policy:
        frameworks: [nsa]
      scope:
        excludeNamespaces: [null]`)
	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", path})
	require.ErrorContains(t, cmd.Execute(), "null entry")
	assert.NotContains(t, output.String(), `is valid`, "an invalid contract must not be reported as valid")
}

func TestValidateContractCommand(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetErr(output)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--contract", "ci", "--format", "json"})
	require.NoError(t, cmd.Execute())

	var selected contractv1alpha1.SelectedContract
	require.NoError(t, json.Unmarshal(output.Bytes(), &selected))
	assert.Equal(t, "ci", selected.ContractName)
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, selected.ContractDigest)
}

func TestValidateContractCommandAcceptsDevelopmentBuild(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "dev"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetArgs([]string{"validate-contract", contractPath})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, output.String(), `Scan contract "example" is valid`)
}

func TestValidateContractCommandWritesOutputFile(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	temporaryDirectory := t.TempDir()
	contractPath := filepath.Join(temporaryDirectory, "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	checkOutput := func(t *testing.T, argument, destination string) {
		t.Helper()
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", argument})
		require.NoError(t, cmd.Execute())

		contents, err := os.ReadFile(destination)
		require.NoError(t, err)
		var selected contractv1alpha1.SelectedContract
		require.NoError(t, json.Unmarshal(contents, &selected))
		assert.Equal(t, "developer", selected.ContractName)
	}

	t.Run("absolute", func(t *testing.T) {
		outputPath := filepath.Join(temporaryDirectory, "selected.json")
		checkOutput(t, outputPath, outputPath)
	})

	t.Run("Windows drive-letter paths", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("requires Windows path semantics")
		}
		volume := filepath.VolumeName(temporaryDirectory)
		if len(volume) != 2 || volume[1] != ':' {
			t.Skipf("requires a temporary directory on a drive with a letter, got %q", temporaryDirectory)
		}
		t.Chdir(temporaryDirectory)
		t.Run("current-drive-rooted", func(t *testing.T) {
			outputPath := filepath.Join(temporaryDirectory, "rooted.json")
			checkOutput(t, outputPath[len(volume):], outputPath)
		})
		t.Run("drive-relative", func(t *testing.T) {
			checkOutput(t, volume+"relative.json", filepath.Join(temporaryDirectory, "relative.json"))
		})
	})
}

func TestValidateContractCommandRejectsEmptyOrWhitespaceOutput(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	for _, tc := range []struct {
		name   string
		flag   string
		output string
	}{
		{name: "empty long flag", flag: "--output", output: ""},
		{name: "empty short flag", flag: "-o", output: ""},
		{name: "spaces only", flag: "--output", output: "   "},
		{name: "tab only", flag: "--output", output: "\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			t.Chdir(workspace)
			contractPath := filepath.Join(workspace, "kubescape.yaml")
			require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

			stdout := &bytes.Buffer{}
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(stdout)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath, tc.flag, tc.output})
			require.ErrorContains(t, cmd.Execute(), "output file path cannot be empty")
			assert.NotContains(t, stdout.String(), "is valid")

			if tc.output != "" {
				_, err := os.Stat(filepath.Join(workspace, tc.output))
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestValidateContractCommandPreservesLiteralPaddedOutputPath(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	testCases := []struct {
		name       string
		paddedName string
	}{
		{name: "leading space", paddedName: " selected.json"},
	}
	if runtime.GOOS != "windows" {
		testCases = append(testCases,
			struct {
				name       string
				paddedName string
			}{name: "trailing space", paddedName: "selected.json "},
			struct {
				name       string
				paddedName string
			}{name: "leading and trailing spaces", paddedName: "  selected.json  "},
		)
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			t.Chdir(workspace)
			contractPath := filepath.Join(workspace, "kubescape.yaml")
			require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

			siblingPath := filepath.Join(workspace, "selected.json")
			sentinel := []byte("existing unpadded sibling\n")
			require.NoError(t, os.WriteFile(siblingPath, sentinel, 0o600))

			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", tc.paddedName})
			require.NoError(t, cmd.Execute())

			gotSibling, err := os.ReadFile(siblingPath)
			require.NoError(t, err)
			assert.Equal(t, sentinel, gotSibling, "unpadded sibling must remain unchanged")

			gotPadded, err := os.ReadFile(filepath.Join(workspace, tc.paddedName))
			require.NoError(t, err)
			var selected contractv1alpha1.SelectedContract
			require.NoError(t, json.Unmarshal(gotPadded, &selected))
			assert.Equal(t, "developer", selected.ContractName)
		})
	}

	t.Run("leading space before dev null path does not discard output", func(t *testing.T) {
		workspace := t.TempDir()
		t.Chdir(workspace)
		contractPath := filepath.Join(workspace, "kubescape.yaml")
		require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

		paddedNull := " " + os.DevNull
		if runtime.GOOS == "windows" {
			paddedNull = " nul"
		}
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", paddedNull})
		require.NoError(t, cmd.Execute())

		got, err := os.ReadFile(filepath.Join(workspace, paddedNull))
		require.NoError(t, err)
		var selected contractv1alpha1.SelectedContract
		require.NoError(t, json.Unmarshal(got, &selected))
		assert.Equal(t, "developer", selected.ContractName)
	})
}

func TestValidateContractCommandRejectsOutputOverwritingInput(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	for _, scenario := range []struct {
		name    string
		format  string
		invalid bool
	}{
		{name: "text", format: "text"},
		{name: "json", format: "json"},
		{name: "sarif", format: "sarif"},
		{name: "invalid contract sarif", format: "sarif", invalid: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			for _, alias := range []string{"same path", "relative path", "output symlink", "input symlink", "hard link"} {
				t.Run(alias, func(t *testing.T) {
					directory := t.TempDir()
					inputPath := filepath.Join(directory, "kubescape.yaml")
					original := []byte(commandContract)
					if scenario.invalid {
						original = bytes.Replace(original, []byte("frameworks"), []byte("frameworkz"), 1)
					}
					require.NoError(t, os.WriteFile(inputPath, original, 0o600))
					outputPath := inputPath
					switch alias {
					case "relative path":
						// Keep input and output in different path forms without changing the working directory.
						workingDirectory, err := os.Getwd()
						require.NoError(t, err)
						// The kernel walks ".." from the real directory, so relate the
						// path to the working directory with its symlinks resolved.
						workingDirectory, err = filepath.EvalSymlinks(workingDirectory)
						require.NoError(t, err)
						outputPath, err = filepath.Rel(workingDirectory, inputPath)
						require.NoError(t, err)
					case "output symlink":
						outputPath = filepath.Join(directory, "output.yaml")
						require.NoError(t, os.Symlink(inputPath, outputPath))
					case "input symlink":
						inputPath = filepath.Join(directory, "input.yaml")
						require.NoError(t, os.Symlink(outputPath, inputPath))
					case "hard link":
						outputPath = filepath.Join(directory, "output.yaml")
						require.NoError(t, os.Link(inputPath, outputPath))
					}

					cmd := GetScanCommand(core.NewKubescape(context.Background()))
					cmd.SetOut(io.Discard)
					cmd.SetErr(io.Discard)
					cmd.SetArgs([]string{"validate-contract", inputPath, "--format", scenario.format, "--output", outputPath})
					require.ErrorContains(t, cmd.Execute(), "would overwrite input contract")

					for _, path := range []string{inputPath, outputPath} {
						contents, err := os.ReadFile(path)
						require.NoError(t, err)
						assert.Equal(t, original, contents, "contract must remain unchanged at %s", path)
					}
				})
			}
		})
	}
}

func TestValidateContractCommandSARIFMissingInputWritesExistingOutput(t *testing.T) {
	directory := t.TempDir()
	inputPath := filepath.Join(directory, "missing.yaml")
	outputPath := filepath.Join(directory, "validation.sarif")
	require.NoError(t, os.WriteFile(outputPath, []byte("previous output"), 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", inputPath, "--format", "sarif", "--output", outputPath})
	require.ErrorIs(t, cmd.Execute(), os.ErrNotExist)

	contents, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	report := decodeValidateContractSARIF(t, contents)
	run := report["runs"].([]any)[0].(map[string]any)
	assert.Len(t, run["results"].([]any), 1)
	assert.NoFileExists(t, inputPath)
}

func TestValidateContractCommandReportsStrictErrors(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(contractPath, invalid, 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetArgs([]string{"validate-contract", contractPath})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field frameworkz not found")
}

func TestValidateContractCommandSARIFValidContract(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetErr(output)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "sarif"})
	require.NoError(t, cmd.Execute())

	report := decodeValidateContractSARIF(t, output.Bytes())
	assert.Equal(t, "2.1.0", report["version"])
	runs := report["runs"].([]any)
	require.Len(t, runs, 1)
	run := runs[0].(map[string]any)
	assert.Empty(t, run["results"].([]any))

	invocations := run["invocations"].([]any)
	require.Len(t, invocations, 1)
	invocation := invocations[0].(map[string]any)
	assert.Equal(t, true, invocation["executionSuccessful"])
	assert.Equal(t, float64(0), invocation["exitCode"])

	tool := run["tool"].(map[string]any)
	driver := tool["driver"].(map[string]any)
	assert.Equal(t, "Kubescape", driver["name"])
	rules := driver["rules"].([]any)
	require.Len(t, rules, 1)
	assert.Equal(t, "kubescape.scan-contract.valid", rules[0].(map[string]any)["id"])
}

func TestValidateContractCommandSARIFInvalidContract(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(contractPath, invalid, 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "sarif"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field frameworkz not found")

	report := decodeValidateContractSARIF(t, output.Bytes())
	run := report["runs"].([]any)[0].(map[string]any)
	results := run["results"].([]any)
	require.Len(t, results, 1)
	result := results[0].(map[string]any)
	assert.Equal(t, "kubescape.scan-contract.valid", result["ruleId"])
	assert.Equal(t, "error", result["level"])
	assert.Contains(t, result["message"].(map[string]any)["text"], "field frameworkz not found")

	invocation := run["invocations"].([]any)[0].(map[string]any)
	assert.Equal(t, false, invocation["executionSuccessful"])
	assert.Equal(t, float64(1), invocation["exitCode"])
}

func TestValidateContractCommandSARIFRelativizesAbsoluteContractPath(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	workspace := t.TempDir()
	contractPath := filepath.Join(workspace, "configs", "kubescape.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(contractPath), 0o700))
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(contractPath, invalid, 0o600))

	originalWorkingDirectory, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(workspace))
	t.Cleanup(func() {
		require.NoError(t, os.Chdir(originalWorkingDirectory))
	})

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "sarif"})
	err = cmd.Execute()
	require.Error(t, err)

	report := decodeValidateContractSARIF(t, output.Bytes())
	run := report["runs"].([]any)[0].(map[string]any)
	artifacts := run["artifacts"].([]any)
	require.Len(t, artifacts, 1)
	artifactLocation := artifacts[0].(map[string]any)["location"].(map[string]any)
	assert.Equal(t, "configs/kubescape.yaml", artifactLocation["uri"])

	results := run["results"].([]any)
	require.Len(t, results, 1)
	locations := results[0].(map[string]any)["locations"].([]any)
	physicalLocation := locations[0].(map[string]any)["physicalLocation"].(map[string]any)
	resultArtifactLocation := physicalLocation["artifactLocation"].(map[string]any)
	assert.Equal(t, "configs/kubescape.yaml", resultArtifactLocation["uri"])
}

func TestValidateContractCommandSARIFWritesOutputFileOnError(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	temporaryDirectory := t.TempDir()
	contractPath := filepath.Join(temporaryDirectory, "kubescape.yaml")
	outputPath := filepath.Join(temporaryDirectory, "contract.sarif")
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(contractPath, invalid, 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "sarif", "--output", outputPath})
	err := cmd.Execute()
	require.Error(t, err)

	contents, readErr := os.ReadFile(outputPath)
	require.NoError(t, readErr)
	report := decodeValidateContractSARIF(t, contents)
	run := report["runs"].([]any)[0].(map[string]any)
	assert.Len(t, run["results"].([]any), 1)
}

func TestValidateContractCommandUnsupportedFormatMentionsSARIF(t *testing.T) {
	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "xml"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.EqualError(t, err, `unsupported format "xml", supported: text, json, sarif`)
}

func TestValidateContractCommandFormatNormalization(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	tests := []struct {
		name       string
		format     string
		wantPrefix string
	}{
		{name: "uppercase JSON", format: "JSON", wantPrefix: "{\n"},
		{name: "uppercase TEXT", format: "TEXT", wantPrefix: `Scan contract "example" is valid`},
		{name: "uppercase SARIF", format: "SARIF", wantPrefix: "{\n"},
		{name: "padded json", format: "  json  ", wantPrefix: "{\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			output := &bytes.Buffer{}
			cmd.SetOut(output)
			cmd.SetErr(output)
			cmd.SetArgs([]string{"validate-contract", contractPath, "--format", tt.format})
			require.NoError(t, cmd.Execute())
			assert.Contains(t, output.String(), tt.wantPrefix)
		})
	}
}

func TestValidateContractCommandEmptyFormatRejected(t *testing.T) {
	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	for _, format := range []string{"", "   ", "\t"} {
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetArgs([]string{"validate-contract", contractPath, "--format", format})
		err := cmd.Execute()
		require.Error(t, err)
		assert.EqualError(t, err, "format cannot be empty, supported formats: text, json, sarif")
	}
}

func TestValidateContractCommandUnsupportedFormatRejectedUpfrontOnInvalidContract(t *testing.T) {
	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(contractPath, invalid, 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "xml"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.EqualError(t, err, `unsupported format "xml", supported: text, json, sarif`)
}

func TestValidateContractCommandSARIFUppercaseOnInvalidContract(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(contractPath, invalid, 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	output := &bytes.Buffer{}
	cmd.SetOut(output)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "SARIF"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field frameworkz not found")

	report := decodeValidateContractSARIF(t, output.Bytes())
	run := report["runs"].([]any)[0].(map[string]any)
	results := run["results"].([]any)
	require.Len(t, results, 1)
	result := results[0].(map[string]any)
	assert.Equal(t, "kubescape.scan-contract.valid", result["ruleId"])
	assert.Equal(t, "error", result["level"])
	assert.Contains(t, result["message"].(map[string]any)["text"], "field frameworkz not found")
}

func TestValidateContractCommandRejectsPaddedAndWhitespaceContractNames(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	tests := []struct {
		name         string
		contractName string
		wantErr      string
	}{
		{
			name:         "padded contract name is rejected and not trimmed",
			contractName: " ci ",
			wantErr:      `contract " ci " does not exist`,
		},
		{
			name:         "whitespace-only contract name is rejected and does not fall back to default",
			contractName: "   ",
			wantErr:      "--contract needs a contract name",
		},
		{
			name:         "empty contract name is rejected and does not fall back to default",
			contractName: "",
			wantErr:      "--contract needs a contract name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// validate-contract path
			validateCmd := GetScanCommand(core.NewKubescape(context.Background()))
			validateCmd.SetArgs([]string{"validate-contract", contractPath, "--contract", tt.contractName})
			validateErr := validateCmd.Execute()
			require.Error(t, validateErr)
			assert.Contains(t, validateErr.Error(), tt.wantErr)

			// scan path (verifying parity: validation does not select a different contract from the scan path)
			scanCmd := GetScanCommand(core.NewKubescape(context.Background()))
			root := &cobra.Command{Use: "kubescape", SilenceErrors: true, SilenceUsage: true}
			root.AddCommand(scanCmd)
			root.SetArgs([]string{"scan", ".", "--scan-contract", contractPath, "--contract", tt.contractName})
			scanErr := root.Execute()
			require.Error(t, scanErr)
			assert.Contains(t, scanErr.Error(), tt.wantErr)
		})
	}
}

func TestValidateContractCommandRejectsBlankContractSARIF(t *testing.T) {
	contractPath := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	for _, contractName := range []string{"", "   ", "\t"} {
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		output := &bytes.Buffer{}
		cmd.SetOut(output)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--contract", contractName, "--format", "sarif"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.EqualError(t, err, "--contract needs a contract name")

		report := decodeValidateContractSARIF(t, output.Bytes())
		run := report["runs"].([]any)[0].(map[string]any)
		results := run["results"].([]any)
		require.Len(t, results, 1)
		result := results[0].(map[string]any)
		assert.Equal(t, "kubescape.scan-contract.valid", result["ruleId"])
		assert.Equal(t, "error", result["level"])
		assert.Equal(t, "--contract needs a contract name", result["message"].(map[string]any)["text"])
	}
}

func decodeValidateContractSARIF(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var report map[string]any
	require.NoError(t, json.Unmarshal(data, &report))
	return report
}

func TestValidateContractCommand_ParentDirectorySwapAfterValidationCannotOverwriteInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink directory swap test skipped on unprivileged Windows")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	root := t.TempDir()
	shared := filepath.Join(root, "shared")
	reports := filepath.Join(shared, "reports")
	reportsMoved := filepath.Join(shared, "reports-moved")
	trusted := filepath.Join(root, "trusted")
	require.NoError(t, os.MkdirAll(reports, 0o750))
	require.NoError(t, os.MkdirAll(trusted, 0o750))

	inputContract := filepath.Join(trusted, "contract.yaml")
	require.NoError(t, os.WriteFile(inputContract, []byte(commandContract), 0o600))

	outputPath := filepath.Join(reports, "contract.yaml")

	origHook := afterValidateContractOutputHook
	t.Cleanup(func() { afterValidateContractOutputHook = origHook })
	afterValidateContractOutputHook = func() {
		require.NoError(t, os.Rename(reports, reportsMoved))
		require.NoError(t, os.Symlink(trusted, reports))
	}

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", inputContract, "--format", "json", "--output", outputPath})
	require.NoError(t, cmd.Execute())

	// The trusted input contract must remain completely intact.
	gotInput, err := os.ReadFile(inputContract)
	require.NoError(t, err)
	assert.Equal(t, commandContract, string(gotInput))

	// Output must have been written inside the originally validated directory.
	gotOutput, err := os.ReadFile(filepath.Join(reportsMoved, "contract.yaml"))
	require.NoError(t, err)
	var selected contractv1alpha1.SelectedContract
	require.NoError(t, json.Unmarshal(gotOutput, &selected))
	assert.Equal(t, "developer", selected.ContractName)
}

func TestValidateContractCommand_AllowsIntentionalSymlinkedParentDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink directory test skipped on unprivileged Windows")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	root := t.TempDir()
	contractPath := filepath.Join(root, "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	realReports := filepath.Join(root, "real-reports")
	linkReports := filepath.Join(root, "reports-link")
	require.NoError(t, os.MkdirAll(realReports, 0o750))
	require.NoError(t, os.Symlink(realReports, linkReports))

	outputPath := filepath.Join(linkReports, "nested", "selected.json")
	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", outputPath})
	require.NoError(t, cmd.Execute())

	contents, err := os.ReadFile(filepath.Join(realReports, "nested", "selected.json"))
	require.NoError(t, err)
	var selected contractv1alpha1.SelectedContract
	require.NoError(t, json.Unmarshal(contents, &selected))
	assert.Equal(t, "developer", selected.ContractName)
}

func TestValidateContractCommand_RejectsDestinationSymlinkToOtherFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test skipped on unprivileged Windows")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	dir := t.TempDir()
	contractPath := filepath.Join(dir, "kubescape.yaml")
	victimPath := filepath.Join(dir, "victim.json")
	outputLink := filepath.Join(dir, "output.json")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))
	require.NoError(t, os.WriteFile(victimPath, []byte("do not overwrite"), 0o600))
	require.NoError(t, os.Symlink(victimPath, outputLink))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", outputLink})
	require.ErrorContains(t, cmd.Execute(), "refusing to write validation output through symlink")

	gotVictim, err := os.ReadFile(victimPath)
	require.NoError(t, err)
	assert.Equal(t, "do not overwrite", string(gotVictim))
}

func TestValidateContractCommand_PreservesSymlinkParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink parent traversal uses different path semantics on Windows")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	root := t.TempDir()
	work := filepath.Join(root, "work")
	external := filepath.Join(root, "external")
	externalSub := filepath.Join(external, "sub")
	require.NoError(t, os.MkdirAll(work, 0o750))
	require.NoError(t, os.MkdirAll(externalSub, 0o750))

	contractPath := filepath.Join(work, "kubescape.yaml")
	require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

	link := filepath.Join(work, "reports-link")
	require.NoError(t, os.Symlink(externalSub, link))

	workSelected := filepath.Join(work, "selected.json")
	require.NoError(t, os.WriteFile(workSelected, []byte("keep work"), 0o600))

	cmd := GetScanCommand(core.NewKubescape(context.Background()))
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", link + "/../selected.json"})
	require.NoError(t, cmd.Execute())

	gotExternal, err := os.ReadFile(filepath.Join(external, "selected.json"))
	require.NoError(t, err)
	var selected contractv1alpha1.SelectedContract
	require.NoError(t, json.Unmarshal(gotExternal, &selected))
	assert.Equal(t, "developer", selected.ContractName)

	gotWork, err := os.ReadFile(workSelected)
	require.NoError(t, err)
	assert.Equal(t, "keep work", string(gotWork))
}

func TestValidateContractCommand_SameFileParentRenameBeforeValidationCannotOverwriteInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory rename tests skipped on Windows")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	for _, tc := range []struct {
		name         string
		replaceDecoy bool
	}{
		{name: "parent renamed leaving input path missing", replaceDecoy: false},
		{name: "parent renamed and replaced with decoy file", replaceDecoy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			reports := filepath.Join(root, "reports")
			reportsMoved := filepath.Join(root, "reports-moved")
			require.NoError(t, os.MkdirAll(reports, 0o750))

			contractPath := filepath.Join(reports, "contract.yaml")
			require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

			origHook := beforeValidateContractOutputHook
			t.Cleanup(func() { beforeValidateContractOutputHook = origHook })
			beforeValidateContractOutputHook = func() {
				require.NoError(t, os.Rename(reports, reportsMoved))
				if tc.replaceDecoy {
					require.NoError(t, os.MkdirAll(reports, 0o750))
					decoy := bytes.Replace([]byte(commandContract), []byte("name: example"), []byte("name: decoy"), 1)
					require.NoError(t, os.WriteFile(contractPath, decoy, 0o600))
				}
			}

			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath, "--format", "json", "--output", contractPath})
			err := cmd.Execute()
			require.ErrorContains(t, err, "would overwrite input contract")

			// The loaded input contract (now in reportsMoved) must stay untouched.
			gotMoved, readErr := os.ReadFile(filepath.Join(reportsMoved, "contract.yaml"))
			require.NoError(t, readErr)
			assert.Equal(t, commandContract, string(gotMoved))
		})
	}
}

func TestValidateContractCommand_AllowsNullDeviceOutput(t *testing.T) {
	if f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err != nil {
		t.Skipf("platform null device %q unavailable: %v", os.DevNull, err)
	} else {
		_ = f.Close()
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.yaml")
	invalidPath := filepath.Join(dir, "invalid.yaml")
	require.NoError(t, os.WriteFile(validPath, []byte(commandContract), 0o600))
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(invalidPath, invalid, 0o600))

	nullPaths := []string{os.DevNull}
	if runtime.GOOS == "windows" {
		nullPaths = append(nullPaths, "nul", "./nul", "//./nul")
	} else {
		nullPaths = append(nullPaths, "/dev/./null")
	}

	for _, nullPath := range nullPaths {
		t.Run("valid contract json "+nullPath, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(stdout)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", validPath, "--format", "json", "--output", nullPath})
			require.NoError(t, cmd.Execute())
			assert.Empty(t, stdout.String())
		})

		t.Run("invalid contract sarif "+nullPath, func(t *testing.T) {
			stdout := &bytes.Buffer{}
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(stdout)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", invalidPath, "--format", "sarif", "--output", nullPath})
			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "field frameworkz not found")
			assert.NotContains(t, err.Error(), "non-regular file")
			assert.Empty(t, stdout.String())
		})
	}

	if runtime.GOOS != "windows" {
		t.Run("rejects symlink to null device", func(t *testing.T) {
			link := filepath.Join(dir, "null-link")
			require.NoError(t, os.Symlink(os.DevNull, link))

			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", validPath, "--format", "json", "--output", link})
			require.ErrorContains(t, cmd.Execute(), "refusing to write validation output through symlink")
		})
	}
}

func TestValidateContractCommand_EditorReplacedInputCannotBeOverwritten(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	for _, format := range []string{"json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			for _, alias := range []string{"same path", "parent traversal"} {
				t.Run(alias, func(t *testing.T) {
					directory := t.TempDir()
					contractPath := filepath.Join(directory, "kubescape.yaml")
					require.NoError(t, os.WriteFile(contractPath, []byte(commandContract), 0o600))

					outputPath := contractPath
					if alias == "parent traversal" {
						subDirectory := filepath.Join(directory, "sub")
						require.NoError(t, os.Mkdir(subDirectory, 0o700))
						outputPath = subDirectory + string(filepath.Separator) + ".." + string(filepath.Separator) + "kubescape.yaml"
						require.NotEqual(t, contractPath, outputPath)
					}

					editedContract := []byte(commandContract + "\n# edited after load\n")
					originalHook := beforeValidateContractOutputHook
					t.Cleanup(func() { beforeValidateContractOutputHook = originalHook })
					beforeValidateContractOutputHook = func() {
						replacementPath := filepath.Join(directory, ".kubescape.yaml.tmp")
						require.NoError(t, os.WriteFile(replacementPath, editedContract, 0o600))
						require.NoError(t, os.Rename(replacementPath, contractPath))
					}

					cmd := GetScanCommand(core.NewKubescape(context.Background()))
					cmd.SetOut(io.Discard)
					cmd.SetErr(io.Discard)
					cmd.SetArgs([]string{"validate-contract", contractPath, "--format", format, "--output", outputPath})
					err := cmd.Execute()
					require.ErrorContains(t, err, "would overwrite input contract")

					actual, readErr := os.ReadFile(contractPath)
					require.NoError(t, readErr)
					assert.Equal(t, editedContract, actual)
				})
			}
		})
	}
}

func TestValidateContractCommand_BlankContractSARIFRespectsInputIdentity(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	directory := t.TempDir()
	contractPath := filepath.Join(directory, "kubescape.yaml")
	original := []byte(commandContract)
	require.NoError(t, os.WriteFile(contractPath, original, 0o600))

	t.Run("distinct new output file receives sarif", func(t *testing.T) {
		reportPath := filepath.Join(directory, "report.sarif")
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--contract", "", "--format", "sarif", "--output", reportPath})
		err := cmd.Execute()
		require.ErrorContains(t, err, "--contract needs a contract name")

		report, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		assert.Contains(t, string(report), "--contract needs a contract name")
	})

	t.Run("input path cannot be overwritten", func(t *testing.T) {
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", contractPath, "--contract", "", "--format", "sarif", "--output", contractPath})
		err := cmd.Execute()
		require.ErrorContains(t, err, "would overwrite input contract")

		actual, readErr := os.ReadFile(contractPath)
		require.NoError(t, readErr)
		assert.Equal(t, original, actual)
	})

	t.Run("parent rename after anchoring still refuses overwriting input", func(t *testing.T) {
		for _, subtest := range []struct {
			name        string
			createDecoy bool
		}{
			{name: "parent renamed leaving input path missing"},
			{name: "parent renamed and replaced with decoy file", createDecoy: true},
		} {
			t.Run(subtest.name, func(t *testing.T) {
				root := t.TempDir()
				shared := filepath.Join(root, "shared")
				reports := filepath.Join(shared, "reports")
				reportsMoved := filepath.Join(shared, "reports-moved")
				require.NoError(t, os.MkdirAll(reports, 0o700))

				inputContract := filepath.Join(reports, "kubescape.yaml")
				require.NoError(t, os.WriteFile(inputContract, original, 0o600))

				origHook := beforeValidateContractOutputHook
				t.Cleanup(func() { beforeValidateContractOutputHook = origHook })
				beforeValidateContractOutputHook = func() {
					require.NoError(t, os.Rename(reports, reportsMoved))
					if subtest.createDecoy {
						require.NoError(t, os.MkdirAll(reports, 0o700))
						require.NoError(t, os.WriteFile(inputContract, []byte("decoy"), 0o600))
					}
				}

				cmd := GetScanCommand(core.NewKubescape(context.Background()))
				cmd.SetOut(io.Discard)
				cmd.SetErr(io.Discard)
				cmd.SetArgs([]string{"validate-contract", inputContract, "--contract", "", "--format", "sarif", "--output", inputContract})
				err := cmd.Execute()
				require.ErrorContains(t, err, "would overwrite input contract")

				actual, readErr := os.ReadFile(filepath.Join(reportsMoved, "kubescape.yaml"))
				require.NoError(t, readErr)
				assert.Equal(t, original, actual)
			})
		}
	})

	t.Run("missing or uninspectable input still writes sarif to new destination", func(t *testing.T) {
		missingInput := filepath.Join(directory, "missing.yaml")
		missingOut := filepath.Join(directory, "missing-sarif.json")
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", missingInput, "--contract", "", "--format", "sarif", "--output", missingOut})
		err := cmd.Execute()
		require.ErrorContains(t, err, "--contract needs a contract name")

		report, readErr := os.ReadFile(missingOut)
		require.NoError(t, readErr)
		assert.Contains(t, string(report), "--contract needs a contract name")

		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			lockedDir := filepath.Join(directory, "locked")
			require.NoError(t, os.Mkdir(lockedDir, 0o700))
			t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })
			lockedInput := filepath.Join(lockedDir, "kubescape.yaml")
			require.NoError(t, os.WriteFile(lockedInput, original, 0o600))
			require.NoError(t, os.Chmod(lockedDir, 0o000))

			lockedOut := filepath.Join(directory, "locked-sarif.json")
			lockedCmd := GetScanCommand(core.NewKubescape(context.Background()))
			lockedCmd.SetOut(io.Discard)
			lockedCmd.SetErr(io.Discard)
			lockedCmd.SetArgs([]string{"validate-contract", lockedInput, "--contract", "", "--format", "sarif", "--output", lockedOut})
			lockedErr := lockedCmd.Execute()
			require.ErrorContains(t, lockedErr, "--contract needs a contract name")

			lockedReport, lockedReadErr := os.ReadFile(lockedOut)
			require.NoError(t, lockedReadErr)
			assert.Contains(t, string(lockedReport), "--contract needs a contract name")
		}
	})
}

func TestValidateContractCommand_NewlyAppearingReadOnlyReportIsNotOverwritten(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("root bypasses read-only file permissions")
	}

	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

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

			reportPath := filepath.Join(directory, "appearing-report.out")
			sentinel := []byte("concurrently published read-only report\n")

			origHook := afterValidateContractOutputHook
			t.Cleanup(func() { afterValidateContractOutputHook = origHook })
			afterValidateContractOutputHook = func() {
				require.NoError(t, os.WriteFile(reportPath, sentinel, 0o600))
				require.NoError(t, os.Chmod(reportPath, 0o400))
				t.Cleanup(func() { _ = os.Chmod(reportPath, 0o600) })
			}

			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", contractPath, "--format", tc.format, "--output", reportPath})
			err := cmd.Execute()
			require.ErrorIs(t, err, os.ErrExist)

			actual, readErr := os.ReadFile(reportPath)
			require.NoError(t, readErr)
			assert.Equal(t, sentinel, actual)
		})
	}
}

func TestValidateContractCommandOutputValidation(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	versioncheck.BuildNumber = "v4.1.0"
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	validContract := filepath.Join(t.TempDir(), "kubescape.yaml")
	require.NoError(t, os.WriteFile(validContract, []byte(commandContract), 0o600))

	invalidContract := filepath.Join(t.TempDir(), "invalid.yaml")
	invalid := bytes.Replace([]byte(commandContract), []byte("frameworks"), []byte("frameworkz"), 1)
	require.NoError(t, os.WriteFile(invalidContract, invalid, 0o600))

	t.Run("rejects empty and whitespace output paths without writing stdout or creating files", func(t *testing.T) {
		for _, flagName := range []string{"--output", "-o"} {
			for _, flagVal := range []string{"", "   ", "\t"} {
				workspace := t.TempDir()
				t.Chdir(workspace)

				stdout := &bytes.Buffer{}
				cmd := GetScanCommand(core.NewKubescape(context.Background()))
				cmd.SilenceUsage = true
				cmd.SetOut(stdout)
				cmd.SetErr(io.Discard)
				cmd.SetArgs([]string{"validate-contract", validContract, flagName, flagVal})

				err := cmd.Execute()
				require.Error(t, err)
				assert.EqualError(t, err, "output file path cannot be empty")
				assert.Empty(t, stdout.String())

				entries, readErr := os.ReadDir(workspace)
				require.NoError(t, readErr)
				assert.Empty(t, entries, "must not create literal whitespace files")
			}
		}
	})

	t.Run("trims leading and trailing whitespace from output path", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "reports", "contract.json")

		stdout := &bytes.Buffer{}
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(stdout)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", validContract, "--format", "json", "--output", "  " + targetPath + "\t "})

		require.NoError(t, cmd.Execute())
		assert.Empty(t, stdout.String())

		contents, err := os.ReadFile(targetPath)
		require.NoError(t, err)
		assert.Contains(t, string(contents), `"contractName": "developer"`)
	})

	t.Run("trims outer whitespace while preserving directory spaces", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows strips trailing spaces from directory names")
		}
		dir := t.TempDir()
		spaceDir := filepath.Join(dir, "reports ")
		siblingDir := filepath.Join(dir, "reports")
		require.NoError(t, os.Mkdir(spaceDir, 0o750))
		require.NoError(t, os.Mkdir(siblingDir, 0o750))

		targetFile := filepath.Join(spaceDir, "out.json")
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", validContract, "--format", "json", "--output", "  " + targetFile + "  "})

		require.NoError(t, cmd.Execute())
		contents, readErr := os.ReadFile(targetFile)
		require.NoError(t, readErr)
		assert.Contains(t, string(contents), `"contractName": "developer"`)
		assert.NoFileExists(t, filepath.Join(siblingDir, "out.json"))
	})

	t.Run("rejects empty and whitespace output upfront with SARIF on invalid contract", func(t *testing.T) {
		for _, flagVal := range []string{"", "   ", "\t"} {
			workspace := t.TempDir()
			t.Chdir(workspace)

			stdout := &bytes.Buffer{}
			cmd := GetScanCommand(core.NewKubescape(context.Background()))
			cmd.SilenceUsage = true
			cmd.SetOut(stdout)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"validate-contract", invalidContract, "--format", "sarif", "--output", flagVal})

			err := cmd.Execute()
			require.Error(t, err)
			assert.EqualError(t, err, "output file path cannot be empty")
			assert.Empty(t, stdout.String())

			entries, readErr := os.ReadDir(workspace)
			require.NoError(t, readErr)
			assert.Empty(t, entries)
		}
	})

	t.Run("omitted output flag writes to stdout", func(t *testing.T) {
		stdout := &bytes.Buffer{}
		cmd := GetScanCommand(core.NewKubescape(context.Background()))
		cmd.SetOut(stdout)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"validate-contract", validContract, "--format", "json"})

		require.NoError(t, cmd.Execute())
		assert.Contains(t, stdout.String(), `"contractName": "developer"`)
	})
}
