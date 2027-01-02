package download

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/meta"
	v1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/mocks"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingDownloadKS records the DownloadInfo handed to Download so tests
// can assert what the CLI actually passes down.
type recordingDownloadKS struct {
	meta.IKubescape
	captured *v1.DownloadInfo
	err      error
}

func (r *recordingDownloadKS) Download(info *v1.DownloadInfo) (*v1.DownloadResult, error) {
	r.captured = info
	if r.err != nil {
		return nil, r.err
	}
	return &v1.DownloadResult{}, nil
}

// TestGetDownloadCmd verifies the download command metadata and default properties.
func TestGetDownloadCmd(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}

	// Call the GetDownloadCmd function
	downloadCmd := GetDownloadCmd(mockKubescape)

	assert.Equal(t, "download <policy> <policy name>", downloadCmd.Use)
}

// TestGetDownloadCmd_Args tests command argument validation with valid, invalid, plural, and alias target names.
func TestGetDownloadCmd_Args(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}

	// Call the GetDownloadCmd function
	downloadCmd := GetDownloadCmd(mockKubescape)

	assert.Equal(t, "download <policy> <policy name>", downloadCmd.Use)

	err := downloadCmd.RunE(&cobra.Command{}, []string{"artifacts"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{})
	expectedErrorMessage := "policy type required, supported: artifacts,attack-tracks,control,controls-inputs,exceptions,framework"
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = downloadCmd.Args(&cobra.Command{}, []string{"invalid"})
	expectedErrorMessage = "invalid parameter 'invalid'. Supported parameters: artifacts,attack-tracks,control,controls-inputs,exceptions,framework"
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = downloadCmd.Args(&cobra.Command{}, []string{"attack-tracks"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"control", "random.json"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"control", "C-0001"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"controls", "C-0001"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"frameworks", "nsa"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"controls-config"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"exception"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"artifact"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"attack-track"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"control", "C-0001", "C-0002"})
	assert.ErrorContains(t, err, "accepts at most 2 arg(s), received 3")

	err = downloadCmd.Args(&cobra.Command{}, []string{"controls-inputs", "./inputs.json"})
	assert.Nil(t, err)

	err = downloadCmd.Args(&cobra.Command{}, []string{"controls-inputs", "./inputs.json", "extra"})
	assert.ErrorContains(t, err, "accepts at most 2 arg(s), received 3")

	err = downloadCmd.Args(&cobra.Command{}, []string{"artifacts", "unexpected"})
	assert.ErrorContains(t, err, "accepts at most 1 arg(s) for artifacts, received 2")
}

// TestNormalizeDownloadTarget tests normalization of target aliases and plurals to canonical targets.
func TestNormalizeDownloadTarget(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"control", core.TargetControl},
		{"controls", core.TargetControl},
		{"framework", core.TargetFramework},
		{"frameworks", core.TargetFramework},
		{"controls-inputs", core.TargetControlsInputs},
		{"controls-input", core.TargetControlsInputs},
		{"control-inputs", core.TargetControlsInputs},
		{"control-input", core.TargetControlsInputs},
		{"controls-config", core.TargetControlsInputs},
		{"control-config", core.TargetControlsInputs},
		{"exceptions", core.TargetExceptions},
		{"exception", core.TargetExceptions},
		{"artifacts", core.TargetArtifacts},
		{"artifact", core.TargetArtifacts},
		{"attack-tracks", core.TargetAttackTracks},
		{"attack-track", core.TargetAttackTracks},
		{" control ", core.TargetControl},
		{"\tframework\t", core.TargetFramework},
		{"unknown", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeDownloadTarget(tt.input))
		})
	}
}

// TestDownloadCmd_TargetNormalization verifies that plural and alias targets
// are normalized to their canonical values before calling Kubescape.Download.
func TestDownloadCmd_TargetNormalization(t *testing.T) {
	tests := []struct {
		args       []string
		wantTarget string
		wantID     string
	}{
		{args: []string{"controls", "C-0001"}, wantTarget: core.TargetControl, wantID: "C-0001"},
		{args: []string{"frameworks", "nsa"}, wantTarget: core.TargetFramework, wantID: "nsa"},
		{args: []string{"controls-config"}, wantTarget: core.TargetControlsInputs, wantID: ""},
		{args: []string{"exception"}, wantTarget: core.TargetExceptions, wantID: ""},
		{args: []string{"artifact"}, wantTarget: core.TargetArtifacts, wantID: ""},
		{args: []string{"attack-track"}, wantTarget: core.TargetAttackTracks, wantID: ""},
	}

	for _, tt := range tests {
		t.Run(strings.Join(tt.args, "_"), func(t *testing.T) {
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)
			require.NoError(t, cmd.RunE(cmd, tt.args))
			require.NotNil(t, ks.captured)
			assert.Equal(t, tt.wantTarget, ks.captured.Target)
			assert.Equal(t, tt.wantID, ks.captured.Identifier)
		})
	}
}

// TestDownloadCmd_JSONOutputPathPreSplit pins the CLI half of the
// --output <file>.json contract: the flag value is pre-split into
// (Path="", FileName="nsa.json") before it reaches Kubescape.Download.
// The core half (Path="" + FileName resolves to the current directory) is
// covered by TestDownload_BareJSONOutputPathIsRespected in core/core.
func TestDownloadCmd_JSONOutputPathPreSplit(t *testing.T) {
	ks := &recordingDownloadKS{}
	cmd := GetDownloadCmd(ks)
	require.NoError(t, cmd.Flags().Set("output", "nsa.json"))

	require.NoError(t, cmd.RunE(cmd, []string{"framework", "nsa"}))

	require.NotNil(t, ks.captured)
	assert.Equal(t, "", ks.captured.Path)
	assert.Equal(t, "nsa.json", ks.captured.FileName)
}

// TestDownloadCmd_UpperCaseJSONOutputPathPreSplit verifies the .json
// extension of --output is matched case-insensitively.
func TestDownloadCmd_UpperCaseJSONOutputPathPreSplit(t *testing.T) {
	ks := &recordingDownloadKS{}
	cmd := GetDownloadCmd(ks)
	require.NoError(t, cmd.Flags().Set("output", "NSA.JSON"))

	require.NoError(t, cmd.RunE(cmd, []string{"framework", "nsa"}))

	require.NotNil(t, ks.captured)
	assert.Equal(t, "", ks.captured.Path)
	assert.Equal(t, "NSA.JSON", ks.captured.FileName)
}

// TestDownloadCmd_NonJSONExtensionOutputPathNotSplit verifies that an
// --output path whose final extension is not .json is passed through as a
// directory, even when the name contains an upper-case .JSON.
func TestDownloadCmd_NonJSONExtensionOutputPathNotSplit(t *testing.T) {
	for _, output := range []string{
		filepath.Join("out", "report.JSON.bak"),
		filepath.Join("out", "report.JSONL"),
	} {
		t.Run(output, func(t *testing.T) {
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)
			require.NoError(t, cmd.Flags().Set("output", output))

			require.NoError(t, cmd.RunE(cmd, []string{"framework", "nsa"}))

			require.NotNil(t, ks.captured)
			assert.Equal(t, output, ks.captured.Path)
			assert.Equal(t, "", ks.captured.FileName)
		})
	}
}

func TestFlagValidationDownload_NoError(t *testing.T) {
	downloadInfo := v1.DownloadInfo{
		AccessKey: "",
		AccountID: "",
	}
	assert.Equal(t, nil, flagValidationDownload(&downloadInfo))
}

func TestFlagValidationDownload_TrimsWhitespace(t *testing.T) {
	downloadInfo := v1.DownloadInfo{
		Path:      "  /tmp/policies ",
		AccountID: "  24e0b04a-8db6-48eb-a912-7815cf15b222 \t",
		AccessKey: "  my-secret-access-key  ",
	}
	require.NoError(t, flagValidationDownload(&downloadInfo))
	assert.Equal(t, "  /tmp/policies ", downloadInfo.Path, "output path must be preserved verbatim")
	assert.Equal(t, "24e0b04a-8db6-48eb-a912-7815cf15b222", downloadInfo.AccountID)
	assert.Equal(t, "my-secret-access-key", downloadInfo.AccessKey)
}

func TestFlagValidationDownload_Error(t *testing.T) {
	tests := []struct {
		downloadInfo v1.DownloadInfo
	}{
		{
			downloadInfo: v1.DownloadInfo{
				AccountID: "12345678",
			},
		},
		{
			downloadInfo: v1.DownloadInfo{
				AccountID: "New",
			},
		},
	}
	want := "bad argument: account ID must be a valid UUID"
	for _, tt := range tests {
		t.Run(tt.downloadInfo.AccountID, func(t *testing.T) {
			assert.Equal(t, want, flagValidationDownload(&tt.downloadInfo).Error())
		})
	}
}

// TestDownloadCmd_EmptyIdentifierValidation verifies that empty policy names
// are rejected for framework and control downloads, but permitted for targets
// that do not require an identifier.
func TestDownloadCmd_EmptyIdentifierValidation(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantErr     bool
		expectedErr string
		wantTarget  string
		wantID      string
	}{
		{
			name:        "framework with empty name",
			args:        []string{"framework", ""},
			wantErr:     true,
			expectedErr: "name cannot be empty for framework download",
		},
		{
			name:        "frameworks alias with empty name",
			args:        []string{"frameworks", ""},
			wantErr:     true,
			expectedErr: "name cannot be empty for framework download",
		},
		{
			name:        "control with empty name",
			args:        []string{"control", ""},
			wantErr:     true,
			expectedErr: "name cannot be empty for control download",
		},
		{
			name:        "controls alias with empty name",
			args:        []string{"controls", ""},
			wantErr:     true,
			expectedErr: "name cannot be empty for control download",
		},
		{
			name:        "framework with whitespace name",
			args:        []string{"framework", "   "},
			wantErr:     true,
			expectedErr: "name cannot be empty for framework download",
		},
		{
			name:        "frameworks alias with whitespace name",
			args:        []string{"frameworks", "\t  "},
			wantErr:     true,
			expectedErr: "name cannot be empty for framework download",
		},
		{
			name:        "control with whitespace name",
			args:        []string{"control", "   "},
			wantErr:     true,
			expectedErr: "name cannot be empty for control download",
		},
		{
			name:        "controls alias with whitespace name",
			args:        []string{"controls", "   \t  "},
			wantErr:     true,
			expectedErr: "name cannot be empty for control download",
		},
		{
			name:       "artifacts with empty identifier",
			args:       []string{"artifacts", ""},
			wantErr:    false,
			wantTarget: core.TargetArtifacts,
			wantID:     "",
		},
		{
			name:       "artifacts with whitespace identifier",
			args:       []string{"artifacts", "   "},
			wantErr:    false,
			wantTarget: core.TargetArtifacts,
			wantID:     "",
		},
		{
			name:       "exceptions with empty identifier",
			args:       []string{"exceptions", ""},
			wantErr:    false,
			wantTarget: core.TargetExceptions,
			wantID:     "",
		},
		{
			name:       "exceptions with whitespace identifier",
			args:       []string{"exceptions", "   "},
			wantErr:    false,
			wantTarget: core.TargetExceptions,
			wantID:     "",
		},
		{
			name:       "controls-inputs with empty identifier",
			args:       []string{"controls-inputs", ""},
			wantErr:    false,
			wantTarget: core.TargetControlsInputs,
			wantID:     "",
		},
		{
			name:       "controls-inputs with whitespace identifier",
			args:       []string{"controls-inputs", "   "},
			wantErr:    false,
			wantTarget: core.TargetControlsInputs,
			wantID:     "",
		},
		{
			name:       "attack-tracks with empty identifier",
			args:       []string{"attack-tracks", ""},
			wantErr:    false,
			wantTarget: core.TargetAttackTracks,
			wantID:     "",
		},
		{
			name:       "attack-tracks with whitespace identifier",
			args:       []string{"attack-tracks", "   "},
			wantErr:    false,
			wantTarget: core.TargetAttackTracks,
			wantID:     "",
		},
		{
			name:       "framework with padded name trimmed",
			args:       []string{"framework", "  nsa  "},
			wantErr:    false,
			wantTarget: core.TargetFramework,
			wantID:     "nsa",
		},
		{
			name:       "control with padded name trimmed",
			args:       []string{"control", "  C-0001  "},
			wantErr:    false,
			wantTarget: core.TargetControl,
			wantID:     "C-0001",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)

			err := cmd.RunE(cmd, tt.args)
			if tt.wantErr {
				require.Error(t, err)
				assert.Equal(t, tt.expectedErr, err.Error())
				assert.Nil(t, ks.captured, "Download should not be called when validation fails")
			} else {
				require.NoError(t, err)
				require.NotNil(t, ks.captured)
				assert.Equal(t, tt.wantTarget, ks.captured.Target)
				assert.Equal(t, tt.wantID, ks.captured.Identifier)
			}
		})
	}
}

// TestDownloadCmd_DownloadErrorPropagation verifies that errors returned by
// the Kubescape interface are propagated back by the download command Execute.
func TestDownloadCmd_DownloadErrorPropagation(t *testing.T) {
	expectedErr := errors.New("simulated network error during download")
	ks := &recordingDownloadKS{err: expectedErr}
	cmd := GetDownloadCmd(ks)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"framework", "nsa"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.ErrorIs(t, err, expectedErr)
}

// TestDownloadCmd_FlagValidationErrorPropagation verifies that flag validation
// errors (such as an invalid account UUID) halt execution and return the error.
func TestDownloadCmd_FlagValidationErrorPropagation(t *testing.T) {
	ks := &recordingDownloadKS{}
	cmd := GetDownloadCmd(ks)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"framework", "nsa", "--account", "invalid-uuid"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "account ID must be a valid UUID")
	assert.Nil(t, ks.captured, "Download should not be called when flag validation fails")
}

// TestDownloadCmd_RejectsUnexpectedArgs asserts that unexpected positional arguments
// are rejected across singleton and identifier download targets.
func TestDownloadCmd_RejectsUnexpectedArgs(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		expectedErr string
	}{
		{
			name:        "artifacts with trailing argument",
			args:        []string{"artifacts", "extra"},
			expectedErr: "accepts at most 1 arg(s) for artifacts, received 2",
		},
		{
			name:        "exceptions with trailing argument",
			args:        []string{"exceptions", "extra"},
			expectedErr: "accepts at most 1 arg(s) for exceptions, received 2",
		},
		{
			name:        "controls-inputs with extraneous third argument",
			args:        []string{"controls-inputs", "./inputs.json", "extra"},
			expectedErr: "accepts at most 2 arg(s), received 3",
		},
		{
			name:        "attack-tracks with trailing argument",
			args:        []string{"attack-tracks", "extra"},
			expectedErr: "accepts at most 1 arg(s) for attack-tracks, received 2",
		},
		{
			name:        "framework with extraneous second identifier",
			args:        []string{"framework", "nsa", "extra"},
			expectedErr: "accepts at most 2 arg(s), received 3",
		},
		{
			name:        "control with extraneous second identifier",
			args:        []string{"control", "C-0001", "extra"},
			expectedErr: "accepts at most 2 arg(s), received 3",
		},
		{
			name:        "empty name on framework rejected in args",
			args:        []string{"framework", ""},
			expectedErr: "name cannot be empty for framework download",
		},
		{
			name:        "whitespace name on control rejected in args",
			args:        []string{"control", "   "},
			expectedErr: "name cannot be empty for control download",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs(tt.args)

			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.expectedErr)
			assert.Nil(t, ks.captured, "Download should not be called when argument validation fails")
		})
	}
}

// TestDownloadCmd_ControlsInputsAcceptsCustomPath verifies that download controls-inputs
// accepts an optional second positional argument for specifying a custom input file.
func TestDownloadCmd_ControlsInputsAcceptsCustomPath(t *testing.T) {
	ks := &recordingDownloadKS{}
	cmd := GetDownloadCmd(ks)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"controls-inputs", "./inputs.json"})

	err := cmd.Execute()
	require.NoError(t, err)
	require.NotNil(t, ks.captured)
	assert.Equal(t, core.TargetControlsInputs, ks.captured.Target)
	assert.Equal(t, "./inputs.json", ks.captured.Identifier)
}

// TestDownloadCmd_PreservesWhitespaceInOutputPath verifies that whitespace
// in the user-supplied --output path is preserved verbatim without trimming.
func TestDownloadCmd_PreservesWhitespaceInOutputPath(t *testing.T) {
	tests := []struct {
		name         string
		outputFlag   string
		wantPath     string
		wantFileName string
	}{
		{
			name:         "directory with trailing whitespace",
			outputFlag:   "/tmp/policies ",
			wantPath:     "/tmp/policies ",
			wantFileName: "",
		},
		{
			name:         "all-whitespace directory path",
			outputFlag:   "   ",
			wantPath:     "   ",
			wantFileName: "",
		},
		{
			name:         "json file with leading whitespace directory",
			outputFlag:   "  dir/policy.json",
			wantPath:     "  dir/",
			wantFileName: "policy.json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)
			require.NoError(t, cmd.Flags().Set("output", tt.outputFlag))

			require.NoError(t, cmd.RunE(cmd, []string{"framework", "nsa"}))

			require.NotNil(t, ks.captured)
			assert.Equal(t, tt.wantPath, ks.captured.Path)
			assert.Equal(t, tt.wantFileName, ks.captured.FileName)
		})
	}
}

// TestGetDownloadCmd_NilKubescape verifies that GetDownloadCmd returns an error
// when passed an uninitialized (nil) IKubescape instance.
func TestGetDownloadCmd_NilKubescape(t *testing.T) {
	cmd := GetDownloadCmd(nil)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"framework", "nsa"})

	err := cmd.Execute()
	require.EqualError(t, err, "uninitialized kubescape interface")
}

func TestGetDownloadCmd_TargetCompletion(t *testing.T) {
	cmd := GetDownloadCmd(nil)

	require.NotNil(t, cmd.ValidArgsFunction)

	suggestions, directive := cmd.ValidArgsFunction(cmd, nil, "")
	assert.Equal(t, core.DownloadSupportCommands(), suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

	suggestions, directive = cmd.ValidArgsFunction(cmd, nil, "frame")
	assert.Equal(t, []string{core.TargetFramework}, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

	suggestions, directive = cmd.ValidArgsFunction(cmd, nil, "Fr")
	assert.Equal(t, []string{"Framework"}, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

	suggestions, directive = cmd.ValidArgsFunction(cmd, nil, "FRAME")
	assert.Equal(t, []string{"FRAMEwork"}, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

	suggestions, directive = cmd.ValidArgsFunction(cmd, nil, "Controls-")
	assert.Equal(t, []string{"Controls-inputs"}, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

	suggestions, directive = cmd.ValidArgsFunction(cmd, nil, "xyz")
	assert.Empty(t, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)
}

func TestGetDownloadCmd_IdentifierCompletion(t *testing.T) {
	cmd := GetDownloadCmd(nil)

	suggestions, directive := cmd.ValidArgsFunction(
		cmd, []string{core.TargetFramework}, "",
	)
	assert.Empty(t, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

	suggestions, directive = cmd.ValidArgsFunction(
		cmd, []string{core.TargetControlsInputs}, "",
	)
	assert.Empty(t, suggestions)
	assert.Equal(t, cobra.ShellCompDirectiveDefault, directive)
}

func TestDownloadControlsVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		want    string
		wantErr string
	}{
		{name: "default", args: []string{"artifacts"}},
		{name: "pinned", args: []string{"artifact", "--controls-version", " v2.0.36 ", "-o", "bundle"}, want: "v2.0.36"},
		{name: "empty", args: []string{"artifacts", "--controls-version="}},
		{name: "invalid", args: []string{"artifacts", "--controls-version", "v2/invalid"}, wantErr: "invalid --controls-version"},
		{name: "whitespace", args: []string{"artifacts", "--controls-version", " "}, wantErr: "invalid --controls-version"},
		{name: "local inputs", args: []string{"controls-config", "inputs.json", "--controls-version", "v2.0.36"}, wantErr: "cannot be used with a local controls-inputs file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, ks.captured)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, ks.captured)
			require.Equal(t, tc.want, cmd.Flags().Lookup("controls-version").Value.String())
			require.Equal(t, tc.want, ks.captured.ControlsVersion)
			require.Equal(t, core.TargetArtifacts, ks.captured.Target)
			if tc.want != "" {
				require.Equal(t, "bundle", ks.captured.Path)
			}
		})
	}
}
