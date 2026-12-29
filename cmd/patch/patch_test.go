package patch

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/mocks"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	// Isolate command tests from credentials in the developer's environment.
	_ = os.Unsetenv("KUBESCAPE_REGISTRY_USERNAME")
	_ = os.Unsetenv("KUBESCAPE_REGISTRY_PASSWORD")
	os.Exit(m.Run())
}

func TestGetPatchCmd(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}

	cmd := GetPatchCmd(mockKubescape)

	assert.Equal(t, "patch --image <image>:<tag> [flags]", cmd.Use)

	err := cmd.Args(cmd, []string{})
	assert.Nil(t, err)

	err = cmd.Args(cmd, []string{"test"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "test" for "patch"`)

	err = cmd.RunE(&cobra.Command{}, []string{})
	expectedErrorMessage := "image tag is required"
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = cmd.RunE(&cobra.Command{}, []string{"patch", "--image", "docker.io/library/nginx:1.22"})
	assert.Equal(t, expectedErrorMessage, err.Error())
}

func TestGetPatchCmdWithNonExistentImage(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}

	// Call the GetPatchCmd function
	cmd := GetPatchCmd(mockKubescape)

	// Run the command with a non-existent image argument
	err := cmd.RunE(&cobra.Command{}, []string{"patch", "--image", "non-existent-image"})

	// Check that there is an error and the error message is as expected
	expectedErrorMessage := "image tag is required"
	assert.Error(t, err)
	assert.Equal(t, expectedErrorMessage, err.Error())
}

// testPatchTimeout mirrors the --timeout flag default so tests that build a
// PatchInfo directly pass the timeout validation.
const testPatchTimeout = 5 * time.Minute

func Test_validateImagePatchInfo_Timeout(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		wantErr string
	}{
		{name: "zero", timeout: 0, wantErr: "invalid --timeout 0s: must be greater than 0"},
		{name: "negative", timeout: -time.Second, wantErr: "invalid --timeout -1s: must be greater than 0"},
		{name: "positive", timeout: 5 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patchInfo := &metav1.PatchInfo{
				Image:      "nginx:1.22",
				OutputMode: "docker",
				Timeout:    tt.timeout,
			}
			err := validateImagePatchInfo(patchInfo)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Equal(t, tt.wantErr, err.Error())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.timeout, patchInfo.Timeout)
		})
	}
}

// The flag must be rejected at the command layer, before ks.Patch starts the image scan.
func TestPatchCmd_TimeoutFlagValidation(t *testing.T) {
	for _, value := range []string{"0", "0s", "-1s"} {
		t.Run(value, func(t *testing.T) {
			ks := &mocks.MockIKubescape{}
			cmd := GetPatchCmd(ks)
			cmd.SetArgs([]string{"--image", "nginx:1.22", "--timeout", value})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid --timeout")
		})
	}
}

func Test_validateImagePatchInfo_NilPatchInfo(t *testing.T) {
	err := validateImagePatchInfo(nil)
	assert.Error(t, err)
	assert.Equal(t, "nil patch info", err.Error())
}

func Test_validateImagePatchInfo_EmptyImage(t *testing.T) {
	patchInfo := &metav1.PatchInfo{}
	err := validateImagePatchInfo(patchInfo)
	assert.NotNil(t, err)
	assert.Equal(t, "image tag is required", err.Error())
}

func Test_validateImagePatchInfo_WhitespaceImage(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:      "   ",
		OutputMode: "docker",
	}
	err := validateImagePatchInfo(patchInfo)
	assert.Error(t, err)
	assert.Equal(t, "image tag is required", err.Error())
}

func Test_validateImagePatchInfo_Image(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:      "testing",
		Timeout:    testPatchTimeout,
		OutputMode: "docker",
	}
	err := validateImagePatchInfo(patchInfo)
	assert.Nil(t, err)
}

func Test_validateImagePatchInfo_OutputModeNormalization(t *testing.T) {
	// Output validation rejects an OCI path that is an existing directory, so
	// the success case must not use a fixed path an unrelated /tmp/out.tar
	// directory on the host could shadow.
	ociPath := filepath.Join(t.TempDir(), "out.tar")
	tests := []struct {
		name        string
		mode        string
		path        string
		wantMode    string
		wantErr     bool
		errContains string
	}{
		{
			name:     "docker uppercase and padded",
			mode:     "  Docker  ",
			wantMode: "docker",
		},
		{
			name:     "oci uppercase",
			mode:     "OCI",
			path:     ociPath,
			wantMode: "oci",
		},
		{
			name:     "local mixed case and padded",
			mode:     " Local ",
			path:     "/tmp/out",
			wantMode: "local",
		},
		{
			name:     "image uppercase",
			mode:     "IMAGE",
			wantMode: "image",
		},
		{
			name:        "unsupported mode",
			mode:        "containerd",
			wantErr:     true,
			errContains: `invalid output mode "containerd"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patchInfo := &metav1.PatchInfo{
				Image:      "nginx:1.23",
				Timeout:    testPatchTimeout,
				OutputMode: tt.mode,
				OutputPath: tt.path,
			}
			err := validateImagePatchInfo(patchInfo)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantMode, patchInfo.OutputMode)
		})
	}
}

func Test_validateImagePatchInfo_PushWithNormalizedOutputMode(t *testing.T) {
	t.Run("push with padded uppercase docker mode succeeds", func(t *testing.T) {
		patchInfo := &metav1.PatchInfo{
			Image:      "nginx:1.23",
			Timeout:    testPatchTimeout,
			Push:       true,
			OutputMode: "  Docker  ",
		}
		err := validateImagePatchInfo(patchInfo)
		require.NoError(t, err)
		assert.Equal(t, "image", patchInfo.OutputMode)
	})

	t.Run("push with padded incompatible oci mode fails with normalized mode", func(t *testing.T) {
		patchInfo := &metav1.PatchInfo{
			Image:      "nginx:1.23",
			Timeout:    testPatchTimeout,
			Push:       true,
			OutputMode: "  OCI  ",
			OutputPath: "/tmp/out.tar",
		}
		err := validateImagePatchInfo(patchInfo)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `--push and --output-mode "oci" are mutually exclusive`)
	})
}

// TestPatchCmd_FormatFlagValidation verifies --format accepts every format supported for image
// scans (shared.ImageScanFormats) and rejects formats that are not (e.g. gitlab-codequality, which
// anchors posture findings to repository files that patch's image-only results never populate), plus the empty-value case.
func TestPatchCmd_FormatFlagValidation(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}

	for _, format := range shared.ImageScanFormats {
		t.Run("accepts_"+format, func(t *testing.T) {
			cmd := GetPatchCmd(mockKubescape)
			cmd.SetArgs([]string{"--image", "nginx:1.23", "--format", format})
			err := cmd.Execute()
			// Past the format check, execution fails later (no buildkit/registry available
			// in this test environment) - what matters is the error is NOT a format complaint.
			if err != nil {
				assert.NotContains(t, err.Error(), "invalid format")
			}
		})
	}

	t.Run("accepts_comma_separated_formats", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--format", "json,sarif"})
		err := cmd.Execute()
		if err != nil {
			assert.NotContains(t, err.Error(), "invalid format")
		}
	})

	t.Run("rejects_comma_separated_with_invalid_entry", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--format", "json,gitlab-codequality"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `invalid format "gitlab-codequality"`)
	})

	t.Run("rejects_gitlab_codequality", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--format", "gitlab-codequality"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `invalid format "gitlab-codequality"`)
		assert.Contains(t, err.Error(), "pretty-printer")
	})

	t.Run("accepts_omitted_format", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.23"})
		err := cmd.Execute()
		// Past the format check, execution fails later (no buildkit/registry available
		// in this test environment) - what matters is the error is NOT a format complaint.
		if err != nil {
			assert.NotContains(t, err.Error(), "format")
		}
	})

	t.Run("rejects_empty", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--format", ""})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "format cannot be empty")
	})

	t.Run("rejects_whitespace_empty", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--format", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "format cannot be empty")
	})
}

// TestPatchCmd_OutputModeFlags verifies the --output-mode and --output-path flags exist, default correctly, and
// are wired into PatchInfo. Guards against accidental regression of the output mode behavior.
func TestPatchCmd_OutputModeFlags(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}
	cmd := GetPatchCmd(mockKubescape)

	outputModeFlag := cmd.PersistentFlags().Lookup("output-mode")
	assert.NotNil(t, outputModeFlag, "--output-mode flag must be registered")
	assert.Equal(t, "docker", outputModeFlag.DefValue, "--output-mode must default to docker")

	outputPathFlag := cmd.PersistentFlags().Lookup("output-path")
	assert.NotNil(t, outputPathFlag, "--output-path flag must be registered")
	assert.Equal(t, "", outputPathFlag.DefValue, "--output-path must default to empty")

	// Default value: parsing without flags leaves output-mode as docker
	require.NoError(t, cmd.PersistentFlags().Parse([]string{"--image", "nginx:1.23"}))
	assert.False(t, outputModeFlag.Changed)

	// Explicit --output-mode sets the flag
	cmd2 := GetPatchCmd(mockKubescape)
	require.NoError(t, cmd2.PersistentFlags().Parse([]string{"--image", "nginx:1.23", "--output-mode", "image"}))
	outputModeFlag2 := cmd2.PersistentFlags().Lookup("output-mode")
	assert.True(t, outputModeFlag2.Changed)
	assert.Equal(t, "image", outputModeFlag2.Value.String())
}

// registryFixtureValue assembles credential-looking test values from parts so no
// literal password string appears in the source (which trips secret scanners).
func registryFixtureValue(parts ...string) string {
	return strings.Join(parts, "-")
}

// TestPatchCmd_RegistryCredentialsFromEnv verifies `kubescape patch` picks up registry
// credentials from KUBESCAPE_REGISTRY_USERNAME/KUBESCAPE_REGISTRY_PASSWORD when the
// corresponding flags are omitted, so a registry password never has to be typed on the
// command line - where it is visible in `ps`, /proc/<pid>/cmdline and shell history.
// `kubescape scan image` already honours these variables (cmd/scan/scan.go); patch
// authenticates against the same registries with the same -u/-p flags.
func TestPatchCmd_RegistryCredentialsFromEnv(t *testing.T) {
	envUser := registryFixtureValue("env", "user")
	envCredential := registryFixtureValue("env", "credential")

	t.Setenv("KUBESCAPE_REGISTRY_USERNAME", envUser)
	t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", envCredential)

	cmd := GetPatchCmd(&mocks.MockIKubescape{})
	cmd.SetArgs([]string{"--image", "nginx:1.23"})
	require.NoError(t, cmd.Execute())

	assert.Equal(t, envUser, cmd.PersistentFlags().Lookup("username").Value.String(),
		"--username omitted: the username must come from KUBESCAPE_REGISTRY_USERNAME")
	assert.Equal(t, envCredential, cmd.PersistentFlags().Lookup("password").Value.String(),
		"--password omitted: the password must come from KUBESCAPE_REGISTRY_PASSWORD")
}

// TestPatchCmd_RegistryCredentialFlagsBeatEnv verifies flags still win end-to-end, so
// the environment fallback cannot silently swap the credentials of an existing
// `kubescape patch -u ... -p ...` invocation.
func TestPatchCmd_RegistryCredentialFlagsBeatEnv(t *testing.T) {
	flagUser := registryFixtureValue("flag", "user")
	flagCredential := registryFixtureValue("flag", "credential")

	t.Setenv("KUBESCAPE_REGISTRY_USERNAME", registryFixtureValue("env", "user"))
	t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", registryFixtureValue("env", "credential"))

	cmd := GetPatchCmd(&mocks.MockIKubescape{})
	cmd.SetArgs([]string{"--image", "nginx:1.23", "--username", flagUser, "--password", flagCredential})
	require.NoError(t, cmd.Execute())

	assert.Equal(t, flagUser, cmd.PersistentFlags().Lookup("username").Value.String())
	assert.Equal(t, flagCredential, cmd.PersistentFlags().Lookup("password").Value.String())
}

func Test_applyRegistryCredentialsFromEnv(t *testing.T) {
	envUser := registryFixtureValue("env", "user")
	envCredential := registryFixtureValue("env", "credential")
	flagUser := registryFixtureValue("flag", "user")
	flagCredential := registryFixtureValue("flag", "credential")

	// newPatchCmd builds a command with the same credential flags patch registers,
	// bound to the returned PatchInfo.
	newPatchCmd := func() (*cobra.Command, *metav1.PatchInfo) {
		patchInfo := &metav1.PatchInfo{}
		cmd := &cobra.Command{Use: "patch"}
		cmd.PersistentFlags().StringVarP(&patchInfo.Username, "username", "u", "", "")
		cmd.PersistentFlags().StringVarP(&patchInfo.Password, "password", "p", "", "")
		return cmd, patchInfo
	}

	t.Run("both credentials come from the environment when no flag is given", func(t *testing.T) {
		t.Setenv("KUBESCAPE_REGISTRY_USERNAME", envUser)
		t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", envCredential)

		cmd, patchInfo := newPatchCmd()
		applyRegistryCredentialsFromEnv(cmd, patchInfo)

		assert.Equal(t, envUser, patchInfo.Username)
		assert.Equal(t, envCredential, patchInfo.Password)
	})

	t.Run("flags take precedence over the environment", func(t *testing.T) {
		t.Setenv("KUBESCAPE_REGISTRY_USERNAME", envUser)
		t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", envCredential)

		cmd, patchInfo := newPatchCmd()
		require.NoError(t, cmd.PersistentFlags().Set("username", flagUser))
		require.NoError(t, cmd.PersistentFlags().Set("password", flagCredential))

		applyRegistryCredentialsFromEnv(cmd, patchInfo)

		assert.Equal(t, flagUser, patchInfo.Username)
		assert.Equal(t, flagCredential, patchInfo.Password)
	})

	t.Run("username flag pairs with password from the environment", func(t *testing.T) {
		t.Setenv("KUBESCAPE_REGISTRY_USERNAME", envUser)
		t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", envCredential)

		cmd, patchInfo := newPatchCmd()
		require.NoError(t, cmd.PersistentFlags().Set("username", flagUser))

		applyRegistryCredentialsFromEnv(cmd, patchInfo)

		assert.Equal(t, flagUser, patchInfo.Username)
		assert.Equal(t, envCredential, patchInfo.Password,
			"passing only --username is the intended way to keep the password off the command line")
	})

	t.Run("explicitly empty flag is not overridden by the environment", func(t *testing.T) {
		t.Setenv("KUBESCAPE_REGISTRY_USERNAME", envUser)
		t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", envCredential)

		cmd, patchInfo := newPatchCmd()
		require.NoError(t, cmd.PersistentFlags().Set("username", ""))
		require.NoError(t, cmd.PersistentFlags().Set("password", ""))

		applyRegistryCredentialsFromEnv(cmd, patchInfo)

		assert.Empty(t, patchInfo.Username, `--username "" is an explicit request for no credential`)
		assert.Empty(t, patchInfo.Password, `--password "" is an explicit request for no credential`)
	})

	t.Run("credentials stay empty when neither flag nor environment is set", func(t *testing.T) {
		t.Setenv("KUBESCAPE_REGISTRY_USERNAME", "")
		t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", "")

		cmd, patchInfo := newPatchCmd()
		applyRegistryCredentialsFromEnv(cmd, patchInfo)

		assert.Empty(t, patchInfo.Username)
		assert.Empty(t, patchInfo.Password)
	})

	t.Run("nil patch info is a no-op", func(t *testing.T) {
		cmd, _ := newPatchCmd()
		assert.NotPanics(t, func() { applyRegistryCredentialsFromEnv(cmd, nil) })
	})
}

func Test_validateImagePatchInfo_RegistryCredentials(t *testing.T) {
	tests := []struct {
		name     string
		username string
		password string
		wantErr  string
	}{
		{name: "both empty", username: "", password: ""},
		{name: "both provided", username: "user", password: "secret"},
		{name: "padded pair", username: " user ", password: " secret "},
		{name: "only username", username: "user", wantErr: "registry username and password must be provided together"},
		{name: "only password", password: "secret", wantErr: "registry username and password must be provided together"},
		{name: "whitespace only username", username: "   ", password: "secret", wantErr: "registry username and password must be provided together"},
		{name: "whitespace only password", username: "user", password: "   ", wantErr: "registry username and password must be provided together"},
		{name: "both whitespace only rejected", username: " ", password: "\t", wantErr: "registry username and password must be provided together"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patchInfo := &metav1.PatchInfo{
				Image:      "nginx:1.23",
				Timeout:    testPatchTimeout,
				OutputMode: "docker",
				Username:   tt.username,
				Password:   tt.password,
			}
			err := validateImagePatchInfo(patchInfo)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.wantErr, err.Error())
		})
	}
}

func TestPatchCmd_IncompleteRegistryCredentialsFailBeforePatch(t *testing.T) {
	t.Setenv("KUBESCAPE_REGISTRY_USERNAME", "")
	t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", "")

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "only username", args: []string{"--image", "nginx:1.23", "--username", "test-user"}},
		{name: "only password", args: []string{"--image", "nginx:1.23", "--password", "test-password"}},
		{name: "whitespace username", args: []string{"--image", "nginx:1.23", "--username", "   ", "--password", "test-password"}},
		{name: "whitespace password", args: []string{"--image", "nginx:1.23", "--username", "test-user", "--password", "   "}},
		{name: "both whitespace only", args: []string{"--image", "nginx:1.23", "--username", " ", "--password", "\t"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ks := &mocks.MockIKubescape{}
			cmd := GetPatchCmd(ks)
			cmd.SetArgs(tc.args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			err := cmd.Execute()
			require.Error(t, err)
			assert.Equal(t, "registry username and password must be provided together", err.Error())
		})
	}
}

func TestPatchCmd_AnonymousCredentialsSucceed(t *testing.T) {
	t.Setenv("KUBESCAPE_REGISTRY_USERNAME", "")
	t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", "")
	ks := &mocks.MockIKubescape{}
	cmd := GetPatchCmd(ks)
	cmd.SetArgs([]string{"--image", "nginx:1.23"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	require.NoError(t, cmd.Execute())
}

func TestPatchCmd_UsernameFlagPairsWithPasswordFromEnv(t *testing.T) {
	t.Setenv("KUBESCAPE_REGISTRY_USERNAME", "")
	t.Setenv("KUBESCAPE_REGISTRY_PASSWORD", "secret")
	ks := &mocks.MockIKubescape{}
	cmd := GetPatchCmd(ks)
	cmd.SetArgs([]string{"--image", "nginx:1.23", "--username", "test-user"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	require.NoError(t, err)
}

func Test_validateImagePatchInfo_DefaultsTagAndPatchedTag(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.NoError(t, err)
	assert.Equal(t, "docker.io/library/nginx:latest", patchInfo.Image)
	assert.Equal(t, "latest", patchInfo.ImageTag)
	assert.Equal(t, "latest-patched", patchInfo.PatchedImageTag)
	assert.Equal(t, "nginx", patchInfo.ImageName)
}

// A digest-pinned reference combined with an explicit --tag must not error:
// the patched-tag defaulting branch never runs, so capturing the source tag
// has to be best-effort rather than a hard type-assertion failure.
func Test_validateImagePatchInfo_DigestRefWithExplicitTag(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:           "nginx@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		Timeout:         testPatchTimeout,
		PatchedImageTag: "patched",
		OutputMode:      "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.NoError(t, err)
	assert.Empty(t, patchInfo.ImageTag,
		"a digest-pinned reference carries no tag; it must not be fabricated")
	assert.Equal(t, "patched", patchInfo.PatchedImageTag)
}

// An explicit --tag must not leave ImageTag empty: the intermediate report
// filename derives from fields that must stay well-formed regardless of flags.
func Test_validateImagePatchInfo_ExplicitTagStillCapturesSourceTag(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:           "nginx:1.22",
		Timeout:         testPatchTimeout,
		PatchedImageTag: "my-patched",
		OutputMode:      "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.NoError(t, err)
	assert.Equal(t, "1.22", patchInfo.ImageTag,
		"the source tag must be captured even when --tag is provided")
	assert.Equal(t, "my-patched", patchInfo.PatchedImageTag)
}

func Test_validateImagePatchInfo_DigestOnlyDefaultsPatchedTag(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:      "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Timeout:    testPatchTimeout,
		OutputMode: "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.NoError(t, err)
	assert.Equal(t, "docker.io/library/nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", patchInfo.Image)
	assert.Empty(t, patchInfo.ImageTag, "digest-pinned reference carries no source tag")
	assert.Equal(t, "patched", patchInfo.PatchedImageTag)
	assert.Equal(t, "nginx", patchInfo.ImageName)
}

func Test_validateImagePatchInfo_ThirdPartyRegistryWithDockerPrefix(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:      "quay.io/docker.io/library/app:1.0",
		Timeout:    testPatchTimeout,
		OutputMode: "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.NoError(t, err)
	assert.Equal(t, "quay.io/docker.io/library/app", patchInfo.ImageName)
	assert.Equal(t, "1.0", patchInfo.ImageTag)
	assert.Equal(t, "1.0-patched", patchInfo.PatchedImageTag)
}

func Test_validateImagePatchInfo_DigestRefWithWhitespaceTag(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:           "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Timeout:         testPatchTimeout,
		PatchedImageTag: "   ",
		OutputMode:      "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.Error(t, err)
	assert.Equal(t, "tag cannot be empty or whitespace", err.Error())
}

func Test_validateImagePatchInfo_WhitespaceTag(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:           "nginx:1.22",
		Timeout:         testPatchTimeout,
		PatchedImageTag: "   ",
		OutputMode:      "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.Error(t, err)
	assert.Equal(t, "tag cannot be empty or whitespace", err.Error())
}

func Test_validateImagePatchInfo_PaddedTagTrimmed(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:           "nginx:1.22",
		Timeout:         testPatchTimeout,
		PatchedImageTag: "  custom-tag  ",
		OutputMode:      "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.NoError(t, err)
	assert.Equal(t, "custom-tag", patchInfo.PatchedImageTag)
}

func Test_validateImagePatchInfo_InvalidTagCharset(t *testing.T) {
	patchInfo := &metav1.PatchInfo{
		Image:           "nginx:1.22",
		Timeout:         testPatchTimeout,
		PatchedImageTag: "my tag",
		OutputMode:      "docker",
	}

	err := validateImagePatchInfo(patchInfo)

	assert.EqualError(t, err, `tag "my tag" is not a valid image tag`)
}

func Test_validateImagePatchInfo_GeneratedTagLengthBoundary(t *testing.T) {
	t.Run("accepts_120_char_source_tag_yielding_128_char_default_tag", func(t *testing.T) {
		sourceTag := strings.Repeat("0", 120)
		patchInfo := &metav1.PatchInfo{
			Image:      "nginx:" + sourceTag,
			Timeout:    testPatchTimeout,
			OutputMode: "docker",
		}

		err := validateImagePatchInfo(patchInfo)

		require.NoError(t, err)
		assert.Equal(t, sourceTag, patchInfo.ImageTag)
		assert.Equal(t, sourceTag+"-patched", patchInfo.PatchedImageTag)
		assert.Len(t, patchInfo.PatchedImageTag, 128)
	})

	t.Run("rejects_121_char_source_tag_yielding_129_char_default_tag_for_named_exports", func(t *testing.T) {
		sourceTag := strings.Repeat("0", 121)
		for _, tc := range []struct {
			name       string
			outputMode string
			outputPath string
		}{
			{name: "docker", outputMode: "docker"},
			{name: "image", outputMode: "image"},
			{name: "oci", outputMode: "oci", outputPath: "./patched.tar"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				patchInfo := &metav1.PatchInfo{
					Image:      "nginx:" + sourceTag,
					Timeout:    testPatchTimeout,
					OutputMode: tc.outputMode,
					OutputPath: tc.outputPath,
				}

				err := validateImagePatchInfo(patchInfo)

				require.Error(t, err)
				assert.Contains(t, err.Error(), "generated output tag")
				assert.Contains(t, err.Error(), "--tag")
			})
		}
	})

	t.Run("accepts_121_char_source_tag_with_valid_explicit_tag", func(t *testing.T) {
		sourceTag := strings.Repeat("0", 121)
		patchInfo := &metav1.PatchInfo{
			Image:           "nginx:" + sourceTag,
			PatchedImageTag: "short-patched",
			Timeout:         testPatchTimeout,
			OutputMode:      "docker",
		}

		err := validateImagePatchInfo(patchInfo)

		require.NoError(t, err)
		assert.Equal(t, sourceTag, patchInfo.ImageTag)
		assert.Equal(t, "short-patched", patchInfo.PatchedImageTag)
	})

	t.Run("accepts_121_char_source_tag_in_local_mode_without_explicit_tag", func(t *testing.T) {
		sourceTag := strings.Repeat("0", 121)
		patchInfo := &metav1.PatchInfo{
			Image:      "nginx:" + sourceTag,
			Timeout:    testPatchTimeout,
			OutputMode: "local",
			OutputPath: "./rootfs",
		}

		err := validateImagePatchInfo(patchInfo)

		require.NoError(t, err)
		assert.Equal(t, sourceTag, patchInfo.ImageTag)
		assert.Equal(t, "local", patchInfo.OutputMode)
	})

	t.Run("cmd_fails_before_scanning_when_generated_tag_exceeds_limit", func(t *testing.T) {
		called := false
		ks := &recordingPatchKubescape{onPatch: func() { called = true }}
		cmd := GetPatchCmd(ks)
		var buf strings.Builder
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs([]string{"--image", "nginx:" + strings.Repeat("0", 121)})

		err := cmd.Execute()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "generated output tag")
		assert.Contains(t, err.Error(), "--tag")
		assert.False(t, called, "ks.Patch must not be called when the generated output tag is invalid")
	})

	t.Run("cmd_dispatches_in_local_mode_when_generated_tag_exceeds_limit", func(t *testing.T) {
		called := false
		ks := &recordingPatchKubescape{onPatch: func() { called = true }}
		cmd := GetPatchCmd(ks)
		var buf strings.Builder
		cmd.SetOut(&buf)
		cmd.SetErr(&buf)
		cmd.SetArgs([]string{
			"--image", "nginx:" + strings.Repeat("0", 121),
			"--output-mode", "local",
			"--output-path", "./rootfs",
		})

		err := cmd.Execute()

		require.NoError(t, err)
		assert.True(t, called, "ks.Patch must still be called for local filesystem exports")
	})
}

type recordingPatchKubescape struct {
	mocks.MockIKubescape
	onPatch func()
}

func (r *recordingPatchKubescape) Patch(_ *metav1.PatchInfo, _ *cautils.ScanInfo) (bool, error) {
	if r.onPatch != nil {
		r.onPatch()
	}
	return false, nil
}

func Test_validateImagePatchInfo_OutputModeValidation(t *testing.T) {
	// Invalid output mode
	patchInfoInvalid := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "invalid-mode",
	}
	err := validateImagePatchInfo(patchInfoInvalid)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid output mode")

	// Missing output-path for oci
	patchInfoOciNoPath := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "oci",
	}
	err = validateImagePatchInfo(patchInfoOciNoPath)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "output-path is required when output-mode is oci")

	// Whitespace output-path for oci
	patchInfoOciWhitespacePath := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "oci",
		OutputPath: "   ",
	}
	err = validateImagePatchInfo(patchInfoOciWhitespacePath)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "output-path is required when output-mode is oci")

	// Whitespace output-path for local
	patchInfoLocalWhitespacePath := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "local",
		OutputPath: "   ",
	}
	err = validateImagePatchInfo(patchInfoLocalWhitespacePath)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "output-path is required when output-mode is local")

	// Push overrides to image when output-mode is default (docker)
	patchInfoPush := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "docker", // should be overridden
		Push:       true,
	}
	err = validateImagePatchInfo(patchInfoPush)
	assert.NoError(t, err)
	assert.Equal(t, "image", patchInfoPush.OutputMode)

	// Push with explicit non-image output-mode should error
	patchInfoPushConflict := &metav1.PatchInfo{
		Image:      "nginx",
		Timeout:    testPatchTimeout,
		OutputMode: "oci",
		Push:       true,
	}
	err = validateImagePatchInfo(patchInfoPushConflict)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "mutually exclusive")
}

type thresholdExceededKubescape struct {
	mocks.MockIKubescape
}

func (thresholdExceededKubescape) Patch(_ *metav1.PatchInfo, _ *cautils.ScanInfo) (bool, error) {
	return true, nil
}

func TestGetPatchCmd_SeverityThresholdDoesNotPrintUsage(t *testing.T) {
	cmd := GetPatchCmd(&thresholdExceededKubescape{})
	var buf strings.Builder
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--image", "docker.io/library/nginx:1.22", "--severity-threshold", "high"})

	err := cmd.Execute()

	assert.ErrorContains(t, err, "result exceeds severity threshold: high")
	assert.NotContains(t, buf.String(), "Usage:", "threshold failure must not dump command usage")
}

func TestGetPatchCmd_ValidationErrorStillPrintsUsage(t *testing.T) {
	cmd := GetPatchCmd(&thresholdExceededKubescape{})
	var buf strings.Builder
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--image", "docker.io/library/nginx:1.22", "--output-mode", "invalid"})

	err := cmd.Execute()

	assert.ErrorContains(t, err, "invalid output mode")
	assert.Contains(t, buf.String(), "Usage:", "input validation errors must print command usage")
}

func TestGetPatchCmd_RejectsUnexpectedArgs(t *testing.T) {
	cmd := GetPatchCmd(&mocks.MockIKubescape{})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--image", "docker.io/library/nginx:1.22", "unexpected"})

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "unexpected" for "patch"`)
}

func TestGetPatchCmd_WhitespaceFlags(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}

	t.Run("rejects_whitespace_image", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "image tag is required", err.Error())
	})

	t.Run("accepts_digest_without_tag", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
		err := cmd.Execute()
		require.NoError(t, err)
	})

	t.Run("rejects_digest_with_whitespace_tag", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--tag", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "--tag cannot be empty or whitespace", err.Error())
	})

	t.Run("rejects_explicitly_whitespace_tag_on_tagged_image", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.22", "--tag", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "--tag cannot be empty or whitespace", err.Error())
	})

	t.Run("rejects_explicitly_empty_tag", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.22", "--tag", ""})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "--tag cannot be empty or whitespace", err.Error())
	})

	t.Run("rejects_tag_with_invalid_charset", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.22", "--tag", "my tag"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, `--tag "my tag" is not a valid image tag`, err.Error())
	})

	t.Run("retains_default_when_tag_is_omitted", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		require.NoError(t, cmd.ParseFlags([]string{"--image", "nginx:1.22"}))
		require.True(t, cmd.Flags().Lookup("image").Changed)
		require.False(t, cmd.Flags().Lookup("tag").Changed)
	})

	t.Run("rejects_whitespace_output_path_for_oci", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.22", "--output-mode", "oci", "--output-path", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "output-path is required when output-mode is oci", err.Error())
	})

	t.Run("rejects_whitespace_output_path_for_local", func(t *testing.T) {
		cmd := GetPatchCmd(mockKubescape)
		cmd.SetArgs([]string{"--image", "nginx:1.22", "--output-mode", "local", "--output-path", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "output-path is required when output-mode is local", err.Error())
	})
}

func TestGetPatchCmd_NilKubescape(t *testing.T) {
	cmd := GetPatchCmd(nil)
	assert.NotNil(t, cmd)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--image", "nginx:1.22"})

	err := cmd.Execute()
	require.EqualError(t, err, "uninitialized kubescape interface")
}

type capturePatchKubescape struct {
	mocks.MockIKubescape
	capturedPatchInfo *metav1.PatchInfo
	capturedScanInfo  *cautils.ScanInfo
}

func (c *capturePatchKubescape) Patch(patchInfo *metav1.PatchInfo, scanInfo *cautils.ScanInfo) (bool, error) {
	c.capturedPatchInfo = patchInfo
	c.capturedScanInfo = scanInfo
	return false, nil
}

func TestPatchCmd_OutputFlagValidation(t *testing.T) {
	t.Run("rejects_empty_output", func(t *testing.T) {
		mock := &capturePatchKubescape{}
		cmd := GetPatchCmd(mock)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--output", ""})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "output file path cannot be empty", err.Error())
		assert.Nil(t, mock.capturedScanInfo)
	})

	t.Run("rejects_whitespace_output", func(t *testing.T) {
		mock := &capturePatchKubescape{}
		cmd := GetPatchCmd(mock)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--output", "   "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "output file path cannot be empty", err.Error())
		assert.Nil(t, mock.capturedScanInfo)
	})

	t.Run("rejects_empty_short_flag", func(t *testing.T) {
		mock := &capturePatchKubescape{}
		cmd := GetPatchCmd(mock)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "-o", ""})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "output file path cannot be empty", err.Error())
		assert.Nil(t, mock.capturedScanInfo)
	})

	t.Run("rejects_whitespace_short_flag", func(t *testing.T) {
		mock := &capturePatchKubescape{}
		cmd := GetPatchCmd(mock)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "-o", " \t "})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Equal(t, "output file path cannot be empty", err.Error())
		assert.Nil(t, mock.capturedScanInfo)
	})

	t.Run("accepts_and_trims_valid_output", func(t *testing.T) {
		mock := &capturePatchKubescape{}
		cmd := GetPatchCmd(mock)
		cmd.SetArgs([]string{"--image", "nginx:1.23", "--output", "  report.json  "})
		err := cmd.Execute()
		require.NoError(t, err)
		require.NotNil(t, mock.capturedScanInfo)
		assert.Equal(t, "report.json", mock.capturedScanInfo.Output)
	})

	t.Run("omitted_output_flag_is_accepted", func(t *testing.T) {
		mock := &capturePatchKubescape{}
		cmd := GetPatchCmd(mock)
		cmd.SetArgs([]string{"--image", "nginx:1.23"})
		err := cmd.Execute()
		require.NoError(t, err)
		require.NotNil(t, mock.capturedScanInfo)
		assert.Equal(t, "", mock.capturedScanInfo.Output)
	})
}

func TestGetPatchCmd_FlagCompletions(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected []string
		excluded []string
	}{
		{
			name:     "format lists image scan formats",
			args:     []string{"__complete", "patch", "--format", ""},
			expected: []string{"pretty-printer", "json", "junit", "sarif", "cyclonedx-json", "spdx-json"},
			excluded: []string{"gitlab-codequality", "exceptions"},
		},
		{
			name:     "format completes comma-separated segment without repeating selected",
			args:     []string{"__complete", "patch", "--format", "json,s"},
			expected: []string{"json,sarif", "json,spdx-json"},
			excluded: []string{"json,json", "sarif", "spdx-json"},
		},
		{
			name:     "severity-threshold lists severities",
			args:     []string{"__complete", "patch", "--severity-threshold", ""},
			expected: []string{"low", "medium", "high", "critical"},
		},
		{
			name:     "severity-threshold preserves uppercase prefix",
			args:     []string{"__complete", "patch", "--severity-threshold", "H"},
			expected: []string{"High"},
			excluded: []string{"low", "medium", "critical"},
		},
		{
			name:     "output-mode lists supported modes",
			args:     []string{"__complete", "patch", "--output-mode", ""},
			expected: []string{"docker", "image", "oci", "local"},
		},
		{
			name:     "output-mode excludes oci and local when push is set",
			args:     []string{"__complete", "patch", "--push", "--output-mode", ""},
			expected: []string{"docker", "image"},
			excluded: []string{"oci", "local"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetPatchCmd(&mocks.MockIKubescape{}))

			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(io.Discard)
			root.SetArgs(tt.args)
			require.NoError(t, root.Execute())

			lines := strings.Split(strings.TrimSpace(output.String()), "\n")
			for _, exp := range tt.expected {
				assert.Contains(t, lines, exp)
			}
			for _, exc := range tt.excluded {
				assert.NotContains(t, lines, exc)
			}
		})
	}
}

func Test_validateImagePatchInfo_OutputPathMustNotBeDirectoryForOCI(t *testing.T) {
	dir := t.TempDir()
	patchInfo := &metav1.PatchInfo{
		Image:      "nginx:1.22",
		Timeout:    testPatchTimeout,
		OutputMode: "oci",
		OutputPath: dir,
	}
	err := validateImagePatchInfo(patchInfo)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func Test_validateImagePatchInfo_OutputPathAllowsExistingDirectoryForLocal(t *testing.T) {
	dir := t.TempDir()
	patchInfo := &metav1.PatchInfo{
		Image:      "nginx:1.22",
		Timeout:    testPatchTimeout,
		OutputMode: "local",
		OutputPath: dir,
	}
	err := validateImagePatchInfo(patchInfo)
	assert.NoError(t, err)
}

func Test_validateImagePatchInfo_OutputPathAllowsMissingParentForOCIAndLocal(t *testing.T) {
	base := t.TempDir()

	ociInfo := &metav1.PatchInfo{
		Image:      "nginx:1.22",
		Timeout:    testPatchTimeout,
		OutputMode: "oci",
		OutputPath: base + "/missing/out.tar",
	}
	assert.NoError(t, validateImagePatchInfo(ociInfo))

	localInfo := &metav1.PatchInfo{
		Image:      "nginx:1.22",
		Timeout:    testPatchTimeout,
		OutputMode: "local",
		OutputPath: base + "/missing/rootfs",
	}
	assert.NoError(t, validateImagePatchInfo(localInfo))
}

func Test_validateImagePatchInfo_OutputPathIgnoredForDockerAndImageModes(t *testing.T) {
	base := t.TempDir()
	missing := base + "/missing/out.tar"

	for _, mode := range []string{"docker", "image"} {
		patchInfo := &metav1.PatchInfo{
			Image:      "nginx:1.22",
			Timeout:    testPatchTimeout,
			OutputMode: mode,
			OutputPath: missing,
		}
		assert.NoError(t, validateImagePatchInfo(patchInfo), "mode=%s", mode)
	}
}
