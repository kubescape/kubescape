package operator

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/prettylogger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/mocks"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGetOperatorScanConfigCmd verifies command creation, name, and subcommand tracking.
func TestGetOperatorScanConfigCmd(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}
	operatorInfo := cautils.OperatorInfo{
		Namespace: "namespace",
	}

	cmd := getOperatorScanConfigCmd(mockKubescape, &operatorInfo)

	assert.Equal(t, "configurations", cmd.Use)

	err := cmd.Args(cmd, []string{})
	assert.NoError(t, err)
	assert.Contains(t, operatorInfo.Subcommands, cautils.OperatorSubCommand("config"))

	err = cmd.Args(cmd, []string{"unexpected"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "unexpected" for "configurations"`)
}

// TestGetOperatorScanConfigCmd_FlagsRegistered verifies that required flags are registered and have expected defaults.
func TestGetOperatorScanConfigCmd_FlagsRegistered(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}
	cmd := getOperatorScanConfigCmd(mockKubescape, &cautils.OperatorInfo{})

	for _, name := range []string{"include-namespaces", "exclude-namespaces", "frameworks", "enable-host-scan"} {
		assert.NotNil(t, cmd.PersistentFlags().Lookup(name), "flag --%s should be registered", name)
	}

	includeNs, err := cmd.PersistentFlags().GetStringSlice("include-namespaces")
	require.NoError(t, err)
	assert.Empty(t, includeNs)

	excludeNs, err := cmd.PersistentFlags().GetStringSlice("exclude-namespaces")
	require.NoError(t, err)
	assert.Empty(t, excludeNs)

	frameworks, err := cmd.PersistentFlags().GetStringSlice("frameworks")
	require.NoError(t, err)
	assert.Equal(t, []string{"all"}, frameworks)

	hostScan, err := cmd.PersistentFlags().GetBool("enable-host-scan")
	require.NoError(t, err)
	assert.False(t, hostScan)
}

func withCapturableLogger(t *testing.T) {
	t.Helper()
	origLogger := logger.L().LoggerName()
	origLevel := logger.L().GetLevel()
	origWriter := logger.L().GetWriter()
	logger.InitLogger(prettylogger.LoggerName)
	_ = logger.L().SetLevel("debug")
	t.Cleanup(func() {
		logger.InitLogger(origLogger)
		_ = logger.L().SetLevel(origLevel)
		logger.L().SetWriter(origWriter)
	})
}

// TestOperatorScanConfigCmd_ExecutionSuccess verifies successful scan triggering, command payload, and logging.
func TestOperatorScanConfigCmd_ExecutionSuccess(t *testing.T) {
	withCapturableLogger(t)

	op := newFakeOperator(t, "")
	op.install(t)

	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"configurations", "--include-namespaces", "test-ns", "--enable-host-scan=true"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	var err error
	output := captureLog(t, func() {
		err = cmd.Execute()
	})

	require.NoError(t, err)
	cmds := op.commands(t)
	require.Len(t, cmds, 1)
	assert.Equal(t, apis.TypeRunKubescape, cmds[0].CommandName)
	assert.Contains(t, output, "Kubescape Operator Triggering for configuration scanning")
	assert.Contains(t, output, "Triggered Kubescape Operator for configuration scanning")
}

// TestOperatorScanConfigCmd_AdapterCreationError verifies error propagation when adapter creation fails.
func TestOperatorScanConfigCmd_AdapterCreationError(t *testing.T) {
	prevAdapter := newOperatorAdapter
	newOperatorAdapter = func(_ cautils.OperatorScanInfo, _ string, _ ...context.Context) (*core.OperatorAdapter, error) {
		return nil, errors.New("failed to connect to cluster operator")
	}
	t.Cleanup(func() { newOperatorAdapter = prevAdapter })

	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"configurations"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to connect to cluster operator")
}

// TestOperatorScanConfigCmd_ScanError verifies error reporting when the operator fails the command.
func TestOperatorScanConfigCmd_ScanError(t *testing.T) {
	withCapturableLogger(t)

	op := newFakeOperator(t, "scan blew up")
	op.install(t)

	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"configurations"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	var err error
	output := captureLog(t, func() {
		err = cmd.Execute()
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed: scan blew up")
	assert.Contains(t, output, "Failed to triggering Kubescape Operator for configuration scanning")
}

// TestOperatorScanConfigCmd_RejectsUnexpectedArgs verifies that extraneous positional arguments
// passed to configurations are rejected instead of silently accepted.
func TestOperatorScanConfigCmd_RejectsUnexpectedArgs(t *testing.T) {
	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"configurations", "unexpected-arg"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "unexpected-arg" for "scan configurations"`)
}

// TestOperatorScanConfigCmd_NamespaceValidation verifies that mutually exclusive or empty/whitespace-only
// namespace flags fail validation before newOperatorAdapter is called.
func TestOperatorScanConfigCmd_NamespaceValidation(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		errContains string
	}{
		{
			name:        "mutually exclusive include and exclude namespaces",
			args:        []string{"configurations", "--include-namespaces", "ns-a", "--exclude-namespaces", "ns-b"},
			errContains: "include-namespaces and exclude-namespaces can't pass together",
		},
		{
			name:        "whitespace-only include-namespaces",
			args:        []string{"configurations", "--include-namespaces", " "},
			errContains: "--include-namespaces",
		},
		{
			name:        "empty include-namespaces",
			args:        []string{"configurations", "--include-namespaces", ""},
			errContains: "--include-namespaces",
		},
		{
			name:        "comma-only include-namespaces",
			args:        []string{"configurations", "--include-namespaces", " , "},
			errContains: "--include-namespaces",
		},
		{
			name:        "whitespace-only exclude-namespaces",
			args:        []string{"configurations", "--exclude-namespaces", " "},
			errContains: "--exclude-namespaces",
		},
		{
			name:        "empty exclude-namespaces",
			args:        []string{"configurations", "--exclude-namespaces", ""},
			errContains: "--exclude-namespaces",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adapterCalled := false
			prevAdapter := newOperatorAdapter
			newOperatorAdapter = func(_ cautils.OperatorScanInfo, _ string, _ ...context.Context) (*core.OperatorAdapter, error) {
				adapterCalled = true
				return nil, errors.New("should not be called")
			}
			t.Cleanup(func() { newOperatorAdapter = prevAdapter })

			cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
			cmd.SetArgs(tt.args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)

			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
			assert.False(t, adapterCalled, "newOperatorAdapter must not be called when namespace validation fails")
		})
	}
}

// TestOperatorScanConfigCmd_FrameworksValidation verifies that explicitly passing empty,
// whitespace-only, or comma-only --frameworks values fails before newOperatorAdapter is called,
// while omitting the flag or mixing valid and blank names keeps working.
func TestOperatorScanConfigCmd_FrameworksValidation(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		errContains string
	}{
		{
			name:        "whitespace-only frameworks",
			args:        []string{"configurations", "--frameworks", " "},
			errContains: `--frameworks value " " contains no valid framework names`,
		},
		{
			name:        "empty frameworks",
			args:        []string{"configurations", "--frameworks", ""},
			errContains: `--frameworks value "" contains no valid framework names`,
		},
		{
			name:        "empty frameworks with equals syntax",
			args:        []string{"configurations", "--frameworks="},
			errContains: `--frameworks value "" contains no valid framework names`,
		},
		{
			name:        "comma-only frameworks",
			args:        []string{"configurations", "--frameworks", " , "},
			errContains: `--frameworks value " , " contains no valid framework names`,
		},
		{
			name:        "bare comma frameworks",
			args:        []string{"configurations", "--frameworks", ","},
			errContains: `--frameworks value "," contains no valid framework names`,
		},
		{
			name:        "repeated empty frameworks",
			args:        []string{"configurations", "--frameworks", "", "--frameworks", " "},
			errContains: `--frameworks value " " contains no valid framework names`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adapterCalled := false
			prevAdapter := newOperatorAdapter
			newOperatorAdapter = func(_ cautils.OperatorScanInfo, _ string, _ ...context.Context) (*core.OperatorAdapter, error) {
				adapterCalled = true
				return nil, errors.New("should not be called")
			}
			t.Cleanup(func() { newOperatorAdapter = prevAdapter })

			cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
			cmd.SetArgs(tt.args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)

			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
			assert.False(t, adapterCalled, "newOperatorAdapter must not be called when frameworks validation fails")
		})
	}

	t.Run("mixed valid and empty frameworks keeps valid frameworks", func(t *testing.T) {
		var gotScanInfo cautils.OperatorScanInfo
		prevAdapter := newOperatorAdapter
		newOperatorAdapter = func(scanInfo cautils.OperatorScanInfo, _ string, _ ...context.Context) (*core.OperatorAdapter, error) {
			gotScanInfo = scanInfo
			return nil, errors.New("stub: no real cluster in unit tests")
		}
		t.Cleanup(func() { newOperatorAdapter = prevAdapter })

		cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
		cmd.SetArgs([]string{"configurations", "--frameworks", "nsa, ,mitre"})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		err := cmd.Execute()
		require.ErrorContains(t, err, "stub: no real cluster in unit tests")
		cfgInfo, ok := gotScanInfo.(*cautils.ConfigScanInfo)
		require.True(t, ok)
		payload := cfgInfo.GetRequestPayload()
		require.Len(t, payload.Commands, 1)
		assert.Equal(t, []string{"nsa", "mitre"}, payload.Commands[0].Args[cautils.KubescapeScanV1].(utilsmetav1.PostScanRequest).TargetNames)
	})
}
