package operator

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/mocks"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetOperatorScanVulnerabilitiesCmd(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}
	operatorInfo := cautils.OperatorInfo{
		Namespace: "namespace",
	}

	cmd := getOperatorScanVulnerabilitiesCmd(mockKubescape, &operatorInfo)

	assert.Equal(t, "vulnerabilities", cmd.Use)

	err := cmd.Args(cmd, []string{})
	assert.NoError(t, err)
	assert.Contains(t, operatorInfo.Subcommands, cautils.OperatorSubCommand("vulnerabilities"))

	err = cmd.Args(cmd, []string{"random-arg"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "random-arg" for "vulnerabilities"`)
}

func TestOperatorScanVulnerabilitiesCmd_ResolvesClusterNameAfterRootPreRun(t *testing.T) {
	previousContext := k8sinterface.GetContextName()
	k8sinterface.SetClusterContextName("construction-context")
	t.Cleanup(func() { k8sinterface.SetClusterContextName(previousContext) })

	previousAdapter := newOperatorAdapter
	var gotScanInfo cautils.OperatorScanInfo
	newOperatorAdapter = func(scanInfo cautils.OperatorScanInfo, _ string, _ ...context.Context) (*core.OperatorAdapter, error) {
		gotScanInfo = scanInfo
		return nil, errors.New("stub: no real cluster in unit tests")
	}
	t.Cleanup(func() { newOperatorAdapter = previousAdapter })

	var kubeContext string
	rootCmd := &cobra.Command{
		Use: "kubescape",
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			k8sinterface.SetClusterContextName(kubeContext)
			return nil
		},
	}
	rootCmd.PersistentFlags().StringVar(&kubeContext, "kube-context", "", "")
	rootCmd.AddCommand(getOperatorScanVulnerabilitiesCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{}))
	rootCmd.SetArgs([]string{"vulnerabilities", "--kube-context", "selected-context"})
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)

	err := rootCmd.Execute()
	require.ErrorContains(t, err, "stub: no real cluster in unit tests")

	vulnerabilitiesScanInfo, ok := gotScanInfo.(*cautils.VulnerabilitiesScanInfo)
	require.True(t, ok)
	assert.Equal(t, "selected-context", vulnerabilitiesScanInfo.ClusterName)

	payload := vulnerabilitiesScanInfo.GetRequestPayload()
	require.Len(t, payload.Commands, 1)
	assert.Equal(t, "wlid://cluster-selected-context/namespace-", payload.Commands[0].WildWlid)
}

func TestOperatorScanVulnerabilitiesCmd_ContextCanceled(t *testing.T) {
	var capturedCtx context.Context
	prevAdapter := newOperatorAdapter
	newOperatorAdapter = func(scanInfo cautils.OperatorScanInfo, _ string, ctx ...context.Context) (*core.OperatorAdapter, error) {
		if len(ctx) > 0 {
			capturedCtx = ctx[0]
		}
		if capturedCtx != nil && capturedCtx.Err() != nil {
			return nil, capturedCtx.Err()
		}
		return nil, errors.New("unexpected call")
	}
	t.Cleanup(func() { newOperatorAdapter = prevAdapter })

	cmd := getOperatorScanVulnerabilitiesCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := cmd.ExecuteContext(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, ctx, capturedCtx, "constructor must receive the command context")
}

func TestOperatorScanVulnerabilitiesCmd_ContextCanceled_NoCommandsCreated(t *testing.T) {
	op := newFakeOperator(t, "")
	op.install(t)

	cmd := getOperatorScanVulnerabilitiesCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := cmd.ExecuteContext(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, op.created(t), "must not create operator commands when context is canceled")
}

// TestOperatorScanVulnerabilitiesCmd_FlagsAndArgs verifies command use string, subcommand tracking, and flag registration.
func TestOperatorScanVulnerabilitiesCmd_FlagsAndArgs(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}
	operatorInfo := cautils.OperatorInfo{
		Namespace: "custom-namespace",
	}

	cmd := getOperatorScanVulnerabilitiesCmd(mockKubescape, &operatorInfo)
	assert.Equal(t, "vulnerabilities", cmd.Use)

	err := cmd.Args(cmd, []string{})
	assert.NoError(t, err)
	assert.Contains(t, operatorInfo.Subcommands, cautils.OperatorSubCommand("vulnerabilities"))

	flag := cmd.PersistentFlags().Lookup("include-namespaces")
	assert.NotNil(t, flag)

	includeNs, err := cmd.PersistentFlags().GetStringSlice("include-namespaces")
	require.NoError(t, err)
	assert.Empty(t, includeNs)
}

// TestOperatorScanVulnerabilitiesCmd_ExecutionSuccess verifies successful scan triggering, command payload, and confirmation logging.
func TestOperatorScanVulnerabilitiesCmd_ExecutionSuccess(t *testing.T) {
	withCapturableLogger(t)

	op := newFakeOperator(t, "")
	op.install(t)

	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"vulnerabilities", "--include-namespaces", "dev,staging"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	var err error
	output := captureLog(t, func() {
		err = cmd.Execute()
	})

	require.NoError(t, err)
	cmds := op.commands(t)
	require.Len(t, cmds, 2)
	assert.Equal(t, apis.TypeScanImages, cmds[0].CommandName)
	assert.Contains(t, cmds[0].WildWlid, "namespace-dev")
	assert.Equal(t, apis.TypeScanImages, cmds[1].CommandName)
	assert.Contains(t, cmds[1].WildWlid, "namespace-staging")
	assert.Contains(t, output, "Triggering the Kubescape Operator for vulnerability scanning")
	assert.Contains(t, output, "Triggered Kubescape Operator for vulnerability scanning")
}

// TestOperatorScanVulnerabilitiesCmd_ScanError verifies error logging when triggering the scan fails.
func TestOperatorScanVulnerabilitiesCmd_ScanError(t *testing.T) {
	withCapturableLogger(t)

	op := newFakeOperator(t, "scan blew up")
	op.install(t)

	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"vulnerabilities"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	var err error
	output := captureLog(t, func() {
		err = cmd.Execute()
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed: scan blew up")
	assert.Contains(t, output, "Failed to trigger the Kubescape Operator for vulnerability scanning")
}

// TestOperatorScanVulnerabilitiesCmd_RejectsUnexpectedArgs verifies that extraneous positional arguments
// passed to vulnerabilities are rejected instead of silently accepted.
func TestOperatorScanVulnerabilitiesCmd_RejectsUnexpectedArgs(t *testing.T) {
	cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
	cmd.SetArgs([]string{"vulnerabilities", "unexpected-arg"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown command "unexpected-arg" for "scan vulnerabilities"`)
}

// TestOperatorScanVulnerabilitiesCmd_NamespaceValidation verifies that explicitly passing empty,
// whitespace-only, or comma-only --include-namespaces values fails before newOperatorAdapter is called,
// while omitting the flag keeps the default cluster-wide scan behavior.
func TestOperatorScanVulnerabilitiesCmd_NamespaceValidation(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		errContains string
	}{
		{
			name:        "whitespace-only include-namespaces",
			args:        []string{"vulnerabilities", "--include-namespaces", " "},
			errContains: `--include-namespaces value " " contains no valid namespace names`,
		},
		{
			name:        "empty include-namespaces",
			args:        []string{"vulnerabilities", "--include-namespaces", ""},
			errContains: `--include-namespaces value "" contains no valid namespace names`,
		},
		{
			name:        "empty include-namespaces with equals syntax",
			args:        []string{"vulnerabilities", "--include-namespaces="},
			errContains: `--include-namespaces value "" contains no valid namespace names`,
		},
		{
			name:        "comma-only include-namespaces",
			args:        []string{"vulnerabilities", "--include-namespaces", " , "},
			errContains: `--include-namespaces value " , " contains no valid namespace names`,
		},
		{
			name:        "bare comma include-namespaces",
			args:        []string{"vulnerabilities", "--include-namespaces", ","},
			errContains: `--include-namespaces value "," contains no valid namespace names`,
		},
		{
			name:        "repeated empty include-namespaces",
			args:        []string{"vulnerabilities", "--include-namespaces", "", "--include-namespaces", " "},
			errContains: `--include-namespaces value " " contains no valid namespace names`,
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

	t.Run("omitted include-namespaces proceeds to operator adapter", func(t *testing.T) {
		previousContext := k8sinterface.GetContextName()
		k8sinterface.SetClusterContextName("test-cluster")
		t.Cleanup(func() { k8sinterface.SetClusterContextName(previousContext) })

		op := newFakeOperator(t, "")
		op.install(t)

		cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
		cmd.SetArgs([]string{"vulnerabilities"})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		require.NoError(t, cmd.Execute())
		cmds := op.commands(t)
		require.Len(t, cmds, 1)
		assert.Equal(t, apis.TypeScanImages, cmds[0].CommandName)
		assert.Equal(t, "wlid://cluster-test-cluster/namespace-", cmds[0].WildWlid)
	})

	t.Run("mixed valid and empty include-namespaces keeps valid namespaces", func(t *testing.T) {
		previousContext := k8sinterface.GetContextName()
		k8sinterface.SetClusterContextName("test-cluster")
		t.Cleanup(func() { k8sinterface.SetClusterContextName(previousContext) })

		op := newFakeOperator(t, "")
		op.install(t)

		cmd := getOperatorScanCmd(&mocks.MockIKubescape{}, &cautils.OperatorInfo{})
		cmd.SetArgs([]string{"vulnerabilities", "--include-namespaces", "dev, ,staging"})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)

		require.NoError(t, cmd.Execute())
		cmds := op.commands(t)
		require.Len(t, cmds, 2)
		assert.Equal(t, apis.TypeScanImages, cmds[0].CommandName)
		assert.Equal(t, "wlid://cluster-test-cluster/namespace-dev", cmds[0].WildWlid)
		assert.Equal(t, apis.TypeScanImages, cmds[1].CommandName)
		assert.Equal(t, "wlid://cluster-test-cluster/namespace-staging", cmds[1].WildWlid)
	})
}
