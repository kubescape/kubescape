package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/mocks"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetFrameworkCmd(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}
	scanInfo := cautils.ScanInfo{
		AccountID: "new",
	}

	cmd := getFrameworkCmd(mockKubescape, &scanInfo)

	assert.Equal(t, "framework <framework names list> [`<glob pattern>`/`-`] [flags]", cmd.Use)

	err := cmd.Args(&cobra.Command{}, []string{})
	expectedErrorMessage := "requires at least one framework name"
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = cmd.Args(&cobra.Command{}, []string{"nsa,mitre"})
	assert.Nil(t, err)

	err = cmd.Args(&cobra.Command{}, []string{"nsa,mitre,"})
	expectedErrorMessage = "usage: <framework-0>,<framework-1>"
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = cmd.Args(&cobra.Command{}, []string{""})
	assert.Equal(t, "requires at least one framework name", err.Error())

	err = cmd.Args(&cobra.Command{}, []string{"   "})
	assert.Equal(t, "requires at least one framework name", err.Error())

	err = cmd.Args(&cobra.Command{}, []string{"nsa,   "})
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = cmd.Args(&cobra.Command{}, []string{"   ,mitre"})
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = cmd.Args(&cobra.Command{}, []string{"nsa,  ,mitre"})
	assert.Equal(t, expectedErrorMessage, err.Error())

	err = cmd.RunE(&cobra.Command{}, []string{})
	expectedErrorMessage = "bad argument: account ID must be a valid UUID"
	assert.Equal(t, expectedErrorMessage, err.Error())
}

func TestGetFrameworkCmdWithNonExistentFramework(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}
	scanInfo := cautils.ScanInfo{
		AccountID: "new",
	}

	// Call the GetFrameworkCmd function
	cmd := getFrameworkCmd(mockKubescape, &scanInfo)

	// Run the command with a non-existent framework argument
	err := cmd.RunE(&cobra.Command{}, []string{"framework", "nsa,mitre"})

	// Check that there is an error and the error message is as expected
	expectedErrorMessage := "bad argument: account ID must be a valid UUID"
	assert.Error(t, err)
	assert.Equal(t, expectedErrorMessage, err.Error())
}

func TestGetFrameworkCmd_RunERejectsStdinMixedWithOtherInputs(t *testing.T) {
	scanInfo := cautils.ScanInfo{}
	cmd := getFrameworkCmd(&mocks.MockIKubescape{}, &scanInfo)

	err := cmd.RunE(cmd, []string{"nsa", "-", "manifests/app.yaml"})

	assert.EqualError(t, err, "usage: stdin input '-' cannot be combined with other input paths")
}

func TestGetFrameworkCmd_RejectsFilePathWithPositionalInputPath(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}
	scanInfo := cautils.ScanInfo{}

	cmd := getFrameworkCmd(mockKubescape, &scanInfo)
	require.NoError(t, cmd.PersistentFlags().Set("file-path", "manifests/deployment.yaml"))

	err := cmd.Args(cmd, []string{"nsa", "./manifests"})

	assert.EqualError(t, err, "usage: use either --file-path or positional input paths, not both")
}

func TestGetFrameworkCmd_ArgsRejectsAmbiguousFilePathAndPositionalInputs(t *testing.T) {
	scanInfo := cautils.ScanInfo{}
	cmd := getFrameworkCmd(&mocks.MockIKubescape{}, &scanInfo)
	scanInfo.FilePath = "manifests/app.yaml"

	err := cmd.Args(cmd, []string{"nsa", "manifests"})

	assert.EqualError(t, err, "usage: use either --file-path or positional input paths, not both")
}

func TestGetFrameworkCmd_RunERejectsAmbiguousFilePathAndPositionalInputs(t *testing.T) {
	scanInfo := cautils.ScanInfo{}
	cmd := getFrameworkCmd(&mocks.MockIKubescape{}, &scanInfo)
	scanInfo.FilePath = "manifests/app.yaml"

	err := cmd.RunE(cmd, []string{"nsa", "manifests"})

	assert.EqualError(t, err, "usage: use either --file-path or positional input paths, not both")
}

func TestGetFrameworkCmd_RejectsWhitespaceFilePath(t *testing.T) {
	mockKubescape := &mocks.MockIKubescape{}
	scanInfo := cautils.ScanInfo{}

	cmd := getFrameworkCmd(mockKubescape, &scanInfo)
	cmd.SetArgs([]string{"nsa", "--file-path", "   "})
	err := cmd.Execute()
	require.Error(t, err)
	assert.EqualError(t, err, "--file-path needs a file path")
}

// Regression: a --custom-rules control carried no base score, so it summarized
// as "Unknown" severity, which enforceSeverityThresholds counts as exceeding
// every threshold. Any failing custom rule then failed a
// --severity-threshold critical scan.
func Test_enforceSeverityThresholds_FailingCustomRuleDoesNotTripEveryThreshold(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "no-root.rego"), []byte(`package armo_builtins

deny[{"alertMessage": msg}] { msg := "root user found" }`), 0o600))

	summaryDetails := summarizeCustomRules(t, dir)

	// The custom control failed on one resource.
	control := summaryDetails.Controls["custom-no-root"]
	control.StatusCounters = reportsummary.StatusCounters{FailedResources: 1}
	summaryDetails.Controls["custom-no-root"] = control

	assert.NoError(t, enforceSeverityThresholds(summaryDetails, cautils.ScanCoverage{}, &cautils.ScanInfo{FailThresholdSeverity: apis.SeverityCriticalString}))
	assert.NoError(t, enforceSeverityThresholds(summaryDetails, cautils.ScanCoverage{}, &cautils.ScanInfo{FailThresholdSeverity: apis.SeverityHighString}))

	// The rule's severity is still enforceable: it lands in the Medium bucket,
	// not in the unbucketed one the gate fails closed on.
	assert.Equal(t, apis.SeverityMediumString, apis.ControlSeverityToString(control.GetScoreFactor()))
	assert.Zero(t, countFailedResourcesWithUnbucketedSeverity(summaryDetails))
}

// summarizeCustomRules loads the custom rules under dir the way a scan does,
// so the summary carries whatever severity LoadCustomRules assigned.
func summarizeCustomRules(t *testing.T, dir string) *reportsummary.SummaryDetails {
	t.Helper()

	customFramework, err := getter.LoadCustomRules(dir)
	require.NoError(t, err)
	require.NotNil(t, customFramework)

	frameworks := []reporthandling.Framework{*customFramework}
	policies := cautils.NewPolicies()
	policies.Set(frameworks, nil, reporthandling.ScopeFile)

	summaryDetails := &reportsummary.SummaryDetails{}
	opaprocessor.ConvertFrameworksToSummaryDetails(summaryDetails, frameworks, policies)
	require.Contains(t, summaryDetails.Controls, "custom-no-root")

	return summaryDetails
}

func TestGetFrameworkCmd_NilKubescape(t *testing.T) {
	scanInfo := cautils.ScanInfo{}
	cmd := getFrameworkCmd(nil, &scanInfo)
	require.NotNil(t, cmd)
	err := cmd.RunE(cmd, []string{"nsa"})
	require.EqualError(t, err, "uninitialized kubescape interface")
}

type frameworkSelectionKubescape struct {
	mocks.MockIKubescape
	scanAll  bool
	policies []cautils.PolicyIdentifier
}

var errFrameworkSelectionCaptured = errors.New("selection captured")

func (m *frameworkSelectionKubescape) Context() context.Context {
	return context.Background()
}

func (m *frameworkSelectionKubescape) ScanContext(_ context.Context, scanInfo *cautils.ScanInfo, policies []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	m.scanAll = scanInfo.ScanAll
	m.policies = policies
	return nil, errFrameworkSelectionCaptured
}

func TestGetFrameworkCmd_AllKeywordIgnoresCase(t *testing.T) {
	for _, arg := range []string{"all", "ALL", "All", "nsa, aLL"} {
		t.Run(arg, func(t *testing.T) {
			ks := &frameworkSelectionKubescape{}
			cmd := getFrameworkCmd(ks, &cautils.ScanInfo{})

			err := cmd.RunE(cmd, []string{arg})

			require.ErrorIs(t, err, errFrameworkSelectionCaptured)
			assert.True(t, ks.scanAll)
			identifiers := make([]string, 0, len(ks.policies))
			for _, policy := range ks.policies {
				identifiers = append(identifiers, policy.Identifier)
			}
			assert.Equal(t, getter.NativeFrameworks, identifiers)
		})
	}
}

func TestGetFrameworkCmd_AllKeywordKeepsOtherNames(t *testing.T) {
	ks := &frameworkSelectionKubescape{}
	cmd := getFrameworkCmd(ks, &cautils.ScanInfo{})

	err := cmd.RunE(cmd, []string{"all,NSA,bogus"})

	require.ErrorIs(t, err, errFrameworkSelectionCaptured)
	identifiers := make([]string, 0, len(ks.policies))
	for _, policy := range ks.policies {
		identifiers = append(identifiers, policy.Identifier)
	}
	assert.Equal(t, append(slices.Clone(getter.NativeFrameworks), "bogus"), identifiers)
}
