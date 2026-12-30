package core

import (
	"context"
	"errors"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A scan outcome must never read as complete when it stopped early, and a
// handler that never received scan data must never read as partial: there
// is no trustworthy evaluation state to hand back in that case.
func TestClassifyScanOutcome(t *testing.T) {
	sentinel := errors.New("evaluation failed")

	handlerWithData := resultshandling.NewResultsHandler(nil, nil, nil)
	handlerWithData.SetData(&cautils.OPASessionObj{})

	handlerWithoutData := resultshandling.NewResultsHandler(nil, nil, nil)

	tests := []struct {
		name          string
		results       *resultshandling.ResultsHandler
		stage         ScanStage
		err           error
		finalized     bool
		wantNoResults bool
		wantComplete  ScanCompletion
		wantStage     ScanStage
	}{
		{
			name:         "complete scan",
			results:      handlerWithData,
			stage:        StageResults,
			finalized:    true,
			wantComplete: ScanComplete,
			wantStage:    "",
		},
		{
			name:         "finalized partial result keeps its stage",
			results:      handlerWithData,
			stage:        StageProcessing,
			err:          sentinel,
			finalized:    true,
			wantComplete: ScanPartial,
			wantStage:    StageProcessing,
		},
		{
			name:         "unfinalized legacy handler data stays a failure",
			results:      handlerWithData,
			stage:        StageProcessing,
			err:          sentinel,
			wantComplete: ScanFailed,
			wantStage:    StageProcessing,
		},
		{
			name:         "handler without data is a failure, not partial",
			results:      handlerWithoutData,
			stage:        StageResources,
			err:          sentinel,
			wantComplete: ScanFailed,
			wantStage:    StageResources,
		},
		{
			name:         "no handler is a failure",
			results:      nil,
			stage:        StageInitialization,
			err:          sentinel,
			wantComplete: ScanFailed,
			wantStage:    StageInitialization,
		},
		{
			name:          "dry run is complete, never partial",
			results:       handlerWithoutData,
			stage:         StagePreflight,
			finalized:     true,
			wantNoResults: true,
			wantComplete:  ScanComplete,
			wantStage:     "",
		},
		{
			name:         "dry run failure without data is failed",
			results:      handlerWithoutData,
			stage:        StagePreflight,
			err:          sentinel,
			wantComplete: ScanFailed,
			wantStage:    StagePreflight,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outcome := classifyScanOutcome(tt.results, tt.stage, tt.err, tt.finalized)
			assert.Equal(t, tt.wantComplete, outcome.Completion)
			assert.Equal(t, tt.wantStage, outcome.Stage)
			if tt.wantComplete == ScanFailed {
				assert.Nil(t, outcome.Results, "a failed outcome must expose no public handler")
			} else if tt.wantNoResults {
				assert.Nil(t, outcome.Results, "a successful preflight must not expose a typed results handler")
			} else {
				assert.Same(t, tt.results, outcome.Results)
			}
			if tt.err != nil {
				assert.ErrorIs(t, outcome.Err, tt.err)
			} else {
				assert.NoError(t, outcome.Err)
			}
		})
	}
}

func TestScanWithOutcome_NilScanInfoIsFailed(t *testing.T) {
	ks := &Kubescape{}
	outcome := ks.ScanWithOutcome(context.Background(), nil, nil)
	assert.Equal(t, ScanFailed, outcome.Completion)
	assert.Equal(t, StageInitialization, outcome.Stage)
	require.ErrorContains(t, outcome.Err, "uninitialized scan parameters")
	assert.Nil(t, outcome.Results)
}

func TestScanContext_NilScanInfoKeepsCompatibilityContract(t *testing.T) {
	ks := &Kubescape{}
	results, err := ks.ScanContext(context.Background(), nil, nil)
	assert.Nil(t, results)
	require.ErrorContains(t, err, "uninitialized scan parameters")
}

// An image-scan failure is stored on the handler (SetScanError) and the
// returned error stays nil; the typed outcome must still surface it, as a
// partial result when posture data was finalized.
func TestClassifyScanOutcome_IncludesStoredImageScanError(t *testing.T) {
	handler := resultshandling.NewResultsHandler(nil, nil, nil)
	handler.SetData(&cautils.OPASessionObj{})
	stored := errors.New("image listing scheme rejected")
	handler.SetScanError(stored)

	outcome := classifyScanOutcome(handler, StageResults, nil, true)
	require.Equal(t, ScanPartial, outcome.Completion)
	require.ErrorIs(t, outcome.Err, stored)
	require.True(t, handler.IsPartial(), "stored image-scan failure must mark the handler partial")

	bare := resultshandling.NewResultsHandler(nil, nil, nil)
	bare.SetScanError(stored)
	outcome = classifyScanOutcome(bare, StageResults, nil, true)
	require.Equal(t, ScanFailed, outcome.Completion)
	require.ErrorIs(t, outcome.Err, stored)
	assert.Nil(t, outcome.Results)
}

// Streaming failures must report the stage that failed: producer errors are
// resource collection failures, evaluation errors are processing failures.
func TestStreamingFailureStage(t *testing.T) {
	assert.Equal(t, StageResources, streamingFailureStage(&opaprocessor.ResourceStreamError{Err: errors.New("list deployments denied")}))
	assert.Equal(t, StageProcessing, streamingFailureStage(errors.New("rego evaluation failed")))
}

// A partial result must carry the protection the caller asked for, and a
// failed protection must not expose the handler.
func TestProtectResults_AppliesRequestedProtectionOrClearsHandler(t *testing.T) {
	// Isolate both subtests from a HEX key in the caller's environment: setting
	// both key variables is rejected, and clearing only the passphrase would
	// leave encryption succeeding through the HEX key in the failure case.
	t.Setenv("KUBESCAPE_MASTER_KEY_HEX", "")
	newHandler := func() *resultshandling.ResultsHandler {
		h := resultshandling.NewResultsHandler(nil, nil, nil)
		h.SetData(&cautils.OPASessionObj{Metadata: &reporthandlingv2.Metadata{
			ContextMetadata: reporthandlingv2.ContextMetadata{
				RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{Repo: "private-repo", Owner: "private-owner"},
			},
		}})
		return h
	}

	t.Run("hide rewrites identities", func(t *testing.T) {
		h := newHandler()
		protected, err := protectResults(&cautils.ScanInfo{Hide: true}, h)
		require.NoError(t, err)
		require.Same(t, h, protected)
		assert.NotEqual(t, "private-repo", protected.GetData().Metadata.ContextMetadata.RepoContextMetadata.Repo)
	})

	t.Run("encryption seals the report", func(t *testing.T) {
		t.Setenv("KUBESCAPE_MASTER_KEY", "a-sufficiently-long-passphrase")
		h := newHandler()
		protected, err := protectResults(&cautils.ScanInfo{EncryptionEnabled: true}, h)
		require.NoError(t, err)
		require.NotNil(t, protected.GetData().Metadata.EncryptionMetadata)
	})

	t.Run("encryption failure exposes no handler", func(t *testing.T) {
		t.Setenv("KUBESCAPE_MASTER_KEY", "")
		h := newHandler()
		protected, err := protectResults(&cautils.ScanInfo{EncryptionEnabled: true}, h)
		require.Error(t, err)
		assert.Nil(t, protected)
	})
}
