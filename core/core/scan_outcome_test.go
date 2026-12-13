package core

import (
	"context"
	"errors"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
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
		name         string
		results      *resultshandling.ResultsHandler
		stage        ScanStage
		err          error
		wantComplete ScanCompletion
		wantStage    ScanStage
	}{
		{
			name:         "complete scan",
			results:      handlerWithData,
			stage:        StageResults,
			wantComplete: ScanComplete,
			wantStage:    "",
		},
		{
			name:         "finalized partial result keeps its stage",
			results:      handlerWithData,
			stage:        StageProcessing,
			err:          sentinel,
			wantComplete: ScanPartial,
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
			name:         "dry run is partial, never complete",
			results:      handlerWithData,
			stage:        StagePreflight,
			wantComplete: ScanPartial,
			wantStage:    StagePreflight,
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
			outcome := classifyScanOutcome(tt.results, tt.stage, tt.err)
			assert.Equal(t, tt.wantComplete, outcome.Completion)
			assert.Equal(t, tt.wantStage, outcome.Stage)
			assert.Same(t, tt.results, outcome.Results)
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
