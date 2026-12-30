package opaprocessor

import (
	"context"
	"errors"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProcessWithStreaming_WrapsProducerError pins that an error sent by the
// asynchronous resource producer stays identifiable after streaming, so the
// caller can report it as a resource-collection failure.
func TestProcessWithStreaming_WrapsProducerError(t *testing.T) {
	scanInfo := &cautils.ScanInfo{}
	session := cautils.NewOPASessionObj(context.Background(), parityFrameworks(true), nil, scanInfo, nil)
	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)

	batchChan := make(chan *cautils.ResourceBatch)
	errChan := make(chan error, 1)
	producerErr := errors.New("list deployments forbidden")
	errChan <- producerErr

	err := opap.ProcessWithStreaming(context.Background(), batchChan, errChan, cautils.NewProgressHandler(""), 0)

	require.ErrorIs(t, err, producerErr)
	var streamErr *ResourceStreamError
	assert.ErrorAs(t, err, &streamErr)
}

// Cancellation before the resident batch arrives is a resource-collection
// failure, not a processing one.
func TestProcessWithStreaming_PreResidentCancelIsResourceError(t *testing.T) {
	scanInfo := &cautils.ScanInfo{}
	session := cautils.NewOPASessionObj(context.Background(), parityFrameworks(true), nil, scanInfo, nil)
	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	batches := make(chan *cautils.ResourceBatch)
	errs := make(chan error)

	err := opap.ProcessWithStreaming(ctx, batches, errs, cautils.NewProgressHandler(""), 0)

	require.ErrorIs(t, err, context.Canceled)
	var streamErr *ResourceStreamError
	assert.ErrorAs(t, err, &streamErr)
}
