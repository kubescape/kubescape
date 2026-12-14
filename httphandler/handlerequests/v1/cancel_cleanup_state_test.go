package v1

import (
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFailedCancellationCleanupBlocksOnlyAffectedResults(t *testing.T) {
	s := newServerState()
	const affected = "affected"
	cleanupErr := errors.New("cleanup failed")
	assert.Equal(t, scanOutcomeCancelled, s.finish(affected, scanOutcomeCancelled, "", func() error {
		return cleanupErr
	}).outcome)
	assert.False(t, s.isBusy(affected))
	assert.True(t, s.blocksResults(affected))

	const cleaned = "cleaned"
	s.finish(cleaned, scanOutcomeCancelled, "", func() error { return nil })
	assert.False(t, s.blocksResults(cleaned))

	for i := range maxScanOutcomes {
		id := strconv.Itoa(i)
		s.finish(id, scanOutcomeSucceeded, "", nil)
		assert.False(t, s.blocksResults(id))
	}
	_, known := s.outcome(affected)
	assert.False(t, known)
	assert.True(t, s.blocksResults(affected), "status eviction must not make a retained artifact eligible")
}
