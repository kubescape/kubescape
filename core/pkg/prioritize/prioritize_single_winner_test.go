package prioritize

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTrimFindingsSingleWinnerKeepsFirstExactTie(t *testing.T) {
	first := ScoredFinding{Finding: Finding{ID: "CVE-shared", LoadedReason: "first"}, Score: 10}
	second := first
	second.LoadedReason = "second"
	buffer := []ScoredFinding{first, second}
	require.Equal(t, []ScoredFinding{first}, trimFindings(buffer, 1))
	require.Zero(t, buffer[1])
}
