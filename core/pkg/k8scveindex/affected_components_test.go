package k8scveindex

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const outOfRange = "18446744073709551616" // 2^64: a number strconv.Atoi cannot hold

func TestParseVersionRejectsComponentsThatAreNotPlainNumbers(t *testing.T) {
	for _, in := range []string{
		"v1.",      // empty patch
		"v1..2",    // empty minor
		".1.2",     // empty major
		"v1.2.3.4", // major.minor.patch only
		"v1." + outOfRange,
		"v" + outOfRange + ".2",
	} {
		_, _, err := parseVersion(in)
		require.ErrorContains(t, err, "invalid version", in)
	}
}

func TestRangesRejectVersionsANumberCannotHold(t *testing.T) {
	// A bound the range pattern accepts but parseVersion cannot convert must
	// be rejected in every form, not saturate into a range that matches
	// everything.
	ranges := []string{
		"= v1." + outOfRange,
		">= v1." + outOfRange,
		"> v1." + outOfRange,
		"< v1." + outOfRange,
		"<= v1." + outOfRange,
		"v1." + outOfRange + " - v1.30.0",
		"v1.30.0 - v1." + outOfRange,
		"v1." + outOfRange,
	}
	for _, in := range ranges {
		_, err := parseRange(in)
		require.ErrorContains(t, err, "invalid version", in)
	}
}
