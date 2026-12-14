//go:build sarif_sort_encoding_probe

package printer

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/owenrumney/go-sarif/v2/sarif"
	"github.com/stretchr/testify/require"
)

const sarifSortEncodingProbePrefix = "sort-encoding-probe-"

var evidenceProbeEncodes, locationProbeEncodes atomic.Int64

// These methods exist only in the opt-in probe binary. They count calls made
// by the actual sort paths and delegate to the normal JSON representation.
func (v sarifEvidenceFragment) MarshalJSON() ([]byte, error) {
	if strings.HasPrefix(v.RuleName, sarifSortEncodingProbePrefix) {
		evidenceProbeEncodes.Add(1)
	}
	type plain sarifEvidenceFragment
	return json.Marshal(plain(v))
}

func (v sarifLocationIdentity) MarshalJSON() ([]byte, error) {
	if strings.HasPrefix(v.URI, sarifSortEncodingProbePrefix) {
		locationProbeEncodes.Add(1)
	}
	type plain sarifLocationIdentity
	return json.Marshal(plain(v))
}

func TestSARIFSortEncodesEachKeyOnce(t *testing.T) {
	const size = 8
	rules := make([]resourcesresults.ResourceAssociatedRule, size)
	locations := make([]*sarif.Location, size)
	for i := range size {
		name := fmt.Sprintf("%s%02d", sarifSortEncodingProbePrefix, size-i)
		rules[i] = fingerprintRule(name, "", "spec.field")
		locations[i] = imageSARIFLocation(name, 1, 1)
	}
	control := fingerprintControlWithRules(rules...)

	t.Run("evidence", func(t *testing.T) {
		evidenceProbeEncodes.Store(0)
		require.Len(t, sarifEvidenceIdentity(&control), size)
		got := evidenceProbeEncodes.Load()
		t.Logf("evidence sort JSON encodes: %d for %d keys", got, size)
		require.EqualValues(t, size, got, "each key should be serialized exactly once")
	})
	t.Run("locations", func(t *testing.T) {
		locationProbeEncodes.Store(0)
		require.Len(t, sarifLocationIdentities(locations), size)
		got := locationProbeEncodes.Load()
		t.Logf("location sort JSON encodes: %d for %d keys", got, size)
		require.EqualValues(t, size, got, "each key should be serialized exactly once")
	})
}
