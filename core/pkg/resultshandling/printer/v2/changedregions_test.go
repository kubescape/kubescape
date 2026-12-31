package printer

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/sergi/go-diff/diffmatchpatch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wholeFileRegions compares the whole text.
func wholeFileRegions(before, after string) []fixRegion {
	dmp := diffmatchpatch.New()
	return diffRegions(dmp, dmp.DiffMain(before, after, false), before)
}

// TestChangedRegionsMatchWholeFile compares only the lines around a change and
// the whole file. Repeated lines let an edit move, as an added line can equal
// its neighbors.
func TestChangedRegionsMatchWholeFile(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed keeps this test reproducible.
	lines := []string{"a: 1", "a: 1", "  a: 1", "- b", "", "---", "é: ü", "日本: 語", "c: true\r", "x: \"a+b%\t\""}
	text := func(count int) string {
		picked := make([]string, count)
		for i := range picked {
			picked[i] = lines[random.IntN(len(lines))]
		}
		return strings.Join(picked, "\n")
	}
	changed := 0
	for range 20000 {
		head, tail := text(random.IntN(12)), text(random.IntN(12))
		if random.IntN(2) == 0 {
			head, tail = head+"\n", "\n"+tail
		}
		before := head + text(random.IntN(4)) + tail
		after := head + text(random.IntN(4)) + tail
		if before != after {
			changed++
		}
		require.Equal(t, wholeFileRegions(before, after), changedRegions(before, after), "%q -> %q", before, after)
	}
	assert.Greater(t, changed, 10000)
}

func TestCommonPrefixAndSuffix(t *testing.T) {
	for _, length := range []int{0, 1, compareBlock - 1, compareBlock, compareBlock + 1, 3 * compareBlock} {
		same := strings.Repeat("x", length)
		assert.Equal(t, length, commonPrefix(same, same))
		assert.Equal(t, length, commonSuffix(same, same))
		assert.Equal(t, length, commonPrefix(same+"a", same+"b"))
		assert.Equal(t, length, commonSuffix("a"+same, "b"+same))
	}
}
