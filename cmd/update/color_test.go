package update

import (
	"testing"

	"github.com/jwalton/gchalk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestColorBuilder(t *testing.T) {
	t.Run("uncolored builder emits plain text without ANSI escapes", func(t *testing.T) {
		b := colorBuilder(false)
		require.NotNil(t, b)
		assert.Equal(t, "updated", b.Green("updated"))
	})

	t.Run("colored builder emits ANSI escapes when color level is supported", func(t *testing.T) {
		origLevel := gchalk.GetLevel()
		t.Cleanup(func() { gchalk.SetLevel(origLevel) })

		gchalk.SetLevel(gchalk.LevelBasic)
		b := colorBuilder(true)
		require.NotNil(t, b)
		out := b.Green("updated")
		assert.Contains(t, out, "\x1b[32m")
		assert.Contains(t, out, "updated")
	})

	t.Run("colored builder returns usable builder on platform fallback", func(t *testing.T) {
		b := colorBuilder(true)
		require.NotNil(t, b)
		assert.Contains(t, b.Green("updated"), "updated")
	})
}
