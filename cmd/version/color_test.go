package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestColorBuilder(t *testing.T) {
	t.Run("uncolored builder emits plain text without ANSI escapes", func(t *testing.T) {
		b := colorBuilder(false)
		require.NotNil(t, b)
		assert.Equal(t, "v4.0.0", b.Green("v4.0.0"))
	})

	t.Run("colored builder returns usable builder", func(t *testing.T) {
		b := colorBuilder(true)
		require.NotNil(t, b)
		assert.Contains(t, b.Green("v4.0.0"), "v4.0.0")
	})
}
