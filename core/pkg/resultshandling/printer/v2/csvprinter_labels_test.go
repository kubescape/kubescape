package printer

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCSVLabels(t *testing.T) {
	assert.Equal(t, "", csvLabels(nil))
	assert.Equal(t, "app=web;team=a", csvLabels(map[string]string{"team": "a", "app": "web"}))
}
