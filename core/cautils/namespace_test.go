package cautils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNamespaceAcceptsObjects(t *testing.T) {
	tests := []struct {
		name      string
		namespace map[string]any
		want      bool
	}{
		{name: "active", namespace: map[string]any{"metadata": map[string]any{"name": "team-a"}, "status": map[string]any{"phase": "Active"}}, want: true},
		{name: "terminating", namespace: map[string]any{"metadata": map[string]any{"deletionTimestamp": "2026-01-02T03:04:05Z"}, "status": map[string]any{"phase": "Terminating"}}, want: false},
		{name: "terminating, status removed", namespace: map[string]any{"metadata": map[string]any{"deletionTimestamp": "2026-01-02T03:04:05Z"}}, want: false},
		{name: "null timestamp", namespace: map[string]any{"metadata": map[string]any{"deletionTimestamp": nil}}, want: true},
		{name: "malformed metadata", namespace: map[string]any{"metadata": "team-a"}, want: true},
		{name: "nil", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, NamespaceAcceptsObjects(tt.namespace))
		})
	}
}
