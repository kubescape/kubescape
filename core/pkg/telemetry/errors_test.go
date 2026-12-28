package telemetry

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

type privateError struct{}

func (privateError) Error() string     { return "listing of acme failed" }
func (privateError) TraceText() string { return "listing failed" }

func TestTraceError(t *testing.T) {
	private, other := privateError{}, errors.New("severity threshold exceeded")
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"private", private, "listing failed"},
		{"wrapped", fmt.Errorf("acme: %w", private), "listing failed"},
		{"joined", errors.Join(other, private), "severity threshold exceeded\nlisting failed"},
		{"nested join", errors.Join(errors.Join(other, private), other), "severity threshold exceeded\nlisting failed\nseverity threshold exceeded"},
		{"wrapped join", fmt.Errorf("acme: %w", errors.Join(private, other)), "listing failed\nseverity threshold exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, TraceError(tc.err).Error())
		})
	}
	assert.Same(t, other, TraceError(other), "any other error is recorded as it is")
	assert.NoError(t, TraceError(nil))
}
