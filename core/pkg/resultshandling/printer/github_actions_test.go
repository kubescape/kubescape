package printer

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStripWorkflowControls(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "preserves clean ASCII and UTF-8",
			in:   "plain text — Ω",
			want: "plain text — Ω",
		},
		{
			name: "preserves tab, LF, and CR",
			in:   "a\tb\r\nc",
			want: "a\tb\r\nc",
		},
		{
			name: "strips NUL, BEL, ESC, and DEL",
			in:   "ns\x00-\x07-\x1b[31m-\x7fend",
			want: "ns--[31m-end",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, StripWorkflowControls(tc.in))
		})
	}
}

func TestEscapeWorkflowDataAndProperty(t *testing.T) {
	assert.Equal(t, "100%25 done%0D%0A\tnext [31m", EscapeWorkflowData("100% done\r\n\tnext \x1b[31m\x00"))
	assert.Equal(t, "comma,colon:preserved", EscapeWorkflowData("comma,colon:preserved"))

	assert.Equal(t, "a%2Cb%3Ac %25 %0D%0A [0m", EscapeWorkflowProperty("a,b:c % \r\n \x1b[0m\x7f"))
}
