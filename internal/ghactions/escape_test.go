package ghactions

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStripControlChars(t *testing.T) {
	assert.Equal(t, "plain text", StripControlChars("plain text"))
	assert.Equal(t, "keep\ttab\rand\nnewline", StripControlChars("keep\ttab\rand\nnewline"))
	assert.Equal(t, "api[2K", StripControlChars("api\x1b[2K\x00"))
	assert.Equal(t, "app", StripControlChars("app\x07\x7f"))
}

func TestEscapeWorkflowData(t *testing.T) {
	in := "msg\x00with\x1b[2K\x07\x7f\r\nlines and 100% done,ok:yes"
	got := EscapeWorkflowData(in)
	assert.Equal(t, "msgwith[2K%0D%0Alines and 100%25 done,ok:yes", got)
}

func TestEscapeWorkflowProperty(t *testing.T) {
	in := "prop:name,with\x00\x1b[2K\x07\x7f\nline and %"
	got := EscapeWorkflowProperty(in)
	assert.Equal(t, "prop%3Aname%2Cwith[2K%0Aline and %25", got)
}
