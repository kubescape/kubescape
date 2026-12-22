package xmlsafe

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSanitize(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty string", input: "", want: ""},
		{name: "clean string untouched", input: "Clean control name - C-0001", want: "Clean control name - C-0001"},
		{name: "valid whitespace preserved", input: "tab\tnewline\ncarriage\rreturn", want: "tab\tnewline\ncarriage\rreturn"},
		{name: "illegal C0 controls stripped", input: "null\x00bell\x07esc\x1btest", want: "nullbellesctest"},
		{name: "run of C0 controls stripped", input: "hello\x00\x01\x08\x0b\x0c\x0e\x1f world", want: "hello world"},
		{name: "noncharacters stripped", input: "use\ufffethis\uffffversion", want: "usethisversion"},
		{name: "DEL preserved", input: "del:\x7f-char", want: "del:\x7f-char"},
		{name: "replacement character preserved", input: "replacement:\ufffd-char", want: "replacement:\ufffd-char"},
		{name: "unicode preserved", input: "unicode: 🚀 ✓ 测试", want: "unicode: 🚀 ✓ 测试"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Sanitize(tt.input))
		})
	}
}
