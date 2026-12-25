package xmlsafe

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsIllegalChar(t *testing.T) {
	tests := []struct {
		name string
		r    rune
		want bool
	}{
		{name: "negative value", r: -1, want: true},
		{name: "NUL", r: 0x00, want: true},
		{name: "tab", r: '\t', want: false},
		{name: "newline", r: '\n', want: false},
		{name: "carriage return", r: '\r', want: false},
		{name: "first non-whitespace C0 control", r: 0x01, want: true},
		{name: "last C0 control", r: 0x1f, want: true},
		{name: "space", r: 0x20, want: false},
		{name: "DEL", r: 0x7f, want: false},
		{name: "last before surrogates", r: 0xD7FF, want: false},
		{name: "first surrogate", r: 0xD800, want: true},
		{name: "last surrogate", r: 0xDFFF, want: true},
		{name: "first after surrogates", r: 0xE000, want: false},
		{name: "replacement character", r: 0xFFFD, want: false},
		{name: "first noncharacter", r: 0xFFFE, want: true},
		{name: "last noncharacter", r: 0xFFFF, want: true},
		{name: "first supplementary code point", r: 0x10000, want: false},
		{name: "last XML 1.0 code point", r: 0x10FFFF, want: false},
		{name: "above XML 1.0 maximum", r: 0x110000, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsIllegalChar(tt.r))
		})
	}
}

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
