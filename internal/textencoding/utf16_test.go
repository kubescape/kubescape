package textencoding

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeUTF16(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []byte
		want []byte
	}{
		{name: "little endian", in: []byte{0xFF, 0xFE, 'a', 0, 0xE9, 0}, want: []byte("aé")},
		{name: "big endian", in: []byte{0xFE, 0xFF, 0, 'a', 0, 0xE9}, want: []byte("aé")},
		{name: "surrogate pair", in: []byte{0xFF, 0xFE, 0x3D, 0xD8, 0x00, 0xDE}, want: []byte("\U0001F600")},
		{name: "byte order mark only", in: []byte{0xFF, 0xFE}, want: []byte{}},
		{name: "plain UTF-8", in: []byte("kind: Pod"), want: []byte("kind: Pod")},
		{name: "UTF-8 with a byte order mark is left alone", in: []byte("\xef\xbb\xbfa"), want: []byte("\xef\xbb\xbfa")},
		{name: "UTF-16 without a byte order mark is left alone", in: []byte{'a', 0}, want: []byte{'a', 0}},
		{name: "empty", in: nil, want: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeUTF16(tt.in)
			require.NoError(t, err)
			assert.Equal(t, string(tt.want), string(got))
		})
	}
}

func TestDecodeUTF16Invalid(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []byte
	}{
		{name: "half a code unit", in: []byte{0xFF, 0xFE, 'a', 0, 'b'}},
		{name: "high surrogate at the end", in: []byte{0xFF, 0xFE, 0x00, 0xD8}},
		{name: "high surrogate before a letter", in: []byte{0xFF, 0xFE, 0x00, 0xD8, 'a', 0}},
		{name: "low surrogate alone", in: []byte{0xFF, 0xFE, 0x00, 0xDC}},
		{name: "big endian high surrogate alone", in: []byte{0xFE, 0xFF, 0xD8, 0x00}},
		{name: "UTF-32LE BOM only", in: []byte{0xFF, 0xFE, 0x00, 0x00}},
		{name: "UTF-32LE text", in: []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeUTF16(tt.in)
			assert.ErrorIs(t, err, ErrInvalidUTF16)
		})
	}
}

func TestDecodeBOM(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []byte
		want []byte
	}{
		{name: "UTF-8 byte order mark", in: []byte("\xef\xbb\xbf{\"a\":1}"), want: []byte(`{"a":1}`)},
		{name: "UTF-16LE", in: []byte{0xFF, 0xFE, '{', 0, '}', 0}, want: []byte("{}")},
		{name: "UTF-16BE", in: []byte{0xFE, 0xFF, 0, '{', 0, '}'}, want: []byte("{}")},
		{name: "plain UTF-8", in: []byte(`{"a":"é"}`), want: []byte(`{"a":"é"}`)},
		{name: "only the leading UTF-8 mark is dropped", in: []byte("\xef\xbb\xbf\xef\xbb\xbfa"), want: []byte("\xef\xbb\xbfa")},
		{name: "UTF-8 mark only", in: []byte("\xef\xbb\xbf"), want: []byte{}},
		{name: "empty", in: nil, want: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeBOM(tt.in)
			require.NoError(t, err)
			assert.Equal(t, string(tt.want), string(got))
		})
	}
}

func TestDecodeBOMInvalidUTF16(t *testing.T) {
	_, err := DecodeBOM([]byte{0xFF, 0xFE, '{', 0, '}'})
	assert.ErrorIs(t, err, ErrInvalidUTF16)

	_, err = DecodeBOM([]byte{0xFF, 0xFE, 0x00, 0x00, '{', 0, 0, 0})
	assert.ErrorIs(t, err, ErrInvalidUTF16)
}

func TestEncodeLike(t *testing.T) {
	// "é" is in the BMP; "😀" needs a surrogate pair in UTF-16.
	const text = "name: café 😀\n"

	for _, tc := range []struct {
		name     string
		original []byte
	}{
		{"little endian", []byte{0xFF, 0xFE, 'a', 0x00}},
		{"big endian", []byte{0xFE, 0xFF, 0x00, 'a'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := EncodeLike(text, tc.original)
			require.NoError(t, err)
			assert.Equal(t, tc.original[:2], []byte(encoded)[:2], "keeps the original byte order mark")
			decoded, err := DecodeUTF16([]byte(encoded))
			require.NoError(t, err)
			assert.Equal(t, text, string(decoded))
		})
	}

	for _, tc := range []struct {
		name     string
		original []byte
	}{
		{"plain UTF-8", []byte("a: b\n")},
		{"UTF-8 mark", []byte{0xEF, 0xBB, 0xBF, 'a'}},
		{"empty", nil},
		{"half a UTF-16 mark", []byte{0xFF}},
		{"UTF-32LE mark", []byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0, 0, 0}},
	} {
		t.Run("unchanged for "+tc.name, func(t *testing.T) {
			encoded, err := EncodeLike(text, tc.original)
			require.NoError(t, err)
			assert.Equal(t, text, encoded)
		})
	}
}

func TestDecodeUTF16UTF32LEPrefixSaysWhy(t *testing.T) {
	// FF FE 00 00 is the UTF-32LE mark, and also a UTF-16LE mark followed by NUL.
	_, err := DecodeUTF16([]byte{0xFF, 0xFE, 0x00, 0x00, 'a', 0})
	require.ErrorIs(t, err, ErrInvalidUTF16)
	require.ErrorIs(t, err, ErrUTF32LEPrefix)
	assert.Contains(t, err.Error(), "UTF-32LE")
	assert.Contains(t, err.Error(), "first character is NUL")
}
