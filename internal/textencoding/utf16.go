// Package textencoding normalizes the encoding of user-supplied input files.
package textencoding

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"

	"golang.org/x/text/encoding/unicode"
)

// ErrInvalidUTF16 is returned for input that starts with a UTF-16 byte order mark
// but isn't valid UTF-16.
var ErrInvalidUTF16 = errors.New("invalid UTF-16 text")

// ErrUTF32LEPrefix is returned for input that starts with FF FE 00 00. That is
// the UTF-32LE byte order mark, and also a UTF-16LE mark followed by a NUL
// character, and the bytes can't tell the two apart. It wraps ErrInvalidUTF16.
var ErrUTF32LEPrefix = fmt.Errorf("%w: starts with FF FE 00 00, a UTF-32LE byte order mark or UTF-16LE text whose first character is NUL", ErrInvalidUTF16)

var (
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
	utf32LEBOM = []byte{0xFF, 0xFE, 0x00, 0x00}
)

// DecodeUTF16 returns data as UTF-8, without the byte order mark, when it starts
// with a UTF-16 one. Windows PowerShell 5.1 writes redirected output that way, so
// "kubectl get pods -o yaml > pods.yaml" produces such a file. Any other input is
// returned unchanged.
//
// Text with half a code unit or an unpaired surrogate is rejected. The x/text
// decoder would put U+FFFD in its place, silently changing a name or a value.
func DecodeUTF16(data []byte) ([]byte, error) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, utf32LEBOM):
		// UTF-32LE shares the 0xFF 0xFE prefix with UTF-16LE; reject it rather
		// than silently decoding it into NUL-padded UTF-16LE text.
		return nil, ErrUTF32LEPrefix
	case bytes.HasPrefix(data, utf16LEBOM):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, utf16BEBOM):
		order = binary.BigEndian
	default:
		return data, nil
	}
	if !wellFormed(data, order) {
		return nil, ErrInvalidUTF16
	}
	// ExpectBOM takes the byte order from the mark and drops it.
	return unicode.UTF16(unicode.LittleEndian, unicode.ExpectBOM).NewDecoder().Bytes(data)
}

// EncodeLike returns text, which is UTF-8, in UTF-16 with the byte order and
// mark of original when original starts with a UTF-16 mark, so that a file read
// with DecodeUTF16 can be written back as it was. Otherwise text is returned
// unchanged.
func EncodeLike(text string, original []byte) (string, error) {
	var order unicode.Endianness
	switch {
	case bytes.HasPrefix(original, utf32LEBOM):
		return text, nil
	case bytes.HasPrefix(original, utf16LEBOM):
		order = unicode.LittleEndian
	case bytes.HasPrefix(original, utf16BEBOM):
		order = unicode.BigEndian
	default:
		return text, nil
	}
	return unicode.UTF16(order, unicode.UseBOM).NewEncoder().String(text)
}

// wellFormed reports whether data is whole 16-bit units in which every surrogate
// is part of a high and low pair.
func wellFormed(data []byte, order binary.ByteOrder) bool {
	if len(data)%2 != 0 {
		return false
	}
	for i := 0; i < len(data); i += 2 {
		r := rune(order.Uint16(data[i:]))
		if !utf16.IsSurrogate(r) {
			continue
		}
		if i+4 > len(data) || utf16.DecodeRune(r, rune(order.Uint16(data[i+2:]))) == '\uFFFD' {
			return false
		}
		i += 2
	}
	return true
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// DecodeBOM returns data as UTF-8 without a leading byte order mark. Text that
// starts with a UTF-16 mark is decoded as DecodeUTF16 does, and a UTF-8 mark is
// dropped. Windows PowerShell 5.1 writes the former with ">" and Out-File, and
// the latter with Out-File -Encoding utf8; neither mark is part of the text,
// and encoding/json rejects both at the first byte. Any other input, including
// UTF-16 without a mark, is returned unchanged.
func DecodeBOM(data []byte) ([]byte, error) {
	data, err := DecodeUTF16(data)
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(data, utf8BOM), nil
}
