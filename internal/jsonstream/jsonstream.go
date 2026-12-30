// Package jsonstream reads JSON objects written one after another, as
// `jq '.items[]'` and `jq -c` print them, in input that is otherwise read as YAML.
package jsonstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"
)

// Object is one object of a JSON stream and where it starts in the input.
type Object struct {
	Data []byte
	// Line and Column are where the object's "{" is, counted from 1 the way the
	// YAML decoders count them: a line break is "\n", "\r\n" or "\r", and a
	// column is a character, not a byte.
	Line, Column int
}

// Objects returns the objects of input that starts with "{" and holds several
// JSON values one after another. kubectl reads such input as a JSON stream and
// applies every object, while a YAML decoder reads only the first one, or fails
// on the second. Like kubectl, once more than one object has been read the input
// is taken to be a JSON stream, and anything after them that isn't a JSON object
// is an error rather than a reason to read the input as YAML. Before that it
// returns nil, and the input is read as YAML.
func Objects(input []byte) ([]Object, error) {
	input = bytes.TrimPrefix(input, []byte("\xef\xbb\xbf"))
	start := len(input) - len(bytes.TrimLeftFunc(input, unicode.IsSpace))
	if start == len(input) || input[start] != '{' {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimRightFunc(input[start:], unicode.IsSpace)))
	var objects []Object
	position := newPositions(input)
	for {
		var value json.RawMessage
		err := decoder.Decode(&value)
		if errors.Is(err, io.EOF) {
			return objects, nil
		}
		if err == nil && value[0] != '{' {
			err = errors.New("not a JSON object")
		}
		if err != nil {
			if len(objects) > 1 {
				return objects, fmt.Errorf("JSON stream, after object %d: %w", len(objects), err)
			}
			return nil, nil
		}
		// The decoder stops right after the value, so it starts len(value)
		// bytes before that: json.RawMessage holds the value as written.
		end := start + int(decoder.InputOffset())
		line, column := position.at(end - len(value))
		objects = append(objects, Object{Data: value, Line: line, Column: column})
	}
}

// positions turns byte offsets into lines and columns, moving forward only.
type positions struct {
	input               []byte
	offset              int
	line, column        int
	afterCarriageReturn bool
}

func newPositions(input []byte) *positions {
	return &positions{input: input, line: 1, column: 1}
}

func (p *positions) at(offset int) (int, int) {
	for p.offset < offset {
		r, size := utf8.DecodeRune(p.input[p.offset:])
		switch {
		case r == '\n' && p.afterCarriageReturn:
			// "\r\n" is one line break, counted at the "\r".
		case r == '\n' || r == '\r':
			p.line++
			p.column = 1
		default:
			p.column++
		}
		p.afterCarriageReturn = r == '\r'
		p.offset += size
	}
	return p.line, p.column
}
