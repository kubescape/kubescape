package jsonstream

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestObjectsLeavesOtherDocumentsToYAMLDecoders(t *testing.T) {
	tests := map[string]string{
		"object then YAML": "{\"a\":1}\n---\n{\"b\":2}\n",
		"YAML mapping":     "a: 1\n",
		"YAML sequence":    "- a\n",
		"JSON array":       "[1,2]\n",
		"empty":            "",
		"whitespace only":  " \n\t\n",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			objects, err := Objects([]byte(input))
			require.NoError(t, err)
			require.Nil(t, objects, "input is read as YAML, not as a JSON stream")
		})
	}
}

func TestObjectsReturnsASingleObjectAlone(t *testing.T) {
	// One object is not a stream, but it is the whole input, so it is read
	// either way; callers decide by the count.
	for name, input := range map[string]string{
		"no line break": `{"apiVersion":"v1","kind":"Pod"}`,
		"line break":    "{\"apiVersion\":\"v1\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			objects, err := Objects([]byte(input))
			require.NoError(t, err)
			require.Equal(t, []Object{{Data: []byte(strings.TrimSuffix(input, "\n")), Line: 1, Column: 1}}, objects)
		})
	}
}

func TestObjectsFindsConcatenatedObjects(t *testing.T) {
	input := "{\"kind\":\"Pod\",\"name\":\"a\"}\n" +
		"{\"kind\":\"Pod\",\"name\":\"b\"}\n" +
		"{\"kind\":\"Pod\",\"name\":\"c\"}\n"
	objects, err := Objects([]byte(input))
	require.NoError(t, err)
	require.Equal(t, []Object{
		{Data: []byte(`{"kind":"Pod","name":"a"}`), Line: 1, Column: 1},
		{Data: []byte(`{"kind":"Pod","name":"b"}`), Line: 2, Column: 1},
		{Data: []byte(`{"kind":"Pod","name":"c"}`), Line: 3, Column: 1},
	}, objects)
}

func TestObjectsKeepsObjectsAsWritten(t *testing.T) {
	first := "{\n  \"kind\": \"Pod\",\n  \"metadata\": {\"name\": \"a\"}\n}"
	input := first + "\n{\"kind\":\"Pod\",\"metadata\":{\"name\":\"b\"}}"
	objects, err := Objects([]byte(input))
	require.NoError(t, err)
	require.Len(t, objects, 2)
	require.Equal(t, first, string(objects[0].Data))
	require.Equal(t, 5, objects[1].Line)
	require.Equal(t, 1, objects[1].Column)
}

func TestObjectsPositionsSkipBOMAndLeadingWhitespace(t *testing.T) {
	input := "\xef\xbb\xbf\n\n  {\"kind\":\"Pod\"}\n{\"kind\":\"Pod\"}\n"
	objects, err := Objects([]byte(input))
	require.NoError(t, err)
	require.Equal(t, [][2]int{{3, 3}, {4, 1}}, positionsOf(objects))

	// The byte order mark is not text, so the first "{" starts at column 1.
	objects, err = Objects([]byte("\xef\xbb\xbf{\"kind\":\"Pod\"}\n{\"kind\":\"Pod\"}"))
	require.NoError(t, err)
	require.Equal(t, [][2]int{{1, 1}, {2, 1}}, positionsOf(objects))
}

func TestObjectsCountsEveryLineBreakOnce(t *testing.T) {
	tests := map[string]struct {
		input string
		want  [][2]int
	}{
		"LF":   {"{\"a\":1}\n{\"b\":2}\n{\"c\":3}", [][2]int{{1, 1}, {2, 1}, {3, 1}}},
		"CRLF": {"{\"a\":1}\r\n{\"b\":2}\r\n{\"c\":3}", [][2]int{{1, 1}, {2, 1}, {3, 1}}},
		"CR":   {"{\"a\":1}\r{\"b\":2}\r{\"c\":3}", [][2]int{{1, 1}, {2, 1}, {3, 1}}},
		"mixed": {
			"{\"a\":1}\r\n\n{\"b\":2}\r{\"c\":3}",
			[][2]int{{1, 1}, {3, 1}, {4, 1}},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			objects, err := Objects([]byte(test.input))
			require.NoError(t, err)
			require.Equal(t, test.want, positionsOf(objects))
		})
	}
}

func TestObjectsCountsColumnsInCharacters(t *testing.T) {
	// U+00A0 is two bytes but one character, and leading whitespace of any
	// kind is skipped before the first object.
	input := "\u00a0{\"a\":1}\n{\"b\":2}"
	objects, err := Objects([]byte(input))
	require.NoError(t, err)
	require.Equal(t, [][2]int{{1, 2}, {2, 1}}, positionsOf(objects))
}

func TestObjectsTracksAdjacentObjectsAcrossDecoderReads(t *testing.T) {
	// The first object spans multiple decoder buffers. The next object
	// starts on the same line, after multibyte characters and a literal brace.
	first := `{"message":"` + strings.Repeat("é", 4096) + `}{🙂"}`
	second := `{"kind":"Pod"}`
	input := first + second + "\r\n  {}"

	objects, err := Objects([]byte(input))
	require.NoError(t, err)
	require.Equal(t, []Object{
		{Data: []byte(first), Line: 1, Column: 1},
		{Data: []byte(second), Line: 1, Column: len([]rune(first)) + 1},
		{Data: []byte("{}"), Line: 2, Column: 3},
	}, objects)
}

func TestObjectsLetsYAMLReadOneObjectThenOtherText(t *testing.T) {
	// Only once more than one object has been read is the input taken to be a
	// JSON stream; before that, text after an object means YAML.
	objects, err := Objects([]byte("{\"a\":1}\nnot json\n"))
	require.NoError(t, err)
	require.Nil(t, objects)
}

func TestObjectsFailsOnTextAfterTheStream(t *testing.T) {
	objects, err := Objects([]byte("{\"a\":1}\n{\"b\":2}\nnot json\n"))
	require.ErrorContains(t, err, "after object 2")
	require.Len(t, objects, 2, "the objects read so far are kept for the caller to report")

	objects, err = Objects([]byte("{\"a\":1}\n{\"b\":2}\n[1,2]\n"))
	require.ErrorContains(t, err, "after object 2")
	require.ErrorContains(t, err, "not a JSON object")
	require.Len(t, objects, 2)
}

func TestObjectsReturnsCompleteObjectsBeforeTruncatedJSON(t *testing.T) {
	input := []byte(`{"a":1}
{"b":2}
{"c":3}
{"d":`)
	objects, err := Objects(input)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.ErrorContains(t, err, "after object 3")
	require.Equal(t, []Object{
		{Data: []byte(`{"a":1}`), Line: 1, Column: 1},
		{Data: []byte(`{"b":2}`), Line: 2, Column: 1},
		{Data: []byte(`{"c":3}`), Line: 3, Column: 1},
	}, objects)
}

func positionsOf(objects []Object) [][2]int {
	positions := make([][2]int, len(objects))
	for i, object := range objects {
		positions[i] = [2]int{object.Line, object.Column}
	}
	return positions
}
