// Package openshifttemplate reads the objects of an OpenShift Template.
//
// A Template wraps the manifests of an application in its objects field, with
// references to parameters in them. It is instantiated on the client, with
// "oc process", or by the API server, so the objects are what ends up in the
// cluster and the Template itself runs nothing.
package openshifttemplate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Kind is the kind of a Template.
const Kind = "Template"

// ObjectsField is the field of a Template that holds its objects.
const ObjectsField = "objects"

// maxSubstitutedBytes limits how much the parameters and labels of one Template
// can add to its objects. A long value that is referenced many times, or many
// labels for many objects, would otherwise use up the memory. It is a variable
// for the tests.
var maxSubstitutedBytes = 64 << 20

// labelBytes is what a label in an object counts for besides its text.
const labelBytes = 64

// What a value and an object in a JSON parameter count for besides their text.
// Once decoded, an item of a list takes up to 42 bytes, and {"a":0} about 350.
const (
	valueBytes  = 64
	objectBytes = 384
)

// ErrUnknownValue is the error of an object that was read, but has a field whose
// value is only known once the Template is instantiated.
var ErrUnknownValue = errors.New("no value is known")

var errTooLarge = errors.New("the parameter values and labels add too much to the objects")

// The two reference forms, as OpenShift matches them. A "${{NAME}}" counts only
// if it is the whole string, and stands for a value that isn't a string.
var (
	stringReference    = regexp.MustCompile(`\$\{([a-zA-Z0-9_]+?)\}`)
	nonStringReference = regexp.MustCompile(`^\$\{\{([a-zA-Z0-9_]+)\}\}$`)
)

// Is reports whether obj is an OpenShift Template. Templates written for
// OpenShift before 3.6 have apiVersion v1, a version in which Kubernetes has no
// such kind.
func Is(obj map[string]any) bool {
	if kind, _ := obj["kind"].(string); kind != Kind {
		return false
	}
	apiVersion, _ := obj["apiVersion"].(string)
	return apiVersion == "v1" || strings.HasPrefix(apiVersion, "template.openshift.io/")
}

// Object is one entry of a Template's objects.
type Object struct {
	// Object is the entry as it is instantiated, or nil if it can't be read.
	Object map[string]any
	// Err says why the entry can't be read, or which of its fields have no
	// known value.
	Err error
}

// parameter is what is known about the value of a parameter.
type parameter struct {
	value string
	// known is false for a value that is only there once the Template is
	// instantiated: one that is generated, or that the user has to give.
	known bool
}

// Objects returns the objects of a Template, one for each entry and in the same
// order, as they are instantiated with the default values of its parameters:
//
//   - References to a parameter are replaced. One whose value isn't known keeps
//     its text, as does one to a name that isn't a parameter.
//   - The labels of the Template are added to each object.
//   - A namespace that is written out is removed, since OpenShift creates the
//     object in the project the Template is instantiated in. One that comes from
//     a parameter stays.
//
// The Template isn't changed, and shares nothing that can change with the
// result. The same Template always gives the same objects and errors.
func Objects(template map[string]any) ([]Object, error) {
	objects, _, err := instantiate(template)
	return objects, err
}

// instantiate is Objects, and also returns the names of the fields whose key has
// references, by that key.
func instantiate(template map[string]any) ([]Object, fieldNames, error) {
	entries, ok := template[ObjectsField].([]any)
	if !ok {
		if template[ObjectsField] == nil {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("%s.%s must be an array", Kind, ObjectsField)
	}
	parameters, err := readParameters(template["parameters"])
	if err != nil {
		return nil, nil, err
	}
	s := &substitution{parameters: parameters, left: maxSubstitutedBytes, names: fieldNames{}}

	if template["labels"] != nil {
		value, err := s.value(template["labels"])
		if err != nil {
			return nil, nil, fmt.Errorf("%s.labels: %w", Kind, err)
		}
		if s.labels, ok = value.(map[string]any); !ok {
			return nil, nil, fmt.Errorf("%s.labels must be a mapping", Kind)
		}
		text, _ := json.Marshal(s.labels)
		s.labelsSize = len(text) + labelBytes*len(s.labels)
	}

	objects := make([]Object, len(entries))
	for i, entry := range entries {
		object, err := s.object(entry)
		if err != nil {
			err = fmt.Errorf("%s.%s[%d]: %w", Kind, ObjectsField, i, err)
		}
		objects[i] = Object{Object: object, Err: err}
	}
	return objects, s.names, nil
}

func readParameters(value any) (map[string]parameter, error) {
	if value == nil {
		return nil, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s.parameters must be an array", Kind)
	}
	parameters := make(map[string]parameter, len(list))
	for i, item := range list {
		fields, _ := item.(map[string]any)
		name, _ := fields["name"].(string)
		if name == "" {
			return nil, fmt.Errorf("%s.parameters[%d] has no name", Kind, i)
		}
		text := scalarText(fields["value"])
		generate, _ := fields["generate"].(string)
		required, _ := fields["required"].(bool)
		// An optional parameter without a value is empty.
		parameters[name] = parameter{value: text, known: text != "" || (generate == "" && !required)}
	}
	return parameters, nil
}

// scalarText returns the text of a parameter value. The field is a string, but
// "value: 3" without quotes is a common slip, and its meaning is clear.
func scalarText(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

// substitution replaces the parameter references in the objects of a Template.
type substitution struct {
	parameters map[string]parameter
	labels     map[string]any
	labelsSize int        // what labels add to an object
	left       int        // what can still be added
	names      fieldNames // of the fields read so far
	// unknown has the parameters without a known value that stand for a whole
	// value of the current object that isn't a string.
	unknown []string
}

func (s *substitution) object(entry any) (map[string]any, error) {
	original, ok := entry.(map[string]any)
	if !ok {
		return nil, errors.New("not a Kubernetes object")
	}
	s.unknown = nil
	value, err := s.value(original)
	if err != nil {
		return nil, err
	}
	object := value.(map[string]any)

	originalMetadata, _ := original["metadata"].(map[string]any)
	metadata, _ := object["metadata"].(map[string]any)
	if namespace, ok := originalMetadata["namespace"].(string); ok && !stringReference.MatchString(namespace) && !nonStringReference.MatchString(namespace) {
		delete(metadata, "namespace")
	}
	if err := s.addLabels(object); err != nil {
		return nil, err
	}
	if len(s.unknown) > 0 {
		// The object is still read. Only what depends on these fields isn't.
		return object, fmt.Errorf("%w for %s", ErrUnknownValue, strings.Join(s.unknown, ", "))
	}
	return object, nil
}

// addLabels adds the labels of the Template, which win over those of the object.
func (s *substitution) addLabels(object map[string]any) error {
	if len(s.labels) == 0 {
		return nil
	}
	if err := s.add(s.labelsSize); err != nil {
		return err
	}
	if object["metadata"] == nil {
		object["metadata"] = map[string]any{}
	}
	metadata, ok := object["metadata"].(map[string]any)
	if !ok {
		return errors.New("metadata must be a mapping")
	}
	if metadata["labels"] == nil {
		metadata["labels"] = map[string]any{}
	}
	own, ok := metadata["labels"].(map[string]any)
	if !ok {
		return errors.New("metadata.labels must be a mapping")
	}
	maps.Copy(own, s.labels)
	return nil
}

// value returns a copy of a decoded YAML or JSON value with the references in
// its strings and keys replaced.
func (s *substitution) value(value any) (any, error) {
	switch v := value.(type) {
	case string:
		return s.text(v)
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			replaced, err := s.value(item)
			if err != nil {
				return nil, err
			}
			items[i] = replaced
		}
		return items, nil
	case map[string]any:
		fields := make(map[string]any, len(v))
		// In order, since an object that can't be read has still used up a part
		// of what the values may add, and how much decides about the next ones.
		for _, key := range slices.Sorted(maps.Keys(v)) {
			name, err := s.references(key)
			if err != nil {
				return nil, err
			}
			if _, exists := fields[name]; exists {
				// The name can have the value of a secret parameter in it.
				return nil, errors.New("two fields have the same name once the parameters are replaced")
			}
			if name != key {
				s.names[key] = name
			}
			if fields[name], err = s.value(v[key]); err != nil {
				return nil, err
			}
		}
		return fields, nil
	}
	return value, nil
}

// text returns what a string stands for.
func (s *substitution) text(text string) (any, error) {
	match := nonStringReference.FindStringSubmatch(text)
	if match == nil {
		return s.references(text)
	}
	parameter, ok := s.parameters[match[1]]
	if !ok {
		return text, nil
	}
	if !parameter.known {
		s.unknown = append(s.unknown, text)
		return text, nil
	}
	if err := s.add(len(parameter.value)); err != nil {
		return nil, err
	}
	// OpenShift keeps a value that isn't JSON as a string.
	if !json.Valid([]byte(parameter.value)) {
		return parameter.value, nil
	}
	if err := s.addDecoded(parameter.value); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(parameter.value)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return goNumbers(value), nil
}

// references replaces each "${NAME}" in text.
func (s *substitution) references(text string) (string, error) {
	matches := stringReference.FindAllStringSubmatchIndex(text, -1)
	if matches == nil {
		return text, nil
	}
	var b strings.Builder
	last := 0
	for _, match := range matches {
		parameter, ok := s.parameters[text[match[2]:match[3]]]
		if !ok || !parameter.known {
			continue
		}
		if err := s.add(len(parameter.value)); err != nil {
			return "", err
		}
		b.WriteString(text[last:match[0]])
		b.WriteString(parameter.value)
		last = match[1]
	}
	b.WriteString(text[last:])
	return b.String(), nil
}

// addDecoded adds what a valid JSON text takes once it is decoded, besides the
// text. It doesn't decode it, since that could already be too much: each value
// but the first follows a bracket or a comma.
func (s *substitution) addDecoded(text string) error {
	inString := false
	for i := 0; i < len(text); i++ {
		size := 0
		switch c := text[i]; {
		case c == '"':
			inString = !inString
		case inString:
			if c == '\\' {
				i++
			}
		case c == '{':
			size = objectBytes + valueBytes
		case c == '[', c == ',':
			size = valueBytes
		}
		if err := s.add(size); err != nil {
			return err
		}
	}
	return nil
}

func (s *substitution) add(size int) error {
	if s.left -= size; s.left < 0 {
		return errTooLarge
	}
	return nil
}

// goNumbers gives the numbers in a decoded JSON value the types yaml.v3 gives
// them, without rounding an integer.
func goNumbers(value any) any {
	switch v := value.(type) {
	case []any:
		for i, item := range v {
			v[i] = goNumbers(item)
		}
	case map[string]any:
		for key, item := range v {
			v[key] = goNumbers(item)
		}
	case json.Number:
		if i, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return i
		}
		if u, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
			return u
		}
		f, _ := v.Float64() // infinite beyond the range, which the loader reports
		return f
	}
	return value
}

// Fields translates fields, paths in template, to paths in the objects that
// Objects returns for it, in the same order. A field that gets its value from a
// parameter is included if the parameter is in fields, and the labels of the
// Template are fields of every object. A path has the keys as they are in the
// instantiated object. It is not empty.
func Fields(template map[string]any, fields [][]any) [][][]any {
	// The keys come from the objects, so there is none that fits in an object
	// and not in a path.
	objects, keys, err := instantiate(template)
	translated := make([][][]any, len(objects))
	if err != nil {
		return translated
	}
	entries, _ := template[ObjectsField].([]any)

	names := map[string]bool{}
	var labels [][]any
	list, _ := template["parameters"].([]any)
	for _, field := range fields {
		switch {
		case len(field) == 0:
		case field[0] == ObjectsField && len(field) > 2:
			if i, ok := field[1].(int); ok && i < len(entries) {
				translated[i] = append(translated[i], keys.path(field[2:]))
			}
		case field[0] == "labels":
			labels = append(labels, keys.path(append([]any{"metadata"}, field...)))
		case field[0] == "parameters":
			for i, item := range list {
				if len(field) > 1 && field[1] != i {
					continue
				}
				parameter, _ := item.(map[string]any)
				name, _ := parameter["name"].(string)
				names[name] = true
			}
		}
	}
	if len(names) > 0 {
		labels = append(labels, keys.fieldsWith(template["labels"], []any{"metadata", "labels"}, names)...)
		for i, entry := range entries {
			translated[i] = append(translated[i], keys.fieldsWith(entry, nil, names)...)
		}
	}
	for i := range translated {
		translated[i] = append(translated[i], labels...)
	}
	return translated
}

// fieldNames has the names of fields in the instantiated objects by their key in
// the Template, if that has references that were replaced.
type fieldNames map[string]string

func (n fieldNames) of(key string) string {
	if name, ok := n[key]; ok {
		return name
	}
	return key
}

// path returns a path with its keys replaced by the names of the fields.
func (n fieldNames) path(path []any) []any {
	replaced := slices.Clone(path)
	for i, element := range path {
		if key, ok := element.(string); ok {
			replaced[i] = n.of(key)
		}
	}
	return replaced
}

// fieldsWith returns the paths of the fields below value, which is at path,
// that refer to one of the named parameters.
func (n fieldNames) fieldsWith(value any, path []any, names map[string]bool) [][]any {
	var found [][]any
	switch v := value.(type) {
	case string:
		if refersTo(v, names) && len(path) > 0 {
			found = append(found, slices.Clone(path))
		}
	case []any:
		for i, item := range v {
			found = append(found, n.fieldsWith(item, append(path, i), names)...)
		}
	case map[string]any:
		for key, item := range v {
			below := append(path, n.of(key))
			if !refersTo(key, names) {
				found = append(found, n.fieldsWith(item, below, names)...)
				continue
			}
			// The name of the field is sensitive, so the mapping it is in
			// is taken. An object as a whole can't, so there it is the
			// value of the field.
			if len(path) > 0 {
				found = append(found, slices.Clone(path))
			} else {
				found = append(found, slices.Clone(below))
			}
		}
	}
	return found
}

// refersTo reports whether a string or key refers to one of the parameters.
func refersTo(text string, names map[string]bool) bool {
	if match := nonStringReference.FindStringSubmatch(text); match != nil {
		return names[match[1]]
	}
	for _, match := range stringReference.FindAllStringSubmatch(text, -1) {
		if names[match[1]] {
			return true
		}
	}
	return false
}
