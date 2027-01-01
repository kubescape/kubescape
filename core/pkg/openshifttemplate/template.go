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
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Kind is the kind of a Template.
const Kind = "Template"

// ObjectsField is the field of a Template that holds its objects.
const ObjectsField = "objects"

// maxSubstitutedBytes limits how much text the parameters of one Template can
// add to its objects. A long value that is referenced many times would
// otherwise use up the memory. It is a variable for the tests.
var maxSubstitutedBytes = 64 << 20

// ErrUnknownValue is the error of an object that was read, but has a field whose
// value is only known once the Template is instantiated.
var ErrUnknownValue = errors.New("no value is known")

var errTooLarge = errors.New("the parameter values add too much text to the objects")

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
// result.
func Objects(template map[string]any) ([]Object, error) {
	entries, ok := template[ObjectsField].([]any)
	if !ok {
		if template[ObjectsField] == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("%s.%s must be an array", Kind, ObjectsField)
	}
	parameters, err := readParameters(template["parameters"])
	if err != nil {
		return nil, err
	}
	s := &substitution{parameters: parameters, left: maxSubstitutedBytes}

	var labels map[string]any
	if template["labels"] != nil {
		value, err := s.value(template["labels"])
		if err != nil {
			return nil, fmt.Errorf("%s.labels: %w", Kind, err)
		}
		if labels, ok = value.(map[string]any); !ok {
			return nil, fmt.Errorf("%s.labels must be a mapping", Kind)
		}
	}

	objects := make([]Object, len(entries))
	for i, entry := range entries {
		object, err := s.object(entry, labels)
		if err != nil {
			err = fmt.Errorf("%s.%s[%d]: %w", Kind, ObjectsField, i, err)
		}
		objects[i] = Object{Object: object, Err: err}
	}
	return objects, nil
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
	left       int // bytes that values may still add
	// unknown has the parameters without a known value that stand for a whole
	// value of the current object that isn't a string.
	unknown []string
}

func (s *substitution) object(entry any, labels map[string]any) (map[string]any, error) {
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
	if err := addLabels(object, labels); err != nil {
		return nil, err
	}
	if len(s.unknown) > 0 {
		// The object is still read. Only what depends on these fields isn't.
		return object, fmt.Errorf("%w for %s", ErrUnknownValue, strings.Join(s.unknown, ", "))
	}
	return object, nil
}

// addLabels adds the labels of the Template, which win over those of the object.
func addLabels(object, labels map[string]any) error {
	if len(labels) == 0 {
		return nil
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
	for name, value := range labels {
		own[name] = value
	}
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
		for key, item := range v {
			name, err := s.references(key)
			if err != nil {
				return nil, err
			}
			if _, exists := fields[name]; exists {
				return nil, fmt.Errorf("two fields are named %q once the parameters are replaced", name)
			}
			if fields[name], err = s.value(item); err != nil {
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
	entries, _ := template[ObjectsField].([]any)
	translated := make([][][]any, len(entries))
	parameters, err := readParameters(template["parameters"])
	if err != nil {
		return translated
	}
	s := &substitution{parameters: parameters, left: maxSubstitutedBytes}

	names := map[string]bool{}
	var labels [][]any
	list, _ := template["parameters"].([]any)
	for _, field := range fields {
		switch {
		case len(field) == 0:
		case field[0] == ObjectsField && len(field) > 2:
			if i, ok := field[1].(int); ok && i < len(entries) {
				translated[i] = append(translated[i], s.path(field[2:]))
			}
		case field[0] == "labels":
			labels = append(labels, s.path(append([]any{"metadata"}, field...)))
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
		labels = append(labels, s.fieldsWith(template["labels"], []any{"metadata", "labels"}, names)...)
		for i, entry := range entries {
			translated[i] = append(translated[i], s.fieldsWith(entry, nil, names)...)
		}
	}
	for i := range translated {
		translated[i] = append(translated[i], labels...)
	}
	return translated
}

// path returns a path with the references in its keys replaced.
func (s *substitution) path(path []any) []any {
	replaced := make([]any, len(path))
	for i, element := range path {
		replaced[i] = element
		if key, ok := element.(string); ok {
			if name, err := s.references(key); err == nil {
				replaced[i] = name
			}
		}
	}
	return replaced
}

// fieldsWith returns the paths of the fields below value, which is at path,
// that refer to one of the named parameters.
func (s *substitution) fieldsWith(value any, path []any, names map[string]bool) [][]any {
	var found [][]any
	switch v := value.(type) {
	case string:
		if refersTo(v, names) && len(path) > 0 {
			found = append(found, slices.Clone(path))
		}
	case []any:
		for i, item := range v {
			found = append(found, s.fieldsWith(item, append(path, i), names)...)
		}
	case map[string]any:
		for key, item := range v {
			name, err := s.references(key)
			if err != nil {
				name = key
			}
			below := append(path, name)
			if !refersTo(key, names) {
				found = append(found, s.fieldsWith(item, below, names)...)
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
