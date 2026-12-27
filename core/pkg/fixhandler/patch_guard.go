package fixhandler

import (
	"sort"
	"strconv"
	"strings"
)

// kustomizeTestOp is a JSON 6902 "test" operation. Unlike kustomizePatchOp it
// always writes its value, because null is how it says a field is absent.
type kustomizeTestOp struct {
	Op    string      `yaml:"op"`
	Path  string      `yaml:"path"`
	Value interface{} `yaml:"value"`
}

// guardedPatch puts in front of ops a test of what they expect to find in
// original, the manifest they were generated from. Kustomize then fails the
// build instead of overwriting a value that a later render has changed.
func guardedPatch(original map[string]interface{}, ops []kustomizePatchOp) []interface{} {
	original, ops = keepInternalAnnotations(original, ops)
	var patch []interface{}
	seen := make(map[string]bool, len(ops))
	for _, op := range ops {
		for _, guard := range patchGuards(original, op.Path) {
			if !seen[guard.Path] {
				seen[guard.Path] = true
				patch = append(patch, guard)
			}
		}
	}
	for _, op := range ops {
		patch = append(patch, op)
	}
	return patch
}

const annotationsPointer = "/metadata/annotations"

// keepInternalAnnotations adapts a patch for a manifest without annotations.
// Kustomize has given the object annotations of its own by the time it patches,
// so the map is there: a test of it as missing fails, and adding it whole would
// replace what is in it. Each annotation is added, and tested, by itself.
func keepInternalAnnotations(original map[string]interface{}, ops []kustomizePatchOp) (map[string]interface{}, []kustomizePatchOp) {
	metadata, ok := original["metadata"].(map[string]interface{})
	if !ok {
		return original, ops
	}
	if _, ok := metadata["annotations"]; ok {
		return original, ops
	}

	var rewritten []kustomizePatchOp
	for _, op := range ops {
		annotations, isMap := op.Value.(map[string]interface{})
		if op.Op != "add" || op.Path != annotationsPointer || !isMap {
			rewritten = append(rewritten, op)
			continue
		}
		keys := make([]string, 0, len(annotations))
		for key := range annotations {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			rewritten = append(rewritten, kustomizePatchOp{
				Op: "add", Path: annotationsPointer + "/" + escapeJSONPointerToken(key), Value: annotations[key],
			})
		}
	}

	withMap := make(map[string]interface{}, len(metadata)+1)
	for k, v := range metadata {
		withMap[k] = v
	}
	withMap["annotations"] = map[string]interface{}{}
	copied := make(map[string]interface{}, len(original))
	for k, v := range original {
		copied[k] = v
	}
	copied["metadata"] = withMap
	return copied, rewritten
}

// patchGuards returns the tests for the field at pointer. A field that original
// lacks is tested as null at the first key missing on the way to it. A list item
// past the end cannot be tested, so the whole list is.
//
// A patch reaches a list item by its position, so each item on the way is also
// tested to be the one that was scanned, by its name. A list whose items have no
// name of their own is tested whole.
func patchGuards(original map[string]interface{}, pointer string) []kustomizeTestOp {
	tokens := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	at := func(n int, value interface{}) kustomizeTestOp {
		return kustomizeTestOp{Op: "test", Path: "/" + strings.Join(tokens[:n], "/"), Value: value}
	}
	var guards []kustomizeTestOp

	var current interface{} = original
	for i, token := range tokens {
		switch node := current.(type) {
		case map[string]interface{}:
			value, ok := node[strings.NewReplacer("~1", "/", "~0", "~").Replace(token)]
			if !ok {
				return append(guards, at(i+1, nil))
			}
			current = value
		case []interface{}:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) {
				return append(guards, at(i, node))
			}
			name, ok := itemName(node, index)
			if !ok {
				return append(guards, at(i, node))
			}
			guard := at(i+1, name)
			guard.Path += "/name"
			guards = append(guards, guard)
			current = node[index]
		default:
			return append(guards, at(i, node))
		}
	}
	return append(guards, at(len(tokens), current))
}

// itemName returns the name of list[index] if no other item of list has it.
func itemName(list []interface{}, index int) (string, bool) {
	nameOf := func(item interface{}) string {
		fields, _ := item.(map[string]interface{})
		name, _ := fields["name"].(string)
		return name
	}
	name := nameOf(list[index])
	if name == "" {
		return "", false
	}
	for i, item := range list {
		if i != index && nameOf(item) == name {
			return "", false
		}
	}
	return name, true
}
