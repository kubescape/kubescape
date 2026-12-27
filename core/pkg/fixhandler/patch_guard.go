package fixhandler

import (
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
	var patch []interface{}
	seen := make(map[string]bool, len(ops))
	for _, op := range ops {
		guard := patchGuard(original, op.Path)
		if !seen[guard.Path] {
			seen[guard.Path] = true
			patch = append(patch, guard)
		}
	}
	for _, op := range ops {
		patch = append(patch, op)
	}
	return patch
}

// patchGuard returns the test for the field at pointer. A field that original
// lacks is tested as null at the first key missing on the way to it. A list item
// past the end cannot be tested, so the whole list is.
func patchGuard(original map[string]interface{}, pointer string) kustomizeTestOp {
	tokens := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	at := func(n int, value interface{}) kustomizeTestOp {
		return kustomizeTestOp{Op: "test", Path: "/" + strings.Join(tokens[:n], "/"), Value: value}
	}

	var current interface{} = original
	for i, token := range tokens {
		switch node := current.(type) {
		case map[string]interface{}:
			value, ok := node[strings.NewReplacer("~1", "/", "~0", "~").Replace(token)]
			if !ok {
				return at(i+1, nil)
			}
			current = value
		case []interface{}:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) {
				return at(i, node)
			}
			current = node[index]
		default:
			return at(i, node)
		}
	}
	return at(len(tokens), current)
}
