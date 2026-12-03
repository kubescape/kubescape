package pathparse

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"reflect"
	"strconv"
	"unicode/utf8"
)

const maxNormalizeDepth = 256

// NormalizeForPathExtraction converts obj into a tree built entirely from
// encoding/json's generic decoding types (map[string]any, []any, json.Number,
// string, bool, nil). Earlier processing stages (such as workload.GetContainers())
// can leave typed Go structs in place of plain maps/slices; normalizing the
// tree makes it walkable uniformly.
//
// Numbers are converted to json.Number rather than float64 so large integers
// keep their literal digits when rendered. When obj already consists solely of
// generic JSON types, it is returned directly without a JSON marshal/decode
// round-trip; only non-generic subtrees (such as typed structs or typed slices)
// fall back to JSON round-tripping.
func NormalizeForPathExtraction(obj map[string]any) map[string]any {
	if obj == nil || isNormalizedMap(obj, 0) {
		return obj
	}
	norm, _, err := normalizeMap(obj, 0)
	if err != nil {
		return obj
	}
	return norm
}

func isNormalizedMap(val map[string]any, depth int) bool {
	if depth > maxNormalizeDepth {
		return false
	}
	for k, child := range val {
		if !utf8.ValidString(k) || !isNormalizedValue(child, depth+1) {
			return false
		}
	}
	return true
}

func isNormalizedValue(v any, depth int) bool {
	if depth > maxNormalizeDepth {
		return false
	}
	switch val := v.(type) {
	case nil, bool:
		return true
	case string:
		return utf8.ValidString(val)
	case json.Number:
		return isValidJSONNumber(string(val))
	case map[string]any:
		if val == nil {
			return false
		}
		return isNormalizedMap(val, depth)
	case []any:
		if val == nil {
			return false
		}
		for _, child := range val {
			if !isNormalizedValue(child, depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func normalizeMap(val map[string]any, depth int) (map[string]any, bool, error) {
	var out map[string]any
	for k, child := range val {
		if !utf8.ValidString(k) {
			norm, _, err := jsonRoundTripValue(val)
			if err != nil {
				return nil, false, err
			}
			m, ok := norm.(map[string]any)
			if !ok {
				return nil, false, &json.UnmarshalTypeError{Value: "object", Type: reflect.TypeOf(val)}
			}
			return m, true, nil
		}
		normChild, childChanged, err := normalizeValue(child, depth+1)
		if err != nil {
			return nil, false, err
		}
		if childChanged && out == nil {
			out = make(map[string]any, len(val))
			maps.Copy(out, val)
		}
		if out != nil && childChanged {
			out[k] = normChild
		}
	}
	if out != nil {
		return out, true, nil
	}
	return val, false, nil
}

func normalizeValue(v any, depth int) (any, bool, error) {
	if depth > maxNormalizeDepth {
		return jsonRoundTripValue(v)
	}
	switch val := v.(type) {
	case nil, bool:
		return val, false, nil
	case string:
		if utf8.ValidString(val) {
			return val, false, nil
		}
		return jsonRoundTripValue(val)
	case json.Number:
		if val == "" {
			return json.Number("0"), true, nil
		}
		if isValidJSONNumber(string(val)) {
			return val, false, nil
		}
		return jsonRoundTripValue(val)
	case int:
		return json.Number(strconv.FormatInt(int64(val), 10)), true, nil
	case int8:
		return json.Number(strconv.FormatInt(int64(val), 10)), true, nil
	case int16:
		return json.Number(strconv.FormatInt(int64(val), 10)), true, nil
	case int32:
		return json.Number(strconv.FormatInt(int64(val), 10)), true, nil
	case int64:
		return json.Number(strconv.FormatInt(val, 10)), true, nil
	case uint:
		return json.Number(strconv.FormatUint(uint64(val), 10)), true, nil
	case uint8:
		return json.Number(strconv.FormatUint(uint64(val), 10)), true, nil
	case uint16:
		return json.Number(strconv.FormatUint(uint64(val), 10)), true, nil
	case uint32:
		return json.Number(strconv.FormatUint(uint64(val), 10)), true, nil
	case uint64:
		return json.Number(strconv.FormatUint(val, 10)), true, nil
	case float32:
		return normalizeFloat32(val)
	case float64:
		return normalizeFloat64(val)
	case map[string]any:
		if val == nil {
			return nil, true, nil
		}
		return normalizeMap(val, depth)
	case []any:
		if val == nil {
			return nil, true, nil
		}
		var out []any
		for i, child := range val {
			normChild, changed, err := normalizeValue(child, depth+1)
			if err != nil {
				return nil, false, err
			}
			if changed && out == nil {
				out = make([]any, len(val))
				copy(out, val)
			}
			if out != nil && changed {
				out[i] = normChild
			}
		}
		if out != nil {
			return out, true, nil
		}
		return val, false, nil
	default:
		return jsonRoundTripValue(v)
	}
}

func normalizeFloat32(f float32) (any, bool, error) {
	f64 := float64(f)
	if math.IsNaN(f64) || math.IsInf(f64, 0) {
		return nil, false, &json.UnsupportedValueError{Value: reflect.ValueOf(f), Str: strconv.FormatFloat(f64, 'g', -1, 32)}
	}
	if f == 0 {
		if math.Signbit(f64) {
			return json.Number("-0"), true, nil
		}
		return json.Number("0"), true, nil
	}
	abs := float32(math.Abs(f64))
	if abs >= float32(1e-6) && abs < float32(1e21) {
		return json.Number(strconv.FormatFloat(f64, 'f', -1, 32)), true, nil
	}
	return jsonRoundTripValue(f)
}

func normalizeFloat64(f float64) (any, bool, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false, &json.UnsupportedValueError{Value: reflect.ValueOf(f), Str: strconv.FormatFloat(f, 'g', -1, 64)}
	}
	if f == 0 {
		if math.Signbit(f) {
			return json.Number("-0"), true, nil
		}
		return json.Number("0"), true, nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return json.Number(strconv.FormatFloat(f, 'f', -1, 64)), true, nil
	}
	return jsonRoundTripValue(f)
}

// isValidJSONNumber mirrors encoding/json's RFC 8259 number literal validation.
func isValidJSONNumber(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	switch {
	case s[0] == '0':
		s = s[1:]
	case '1' <= s[0] && s[0] <= '9':
		s = s[1:]
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
	default:
		return false
	}
	if len(s) > 0 && s[0] == '.' {
		s = s[1:]
		if s == "" || s[0] < '0' || s[0] > '9' {
			return false
		}
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
	}
	if len(s) > 0 && (s[0] == 'e' || s[0] == 'E') {
		s = s[1:]
		if s != "" && (s[0] == '+' || s[0] == '-') {
			s = s[1:]
		}
		if s == "" || s[0] < '0' || s[0] > '9' {
			return false
		}
		for len(s) > 0 && '0' <= s[0] && s[0] <= '9' {
			s = s[1:]
		}
	}
	return s == ""
}

func jsonRoundTripValue(v any) (any, bool, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, false, err
	}
	return normalized, true, nil
}

// ResolveSegments walks obj along segments and returns the value found there.
func ResolveSegments(obj map[string]any, segments []Segment) (any, bool) {
	var cur any = obj
	for _, seg := range segments {
		switch v := cur.(type) {
		case map[string]any:
			next, ok := v[seg.Key]
			if !ok {
				return nil, false
			}
			if seg.Index >= 0 {
				elem, ok := IndexList(next, seg.Index)
				if !ok {
					return nil, false
				}
				cur = elem
			} else {
				cur = next
			}
		default:
			if seg.Key != "" {
				return nil, false
			}
			elem, ok := IndexList(v, seg.Index)
			if !ok {
				return nil, false
			}
			cur = elem
		}
	}
	return cur, true
}

// IndexList returns the element at index i of a slice.
func IndexList(v any, i int) (any, bool) {
	if i < 0 {
		return nil, false
	}
	switch arr := v.(type) {
	case []any:
		if i >= len(arr) {
			return nil, false
		}
		return arr[i], true
	case []map[string]any:
		if i >= len(arr) {
			return nil, false
		}
		return arr[i], true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice || i >= rv.Len() {
		return nil, false
	}
	return rv.Index(i).Interface(), true
}

// AnyToString converts a value to its string representation for evidence display.
func AnyToString(v any) (string, bool) {
	switch val := v.(type) {
	case nil:
		return "null", true
	case bool:
		return strconv.FormatBool(val), true
	case string:
		if val == "" {
			return `""`, true
		}
		return val, true
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10), true
		}
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case int:
		return strconv.Itoa(val), true
	case int32:
		return strconv.FormatInt(int64(val), 10), true
	case int64:
		return strconv.FormatInt(val, 10), true
	case uint:
		return strconv.FormatUint(uint64(val), 10), true
	case uint32:
		return strconv.FormatUint(uint64(val), 10), true
	case uint64:
		return strconv.FormatUint(val, 10), true
	case json.Number:
		return val.String(), true
	case map[string]any, []any:
		b, err := json.Marshal(val)
		if err != nil {
			return "", false
		}
		return string(b), true
	default:
		return "", false
	}
}

// ExtractRawValue resolves path against obj and formats the resulting value as
// text without redaction or masking. Callers must ensure obj has been
// normalized via NormalizeForPathExtraction when typed Go structs may be present.
func ExtractRawValue(obj map[string]any, path string) (string, bool) {
	val, _, ok := ExtractRawValueResolved(obj, path)
	return val, ok
}

// ExtractRawValueResolved resolves path against obj and returns its formatted text representation,
// whether the resolved value in the resource object was a structured object/list (map or slice)
// rather than a scalar, and whether the path resolved successfully.
func ExtractRawValueResolved(obj map[string]any, path string) (string, bool, bool) {
	if len(obj) == 0 || path == "" {
		return "", false, false
	}
	segments, err := ParsePath(path)
	if err != nil || len(segments) == 0 {
		return "", false, false
	}
	cur, ok := ResolveSegments(obj, segments)
	if !ok {
		return "", false, false
	}
	isStructured := false
	switch cur.(type) {
	case map[string]any, []any, []map[string]any:
		isStructured = true
	default:
		rv := reflect.ValueOf(cur)
		if rv.IsValid() && (rv.Kind() == reflect.Map || rv.Kind() == reflect.Slice) {
			isStructured = true
		}
	}
	str, ok := AnyToString(cur)
	return str, isStructured, ok
}
