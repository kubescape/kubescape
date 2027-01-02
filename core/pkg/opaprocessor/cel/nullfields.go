package cel

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/client-go/kubernetes/scheme"
)

// normalizeNullFields returns obj with each null, empty value and left-out struct
// replaced by what the apiserver's typed decoding leaves in its place, so a
// policy offline sees the object admission would.
//
// A manifest key with nothing after it (`env:`, `annotations:`, an empty Helm
// block) is null in the file. The apiserver decodes a built-in kind into its Go
// struct before any policy runs, and what a null becomes there depends on the
// field's type: an omitempty pointer, slice, map or scalar is simply unset, so
// the key is gone; a field tagged omitzero is dropped too, since a null always
// decodes to its zero value; a struct is its zero value; and an entry of a map
// or list keeps its key or index with the element's zero value (`data: {k:
// null}` is `{k: ""}` for a map of strings). Left raw, the null makes has()
// true and the next list or map step errors, which a Fail policy reports as a
// violation admission would never make.
//
// The same decoding drops an omitempty field that is written out but empty
// (`limits: {}`, `hostNetwork: false`), so has() is false for it, and writes a
// left-out struct as an empty one: a container without `resources` has
// `resources: {}`. An empty entry of a map or list stays, and so does an empty
// value behind a pointer (`emptyDir: {}`, `privileged: false`).
//
// A left-out field of any other type stays left out, although decoding gives a
// required one its zero value. The apiserver rejects such an object (a Service
// port without `port`), so a policy must not read a made-up 0 and pass it. The
// status is the exception: a manifest is valid without one, and a policy then
// reads its required counters as 0 (`numberReady` of a DaemonSet).
//
// Only kinds the client-go scheme knows are touched. A custom resource is left
// exactly as written, because its schema may declare a field nullable, and then
// the apiserver keeps the null too. Fields the Go type does not declare are left
// as written as well, and so is the value of a type that decodes its own JSON
// (Quantity, IntOrString, Time) unless it is null.
//
// A quantity can be written in several ways, as a number (`cpu: 0.5`) or as a
// string (`cpu: "1000m"`, `memory: 1024Mi`), and the apiserver hands a policy
// its canonical string ("500m", "1", "1Gi") because a Quantity serializes that
// way. Left as a number it reaches CEL as an int or a double, and quantity() has
// no overload for it. Left as another string, a policy that compares the text
// (`limits.cpu == '1'`) gives a different verdict than admission.
//
// The input is never mutated. An object with nothing to change is returned as
// is, and only the maps and lists on the way to a change are copied.
func normalizeNullFields(obj map[string]any) map[string]any {
	t, ok := builtinType(obj)
	if !ok {
		return obj
	}
	out, _ := normalizeNulls(obj, t)
	m, _ := out.(map[string]any)
	return m
}

// normalizeNulls rewrites the nulls, empty values and left-out structs under v, a
// value decoded into type t, and reports whether it changed anything.
func normalizeNulls(v any, t reflect.Type) (any, bool) {
	t = indirect(t)
	if t == quantityType {
		return canonicalQuantity(v)
	}
	if decodesItsOwnJSON(t) {
		return v, false
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return v, false
		}
		fields := jsonFieldsOf(t)
		var out map[string]any
		for k, val := range m {
			f, known := fields[k]
			if !known {
				continue
			}
			if val == nil {
				switch f.nullDecoding() {
				case nullUnset:
					out = cloneOnce(out, m)
					delete(out, k)
				case nullZero:
					out = cloneOnce(out, m)
					out[k] = zeroValueOf(f.typ)
				}
				continue
			}
			if f.omitempty && isEmptyValue(val, f.typ) {
				out = cloneOnce(out, m)
				delete(out, k)
				continue
			}
			if n, changed := normalizeNulls(val, f.typ); changed {
				out = cloneOnce(out, m)
				out[k] = n
			}
		}
		for _, k := range structFieldsOf(t) {
			if _, present := m[k]; !present {
				out = cloneOnce(out, m)
				if k == "status" {
					out[k] = zeroValueOf(fields[k].typ)
					continue
				}
				out[k], _ = normalizeNulls(map[string]any{}, fields[k].typ)
			}
		}
		if out == nil {
			return v, false
		}
		return out, true
	case reflect.Map:
		m, ok := v.(map[string]any)
		if !ok {
			return v, false
		}
		var out map[string]any
		for k, val := range m {
			if n, changed := normalizeElement(val, t.Elem()); changed {
				out = cloneOnce(out, m)
				out[k] = n
			}
		}
		if out == nil {
			return v, false
		}
		return out, true
	case reflect.Slice:
		l, ok := v.([]any)
		if !ok {
			return v, false
		}
		var out []any
		for i, val := range l {
			if n, changed := normalizeElement(val, t.Elem()); changed {
				if out == nil {
					out = slices.Clone(l)
				}
				out[i] = n
			}
		}
		if out == nil {
			return v, false
		}
		return out, true
	}
	return v, false
}

// normalizeElement handles one entry of a map or list. A null entry keeps its
// key or index: it decodes to the element type's zero value, which is still a
// null for a pointer, slice or map element.
func normalizeElement(val any, elem reflect.Type) (any, bool) {
	if val != nil {
		return normalizeNulls(val, elem)
	}
	if nullable(elem.Kind()) {
		return nil, false
	}
	return zeroValueOf(elem), true
}

type nullOutcome int

const (
	nullKept  nullOutcome = iota // the decoded field still serializes as null
	nullUnset                    // the field is omitted, so the key is gone
	nullZero                     // the field holds its type's zero value
)

type jsonField struct {
	typ       reflect.Type
	omitempty bool
	omitzero  bool
}

// nullDecoding says what a null in this field becomes after decoding into the
// Go struct and converting back: JSON leaves the field at its zero value,
// omitzero drops any zero value (a null always decodes to one, structs such as
// metav1.Time included), and omitempty drops a zero pointer, slice, map or
// scalar but never a struct.
func (f jsonField) nullDecoding() nullOutcome {
	if f.omitzero {
		return nullUnset
	}
	kind := f.typ.Kind()
	switch {
	case kind == reflect.Struct:
		return nullZero
	case f.omitempty:
		return nullUnset
	case nullable(kind):
		return nullKept
	}
	return nullZero
}

// isEmptyValue reports whether v, decoded into a field of type t, is a value
// omitempty drops: an empty map, list or string, false or 0. A pointer that is
// set is never empty, whatever it points to, and neither is a struct.
func isEmptyValue(v any, t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Map:
		m, ok := v.(map[string]any)
		return ok && len(m) == 0
	case reflect.Slice:
		if l, ok := v.([]any); ok {
			return len(l) == 0
		}
		// A []byte is written as a base64 string.
		return t.Elem().Kind() == reflect.Uint8 && v == ""
	case reflect.String:
		return v == ""
	case reflect.Bool:
		return v == false
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return isZeroNumber(v)
	}
	return false
}

func isZeroNumber(v any) bool {
	if n, ok := v.(json.Number); ok {
		f, err := n.Float64()
		return err == nil && f == 0
	}
	switch n := reflect.ValueOf(v); n.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return n.IsZero()
	}
	return false
}

func nullable(kind reflect.Kind) bool {
	switch kind {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface:
		return true
	}
	return false
}

func cloneOnce(out, m map[string]any) map[string]any {
	if out == nil {
		return maps.Clone(m)
	}
	return out
}

var jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()

var quantityType = reflect.TypeFor[resource.Quantity]()

// A literal that is not plausibly a quantity is left as written instead of
// spending time on it here (for a number, quantity() then reports an error):
// resource.ParseQuantity takes minutes on "1e-1000000000" and wraps the
// exponent of "1e99999999999" around to a different value.
const (
	maxQuantityLiteralLength = 64
	maxQuantityExponent      = 100
)

// canonicalQuantity turns a quantity written as a number or a string into the
// string the apiserver serializes it to. Any other value, including a string
// that is not a quantity, is returned unchanged.
//
// Quantity renders a value beyond its largest suffix (1e21 written out in
// digits) without the exponent, as "1". The apiserver hands a policy that
// string, but it is a different and much smaller value, so when the canonical
// form does not parse back to the same quantity the literal is kept: it parses
// to the right value in quantity().
func canonicalQuantity(v any) (any, bool) {
	var text string
	switch n := v.(type) {
	case string:
		// Quantity trims the JSON text, where a tab or newline is still an
		// escape sequence. It accepts spaces around a value and rejects those.
		text = strings.TrimFunc(n, func(r rune) bool { return unicode.IsSpace(r) && r >= ' ' })
	case json.Number:
		text = n.String()
	case int, int8, int16, int32, int64:
		text = strconv.FormatInt(reflect.ValueOf(n).Int(), 10)
	case uint, uint8, uint16, uint32, uint64:
		text = strconv.FormatUint(reflect.ValueOf(n).Uint(), 10)
	case float32:
		text = floatQuantityLiteral(float64(n), 32)
	case float64:
		text = floatQuantityLiteral(n, 64)
	default:
		return v, false
	}
	if !plausibleQuantityLiteral(text) {
		return v, false
	}
	q, err := resource.ParseQuantity(text)
	if err != nil {
		return v, false
	}
	canonical := q.String()
	if back, err := resource.ParseQuantity(canonical); err != nil || back.Cmp(q) != 0 {
		canonical = text
	}
	return canonical, canonical != v
}

// floatQuantityLiteral writes f the way its JSON form would be read: in plain
// digits, or with an exponent when the digits would exceed the length limit, as
// json.Number("1e-63") does. That keeps the verdict the same whichever numeric
// type the manifest was decoded into.
func floatQuantityLiteral(f float64, bitSize int) string {
	text := strconv.FormatFloat(f, 'f', -1, bitSize)
	if len(text) > maxQuantityLiteralLength {
		return strconv.FormatFloat(f, 'e', -1, bitSize)
	}
	return text
}

// plausibleQuantityLiteral reports whether text is short and its exponent
// small enough to hand to resource.ParseQuantity. The E of the suffixes E and Ei
// does not start an exponent.
func plausibleQuantityLiteral(text string) bool {
	if len(text) > maxQuantityLiteralLength {
		return false
	}
	if strings.HasSuffix(text, "E") || strings.HasSuffix(text, "Ei") {
		return true
	}
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		exponent, err := strconv.Atoi(strings.TrimPrefix(text[i+1:], "+"))
		if err != nil || exponent > maxQuantityExponent || exponent < -maxQuantityExponent {
			return false
		}
	}
	return true
}

// decodesItsOwnJSON reports whether t has its own UnmarshalJSON. Its non-null
// values are left as written, since only the type knows what it accepts.
func decodesItsOwnJSON(t reflect.Type) bool {
	return reflect.PointerTo(t).Implements(jsonUnmarshaler)
}

var builtinTypes sync.Map // schema.GroupVersionKind -> reflect.Type for registered kinds

// Scheme.New also accepts unversioned kinds under arbitrary API groups.
// Index those by kind once so misses do not allocate a registration error.
var unversionedTypes = sync.OnceValue(func() map[string]reflect.Type {
	types := make(map[string]reflect.Type)
	for _, t := range scheme.Scheme.AllKnownTypes() {
		obj := reflect.New(t).Interface().(runtime.Object)
		if unversioned, _ := scheme.Scheme.IsUnversioned(obj); unversioned {
			types[t.Name()] = reflect.TypeOf(obj)
		}
	}
	return types
})

// builtinType returns the Go struct the apiserver decodes obj into, for a kind
// the client-go scheme registers.
func builtinType(obj map[string]any) (reflect.Type, bool) {
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || kind == "" {
		return nil, false
	}
	gvk := gv.WithKind(kind)
	if cached, ok := builtinTypes.Load(gvk); ok {
		return cached.(reflect.Type), true
	}
	t, ok := scheme.Scheme.AllKnownTypes()[gvk]
	if !ok {
		t, ok = unversionedTypes()[kind]
		return t, ok
	}
	t = reflect.PointerTo(t)
	builtinTypes.Store(gvk, t)
	return t, true
}

// FieldType returns the Go type that the field at path in obj is decoded into, or
// nil if obj is no built-in kind or its type doesn't declare the field. A path
// consists of the keys of maps (string) and the indexes of lists (int).
func FieldType(obj map[string]any, path []any) reflect.Type {
	t, ok := builtinType(obj)
	if !ok {
		return nil
	}
	for _, step := range path {
		switch t = indirect(t); t.Kind() {
		case reflect.Struct:
			key, _ := step.(string)
			field, known := jsonFieldsOf(t)[key]
			if !known {
				return nil
			}
			t = field.typ
		case reflect.Map, reflect.Slice:
			t = t.Elem()
		default:
			return nil
		}
	}
	return indirect(t)
}

func indirect(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

var fieldsByType sync.Map // reflect.Type -> map[string]jsonField

// jsonFieldsOf maps the JSON names of t's fields to their types, flattening
// embedded structs the way encoding/json does (TypeMeta under a kind).
func jsonFieldsOf(t reflect.Type) map[string]jsonField {
	if cached, ok := fieldsByType.Load(t); ok {
		return cached.(map[string]jsonField)
	}
	fields := map[string]jsonField{}
	var direct []reflect.StructField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Tag.Get("json") == "-" {
			continue
		}
		embedded := f.Type
		if embedded.Kind() == reflect.Pointer {
			embedded = embedded.Elem()
		}
		if f.Anonymous && name == "" && embedded.Kind() == reflect.Struct {
			for k, v := range jsonFieldsOf(embedded) {
				if _, taken := fields[k]; !taken {
					fields[k] = v
				}
			}
			continue
		}
		if f.IsExported() {
			direct = append(direct, f)
		}
	}
	for _, f := range direct {
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" {
			name = f.Name
		}
		field := jsonField{typ: f.Type}
		for _, opt := range strings.Split(opts, ",") {
			switch opt {
			case "omitempty":
				field.omitempty = true
			case "omitzero":
				field.omitzero = true
			}
		}
		fields[name] = field
	}
	fieldsByType.Store(t, fields)
	return fields
}

var structFieldsByType sync.Map // reflect.Type -> []string

// structFieldsOf lists the JSON names of t's struct fields. Such a field is in
// the decoded object even when the manifest leaves it out. Types that decode
// their own JSON (Time, IntOrString) are structs only in Go and are not listed.
func structFieldsOf(t reflect.Type) []string {
	if cached, ok := structFieldsByType.Load(t); ok {
		return cached.([]string)
	}
	var names []string
	for name, f := range jsonFieldsOf(t) {
		if f.typ.Kind() == reflect.Struct && !f.omitzero && !decodesItsOwnJSON(f.typ) {
			names = append(names, name)
		}
	}
	structFieldsByType.Store(t, names)
	return names
}

var zeroValues sync.Map // reflect.Type -> any

// zeroValueOf is what a JSON null decoded into t serializes back to: t's zero
// value, or whatever its own UnmarshalJSON makes of null. Each call returns a
// fresh copy, since the result goes into an object a policy reads.
func zeroValueOf(t reflect.Type) any {
	cached, ok := zeroValues.Load(t)
	if !ok {
		cached = encodeZero(t)
		zeroValues.Store(t, cached)
	}
	if cached == nil {
		return nil
	}
	return runtime.DeepCopyJSONValue(cached)
}

func encodeZero(t reflect.Type) any {
	z := reflect.New(t)
	if err := json.Unmarshal([]byte("null"), z.Interface()); err != nil {
		return nil
	}
	b, err := json.Marshal(z.Interface())
	if err != nil {
		return nil
	}
	var out any
	if err := utiljson.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}
