package cautils

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
)

// The limit used by these tests is small, so that if a bound ever regressed
// the function would only allocate a few kilobytes instead of exhausting
// memory.
const testTerraformFunctionLimit = 1 << 12

func callBoundedTerraformFunction(t *testing.T, name string, args ...cty.Value) (cty.Value, error) {
	t.Helper()
	fn, ok := unboundedTerraformFunctions[name]
	require.True(t, ok, name)
	return boundTerraformFunction(name, fn, terraformFunctionBounds[name], testTerraformFunctionLimit).Call(args)
}

func TestBoundedTerraformFunctions_RejectAmplification(t *testing.T) {
	big := cty.StringVal(strings.Repeat("x", testTerraformFunctionLimit/2))
	tests := []struct {
		name string
		fn   string
		args []cty.Value
	}{
		{"format width", "format", []cty.Value{cty.StringVal("%010000000000d"), cty.NumberIntVal(1)}},
		{"format width on string", "format", []cty.Value{cty.StringVal("%-1000000s"), cty.StringVal("a")}},
		{"format precision", "format", []cty.Value{cty.StringVal("%.1000000f"), cty.NumberIntVal(1)}},
		{"format repeated argument", "format", []cty.Value{cty.StringVal("%[1]s%[1]s%[1]s"), big}},
		{"format huge number", "format", []cty.Value{cty.StringVal("%d"), cty.MustParseNumberVal("1e100000")}},
		{"formatlist width", "formatlist", []cty.Value{cty.StringVal("%0100d"), cty.ListVal(repeatNumbers(100))}},
		{"indent", "indent", []cty.Value{cty.NumberIntVal(1 << 30), cty.StringVal("a\nb")}},
		{"join separator", "join", []cty.Value{big, cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b"), cty.StringVal("c")})}},
		{"replace empty substring", "replace", []cty.Value{cty.StringVal(strings.Repeat("a", 100)), cty.StringVal(""), cty.StringVal(strings.Repeat("b", 100))}},
		{"replace regex expansion", "replace", []cty.Value{cty.StringVal(strings.Repeat("a", 1000)), cty.StringVal("/(a+)/"), cty.StringVal("$1$1$1$1$1")}},
		{"split into characters", "split", []cty.Value{cty.StringVal(""), cty.StringVal(strings.Repeat("a", 1000))}},
		{"regexall empty matches", "regexall", []cty.Value{cty.StringVal(""), cty.StringVal(strings.Repeat("a", 1000))}},
		{"yamlencode indentation", "yamlencode", []cty.Value{nestedTuple(200, cty.StringVal(strings.Repeat("a\n", 200)))}},
		{"oversized argument", "upper", []cty.Value{cty.StringVal(strings.Repeat("x", testTerraformFunctionLimit+1))}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := callBoundedTerraformFunction(t, tt.fn, tt.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "size limit")
			// The call must be refused before it runs, not after its result
			// has already been allocated.
			assert.NotContains(t, err.Error(), "result exceeds")
		})
	}
}

func TestBoundedTerraformFunctions_AllowOrdinaryCalls(t *testing.T) {
	tests := []struct {
		fn   string
		args []cty.Value
		want cty.Value
	}{
		{"format", []cty.Value{cty.StringVal("%s:%05d"), cty.StringVal("nginx"), cty.NumberIntVal(42)}, cty.StringVal("nginx:00042")},
		{"format", []cty.Value{cty.StringVal("%[2]s-%[1]s 100%%"), cty.StringVal("a"), cty.StringVal("b")}, cty.StringVal("b-a 100%")},
		{"formatlist", []cty.Value{cty.StringVal("%s=%d"), cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")}), cty.NumberIntVal(1)},
			cty.ListVal([]cty.Value{cty.StringVal("a=1"), cty.StringVal("b=1")})},
		{"yamldecode", []cty.Value{cty.StringVal("a: &x [1, yes]\nb: *x")}, cty.ObjectVal(map[string]cty.Value{
			"a": cty.TupleVal([]cty.Value{cty.NumberIntVal(1), cty.True}),
			"b": cty.TupleVal([]cty.Value{cty.NumberIntVal(1), cty.True}),
		})},
		{"yamlencode", []cty.Value{cty.ObjectVal(map[string]cty.Value{"a": cty.TupleVal([]cty.Value{cty.StringVal("b")})})}, cty.StringVal("\"a\":\n- \"b\"\n")},
		{"indent", []cty.Value{cty.NumberIntVal(2), cty.StringVal("a\nb")}, cty.StringVal("a\n  b")},
		{"join", []cty.Value{cty.StringVal(","), cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")})}, cty.StringVal("a,b")},
		{"replace", []cty.Value{cty.StringVal("a-b"), cty.StringVal("-"), cty.StringVal("_")}, cty.StringVal("a_b")},
		{"replace", []cty.Value{cty.StringVal("a1b22"), cty.StringVal("/([0-9]+)/"), cty.StringVal("<$1>")}, cty.StringVal("a<1>b<22>")},
		{"split", []cty.Value{cty.StringVal(","), cty.StringVal("a,b")}, cty.ListVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")})},
		{"regexall", []cty.Value{cty.StringVal("[0-9]"), cty.StringVal("a1b2")}, cty.ListVal([]cty.Value{cty.StringVal("1"), cty.StringVal("2")})},
		{"md5", []cty.Value{cty.StringVal("hello world")}, cty.StringVal("5eb63bbbe01eeed093cb22bb8f5acdc3")},
		{"sha1", []cty.Value{cty.StringVal("hello world")}, cty.StringVal("2aae6c35c94fcfb415dbe95f408b9ce91ee846ed")},
		{"sha256", []cty.Value{cty.StringVal("hello world")}, cty.StringVal("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")},
		{"sha512", []cty.Value{cty.StringVal("hello world")}, cty.StringVal("309ecc489c12d6eb4cc40f50c902f2b4d0ed77ee511a7c7a9bcd3ca86d4cd86f989dd35bc5ff499670da34255b45b0cfd830e81f605dcf7dc5542e93ae9cd76f")},
		{"base64sha256", []cty.Value{cty.StringVal("hello world")}, cty.StringVal("uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=")},
		{"base64sha512", []cty.Value{cty.StringVal("hello world")}, cty.StringVal("MJ7MSJwS1utMxA9QyQLytNDtd+5RGnx6m808qG1M2G+YndNbxf9JlnDaNCVbRbDP2DDoH2Bdz33FVC6TrpzXbw==")},
		{"sha256", []cty.Value{cty.NumberIntVal(42)}, cty.StringVal("73475cb40a568e8da8a045ced110137e159f890ac4da883b6b17dc651b3a8049")},
		{"nonsensitive", []cty.Value{cty.TupleVal([]cty.Value{cty.StringVal("a"), cty.True})}, cty.TupleVal([]cty.Value{cty.StringVal("a"), cty.True})},
		{"nonsensitive", []cty.Value{cty.NullVal(cty.String)}, cty.NullVal(cty.String)},
		{"nonsensitive", []cty.Value{cty.NumberIntVal(42)}, cty.NumberIntVal(42)},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			got, err := callBoundedTerraformFunction(t, tt.fn, tt.args...)
			require.NoError(t, err)
			assert.True(t, got.RawEquals(tt.want), "got %#v", got)
		})
	}
}

func TestBoundedTerraformFunctions_IndentNegativeSpaces(t *testing.T) {
	_, err := callBoundedTerraformFunction(t, "indent", cty.NumberIntVal(-1), cty.StringVal("a\nb"))
	require.Error(t, err)
}

func nestedTuple(depth int, val cty.Value) cty.Value {
	for range depth {
		val = cty.TupleVal([]cty.Value{val})
	}
	return val
}

// The size of a decoded document is checked before it is decoded: with every
// alias expanded, "aliases" has 10^12 elements.
func TestBoundedTerraformFunctions_YAMLDecodeRejectsAmplification(t *testing.T) {
	aliases := "l0: &l0 [x, x, x, x, x, x, x, x, x, x]\n"
	for i := 1; i < 12; i++ {
		aliases += fmt.Sprintf("l%d: &l%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*l%d, ", i-1), 10), ", "))
	}
	tests := []struct {
		name, src, want string
	}{
		{"aliases", aliases, "exceeds the size limit"},
		{"merged aliases", aliases + "m:\n  <<: {a: *l11}\n", "exceeds the size limit"},
		{"nesting", strings.Repeat("[", 500000), "depth"},
		{"alias inside its own anchor", "a: &a [*a]", "inside its own definition"},
		{"two documents", "a: 1\n---\nb: 2", "unexpected extra content"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now()
			_, err := terraformFunctions["yamldecode"].Call([]cty.Value{cty.StringVal(tt.src)})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			assert.Less(t, time.Since(start), 5*time.Second)
		})
	}
}

// A numeric mapping key becomes a string with all its digits, so its size has
// to be known before the document is decoded.
func TestCheckYAMLSize_NumericKeys(t *testing.T) {
	for _, src := range []string{
		"1e100000000: x",
		"-1.5E+100000000: x",
		"1e-100000000: x",
		".5e100000000: x",
		"!!float 1_0e100000000: x",
		"!!float \"_1e100000000\": x",
		"!!int '_1e100000000': x",
		"!<tag:yaml.org,2002:float> \"_1e100000000\": x",
		"? |-\n  1e100000000\n: x",
		"a: [{1e100000000: x}]",
		"a: &a {1e600000: x}\nb: [*a, *a]",
	} {
		t.Run(src, func(t *testing.T) {
			assert.ErrorContains(t, checkYAMLSize([]byte(src), maxTerraformFunctionSize), "exceeds the size limit")
		})
	}
	for src, key := range map[string]string{
		"8080: x":                    "8080",
		"-0.5: x":                    "-0.5",
		"1e3: x":                     "1000",
		"\"1e100000000\": x":         "1e100000000",
		"'1e100000000': x":           "1e100000000",
		"!!str 1e100000000: x":       "1e100000000",
		"!!float \"1e100000000\": x": "1e100000000",
		"!!int '1e100000000': x":     "1e100000000",
		"!<tag:yaml.org,2002:float> \"1e100000000\": x": "1e100000000",
		"1e100000000a: x":     "1e100000000a",
		"1_0e100000000: x":    "1_0e100000000",
		"!!float \"_1e3\": x": "1000",
		"2026-12-23: x":       "2026-12-23T00:00:00Z",
		"<<: {8080: x}\n":     "8080",
	} {
		t.Run(src, func(t *testing.T) {
			got, err := terraformFunctions["yamldecode"].Call([]cty.Value{cty.StringVal(src)})
			require.NoError(t, err)
			assert.Contains(t, got.Type().AttributeTypes(), key)
		})
	}
}

// The estimate for yamlencode must not be smaller than what it writes.
func TestYAMLEncodeOutputBound(t *testing.T) {
	text := strings.Repeat("some words to wrap ", 20)
	quotes := strings.Repeat(`\"`, 200)
	control := strings.Repeat("\x01\t\r\x7f\u0085\u009f\u2028\ufeff\uffff", 40)
	astral := strings.Repeat("\U0001f600", 200)
	for _, val := range []cty.Value{
		cty.StringVal(""),
		cty.StringVal(text),
		cty.StringVal(text + "\n" + text),
		cty.StringVal(quotes),
		cty.StringVal(quotes + "\n" + quotes),
		cty.StringVal(control),
		cty.StringVal(control + "\n" + control),
		cty.StringVal(astral),
		cty.ObjectVal(map[string]cty.Value{quotes: cty.True, control: cty.StringVal(astral)}),
		cty.NullVal(cty.String),
		cty.EmptyObjectVal,
		cty.ObjectVal(map[string]cty.Value{"key": cty.EmptyTupleVal, "n": cty.NumberIntVal(-1), text: cty.True}),
	} {
		for _, depth := range []int{0, 1, 60} {
			val := nestedTuple(depth, cty.TupleVal([]cty.Value{val, cty.ObjectVal(map[string]cty.Value{"k": val})}))
			encoded, err := terraformFunctions["yamlencode"].Call([]cty.Value{val})
			require.NoError(t, err)
			bound, err := yamlEncodeOutputBound([]cty.Value{val}, maxTerraformFunctionSize)
			require.NoError(t, err)
			assert.GreaterOrEqual(t, bound, len(encoded.AsString()), "depth %d, %#v", depth, val)
		}
	}
}

func TestTerraformFunctions_AllBounded(t *testing.T) {
	require.Len(t, terraformFunctions, len(unboundedTerraformFunctions))
	for name := range terraformFunctionBounds {
		assert.Contains(t, unboundedTerraformFunctions, name)
	}
}

// TestTerraformDirectory_GetWorkloads_FormatWidthLimit is the end-to-end case
// from review: a local padding to a width beyond the per-call limit must be
// rejected before the padded string is built. The width is only slightly over
// the limit so a regression cannot exhaust memory.
func TestTerraformDirectory_GetWorkloads_FormatWidthLimit(t *testing.T) {
	dir := t.TempDir()
	writeTerraformFiles(t, dir, map[string]string{
		"locals.tf": fmt.Sprintf("locals {\n  huge = format(\"%%0%dd\", 1)\n  ok = \"nginx:1.27\"\n}\n", 2*maxTerraformFunctionSize),
		"main.tf": `
resource "kubernetes_pod_v1" "app" {
  metadata {
    name = "app"
  }
  spec {
    container {
      name    = "app"
      image   = local.ok
      command = [local.huge]
    }
  }
}
`,
	})

	obj, errs := terraformObject(t, dir)
	assert.Nil(t, obj, "the pod is left out rather than scanned without its command")
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), `"command"`)
}

func repeatNumbers(n int) []cty.Value {
	vals := make([]cty.Value, n)
	for i := range vals {
		vals[i] = cty.NumberIntVal(int64(i))
	}
	return vals
}

// evalBoundedTerraformExpr evaluates expr through HCL, as the scanner does, so
// that HCL's own argument conversion and go-cty's return-type calculation are
// exercised, with functions bounded by testTerraformFunctionLimit.
func evalBoundedTerraformExpr(t *testing.T, expr string, locals map[string]cty.Value) (cty.Value, hcl.Diagnostics) {
	t.Helper()
	parsed, diags := hclsyntax.ParseExpression([]byte(expr), "test.tf", hcl.InitialPos)
	require.False(t, diags.HasErrors(), diags.Error())
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"local": cty.ObjectVal(locals)},
		Functions: boundTerraformFunctions(unboundedTerraformFunctions, testTerraformFunctionLimit),
	}
	return parsed.Value(ctx)
}

func TestBoundedTerraformFunctions_RejectBeforeConversionAndTyping(t *testing.T) {
	bools := make([]cty.Value, testTerraformFunctionLimit*3/4)
	for i := range bools {
		bools[i] = cty.True
	}
	locals := map[string]cty.Value{
		"bools":  cty.TupleVal(bools),
		"bigkey": cty.ObjectVal(map[string]cty.Value{strings.Repeat("k", testTerraformFunctionLimit/2): cty.True}),
	}
	tests := []struct {
		name, expr, want string
	}{
		// HCL would render the number as a decimal string to match upper's
		// string parameter before the function runs.
		{"number to string conversion", "upper(1e100000)", "arguments exceed"},
		{"number to string conversion in a list", `join(",", [1e100000])`, "arguments exceed"},
		// concat computes the full tuple type of its result while type checking.
		{"return type of large tuples", "concat(local.bools, local.bools)", "arguments exceed"},
		// go-cty converts the string to a number and prints every digit.
		{"numeric verb on a string", `format("%d", "1e100000")`, "would exceed"},
		{"binary verb on a string", `format("%b", "1e10000")`, "would exceed"},
		{"numeric verb in formatlist", `formatlist("%x", ["1e100000"])`, "would exceed"},
		// The key is serialized every time the object is formatted.
		{"object keys", `format("%[1]v%[1]v", local.bigkey)`, "would exceed"},
		// go-cty allocates the padding even when there is no newline.
		{"indent without newline", "indent(1048576, \"x\")", "would exceed"},
		// A short string converts to a compact number with a huge exponent;
		// ceil and floor would materialize its integer part.
		{"string converted to a huge number for ceil", `ceil("1e100000")`, "arguments exceed"},
		{"string converted to a huge number for floor", `floor("-1e100000")`, "arguments exceed"},
		{"variadic number conversion", `max(1, "1e100000")`, "arguments exceed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, diags := evalBoundedTerraformExpr(t, tt.expr, locals)
			require.True(t, diags.HasErrors())
			assert.Contains(t, diags.Error(), tt.want)
		})
	}
}

func TestBoundedTerraformFunctions_KeepHCLConversions(t *testing.T) {
	tests := []struct {
		expr string
		want cty.Value
	}{
		{"upper(12)", cty.StringVal("12")},
		{`join(",", [1, true, "a"])`, cty.StringVal("1,true,a")},
		{`format("%d-%s", "42", 7)`, cty.StringVal("42-7")},
		{`indent("2", "a\nb")`, cty.StringVal("a\n  b")},
		{"length([1, 2, 3])", cty.NumberIntVal(3)},
		{"concat([1], [2])", cty.TupleVal([]cty.Value{cty.NumberIntVal(1), cty.NumberIntVal(2)})},
		{`lookup({a = 1}, "a")`, cty.NumberIntVal(1)},
		{"coalesce(null, \"x\")", cty.StringVal("x")},
		{"try(local.missing, \"fallback\")", cty.StringVal("fallback")},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			got, diags := evalBoundedTerraformExpr(t, tt.expr, map[string]cty.Value{})
			require.False(t, diags.HasErrors(), diags.Error())
			assert.True(t, got.RawEquals(tt.want), "got %#v", got)
		})
	}
}

func TestTerraformValueSize_CountsKeys(t *testing.T) {
	key := strings.Repeat("k", 100)
	obj := cty.ObjectVal(map[string]cty.Value{key: cty.True})
	m := cty.MapVal(map[string]cty.Value{key: cty.True})
	assert.Greater(t, terraformValueSize(obj, maxTerraformLocalSize), len(key))
	assert.Greater(t, terraformValueSize(m, maxTerraformLocalSize), len(key))
}

// TestBoundedTerraformFunctions_CheckConvertedArguments confirms that an
// argument which only becomes oversized once converted to the parameter type
// is refused without invoking the underlying function.
func TestBoundedTerraformFunctions_CheckConvertedArguments(t *testing.T) {
	calls := 0
	spy := function.New(&function.Spec{
		Params: []function.Parameter{{Name: "num", Type: cty.Number}},
		Type:   function.StaticReturnType(cty.Number),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			calls++
			return args[0], nil
		},
	})
	bounded := boundTerraformFunction("spy", spy, nil, testTerraformFunctionLimit)

	_, err := bounded.Call([]cty.Value{cty.StringVal("1e100000")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "arguments exceed")
	assert.Zero(t, calls, "the underlying function must not run")

	got, err := bounded.Call([]cty.Value{cty.StringVal("12")})
	require.NoError(t, err)
	assert.True(t, got.RawEquals(cty.NumberIntVal(12)))
	assert.Equal(t, 1, calls)
}

func TestBoundedTerraformFunctions_CoalesceNestedDepthPerformance(t *testing.T) {
	// Construct 30 levels of nested coalesce calls:
	// coalesce(coalesce(...coalesce("prod", "")..., ""), "")
	expr := `"prod"`
	for i := 0; i < 30; i++ {
		expr = fmt.Sprintf(`coalesce(%s, "")`, expr)
	}

	start := time.Now()
	got, diags := evalBoundedTerraformExpr(t, expr, map[string]cty.Value{})
	elapsed := time.Since(start)

	require.False(t, diags.HasErrors(), diags.Error())
	assert.True(t, got.RawEquals(cty.StringVal("prod")), "got %#v", got)
	assert.Less(t, elapsed, 100*time.Millisecond, "30-level nested coalesce took %s, expected < 100ms", elapsed)
}

func TestBoundedTerraformFunctions_CoalesceMixedTypes(t *testing.T) {
	tests := []struct {
		name string
		expr string
		want cty.Value
	}{
		{
			name: "number to string conversion with fallback",
			expr: `coalesce(123, "fallback")`,
			want: cty.StringVal("123"),
		},
		{
			name: "bool to string conversion with fallback",
			expr: `coalesce(true, "fallback")`,
			want: cty.StringVal("true"),
		},
		{
			name: "string with number fallback remains string",
			expr: `coalesce("prod", 123)`,
			want: cty.StringVal("prod"),
		},
		{
			name: "null then number with string fallback unifies to string",
			expr: `coalesce(null, 123, "fallback")`,
			want: cty.StringVal("123"),
		},
		{
			name: "number with unresolvable fallback keeps number",
			expr: `coalesce(123, local.missing)`,
			want: cty.NumberIntVal(123),
		},
		// Skipped null and empty-string arguments still contribute their types,
		// wherever they appear, as in Terraform.
		{
			name: "empty string before number unifies to string",
			expr: `coalesce("", 123)`,
			want: cty.StringVal("123"),
		},
		{
			name: "typed null before number unifies to string",
			expr: `coalesce(tostring(null), 123)`,
			want: cty.StringVal("123"),
		},
		{
			name: "typed null variable before number unifies to string",
			expr: `coalesce(local.null_string, 123)`,
			want: cty.StringVal("123"),
		},
		{
			name: "empty string after number unifies to string",
			expr: `coalesce(123, "")`,
			want: cty.StringVal("123"),
		},
		{
			name: "typed null after number unifies to string",
			expr: `coalesce(123, tostring(null))`,
			want: cty.StringVal("123"),
		},
		{
			name: "empty string before bool unifies to string",
			expr: `coalesce("", true)`,
			want: cty.StringVal("true"),
		},
		{
			name: "typed null list before tuple unifies to list",
			expr: `coalesce(tolist(null), ["a"])`,
			want: cty.ListVal([]cty.Value{cty.StringVal("a")}),
		},
		{
			name: "untyped null keeps number",
			expr: `coalesce(null, 123)`,
			want: cty.NumberIntVal(123),
		},
		{
			name: "typed null number keeps number",
			expr: `coalesce(tonumber(null), 0)`,
			want: cty.NumberIntVal(0),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := evalBoundedTerraformExpr(t, tt.expr, map[string]cty.Value{"null_string": cty.NullVal(cty.String)})
			require.False(t, diags.HasErrors(), diags.Error())
			assert.True(t, got.RawEquals(tt.want), "got %#v, want %#v", got, tt.want)
		})
	}
}

func TestBoundedTerraformFunctions_CoalesceSkippedArgumentTypeMismatch(t *testing.T) {
	// Terraform rejects these: the skipped argument's type does not unify with
	// the selected value's.
	for _, expr := range []string{
		`coalesce(tonumber(null), true)`,
		`coalesce(tobool(null), 1)`,
		`coalesce("", [1])`,
		`coalesce(tolist(null), "x")`,
	} {
		t.Run(expr, func(t *testing.T) {
			_, diags := evalBoundedTerraformExpr(t, expr, map[string]cty.Value{})
			require.True(t, diags.HasErrors(), "coalesce with incompatible argument types must fail")
			assert.Contains(t, diags.Error(), "all arguments must have the same type")
		})
	}
}

func TestBoundedTerraformFunctions_CoalesceOversizedNumberConversion(t *testing.T) {
	_, diags := evalBoundedTerraformExpr(t, `coalesce(1e500000000, "fallback")`, map[string]cty.Value{})
	require.True(t, diags.HasErrors(), "coalesce with huge number converted to string should produce error")
	assert.Contains(t, diags.Error(), "argument exceeds the size limit")
}

func TestBoundedTerraformFunctions_CoalesceOversizedString(t *testing.T) {
	big := strings.Repeat("x", maxTerraformFunctionSize+1)
	_, diags := evalBoundedTerraformExpr(t, fmt.Sprintf(`coalesce(%q, "")`, big), map[string]cty.Value{})
	require.True(t, diags.HasErrors(), "coalesce with oversized string should produce error")
	assert.Contains(t, diags.Error(), "argument exceeds the size limit")
}

func TestBoundedTerraformFunctions_CoalesceIncompatibleTypes(t *testing.T) {
	_, diags := evalBoundedTerraformExpr(t, `coalesce("prod", [1, 2])`, map[string]cty.Value{})
	require.True(t, diags.HasErrors(), "coalesce with incompatible string and list arguments must fail")
	assert.Contains(t, diags.Error(), "all arguments must have the same type")

	got, diags := evalBoundedTerraformExpr(t, `try(coalesce("prod", [1, 2]), "fallback")`, map[string]cty.Value{})
	require.False(t, diags.HasErrors(), diags.Error())
	assert.True(t, got.RawEquals(cty.StringVal("fallback")), "try should catch type error and return fallback")
}

func TestBoundedTerraformFunctions_CoalesceOversizedConvertedResult(t *testing.T) {
	// A collection of booleans measures ~262 KB before conversion, but ~1.3 MB
	// when converted to list(string), exceeding maxTerraformFunctionSize.
	numBools := 262144
	boolElems := make([]cty.Value, numBools)
	for i := range boolElems {
		boolElems[i] = cty.True
	}
	locals := map[string]cty.Value{
		"bools": cty.ListVal(boolElems),
	}
	_, diags := evalBoundedTerraformExpr(t, `coalesce(local.bools, tolist(["x"]))`, locals)
	require.True(t, diags.HasErrors(), "coalesce with converted result exceeding size limit should produce error")
	assert.Contains(t, diags.Error(), "argument exceeds the size limit")
}
