package opaprocessor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/require"
)

// Mutation-based divergence discovery for the Rego-versus-CEL parity harness.
//
// TestRegoCELParity runs each control's regolibrary test cases through both
// engines. Those are the cases the rule authors chose, so a divergence on a
// field value nobody thought of is invisible to it. This takes the same cases,
// mutates the objects at boundary values (field removed, null, empty, zero,
// flipped, duplicated) and injects securityContext probes, runs both engines on
// every mutant, and reports the disagreements the unmutated case does not
// already have.
//
// The test only reports: it never fails on a disagreement. It is skipped unless
// KUBESCAPE_REGOCEL_MUTATE is set, so it costs nothing in a normal test run.
//
//	KUBESCAPE_REGOCEL_MUTATE=1                 enable
//	KUBESCAPE_REGOCEL_MUTANTS=40               generic mutants sampled per object (default 40)
//	KUBESCAPE_REGOCEL_CONTROL=C-0013           restrict to one control
//
// The output is a list of candidates to triage, not a list of bugs. Expect noise
// from objects an API server would reject (a missing spec or containers), from
// the PSA controls, whose Rego and CEL versions evaluate different subjects, and
// from divergences the parity table already pins.

const (
	regoCELMutateEnv  = "KUBESCAPE_REGOCEL_MUTATE"
	regoCELMutantsEnv = "KUBESCAPE_REGOCEL_MUTANTS"
	regoCELControlEnv = "KUBESCAPE_REGOCEL_CONTROL"
)

type regoCELMutant struct {
	desc   string
	object map[string]any
}

type regoCELProbe struct {
	key   string
	value any
}

// regoCELProbes are securityContext fields injected into container and pod
// specs, because a seed fixture that never mentions a field can never be
// mutated at it.
var regoCELProbes = []regoCELProbe{
	{"runAsUser", float64(0)},
	{"runAsUser", float64(1000)},
	{"runAsGroup", float64(0)},
	{"runAsGroup", float64(1000)},
	{"runAsNonRoot", true},
	{"runAsNonRoot", false},
	{"privileged", true},
	{"privileged", false},
	{"allowPrivilegeEscalation", true},
	{"allowPrivilegeEscalation", false},
	{"readOnlyRootFilesystem", true},
	{"readOnlyRootFilesystem", false},
	{"capabilities", map[string]any{"drop": []any{"ALL"}}},
	{"capabilities", map[string]any{"add": []any{"SYS_ADMIN"}}},
}

func TestRegoCELMutation(t *testing.T) {
	if os.Getenv(regoCELMutateEnv) == "" {
		t.Skipf("set %s=1 to run the Rego-versus-CEL mutation report", regoCELMutateEnv)
	}

	perObject := 40
	if raw := os.Getenv(regoCELMutantsEnv); raw != "" {
		n, err := strconv.Atoi(raw)
		require.NoError(t, err)
		perObject = n
	}
	only := os.Getenv(regoCELControlEnv)
	settings := regoLibrarySettings(t)

	var findings []string
	for _, control := range regoCELParityControls {
		if only != "" && control.controlID != only {
			continue
		}
		rules := loadParityRules(t, control.rules)
		cases := parityCases(t, control.rules)

		ran, found := 0, 0
		for _, testCase := range cases {
			baseRego, baseCEL, regoErr, celErr := evalBothEngines(t, control, rules, testCase.objects, settings)
			if regoErr != nil || celErr != nil {
				t.Logf("%s %s: unmutated case errors (rego=%v cel=%v), skipped", control.controlID, testCase.name, regoErr, celErr)
				continue
			}
			baseline := make(map[string]struct{})
			for _, line := range compareVerdicts(baseRego, baseCEL) {
				baseline[line] = struct{}{}
			}

			for objIdx := range testCase.objects {
				for _, mutant := range mutantsFor(testCase.objects[objIdx], perObject) {
					objects := append([]map[string]any(nil), testCase.objects...)
					objects[objIdx] = mutant.object

					rego, cel, regoErr, celErr := evalBothEngines(t, control, rules, objects, settings)
					ran++

					prefix := fmt.Sprintf("%s | %s | %s", control.controlID, testCase.name, mutant.desc)
					if (regoErr == nil) != (celErr == nil) {
						found++
						findings = append(findings, fmt.Sprintf("%s | engine error: rego=%v cel=%v", prefix, regoErr, celErr))
						continue
					}
					if regoErr != nil {
						continue // both refuse the mutant, which is agreement
					}
					for _, line := range compareVerdicts(rego, cel) {
						if _, known := baseline[line]; known {
							continue
						}
						found++
						findings = append(findings, prefix+" | "+line)
					}
				}
			}
		}
		t.Logf("%s: %d mutants run, %d new disagreements", control.controlID, ran, found)
	}

	sort.Strings(findings)
	t.Logf("%d new disagreements in total", len(findings))
	for _, finding := range findings {
		t.Log(finding)
	}
}

// evalBothEngines runs the control's Rego rules and its CEL policy over the
// objects, the way regoVerdicts and celVerdicts do, but returns errors instead
// of failing the test, since an engine that errors or panics on a mutant is a
// finding and not a harness failure.
func evalBothEngines(t *testing.T, control regoCELControl, rules []reporthandling.PolicyRule, objects []map[string]any, settings map[string][]string) (rego, cel map[string]parityVerdict, regoErr, celErr error) {
	t.Helper()

	rego = make(map[string]parityVerdict)
	regoErr = safely(func() error {
		scanner := newParityScanner(t, objects, settings)
		asControl := reporthandling.Control{ControlID: control.controlID, Rules: rules}
		for i := range rules {
			results, err := scanner.processRule(context.Background(), &rules[i], nil, evaluationScope{}, &asControl)
			if err != nil {
				return err
			}
			mergeVerdicts(rego, results)
		}
		return nil
	})

	cel = make(map[string]parityVerdict)
	celErr = safely(func() error {
		celRule := reporthandling.PolicyRule{RuleLanguage: reporthandling.CELLanguage}
		celRule.Name = "cel-" + control.controlID
		for i := range rules {
			celRule.Match = append(celRule.Match, rules[i].Match...)
			celRule.DynamicMatch = append(celRule.DynamicMatch, rules[i].DynamicMatch...)
		}
		scanner := newParityScanner(t, objects, settings)
		asControl := reporthandling.Control{ControlID: control.controlID, Rules: []reporthandling.PolicyRule{celRule}}
		results, err := scanner.processRule(context.Background(), &celRule, nil, evaluationScope{}, &asControl)
		if err != nil {
			return err
		}
		mergeVerdicts(cel, results)
		return nil
	})
	return rego, cel, regoErr, celErr
}

func safely(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn()
}

// mutantsFor builds every probe mutant plus an evenly sampled subset of the
// generic mutants, in a deterministic order.
func mutantsFor(seed map[string]any, genericLimit int) []regoCELMutant {
	var generic []regoCELMutant

	var paths [][]any
	collectMutablePaths(seed, nil, &paths)
	for _, path := range paths {
		old := getAt(seed, path)
		for _, v := range variantsFor(old) {
			object := deepCopyObject(seed)
			modifyAt(object, path, func(any) (any, bool) { return v.value, v.keep })
			generic = append(generic, regoCELMutant{
				desc:   fmt.Sprintf("%s at %s", v.label, pathString(path)),
				object: deepCopyObject(object),
			})
		}
	}

	if genericLimit > 0 && len(generic) > genericLimit {
		sampled := make([]regoCELMutant, 0, genericLimit)
		for i := 0; i < genericLimit; i++ {
			sampled = append(sampled, generic[i*len(generic)/genericLimit])
		}
		generic = sampled
	}

	var probes []regoCELMutant
	var hosts [][]any
	collectProbeHosts(seed, nil, &hosts)
	// Single probes, then every pair of probes on different keys. Pairs matter
	// because one known divergence can hide another: a policy that already fails
	// every fixture for a reason the Rego does not share agrees with a Rego that
	// fails for a second reason, and only setting both fields exposes it.
	for _, host := range hosts {
		for i, first := range regoCELProbes {
			for j := i; j < len(regoCELProbes); j++ {
				second := regoCELProbes[j]
				if j != i && first.key == second.key {
					continue
				}
				object := deepCopyObject(seed)
				hostMap, ok := getAt(object, host).(map[string]any)
				if !ok {
					continue
				}
				securityContext, _ := hostMap["securityContext"].(map[string]any)
				if securityContext == nil {
					securityContext = make(map[string]any)
					hostMap["securityContext"] = securityContext
				}
				securityContext[first.key] = first.value
				desc := fmt.Sprintf("set securityContext.%s=%v", first.key, first.value)
				if j != i {
					securityContext[second.key] = second.value
					desc += fmt.Sprintf(" and %s=%v", second.key, second.value)
				}
				probes = append(probes, regoCELMutant{
					desc:   desc + " at " + pathString(host),
					object: deepCopyObject(object),
				})
			}
		}
	}

	return append(probes, generic...)
}

type regoCELVariant struct {
	label string
	value any
	keep  bool
}

func variantsFor(old any) []regoCELVariant {
	variants := []regoCELVariant{
		{"remove field", nil, false},
		{"set null", nil, true},
	}
	switch v := old.(type) {
	case string:
		variants = append(variants, regoCELVariant{"empty string", "", true}, regoCELVariant{"wildcard", "*", true})
	case bool:
		variants = append(variants, regoCELVariant{"flip bool", !v, true})
	case float64:
		variants = append(variants, regoCELVariant{"zero", float64(0), true}, regoCELVariant{"negative", float64(-1), true})
	case map[string]any:
		variants = append(variants, regoCELVariant{"empty map", map[string]any{}, true})
	case []any:
		variants = append(variants, regoCELVariant{"empty list", []any{}, true})
		if len(v) > 0 {
			doubled := append(append([]any{}, v...), v[0])
			variants = append(variants, regoCELVariant{"duplicate first entry", doubled, true})
		}
	}
	return variants
}

// mutablePath reports whether a path may be mutated. Identity fields are left
// alone: changing them changes the resource ID or the collection key, which
// would compare different resources instead of different verdicts.
func mutablePath(path []any) bool {
	switch pathString(path) {
	case "apiVersion", "kind", "metadata", "metadata.name", "metadata.namespace":
		return false
	}
	return true
}

func collectMutablePaths(node any, path []any, out *[][]any) {
	switch n := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := append(append([]any{}, path...), k)
			if mutablePath(child) {
				*out = append(*out, child)
			}
			collectMutablePaths(n[k], child, out)
		}
	case []any:
		for i := range n {
			child := append(append([]any{}, path...), i)
			*out = append(*out, child)
			collectMutablePaths(n[i], child, out)
		}
	}
}

// collectProbeHosts finds the maps whose securityContext is worth probing:
// containers (they carry an image) and pod specs (they carry containers).
func collectProbeHosts(node any, path []any, out *[][]any) {
	switch n := node.(type) {
	case map[string]any:
		_, hasImage := n["image"]
		_, hasContainers := n["containers"]
		if (hasImage || hasContainers) && len(path) > 0 {
			*out = append(*out, append([]any{}, path...))
		}
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectProbeHosts(n[k], append(append([]any{}, path...), k), out)
		}
	case []any:
		for i := range n {
			collectProbeHosts(n[i], append(append([]any{}, path...), i), out)
		}
	}
}

func getAt(node any, path []any) any {
	for _, step := range path {
		switch n := node.(type) {
		case map[string]any:
			node = n[step.(string)]
		case []any:
			node = n[step.(int)]
		default:
			return nil
		}
	}
	return node
}

// modifyAt applies op to the value at path inside root, in place. keep=false
// removes the key or list element.
func modifyAt(root map[string]any, path []any, op func(old any) (any, bool)) {
	var apply func(node any, path []any) any
	apply = func(node any, path []any) any {
		switch n := node.(type) {
		case map[string]any:
			key := path[0].(string)
			if len(path) == 1 {
				if value, keep := op(n[key]); keep {
					n[key] = value
				} else {
					delete(n, key)
				}
				return n
			}
			n[key] = apply(n[key], path[1:])
			return n
		case []any:
			index := path[0].(int)
			if len(path) == 1 {
				if value, keep := op(n[index]); keep {
					n[index] = value
					return n
				}
				return append(n[:index:index], n[index+1:]...)
			}
			n[index] = apply(n[index], path[1:])
			return n
		}
		return node
	}
	apply(root, path)
}

func pathString(path []any) string {
	var b strings.Builder
	for i, step := range path {
		switch s := step.(type) {
		case string:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s)
		case int:
			fmt.Fprintf(&b, "[%d]", s)
		}
	}
	return b.String()
}

func deepCopyObject(object map[string]any) map[string]any {
	raw, err := json.Marshal(object)
	if err != nil {
		panic(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}
