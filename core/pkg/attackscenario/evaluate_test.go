package attackscenario

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

type fixtureBinder struct {
	reverse    bool
	incomplete bool
}

func (b fixtureBinder) Domain(source string, limit int) Domain {
	if b.incomplete {
		return Domain{Complete: false, Reason: "fixture_collection_incomplete"}
	}
	actor := map[string]any{"subject": map[string]any{"username": "actor"}, "namespace": "tenant-a"}
	operator := map[string]any{
		"kind": "ServiceAccount", "namespace": "operators", "name": "controller",
		"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "operators", "name": "controller"},
	}
	crd := map[string]any{"resource_ref": map[string]any{"kind": "CustomResourceDefinition", "name": "widgets.example.io"}}
	podA := map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "a"}}
	podB := map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "b"}}
	service := map[string]any{"resource_ref": map[string]any{"kind": "Service", "namespace": "app", "name": "public"}}
	controller := map[string]any{
		"workload": map[string]any{
			"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "tenant-a", "name": "api",
			"resource_ref": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "tenant-a", "name": "api"},
		},
		"resource": map[string]any{"group": "apps", "resource": "deployments"},
	}
	values := map[string][]any{
		"rbac.subjects":                {actor},
		"rbac.subjectIdentities":       {actor},
		"rbac.serviceAccounts":         {operator},
		"rbac.namespaces":              {map[string]any{"namespace": "tenant-a"}},
		"crd.namespacedKinds":          {crd},
		"workloads.controllers":        {controller},
		"network.podPairs":             {map[string]any{"source": podA, "target": podB}},
		"network.podDeclaredPortFlows": {map[string]any{"source": podA, "target": podB, "port": int64(8443), "protocol": "TCP"}},
		"posture.serviceControls": {map[string]any{
			"service": service, "control_id": "control-a", "resource_id": "service/app/public",
		}},
	}
	out := append([]any(nil), values[source]...)
	if b.reverse {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	truncated := limit > 0 && len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return Domain{Values: out, Complete: true, Truncated: truncated}
}

func TestStrongKleeneAllAnyAndExclude(t *testing.T) {
	provider := tableProvider{"t": True, "f": False, "u": Unknown}
	cases := []struct {
		name string
		expr map[string]any
		want Value
	}{
		{"all-true", aggregate("all", "t", "t"), True},
		{"all-false-dominates-unknown", aggregate("all", "u", "f"), False},
		{"all-unknown", aggregate("all", "t", "u"), Unknown},
		{"any-false", aggregate("any", "f", "f"), False},
		{"any-true-dominates-unknown", aggregate("any", "u", "t"), True},
		{"any-unknown", aggregate("any", "f", "u"), Unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evalExpression(tc.expr, nil, provider).Value; got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
	if got, _, reason := scenarioValue([]Value{True}, []Value{True}); got != False || reason != "excluded" {
		t.Fatalf("true exclude must be decisive false: %s/%s", got, reason)
	}
	if got, _, _ := scenarioValue([]Value{True}, []Value{Unknown}); got != Unknown {
		t.Fatalf("unknown exclude must cap verdict: %s", got)
	}
}

type tableProvider map[string]Value

func (p tableProvider) Evaluate(name string, _ map[string]any) FactResult {
	return FactResult{Value: p[name], Reason: "table"}
}

type fixedResultProvider struct{ result FactResult }

func (p fixedResultProvider) Evaluate(string, map[string]any) FactResult { return p.result }

func aggregate(kind string, names ...string) map[string]any {
	children := make([]any, 0, len(names))
	for _, name := range names {
		children = append(children, map[string]any{"fact": name})
	}
	return map[string]any{kind: children}
}

func TestBindingCapIncompleteDomainAndDeterminism(t *testing.T) {
	def := Definition{
		Name: "bounded", Impact: "recon", Ceiling: True, MaxBindings: 2,
		Bind: map[string]Binding{"item": {Values: []any{
			map[string]any{"id": "c"}, map[string]any{"id": "a"}, map[string]any{"id": "b"},
		}}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "item"}}},
	}
	report1 := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "i", "c")
	def.Bind["item"] = Binding{Values: []any{
		map[string]any{"id": "b"}, map[string]any{"id": "c"}, map[string]any{"id": "a"},
	}}
	report2 := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "i", "c")
	b1, err := json.Marshal(report1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := json.Marshal(report2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("domain order changed deterministic output\n%s\n%s", b1, b2)
	}
	if len(report1.Results) != 3 || report1.Summary.True != 2 || report1.Summary.Unknown != 1 || report1.Summary.Truncated != 1 {
		t.Fatalf("binding cap not enforced: %#v", report1.Summary)
	}
	if got := report1.SummariesByScenario(); len(got) != 1 || got[0].Scenario != "bounded" || got[0].True != 2 || got[0].Unknown != 1 || got[0].Truncated != 1 {
		t.Fatalf("unexpected per-scenario summary: %#v", got)
	}

	def.Bind = map[string]Binding{"item": {From: "missing.source"}}
	incomplete := Evaluate([]Definition{def}, tableProvider{"t": True}, fixtureBinder{incomplete: true}, Options{}, "", "")
	if incomplete.Results[0].Verdict != Unknown.String() || !reflect.DeepEqual(incomplete.Results[0].Missing, []string{"binding:missing.source"}) {
		t.Fatalf("incomplete domain was not unknown: %#v", incomplete.Results[0])
	}
	empty := Evaluate([]Definition{def}, tableProvider{"t": True}, fixtureBinder{}, Options{}, "", "")
	if empty.Results[0].Verdict != False.String() || empty.Results[0].Reason != "binding_domain_empty" {
		t.Fatalf("complete empty domain was not false: %#v", empty.Results[0])
	}
}

func TestIncompleteDomainProducesOneUnknownWithoutCartesianExpansion(t *testing.T) {
	values := make([]any, 5_000)
	for i := range values {
		values[i] = map[string]any{"id": i}
	}
	def := Definition{
		Name: "incomplete", Impact: "recon", Ceiling: True, MaxBindings: 10_000,
		Bind: map[string]Binding{
			"large":   {Values: values},
			"missing": {From: "missing.source"},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "large"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, fixtureBinder{incomplete: true}, Options{}, "", "")
	if len(report.Results) != 1 {
		t.Fatalf("got %d candidates, want exactly one", len(report.Results))
	}
	result := report.Results[0]
	if result.Verdict != Unknown.String() || result.Truncated || result.Reason != "binding_domain_incomplete" {
		t.Fatalf("unexpected fail-closed result: %#v", result)
	}
	if got := result.Bindings["missing"].(map[string]any); got["source"] != "missing.source" || got["reason"] != "fixture_collection_incomplete" {
		t.Fatalf("missing structured binding reason: %#v", got)
	}
}

type namedDomainBinder map[string]Domain

func (b namedDomainBinder) Domain(source string, _ int) Domain { return b[source] }

func TestIncompleteEmptyDomainNamesTheBlockingSource(t *testing.T) {
	def := Definition{
		Name: "blocking-domain", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"a": {From: "partial"}, "z": {From: "empty-incomplete"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, namedDomainBinder{
		"partial":          {Values: []any{"known"}, Complete: false, Reason: "partial_collection"},
		"empty-incomplete": {Complete: false, Reason: "empty_collection"},
	}, Options{}, "", "")
	got := report.Results[0]
	if got.Reason != "binding_domain_incomplete" || !reflect.DeepEqual(got.Missing, []string{"binding:empty-incomplete"}) {
		t.Fatalf("blocking domain result = %#v", got)
	}
	if binding := got.Bindings["z"].(map[string]any); binding["source"] != "empty-incomplete" {
		t.Fatalf("blocking binding = %#v", binding)
	}
	if got.Steps[0].Details["reason"] != "empty_collection" {
		t.Fatalf("blocking reason details = %#v", got.Steps[0].Details)
	}
}

func TestEmptyNamedIncompleteAndTruncatedDomainKeepsIncompleteReason(t *testing.T) {
	def := Definition{
		Name: "empty-name-blocker", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"": {From: "both"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, namedDomainBinder{
		"both": {Complete: false, Truncated: true, Reason: "partial_limit"},
	}, Options{}, "", "")
	got := report.Results[0]
	if got.Reason != "binding_domain_incomplete" || !got.Truncated {
		t.Fatalf("empty-name blocker = %#v", got)
	}
}

type panicProvider struct{}

func (panicProvider) Evaluate(string, map[string]any) FactResult {
	panic("provider must not run when a binding domain is incomplete")
}

type partialBinder struct{}

func (partialBinder) Domain(string, int) Domain {
	return Domain{Values: []any{map[string]any{"id": "known"}}, Complete: false, Reason: "fixture_partial_collection"}
}

type argumentProvider struct{ t *testing.T }

func (p argumentProvider) Evaluate(name string, args map[string]any) FactResult {
	p.t.Helper()
	want := map[string]any{"id": "known"}
	if name != "t" || !reflect.DeepEqual(args["subject"], want) {
		p.t.Fatalf("provider input = name:%q args:%#v, want subject %#v", name, args, want)
	}
	return FactResult{Value: True, Status: StatusEvaluated}
}

func TestPartialDomainPreservesKnownResultsAndCoverageUnknown(t *testing.T) {
	def := Definition{
		Name: "partial", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"subject": {From: "fixture.partial"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "$bindings.subject"}}},
	}
	report := Evaluate([]Definition{def}, argumentProvider{t: t}, partialBinder{}, Options{}, "", "")
	if report.Summary.True != 1 || report.Summary.Unknown != 1 || report.Summary.Total != 2 {
		t.Fatalf("partial summary = %#v, want one known TRUE plus one coverage UNKNOWN", report.Summary)
	}
	if report.Complete {
		t.Fatal("partial binding coverage reported complete")
	}
	var coverage *Result
	for i := range report.Results {
		if report.Results[i].Reason == "binding_domain_incomplete" {
			coverage = &report.Results[i]
		}
	}
	if coverage == nil || coverage.Truncated {
		t.Fatalf("coverage result not found or unexpectedly truncated: %#v", report.Results)
	}
}

func TestResultBudgetKeepsCandidateAndRecordsCoverageGap(t *testing.T) {
	def := Definition{
		Name: "partial-budget", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"subject": {From: "fixture.partial"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "$bindings.subject"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, partialBinder{}, Options{MaxResults: 1}, "", "")
	if len(report.Results) != 1 || report.Results[0].Verdict != True.String() {
		t.Fatalf("budgeted partial results = %#v", report.Results)
	}
	if report.Complete || len(report.CoverageGaps) != 1 {
		t.Fatalf("coverage metadata = complete:%v gaps:%#v", report.Complete, report.CoverageGaps)
	}
	gap := report.CoverageGaps[0]
	if gap.Scenario != def.Name || gap.Reason != "binding_domain_incomplete" || !reflect.DeepEqual(gap.Missing, []string{"binding:fixture.partial"}) {
		t.Fatalf("coverage gap = %#v", gap)
	}
	if gap.Details["binding"] != "subject" || gap.Details["source"] != "fixture.partial" || gap.Details["reason"] != "fixture_partial_collection" {
		t.Fatalf("coverage gap details = %#v", gap.Details)
	}
}

func TestEmptyDomainPrecedenceAndTruncatedEmptyUnknown(t *testing.T) {
	def := Definition{
		Name: "empty", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"a": {Values: []any{}}, "z": {From: "missing"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	got := Evaluate([]Definition{def}, tableProvider{"t": True}, fixtureBinder{incomplete: true}, Options{}, "", "")
	if got.Results[0].Verdict != False.String() || got.Results[0].Reason != "binding_domain_empty" {
		t.Fatalf("definitive empty domain = %#v", got.Results[0])
	}

	def.Bind = map[string]Binding{"a": {From: "truncated-empty"}}
	got = Evaluate([]Definition{def}, tableProvider{"t": True}, truncatedEmptyBinder{}, Options{}, "", "")
	if got.Results[0].Verdict != Unknown.String() || !got.Results[0].Truncated || got.Complete {
		t.Fatalf("truncated empty domain = report:%#v result:%#v", got, got.Results[0])
	}
}

func TestEmptyNamedCompleteDomainStillProvesEmptyProduct(t *testing.T) {
	def := Definition{
		Name: "empty-name", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"": {Values: []any{}}, "z": {From: "missing"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, fixtureBinder{incomplete: true}, Options{}, "", "")
	if got := report.Results[0]; got.Verdict != False.String() || got.Reason != "binding_domain_empty" {
		t.Fatalf("empty-name domain = %#v", got)
	}
}

type truncatedEmptyBinder struct{}

func (truncatedEmptyBinder) Domain(string, int) Domain {
	return Domain{Complete: true, Truncated: true}
}

type reasonedTruncatedBinder struct{}

func (reasonedTruncatedBinder) Domain(string, int) Domain {
	return Domain{
		Values: []any{map[string]any{"id": "known"}}, Complete: true,
		Truncated: true, Reason: "collector_limit", Total: 2,
	}
}

func TestEmptyTruncatedDomainTakesPriorityOverCandidateTruncation(t *testing.T) {
	def := Definition{
		Name: "blocking-truncated", Impact: "recon", Ceiling: True,
		Bind: map[string]Binding{
			"a": {From: "candidate-truncated"},
			"z": {From: "empty-truncated"},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, namedDomainBinder{
		"candidate-truncated": {Values: []any{"known"}, Complete: true, Truncated: true, Reason: "candidate_limit"},
		"empty-truncated":     {Complete: true, Truncated: true, Reason: "empty_limit"},
	}, Options{}, "", "")
	if len(report.Results) != 1 {
		t.Fatalf("blocking truncated results = %#v", report.Results)
	}
	got := report.Results[0]
	if got.Verdict != Unknown.String() || got.Reason != "binding_search_truncated" || !got.Truncated {
		t.Fatalf("blocking truncated result = %#v", got)
	}
	if !reflect.DeepEqual(got.Missing, []string{"binding:empty-truncated"}) || got.Steps[0].Details["reason"] != "empty_limit" {
		t.Fatalf("blocking truncated cause = %#v", got)
	}
}

func TestIncompleteEmptyDomainTakesPriorityOverTruncatedEmptyDomain(t *testing.T) {
	def := Definition{
		Name: "incomplete-before-truncated", Impact: "recon", Ceiling: True,
		Bind: map[string]Binding{
			"a": {From: "empty-truncated"},
			"z": {From: "empty-incomplete"},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, namedDomainBinder{
		"empty-truncated":  {Complete: true, Truncated: true, Reason: "source_limit"},
		"empty-incomplete": {Complete: false, Reason: "collection_failed"},
	}, Options{}, "", "")
	got := report.Results[0]
	if got.Reason != "binding_domain_incomplete" || !reflect.DeepEqual(got.Missing, []string{"binding:empty-incomplete"}) {
		t.Fatalf("blocking domain result = %#v", got)
	}
	if got.Steps[0].Details["reason"] != "collection_failed" {
		t.Fatalf("blocking domain details = %#v", got.Steps[0].Details)
	}
}

func TestInvalidPopulatedDomainTakesPriorityOverEmptySearchBlocker(t *testing.T) {
	def := Definition{
		Name: "invalid-before-blocker", Impact: "recon", Ceiling: True,
		Bind: map[string]Binding{
			"a": {From: "empty-truncated"},
			"z": {Values: []any{map[string]string{"name": "invalid"}}},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, namedDomainBinder{
		"empty-truncated": {Complete: true, Truncated: true, Reason: "source_limit"},
	}, Options{}, "", "")
	got := report.Results[0]
	if got.Status != StatusInputInvalid || got.Reason != "binding_domain_invalid" || got.Steps[0].Reason != "binding_value_invalid" {
		t.Fatalf("invalid populated domain result = %#v", got)
	}
}

func TestInvalidBindingIsNotHiddenByCompleteEmptyDomain(t *testing.T) {
	def := Definition{
		Name: "invalid-with-empty", Impact: "recon", Ceiling: True,
		Bind: map[string]Binding{
			"empty":   {Values: []any{}},
			"invalid": {Values: []any{map[string]string{"name": "not-json-shaped"}}},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{}, "", "")
	got := report.Results[0]
	if got.Status != StatusInputInvalid || got.Reason != "binding_domain_invalid" || got.Steps[0].Reason != "binding_value_invalid" {
		t.Fatalf("invalid domain hidden by empty domain: %#v", got)
	}
}

func TestBinderTruncationPreservesSourceAndReason(t *testing.T) {
	def := Definition{
		Name: "binder-truncated", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"actor": {From: "fixture.truncated"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, reasonedTruncatedBinder{}, Options{}, "", "")
	if report.Complete || len(report.Results) != 2 {
		t.Fatalf("truncated report = %#v", report)
	}
	var gap Result
	for _, result := range report.Results {
		if result.Reason == "binding_search_truncated" {
			gap = result
			break
		}
	}
	detail, ok := gap.Bindings["actor"].(map[string]any)
	if !ok || gap.Reason != "binding_search_truncated" || detail["source"] != "fixture.truncated" || detail["reason"] != "collector_limit" {
		t.Fatalf("binder truncation gap = %#v", gap)
	}
}

func TestInvalidCeilingAndExpressionDerivedCeilingCannotPublishTrue(t *testing.T) {
	base := Definition{Name: "ceiling", Impact: "recon", Ceiling: Value(99), Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}}}
	got := Evaluate([]Definition{base}, tableProvider{"t": True}, nil, Options{}, "", "")
	if got.Results[0].Verdict != Unknown.String() || got.Results[0].Ceiling != Unknown.String() {
		t.Fatalf("invalid ceiling escaped fail closed: %#v", got.Results[0])
	}
	base.Ceiling = True
	base.Steps[0].Require = map[string]any{"fact": "external.codeReview"}
	got = Evaluate([]Definition{base}, tableProvider{"external.codeReview": True}, nil, Options{}, "", "")
	if got.Results[0].Verdict != Unknown.String() || got.Results[0].Ceiling != Unknown.String() {
		t.Fatalf("expression-derived ceiling escaped fail closed: %#v", got.Results[0])
	}
}

func TestEmptyAggregateAndZeroStepDefinitionAreInvalid(t *testing.T) {
	for _, aggregate := range []string{"all", "any"} {
		got := evalExpression(map[string]any{aggregate: []any{}}, nil, tableProvider{})
		if got.Status != StatusInputInvalid || got.Value != Unknown {
			t.Fatalf("empty %s = %#v", aggregate, got)
		}
	}
	got := Evaluate([]Definition{{Name: "empty", Impact: "recon", Ceiling: True}}, tableProvider{}, nil, Options{}, "", "")
	if got.Results[0].Status != StatusInputInvalid || got.Results[0].Verdict != Unknown.String() {
		t.Fatalf("zero-step definition = %#v", got.Results[0])
	}
}

func TestExpressionRequiresExactlyOneOperator(t *testing.T) {
	for _, expr := range []map[string]any{
		{},
		{"fact": "t", "all": []any{map[string]any{"fact": "f"}}},
		{"all": []any{map[string]any{"fact": "t"}}, "any": []any{map[string]any{"fact": "f"}}},
	} {
		got := evalExpression(expr, nil, tableProvider{"t": True, "f": False})
		if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "expression_invalid" {
			t.Fatalf("ambiguous expression %#v = %#v", expr, got)
		}
	}
}

func TestTypedMapBindingIsInvalidNotMissing(t *testing.T) {
	def := Definition{
		Name: "typed-map", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"actor": {Values: []any{map[string]string{"name": "alice"}}}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "name": "$bindings.actor.name"}}},
	}
	got := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
	if got.Results[0].Status != StatusInputInvalid || got.Results[0].Reason != "binding_domain_invalid" || got.Results[0].Steps[0].Reason != "binding_value_invalid" {
		t.Fatalf("typed map classification = %#v", got.Results[0])
	}
}

func TestBindingCapDistinguishesNumericGoTypes(t *testing.T) {
	def := Definition{
		Name: "typed-order", Impact: "recon", Ceiling: True, MaxBindings: 1,
		Bind:  map[string]Binding{"value": {Values: []any{float64(1), int64(1)}}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	first := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
	def.Bind["value"] = Binding{Values: []any{int64(1), float64(1)}}
	second := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
	if !reflect.DeepEqual(first.Results[0].Bindings, second.Results[0].Bindings) {
		t.Fatalf("typed capped selection changed: %#v vs %#v", first.Results[0].Bindings, second.Results[0].Bindings)
	}
	for _, values := range [][]any{
		{map[string]any{"port": float64(1)}, map[string]any{"port": int64(1)}},
		{[]any{float64(1)}, []any{int64(1)}},
	} {
		def.Bind["value"] = Binding{Values: values}
		forward := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
		def.Bind["value"] = Binding{Values: []any{values[1], values[0]}}
		reverse := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
		forwardCandidate := selectedBindingCandidate(t, forward, "value")
		reverseCandidate := selectedBindingCandidate(t, reverse, "value")
		if !reflect.DeepEqual(forwardCandidate.Bindings, reverseCandidate.Bindings) {
			t.Fatalf("nested typed capped selection changed: %#v vs %#v", forwardCandidate.Bindings, reverseCandidate.Bindings)
		}
	}
}

func TestReportBindingsAreDetachedFromInputAndOtherRows(t *testing.T) {
	nested := map[string]any{"metadata": map[string]any{"name": "original"}}
	def := Definition{
		Name: "detached-bindings", Impact: "recon", Ceiling: True,
		Bind: map[string]Binding{
			"object":  {Values: []any{nested}},
			"variant": {Values: []any{"a", "b"}},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
	if len(report.Results) != 2 {
		t.Fatalf("results = %#v", report.Results)
	}
	first := report.Results[0].Bindings["object"].(map[string]any)["metadata"].(map[string]any)
	second := report.Results[1].Bindings["object"].(map[string]any)["metadata"].(map[string]any)
	first["name"] = "redacted"
	if second["name"] != "original" || nested["metadata"].(map[string]any)["name"] != "original" {
		t.Fatalf("binding mutation leaked: first=%#v second=%#v input=%#v", first, second, nested)
	}
}

func TestCartesianBindingCopiesRespectAggregateNodeBudget(t *testing.T) {
	large := make([]any, 600)
	for i := range large {
		large[i] = map[string]any{"index": i}
	}
	largeValues := make([]any, 100)
	variants := make([]any, 100)
	for i := range variants {
		largeValues[i] = large
		variants[i] = i
	}
	def := Definition{
		Name: "aggregate-copy-budget", Impact: "recon", Ceiling: True, MaxBindings: 10_000,
		Bind: map[string]Binding{
			"large":   {Values: largeValues},
			"variant": {Values: variants},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{MaxResults: 10_001}, "", "")
	if report.Complete {
		t.Fatalf("aggregate copy budget did not mark report incomplete: %#v", report.Summary)
	}
	expectedRows := maxBindingCopyNodes / (1 + bindingValueNodeCount(large) + bindingValueNodeCount(variants[0]))
	if len(report.Results) != expectedRows+1 { // retained rows plus one truncation sentinel
		t.Fatalf("materialized %d results, want %d bounded rows plus gap", len(report.Results), expectedRows)
	}
	gapCount, trueCount := 0, 0
	for _, result := range report.Results {
		switch {
		case result.Truncated && result.Reason == "binding_search_truncated":
			if result.Steps[0].Details["reason"] != "binding_copy_budget_reached" {
				t.Fatalf("copy-budget gap details = %#v", result.Steps[0].Details)
			}
			gapCount++
		case result.Verdict == True.String():
			trueCount++
		default:
			t.Fatalf("unexpected bounded candidate = %#v", result)
		}
	}
	if gapCount != 1 || trueCount != expectedRows {
		t.Fatalf("bounded results: true=%d gap=%d, want true=%d gap=1", trueCount, gapCount, expectedRows)
	}
}

func TestCloneBindingValuePreservesNestedNilContainers(t *testing.T) {
	input := map[string]any{
		"optionalObject": map[string]any(nil),
		"optionalList":   []any(nil),
	}
	cloned := cloneBindingValue(input).(map[string]any)
	object, objectOK := cloned["optionalObject"].(map[string]any)
	list, listOK := cloned["optionalList"].([]any)
	if !objectOK || object != nil || !listOK || list != nil {
		t.Fatalf("typed nil containers changed during clone: %#v", cloned)
	}
	encoded, err := json.Marshal(cloned)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"optionalList":null,"optionalObject":null}` {
		t.Fatalf("cloned JSON = %s, want null containers", encoded)
	}
}

func selectedBindingCandidate(t *testing.T, report Report, binding string) Result {
	t.Helper()
	var selected []Result
	for _, result := range report.Results {
		if _, ok := result.Bindings[binding]; ok {
			selected = append(selected, result)
		}
	}
	if len(selected) != 1 {
		t.Fatalf("got %d candidates with %q binding: %#v", len(selected), binding, report.Results)
	}
	return selected[0]
}

func TestDirectDefinitionExpressionBudgetIsCheckedBeforeEvaluation(t *testing.T) {
	expr := map[string]any{"fact": "t"}
	for range 3 {
		children := make([]any, 64)
		for i := range children {
			children[i] = expr
		}
		expr = map[string]any{"all": children}
	}
	def := Definition{
		Name: "oversized-expression", Impact: "recon", Ceiling: True,
		Steps: []Step{{ID: "check", Require: expr}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{MaxResults: 1}, "", "")
	if len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "definition_invalid" {
		t.Fatalf("oversized direct definition = %#v", report.Results)
	}
}

func TestDirectFactArgumentBudgetIsCheckedBeforeResolution(t *testing.T) {
	shared := any(map[string]any{"leaf": "value"})
	for range 13 {
		shared = map[string]any{"left": shared, "right": shared}
	}
	def := Definition{
		Name: "oversized-fact-argument", Impact: "recon", Ceiling: True,
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "query": shared}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{MaxResults: 1}, "", "")
	if len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "definition_invalid" {
		t.Fatalf("oversized direct fact argument = %#v", report.Results)
	}

	ordinary := def
	ordinary.Name = "ordinary-fact-argument"
	ordinary.Steps[0].Require = map[string]any{"fact": "t", "query": map[string]any{"nested": []any{"value", float64(1)}}}
	report = Evaluate([]Definition{ordinary}, tableProvider{"t": True}, nil, Options{}, "", "")
	if len(report.Results) != 1 || report.Results[0].Verdict != True.String() {
		t.Fatalf("ordinary nested fact argument = %#v", report.Results)
	}
}

func TestExternalAndHeuristicFactsStayUnknown(t *testing.T) {
	for _, fact := range []string{"external.codeReview", "heuristic.likelyReachable"} {
		r := evalExpression(map[string]any{"fact": fact}, nil, tableProvider{fact: True})
		if r.Value != Unknown || !reflect.DeepEqual(r.Missing, []string{fact}) {
			t.Fatalf("%s escaped unknown ceiling: %#v", fact, r)
		}
	}
	def := Definition{
		Name: "ceiling", Impact: "recon", Ceiling: Unknown,
		Steps: []Step{{ID: "check", Require: aggregate("any", "heuristic.likelyReachable", "t")}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
	if report.Results[0].Verdict != Unknown.String() || report.Results[0].Reason != "definition_ceiling_unknown" {
		t.Fatalf("decisive any escaped definition ceiling: %#v", report.Results[0])
	}
	if !reflect.DeepEqual(report.Results[0].Missing, []string{"heuristic.likelyReachable"}) {
		t.Fatalf("ceiling evidence gap = %#v", report.Results[0].Missing)
	}
}

func TestResolveOnlyExpandsExplicitBindingReferences(t *testing.T) {
	bindings := map[string]any{"actor": map[string]any{"name": "alice"}}
	if got := resolve("actor.name", bindings); got != "actor.name" {
		t.Fatalf("literal was resolved as a binding reference: %#v", got)
	}
	if got := resolve("$bindings.actor.name", bindings); got != "alice" {
		t.Fatalf("explicit binding reference = %#v, want alice", got)
	}
}

func TestBindingResolverCachesPathsAndPreservesInvalidPrecedence(t *testing.T) {
	bindings := map[string]any{
		"subject": map[string]any{"name": "alice"},
		"scalar":  "not-an-object",
	}
	resolver := bindingResolver{bindings: bindings, paths: map[string]resolvedBinding{}}
	for i := 0; i < 2; i++ {
		got, _, invalid, _, missing := resolver.resolve("$bindings.subject")
		if invalid || missing || !reflect.DeepEqual(got, bindings["subject"]) {
			t.Fatalf("cached whole binding %d = %#v", i, got)
		}
	}
	if len(resolver.paths) != 1 {
		t.Fatalf("resolved path cache size = %d", len(resolver.paths))
	}

	got := evalExpression(map[string]any{
		"fact": "t",
		"a":    "$bindings.absent",
		"z":    "$bindings.scalar.field",
	}, bindings, panicProvider{})
	if got.Status != StatusInputInvalid || got.Reason != "binding_input_invalid" || got.Details["reason"] != "binding_shape_invalid:scalar.field" {
		t.Fatalf("invalid-before-missing result = %#v", got)
	}
}

type invalidProvider struct {
	result FactResult
}

func (p invalidProvider) Evaluate(string, map[string]any) FactResult { return p.result }

func TestInvalidProviderResultCannotBecomeTrue(t *testing.T) {
	def := Definition{
		Name: "invalid-provider", Impact: "recon", Ceiling: True,
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "fixture.invalid"}}},
	}
	for _, result := range []FactResult{
		{Value: Value(99), Status: StatusEvaluated, Reason: "bad_value"},
		{Value: True, Status: StatusInputMissing, Reason: "bad_status"},
		{Value: False, Status: StatusInputInvalid, Reason: "bad_status"},
		{Value: Unknown, Status: StatusEvaluated, Reason: "bad_status"},
	} {
		report := Evaluate([]Definition{def}, invalidProvider{result: result}, nil, Options{}, "", "")
		got := report.Results[0]
		if got.Verdict != Unknown.String() || got.Status != StatusInputInvalid || got.Steps[0].Reason != "provider_result_invalid" {
			t.Fatalf("provider result %+v produced %#v", result, got)
		}
	}
}

func TestNormalizeFactResultDoesNotMutateProviderDetails(t *testing.T) {
	providerDetails := map[string]any{"source": "fixture"}
	evidence := make([]any, maxEvidenceItems+1)
	for i := range evidence {
		evidence[i] = i
	}

	normalized := normalizeFactResult(FactResult{
		Value: True, Status: StatusEvaluated, Evidence: evidence, Details: providerDetails,
	})
	if _, ok := providerDetails["evidenceTruncated"]; ok {
		t.Fatalf("provider details were mutated: %#v", providerDetails)
	}
	if normalized.Details["source"] != "fixture" || normalized.Details["evidenceTruncated"] != true {
		t.Fatalf("normalized details = %#v", normalized.Details)
	}
}

func TestNormalizeFactResultDeepCopiesProviderDetails(t *testing.T) {
	nested := map[string]any{"count": 1, "items": []any{"first"}}
	got := normalizeFactResult(FactResult{
		Value: True, Status: StatusEvaluated, Details: map[string]any{"counts": nested},
	})
	nested["count"] = 2
	nested["items"].([]any)[0] = "second"
	counts := got.Details["counts"].(map[string]any)
	if counts["count"] != 1 || counts["items"].([]any)[0] != "first" {
		t.Fatalf("nested provider details changed after normalization: %#v", got.Details)
	}
}

func TestNormalizeFactResultRejectsCyclicProviderDetails(t *testing.T) {
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	got := normalizeFactResult(FactResult{
		Value: True, Status: StatusEvaluated, Details: map[string]any{"cycle": cyclic},
	})
	if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "provider_details_invalid" {
		t.Fatalf("cyclic provider details = %#v", got)
	}
	if _, err := json.Marshal(got); err != nil {
		t.Fatalf("normalized cyclic details are not JSON encodable: %v", err)
	}
}

func TestNormalizeFactResultRejectsWideDetailsBeforeCopying(t *testing.T) {
	details := make(map[string]any, maxEvidenceNodes+1)
	for i := 0; i < maxEvidenceNodes+1; i++ {
		details[fmt.Sprintf("key-%05d", i)] = i
	}
	got := normalizeFactResult(FactResult{Value: True, Status: StatusEvaluated, Details: details})
	if got.Details["detailsTruncated"] != true || got.Details["detailsLimitReason"] != "details_node_limit" {
		t.Fatalf("wide provider details = %#v", got.Details)
	}
	if len(got.Details) != 2 {
		t.Fatalf("wide provider details retained %d entries", len(got.Details))
	}
}

type mutatingArgsProvider struct{}

func (mutatingArgsProvider) Evaluate(_ string, args map[string]any) FactResult {
	args["subject"].(map[string]any)["name"] = "mutated"
	return FactResult{Value: True, Status: StatusEvaluated, Reason: "fixture"}
}

func TestProviderCannotMutateCandidateBindingsThroughArguments(t *testing.T) {
	original := map[string]any{"name": "original"}
	def := Definition{
		Name: "provider-argument-copy", Impact: "recon", Ceiling: True,
		Bind: map[string]Binding{"subject": {Values: []any{original}}},
		Steps: []Step{{ID: "check", Require: map[string]any{
			"fact": "fixture.mutate", "subject": "$bindings.subject",
		}}},
	}
	report := Evaluate([]Definition{def}, mutatingArgsProvider{}, nil, Options{}, "", "")
	retained := report.Results[0].Bindings["subject"].(map[string]any)
	if retained["name"] != "original" || original["name"] != "original" {
		t.Fatalf("provider mutation escaped its argument copy: retained=%#v original=%#v", retained, original)
	}
}

func TestAggregatePreservesInputInvalidWhenUndecided(t *testing.T) {
	provider := invalidProvider{result: FactResult{Value: Value(99), Status: StatusEvaluated}}
	got := evalExpression(map[string]any{"all": []any{
		map[string]any{"fact": "fixture.invalid"},
		map[string]any{"fact": "fixture.invalid"},
	}}, nil, provider)
	if got.Value != Unknown || got.Status != StatusInputInvalid {
		t.Fatalf("aggregate = %+v, want UNKNOWN/INPUT_INVALID", got)
	}
}

func TestReportResultBudgetAddsCoverageUnknown(t *testing.T) {
	values := make([]any, 10)
	for i := range values {
		values[i] = map[string]any{"id": i}
	}
	def := Definition{
		Name: "report-budget", Impact: "recon", Ceiling: True, MaxBindings: 10,
		Bind:  map[string]Binding{"item": {Values: values}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": False}, nil, Options{MaxResults: 3}, "", "")
	if report.Summary.Total != 3 || report.Summary.False != 3 || report.Summary.Unknown != 0 || report.Summary.Truncated != 0 {
		t.Fatalf("budget summary = %#v", report.Summary)
	}
	if report.Complete || len(report.CoverageGaps) != 1 || report.CoverageGaps[0].Reason != "binding_search_truncated" || !report.CoverageGaps[0].Truncated {
		t.Fatalf("budget coverage metadata = complete:%v gaps:%#v", report.Complete, report.CoverageGaps)
	}
}

func TestReportResultBudgetNeverOverflowsAndNamesOmittedScenarios(t *testing.T) {
	definition := func(name string) Definition {
		return Definition{Name: name, Impact: "recon", Ceiling: True, Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}}}
	}
	report := Evaluate([]Definition{definition("a"), definition("b"), definition("c")}, tableProvider{"t": True}, nil, Options{MaxResults: 2}, "", "")
	if len(report.Results) != 2 || report.Summary.Total != 2 {
		t.Fatalf("result cap overflowed: results=%d summary=%#v", len(report.Results), report.Summary)
	}
	if report.Complete || !reflect.DeepEqual(report.OmittedScenarios, []string{"c"}) {
		t.Fatalf("omission metadata = complete:%v omitted:%#v", report.Complete, report.OmittedScenarios)
	}
}

func TestAggregateEvidenceContainsOnlyDecisiveChildrenAndIsCapped(t *testing.T) {
	children := make([]expressionResult, 0, maxEvidenceItems+10)
	children = append(children, expressionResult{FactResult: FactResult{
		Value: True, Status: StatusEvaluated, Reason: "irrelevant_true", Evidence: []any{"not-decisive"}, Details: map[string]any{},
	}})
	for i := 0; i < maxEvidenceItems+9; i++ {
		children = append(children, expressionResult{FactResult: FactResult{
			Value: False, Status: StatusEvaluated, Reason: "decisive_false", Evidence: []any{i}, Details: map[string]any{},
		}})
	}
	got := reduce("all", children)
	if got.Value != False || len(got.Evidence) != maxEvidenceItems {
		t.Fatalf("aggregate = value:%s evidence:%d", got.Value, len(got.Evidence))
	}
	if got.Evidence[0] == "not-decisive" || got.Details["evidenceTruncated"] != true || got.Details["evidenceTotal"] != maxEvidenceItems+9 {
		t.Fatalf("aggregate evidence metadata = evidence:%#v details:%#v", got.Evidence, got.Details)
	}
}

func TestAggregatePreservesChildEvidenceTotalWithoutRetainingOverflow(t *testing.T) {
	child := expressionResult{FactResult: FactResult{
		Value: False, Status: StatusEvaluated, Evidence: make([]any, maxEvidenceItems),
		Details: map[string]any{"evidenceTruncated": true, "evidenceTotal": maxEvidenceItems + 7}, evidenceTotal: maxEvidenceItems + 7,
	}}
	got := reduce("all", []expressionResult{child})
	if len(got.Evidence) != maxEvidenceItems || got.Details["evidenceTotal"] != maxEvidenceItems+7 {
		t.Fatalf("aggregate evidence metadata = %#v", got)
	}
}

func TestProviderEvidenceTotalDetailIsNotEvaluatorMetadata(t *testing.T) {
	child := expressionResult{FactResult: normalizeFactResult(FactResult{
		Value: False, Status: StatusEvaluated, Evidence: []any{"one"}, Details: map[string]any{"evidenceTotal": 100},
	})}
	got := reduce("all", []expressionResult{child})
	if _, present := got.Details["evidenceTotal"]; present || got.Details["evidenceTruncated"] == true || len(got.Evidence) != 1 {
		t.Fatalf("provider details changed evaluator evidence count: %#v", got)
	}
}

func TestNormalizeFactResultCopiesProviderEvidence(t *testing.T) {
	providerEvidence := []any{"original"}
	got := normalizeFactResult(FactResult{Value: True, Evidence: providerEvidence})
	providerEvidence[0] = "mutated"
	if got.Evidence[0] != "original" {
		t.Fatalf("normalized evidence changed with provider buffer: %#v", got.Evidence)
	}
}

func TestNormalizeFactResultDeepCopiesNestedProviderEvidence(t *testing.T) {
	nested := map[string]any{"id": "original", "items": []any{map[string]any{"name": "first"}}}
	got := normalizeFactResult(FactResult{Value: True, Evidence: []any{nested}})
	nested["id"] = "mutated"
	nested["items"].([]any)[0].(map[string]any)["name"] = "second"

	evidence := got.Evidence[0].(map[string]any)
	if evidence["id"] != "original" || evidence["items"].([]any)[0].(map[string]any)["name"] != "first" {
		t.Fatalf("nested evidence changed with provider buffer: %#v", got.Evidence)
	}
}

func TestNormalizeFactResultRejectsCyclicProviderEvidence(t *testing.T) {
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	got := normalizeFactResult(FactResult{Value: True, Evidence: []any{cyclic}})
	if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "provider_evidence_invalid" {
		t.Fatalf("cyclic evidence result = %#v", got)
	}
	if got.Details["evidenceError"] != "cyclic_or_shared_evidence" || len(got.Evidence) != 0 {
		t.Fatalf("cyclic evidence metadata = details:%#v evidence:%#v", got.Details, got.Evidence)
	}
}

func TestNormalizeFactResultRejectsSharedProviderEvidence(t *testing.T) {
	shared := map[string]any{"id": "shared"}
	got := normalizeFactResult(FactResult{Value: True, Evidence: []any{
		map[string]any{"left": shared, "right": shared},
	}})
	if got.Value != Unknown || got.Status != StatusInputInvalid || got.Details["evidenceError"] != "cyclic_or_shared_evidence" {
		t.Fatalf("shared evidence result = %#v", got)
	}
}

func TestNormalizeFactResultAcceptsIndependentEmptySlices(t *testing.T) {
	first := make([]any, 0)
	second := make([]any, 0)
	got := normalizeFactResult(FactResult{Value: True, Evidence: []any{first, second}})
	if got.Value != True || got.Status != StatusEvaluated || len(got.Evidence) != 2 {
		t.Fatalf("independent empty slices = %#v, want valid retained evidence", got)
	}
}

func TestNormalizeFactResultRejectsNonJSONNumbersAndStillMarshals(t *testing.T) {
	for name, value := range map[string]any{
		"nan":            math.NaN(),
		"positive-inf":   math.Inf(1),
		"negative-inf32": float32(math.Inf(-1)),
		"invalid-number": json.Number("not-a-number"),
	} {
		t.Run(name, func(t *testing.T) {
			got := normalizeFactResult(FactResult{Value: True, Evidence: []any{value}})
			if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "provider_evidence_invalid" || got.Details["evidenceError"] != "non_json_evidence_value" {
				t.Fatalf("non-JSON evidence result = %#v", got)
			}
			if _, err := json.Marshal(got); err != nil {
				t.Fatalf("normalized result does not marshal: %v", err)
			}
		})
	}
}

func TestNormalizeFactResultBoundsEvidenceDepth(t *testing.T) {
	root := map[string]any{}
	cursor := root
	for i := 0; i < maxEvidenceDepth+1; i++ {
		next := map[string]any{}
		cursor["next"] = next
		cursor = next
	}
	got := normalizeFactResult(FactResult{Value: True, Evidence: []any{root}})
	if got.Value != True || got.Details["evidenceTruncated"] != true || got.Details["evidenceLimitReason"] != "evidence_depth_limit" {
		t.Fatalf("depth-bounded evidence result = %#v", got)
	}
}

func TestNormalizeFactResultBoundsEvidenceNodes(t *testing.T) {
	items := make([]any, maxEvidenceNodes)
	for i := range items {
		items[i] = i
	}
	got := normalizeFactResult(FactResult{Value: True, Evidence: []any{items}})
	if got.Value != True || got.Details["evidenceTruncated"] != true || got.Details["evidenceLimitReason"] != "evidence_node_limit" {
		t.Fatalf("node-bounded evidence result = %#v", got)
	}
}

func TestEvidenceClonerRejectsWideContainersBeforeTraversal(t *testing.T) {
	wideMap := make(map[string]any, maxEvidenceNodes)
	for i := 0; i < maxEvidenceNodes; i++ {
		wideMap[fmt.Sprintf("key-%04d", i)] = i
	}
	wideSlice := make([]any, maxEvidenceNodes)

	for name, value := range map[string]any{"map": wideMap, "slice": wideSlice} {
		t.Run(name, func(t *testing.T) {
			cloner := evidenceCloner{seen: map[evidenceContainer]struct{}{}}
			if _, ok := cloner.clone(value, 0); ok {
				t.Fatal("wide evidence container accepted")
			}
			if cloner.nodes != 1 || cloner.truncatedReason != "evidence_node_limit" || len(cloner.seen) != 0 {
				t.Fatalf("wide evidence traversal = nodes:%d reason:%q seen:%d", cloner.nodes, cloner.truncatedReason, len(cloner.seen))
			}
		})
	}
}

func TestSummariesByScenarioGroupsDefinitionsWithTheSameName(t *testing.T) {
	report := Report{Results: []Result{
		{Scenario: "same", Verdict: True.String()},
		{Scenario: "same", Verdict: False.String()},
	}}
	got := report.SummariesByScenario()
	if len(got) != 1 || got[0].Scenario != "same" || got[0].True != 1 || got[0].False != 1 || got[0].Total != 2 {
		t.Fatalf("grouped summary = %#v", got)
	}
}

func TestOversizedArgumentMapIsRejectedBeforeTraversal(t *testing.T) {
	oversized := make(map[string]any, maxExpressionNodes)
	for i := 0; i < maxExpressionNodes; i++ {
		oversized[fmt.Sprintf("key-%04d", i)] = i
	}
	nodes := 0
	if inspectArgument(oversized, 0, &nodes) {
		t.Fatal("oversized argument map accepted")
	}
	if nodes != 1 {
		t.Fatalf("oversized argument map visited %d nodes, want 1", nodes)
	}
}

func TestWholeBindingReferenceRejectsTypedMap(t *testing.T) {
	type typedMap map[string]any
	got := evalExpression(
		map[string]any{"fact": "t", "subject": "$bindings.subject"},
		map[string]any{"subject": typedMap{"id": "typed"}},
		tableProvider{"t": True},
	)
	if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "binding_input_invalid" || got.Details["reason"] != "binding_shape_invalid:subject" {
		t.Fatalf("typed binding result = %#v", got)
	}
}

func TestBindingValueTraversalIsBoundedBeforeSorting(t *testing.T) {
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	def := Definition{
		Name: "cyclic-binding", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"subject": {Values: []any{cyclic}}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "$bindings.subject"}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{}, "", "")
	if report.Complete || len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "binding_domain_invalid" {
		t.Fatalf("cyclic binding report = %#v", report)
	}
}

func TestNonJSONBindingValuesAreRejectedWithEncodableReports(t *testing.T) {
	for name, value := range map[string]any{
		"function": func() {},
		"channel":  make(chan int),
		"nan":      math.NaN(),
	} {
		t.Run(name, func(t *testing.T) {
			def := Definition{
				Name: "non-json-binding", Impact: "recon", Ceiling: True,
				Bind:  map[string]Binding{"subject": {Values: []any{value}}},
				Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
			}
			report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{}, "", "")
			if len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "binding_domain_invalid" {
				t.Fatalf("non-JSON binding report = %#v", report)
			}
			if _, err := json.Marshal(report); err != nil {
				t.Fatalf("invalid binding escaped into public report: %v", err)
			}
		})
	}
}

func TestOversizedBindingMapIsRejected(t *testing.T) {
	oversized := make(map[string]any, maxBindingValueNodes)
	for i := 0; i < maxBindingValueNodes; i++ {
		oversized[fmt.Sprintf("key-%04d", i)] = i
	}
	if bindingValueValid(oversized) {
		t.Fatal("oversized binding map accepted")
	}
}

func TestExclusionIDsRemainDistinctBeyondThreeDigits(t *testing.T) {
	if got := threeDigits(999); got != "999" {
		t.Fatalf("threeDigits(999) = %q", got)
	}
	if got := threeDigits(1000); got != "1000" {
		t.Fatalf("threeDigits(1000) = %q", got)
	}
}

func TestGeneratedExclusionIDCannotCollideWithAuthoredStepID(t *testing.T) {
	def := Definition{
		Name: "exclusion-id", Impact: "recon", Ceiling: True,
		Steps:   []Step{{ID: "exclude-001", Require: map[string]any{"fact": "t"}}},
		Exclude: []map[string]any{{"fact": "f"}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True, "f": False}, nil, Options{}, "", "")
	if len(report.Results) != 1 || len(report.Results[0].Steps) != 2 {
		t.Fatalf("exclusion result = %#v", report.Results)
	}
	if report.Results[0].Steps[0].ID != "exclude-001" || report.Results[0].Steps[1].ID != "exclude:001" {
		t.Fatalf("step IDs = %#v", report.Results[0].Steps)
	}
}

func TestDirectDefinitionRejectsInvalidAndDuplicateStepIDs(t *testing.T) {
	for name, steps := range map[string][]Step{
		"reserved-generated-id": {{ID: "exclude:001", Require: map[string]any{"fact": "t"}}},
		"duplicate-id": {
			{ID: "same", Require: map[string]any{"fact": "t"}},
			{ID: "same", Require: map[string]any{"fact": "t"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			def := Definition{Name: name, Impact: "recon", Ceiling: True, Steps: steps}
			report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{}, "", "")
			if len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "definition_invalid" {
				t.Fatalf("direct definition = %#v, want definition_invalid", report.Results)
			}
		})
	}
}

func BenchmarkEvaluateBoundedCandidates(b *testing.B) {
	values := make([]any, 10_000)
	for i := range values {
		values[i] = map[string]any{"id": i}
	}
	def := Definition{
		Name: "bounded-candidates", Impact: "recon", Ceiling: True, MaxBindings: 256,
		Bind:  map[string]Binding{"item": {Values: values}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "$bindings.item"}}},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report := Evaluate([]Definition{def}, tableProvider{"t": False}, nil, Options{MaxResults: 257}, "", "")
		if report.Summary.Total != 257 || report.Summary.False != 256 || report.Summary.Unknown != 1 {
			b.Fatalf("bounded summary = %#v", report.Summary)
		}
	}
}

func TestStaticDomainLimitIsDeterministic(t *testing.T) {
	values := make([]any, 100)
	for i := range values {
		values[i] = map[string]any{"id": i}
	}
	definition := func(domain []any) Definition {
		return Definition{
			Name: "bounded-static", Impact: "recon", Ceiling: True, MaxBindings: 5,
			Bind:  map[string]Binding{"item": {Values: domain}},
			Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "$bindings.item"}}},
		}
	}
	forward := Evaluate([]Definition{definition(values)}, tableProvider{"t": False}, nil, Options{}, "", "")
	reversedValues := append([]any(nil), values...)
	for i, j := 0, len(reversedValues)-1; i < j; i, j = i+1, j-1 {
		reversedValues[i], reversedValues[j] = reversedValues[j], reversedValues[i]
	}
	reversed := Evaluate([]Definition{definition(reversedValues)}, tableProvider{"t": False}, nil, Options{}, "", "")
	if !reflect.DeepEqual(forward, reversed) {
		t.Fatalf("bounded selection changed with input order:\nforward=%#v\nreversed=%#v", forward, reversed)
	}
	if forward.Summary.Total != 6 || forward.Summary.False != 5 || forward.Summary.Unknown != 1 || forward.Summary.Truncated != 1 {
		t.Fatalf("bounded summary = %#v", forward.Summary)
	}
}

func TestEvaluateRejectsOversizedDirectDefinitionBeforeEvaluation(t *testing.T) {
	bindings := make(map[string]Binding, maxDefinitionBindings+1)
	for i := 0; i < maxDefinitionBindings+1; i++ {
		bindings[fmt.Sprintf("binding-%d", i)] = Binding{Values: []any{i}}
	}
	def := Definition{
		Name: "oversized-direct-definition", Impact: "recon", Ceiling: True,
		Bind: bindings, Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{}, "", "")
	if len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "definition_invalid" {
		t.Fatalf("oversized direct definition = %#v", report.Results)
	}
}

func TestEvaluateRejectsOversizedDirectExpressionBytes(t *testing.T) {
	def := Definition{
		Name: "oversized-direct-expression", Impact: "recon", Ceiling: True,
		Steps: []Step{{ID: "check", Require: map[string]any{
			"fact": "t", "payload": strings.Repeat("x", MaxDefinitionBytes),
		}}},
	}
	report := Evaluate([]Definition{def}, panicProvider{}, nil, Options{}, "", "")
	if len(report.Results) != 1 || report.Results[0].Status != StatusInputInvalid || report.Results[0].Reason != "definition_invalid" {
		t.Fatalf("oversized direct expression = %#v", report.Results)
	}
}

func TestEvaluateCapsCallerSuppliedResultLimit(t *testing.T) {
	values := make([]any, defaultMaxResults+100)
	for i := range values {
		values[i] = i
	}
	def := Definition{
		Name: "hard-result-cap", Impact: "recon", Ceiling: True, MaxBindings: len(values),
		Bind:  map[string]Binding{"item": {Values: values}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{MaxResults: 1_000_000}, "", "")
	if len(report.Results) != defaultMaxResults || report.Complete {
		t.Fatalf("caller result limit bypassed hard cap: results=%d complete=%v", len(report.Results), report.Complete)
	}
}

func TestEvaluateCapsOmittedScenarioNames(t *testing.T) {
	defs := make([]Definition, defaultMaxResults*2)
	for i := range defs {
		defs[i] = Definition{
			Name: fmt.Sprintf("scenario-%05d", i), Impact: "recon", Ceiling: True,
			Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
		}
	}
	report := Evaluate(defs, tableProvider{"t": True}, nil, Options{MaxResults: 1}, "", "")
	if len(report.OmittedScenarios) != defaultMaxResults || report.Complete {
		t.Fatalf("omitted scenario names = %d complete=%v", len(report.OmittedScenarios), report.Complete)
	}
}

func TestEvaluateBoundsAggregateBindingBytes(t *testing.T) {
	variants := make([]any, 512)
	for i := range variants {
		variants[i] = i
	}
	def := Definition{
		Name: "binding-byte-budget", Impact: "recon", Ceiling: True, MaxBindings: 10_000,
		Bind: map[string]Binding{
			"payload": {Values: []any{strings.Repeat("x", 64<<10)}},
			"variant": {Values: variants},
		},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, nil, Options{MaxResults: 10_000}, "", "")
	if report.Complete {
		t.Fatalf("byte-bounded report unexpectedly complete: %#v", report.Summary)
	}
	foundGap := false
	for _, result := range report.Results {
		if result.Truncated && result.Reason == "binding_search_truncated" {
			foundGap = result.Steps[0].Details["reason"] == "binding_copy_budget_reached"
		}
	}
	if !foundGap {
		t.Fatalf("binding byte budget gap missing: %#v", report.Results)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 2*MaxDefinitionBytes {
		t.Fatalf("byte-bounded report encoded to %d bytes", len(encoded))
	}
}

func TestEvaluateBoundsEvidenceBytesAcrossResults(t *testing.T) {
	values := make([]any, 256)
	for i := range values {
		values[i] = i
	}
	def := Definition{
		Name: "evidence-byte-budget", Impact: "recon", Ceiling: True, MaxBindings: len(values),
		Bind:  map[string]Binding{"item": {Values: values}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t"}}},
	}
	provider := fixedResultProvider{result: FactResult{
		Value: True, Status: StatusEvaluated, Reason: "fixture",
		Evidence: []any{strings.Repeat("x", 64<<10)},
	}}
	report := Evaluate([]Definition{def}, provider, nil, Options{MaxResults: 512}, "", "")
	foundByteLimit := false
	for _, result := range report.Results {
		if len(result.Steps) > 0 && result.Steps[0].Details["evidenceLimitReason"] == "evidence_byte_limit" {
			foundByteLimit = true
			break
		}
	}
	if !foundByteLimit {
		t.Fatalf("evidence byte limit was not reported")
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 2*MaxDefinitionBytes {
		t.Fatalf("evidence-bounded report encoded to %d bytes", len(encoded))
	}
}
