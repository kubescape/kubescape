package attackscenario

import (
	"bytes"
	"encoding/json"
	"reflect"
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
	operator := map[string]any{"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "operators", "name": "controller"}}
	crd := map[string]any{"resource_ref": map[string]any{"kind": "CustomResourceDefinition", "name": "widgets.example.io"}}
	podA := map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "a"}}
	podB := map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "b"}}
	service := map[string]any{"resource_ref": map[string]any{"kind": "Service", "namespace": "app", "name": "public"}}
	values := map[string][]any{
		"rbac.subjects":                {actor},
		"rbac.serviceAccounts":         {operator},
		"crd.namespacedKinds":          {crd},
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

type fixtureProvider struct{ mode string }

func (p fixtureProvider) Evaluate(name string, args map[string]any) FactResult {
	value, reason := True, "fixture_true"
	if name == "rbac.directlyAllows" && args["verb"] == "get" && args["resource"] == "secrets" {
		if subject, ok := args["subject"].(map[string]any); ok && subject["username"] == "actor" {
			value, reason = False, "fixture_actor_cannot_read_secret"
		}
	}
	switch p.mode {
	case "secret-false":
		if name == "rbac.directlyAllows" && args["verb"] == "create" {
			value, reason = False, "fixture_create_denied"
		}
	case "token-false":
		if name == "network.reaches" {
			value, reason = False, "fixture_network_denied"
		}
	case "token-unknown":
		if name == "identity.token" {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_token_unknown"}
		}
	case "posture-false":
		if name == "exposure.service" {
			value, reason = False, "fixture_service_internal"
		}
	case "posture-unknown":
		if name == "posture.controlFailed" {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_control_skipped"}
		}
	}
	return FactResult{Value: value, Status: StatusEvaluated, Reason: reason}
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

type panicProvider struct{}

func (panicProvider) Evaluate(string, map[string]any) FactResult {
	panic("provider must not run when a binding domain is incomplete")
}

type partialBinder struct{}

func (partialBinder) Domain(string, int) Domain {
	return Domain{Values: []any{map[string]any{"id": "known"}}, Complete: false, Reason: "fixture_partial_collection"}
}

func TestPartialDomainPreservesKnownResultsAndCoverageUnknown(t *testing.T) {
	def := Definition{
		Name: "partial", Impact: "recon", Ceiling: True,
		Bind:  map[string]Binding{"subject": {From: "fixture.partial"}},
		Steps: []Step{{ID: "check", Require: map[string]any{"fact": "t", "subject": "$bindings.subject"}}},
	}
	report := Evaluate([]Definition{def}, tableProvider{"t": True}, partialBinder{}, Options{}, "", "")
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

type truncatedEmptyBinder struct{}

func (truncatedEmptyBinder) Domain(string, int) Domain {
	return Domain{Complete: true, Truncated: true}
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
	if got.Results[0].Status != StatusInputInvalid || got.Results[0].Steps[0].Reason != "binding_input_invalid" {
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
	if got.Details["evidenceTruncated"] == true || len(got.Evidence) != 1 {
		t.Fatalf("provider details changed evaluator evidence count: %#v", got)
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
