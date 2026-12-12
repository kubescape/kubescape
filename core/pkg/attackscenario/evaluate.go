package attackscenario

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
)

const (
	defaultMaxBindings    = 256
	defaultMaxResults     = 4096
	maxEvidenceItems      = 64
	maxBindingValues      = 10_000
	maxExpressionDepth    = 16
	maxExpressionNodes    = 4_096
	maxBindingValueDepth  = 16
	maxBindingValueNodes  = 4_096
	maxBindingDomainNodes = 131_072
	// Byte limits complement node limits: one very large string is one node but
	// can still make a retained report arbitrarily large. Reusing the public
	// definition-size limit keeps the in-memory API and YAML loader on the same
	// order-of-magnitude boundary.
	maxBindingDomainBytes = 8 * MaxDefinitionBytes
	// maxBindingCopyNodes bounds the aggregate size of detached binding values
	// materialized across Cartesian candidate rows. Per-value and per-domain
	// limits alone are insufficient because the same large value can otherwise
	// be copied into every row of a wide product.
	maxBindingCopyNodes = maxBindingDomainNodes
	maxBindingCopyBytes = 8 * MaxDefinitionBytes
	maxEvidenceDepth    = 16
	maxEvidenceNodes    = 4_096
	maxEvidenceBytes    = MaxDefinitionBytes
)

type evaluationBudget struct {
	bindingNodes  int
	bindingBytes  int
	evidenceBytes int
}

type missingBinding struct {
	Name   string
	Source string
	Reason string
}

type invalidBinding struct {
	Name   string
	Reason string
}

type resolvedBinding struct {
	Value      any
	Invalid    invalidBinding
	InvalidSet bool
	Missing    missingBinding
	MissingSet bool
}

type bindingResolver struct {
	bindings map[string]any
	paths    map[string]resolvedBinding
}

type expressionResult struct {
	FactResult
	Missing []string
}

type bindingIssue struct {
	Name       string
	Source     string
	Reason     string
	Incomplete bool
	Invalid    bool
	Truncated  bool
}

// Evaluate evaluates definitions without performing any collection or active
// verification. ExecutionVerified is therefore always false.
func Evaluate(defs []Definition, provider Provider, binder Binder, opt Options, inputDigest, contextDigest string) Report {
	report := Report{
		Format: Format, InputDigest: inputDigest, ContextDigest: contextDigest,
		ExecutionVerified: false, Complete: true, Results: []Result{},
	}
	maxResults := opt.MaxResults
	if maxResults < 1 || maxResults > defaultMaxResults {
		maxResults = defaultMaxResults
	}
	budget := &evaluationBudget{}
	for i, def := range defs {
		remaining := maxResults - len(report.Results)
		if remaining == 0 {
			report.Complete = false
			for _, omitted := range defs[i:] {
				if len(report.OmittedScenarios) >= defaultMaxResults {
					break
				}
				report.OmittedScenarios = append(report.OmittedScenarios, omitted.Name)
			}
			break
		}
		if !definitionStructureValid(def) {
			report.Results = append(report.Results, invalidDefinitionResult(def))
			continue
		}
		ceiling, ceilingMissing, valid := definitionCeiling(def)
		def.Ceiling = ceiling
		if !valid {
			report.Results = append(report.Results, invalidDefinitionResult(def))
			continue
		}
		definitionOptions := opt
		if definitionOptions.MaxBindings < 1 || definitionOptions.MaxBindings > remaining {
			definitionOptions.MaxBindings = remaining
		}
		results := evaluateDefinition(def, provider, binder, definitionOptions, ceilingMissing, budget)
		if len(results) > remaining {
			report.Complete = false
			coverage := results[len(results)-1]
			if len(results) == remaining+1 && isCoverageResult(coverage) {
				report.Results = append(report.Results, results[:remaining]...)
				report.CoverageGaps = append(report.CoverageGaps, CoverageGap{
					Scenario: coverage.Scenario, Reason: coverage.Reason,
					Missing: append([]string(nil), coverage.Missing...), Truncated: coverage.Truncated,
					Details: coverageDetails(coverage),
				})
				continue
			}
			if remaining == 1 {
				results = []Result{reportLimitResult(def)}
			} else {
				results = append(results[:remaining-1], reportLimitResult(def))
			}
		}
		report.Results = append(report.Results, results...)
	}
	type keyedResult struct {
		result        Result
		bindingDigest string
	}
	keyed := make([]keyedResult, len(report.Results))
	for i, result := range report.Results {
		keyed[i] = keyedResult{result: result, bindingDigest: digest(result.Bindings)}
	}
	sort.SliceStable(keyed, func(i, j int) bool {
		if keyed[i].result.Scenario != keyed[j].result.Scenario {
			return keyed[i].result.Scenario < keyed[j].result.Scenario
		}
		return keyed[i].bindingDigest < keyed[j].bindingDigest
	})
	for i := range keyed {
		report.Results[i] = keyed[i].result
	}
	for _, result := range report.Results {
		report.Summary.Total++
		switch result.Verdict {
		case True.String():
			report.Summary.True++
		case False.String():
			report.Summary.False++
		default:
			report.Summary.Unknown++
		}
		if result.Truncated {
			report.Summary.Truncated++
			report.Complete = false
		}
		if result.Reason == "binding_domain_incomplete" {
			report.Complete = false
		}
		if result.Status == StatusInputInvalid {
			report.Complete = false
		}
	}
	return report
}

func definitionStructureValid(def Definition) bool {
	if len(def.Bind) > maxDefinitionBindings || len(def.Steps) == 0 || len(def.Steps) > maxDefinitionSteps || len(def.Exclude) > maxDefinitionExcludes {
		return false
	}
	if def.MaxBindings < 0 || def.MaxBindings > maxBindingValues {
		return false
	}
	if len(def.Name) > 128 || len(def.Description) > MaxDefinitionBytes || len(def.Impact) > 128 || len(def.Source) > 4_096 || len(def.Annotations) > 256 {
		return false
	}
	if def.Ceiling != Unknown && def.Ceiling != True {
		return false
	}
	metadataBytes := jsonStringUpperBound(def.Name) + jsonStringUpperBound(def.Description) + jsonStringUpperBound(def.Impact) + jsonStringUpperBound(def.Source)
	if metadataBytes > MaxDefinitionBytes {
		return false
	}
	for key, value := range def.Annotations {
		if len(key) > 256 || len(value) > 4_096 {
			return false
		}
		metadataBytes += jsonStringUpperBound(key) + jsonStringUpperBound(value)
		if metadataBytes > MaxDefinitionBytes {
			return false
		}
	}
	for name, binding := range def.Bind {
		if len(name) > 128 || len(binding.From) > 128 || len(binding.Values) > maxBindingValues {
			return false
		}
	}
	return true
}

func isCoverageResult(result Result) bool {
	return result.Reason == "binding_domain_incomplete" || result.Reason == "binding_search_truncated"
}

func coverageDetails(result Result) map[string]any {
	if len(result.Steps) == 0 || len(result.Steps[0].Details) == 0 {
		return nil
	}
	details := make(map[string]any, len(result.Steps[0].Details))
	for key, value := range result.Steps[0].Details {
		details[key] = value
	}
	return details
}

func definitionCeiling(def Definition) (Value, []string, bool) {
	if len(def.Steps) == 0 {
		return Unknown, nil, false
	}
	nodes := 0
	definitionBytes := 0
	var nonSnapshot []string
	stepIDs := make(map[string]struct{}, len(def.Steps))
	for _, step := range def.Steps {
		if !stepIDPattern.MatchString(step.ID) || len(step.ID) > 128 {
			return Unknown, nil, false
		}
		if _, duplicate := stepIDs[step.ID]; duplicate {
			return Unknown, nil, false
		}
		stepIDs[step.ID] = struct{}{}
		seen, valid := inspectExpression(step.Require, 0, &nodes)
		if !valid {
			return Unknown, nil, false
		}
		expressionBytes, valid := jsonValueUpperBound(step.Require, MaxDefinitionBytes-definitionBytes)
		if !valid {
			return Unknown, nil, false
		}
		definitionBytes += expressionBytes
		nonSnapshot = append(nonSnapshot, seen...)
	}
	for _, expr := range def.Exclude {
		seen, valid := inspectExpression(expr, 0, &nodes)
		if !valid {
			return Unknown, nil, false
		}
		expressionBytes, valid := jsonValueUpperBound(expr, MaxDefinitionBytes-definitionBytes)
		if !valid {
			return Unknown, nil, false
		}
		definitionBytes += expressionBytes
		nonSnapshot = append(nonSnapshot, seen...)
	}
	nonSnapshot = uniqueSorted(nonSnapshot)
	if def.Ceiling != True || len(nonSnapshot) > 0 {
		return Unknown, nonSnapshot, true
	}
	return True, nil, true
}

func inspectExpression(expr map[string]any, depth int, nodes *int) ([]string, bool) {
	*nodes++
	if *nodes > maxExpressionNodes || depth > maxExpressionDepth {
		return nil, false
	}
	operators := 0
	for _, key := range []string{"fact", "all", "any"} {
		if _, present := expr[key]; present {
			operators++
		}
	}
	if operators != 1 {
		return nil, false
	}
	if raw, present := expr["fact"]; present {
		name, ok := raw.(string)
		if !ok || name == "" || len(name) > 128 {
			return nil, false
		}
		if len(expr)-1 > maxExpressionNodes-*nodes {
			return nil, false
		}
		for _, key := range sortedKeys(expr) {
			if key != "fact" && !inspectArgument(expr[key], depth+1, nodes) {
				return nil, false
			}
		}
		if strings.HasPrefix(name, "external.") || strings.HasPrefix(name, "heuristic.") {
			return []string{name}, true
		}
		return nil, true
	}
	if len(expr) != 1 {
		return nil, false
	}
	key := "all"
	if _, present := expr["any"]; present {
		key = "any"
	}
	children, ok := expr[key].([]any)
	if !ok || len(children) == 0 || len(children) > 64 {
		return nil, false
	}
	var nonSnapshot []string
	for _, raw := range children {
		child, ok := raw.(map[string]any)
		if !ok {
			return nil, false
		}
		seen, valid := inspectExpression(child, depth+1, nodes)
		if !valid {
			return nil, false
		}
		nonSnapshot = append(nonSnapshot, seen...)
	}
	return uniqueSorted(nonSnapshot), true
}

// inspectArgument applies the same depth and visit budget as expressions to
// values that resolve will copy. Visits are counted per occurrence, not by
// object identity, so a small shared Go object cannot expand exponentially
// during resolution while passing preflight.
func inspectArgument(value any, depth int, nodes *int) bool {
	*nodes++
	if *nodes > maxExpressionNodes || depth > maxExpressionDepth {
		return false
	}
	switch value := value.(type) {
	case map[string]any:
		// This is a Boolean preflight check, so deterministic map iteration is
		// unnecessary. Reject maps that cannot fit their direct children before
		// allocating and sorting a key slice.
		if len(value) > maxExpressionNodes-*nodes {
			return false
		}
		for _, child := range value {
			if !inspectArgument(child, depth+1, nodes) {
				return false
			}
		}
	case []any:
		for _, child := range value {
			if !inspectArgument(child, depth+1, nodes) {
				return false
			}
		}
	}
	return true
}

func reportLimitResult(def Definition) Result {
	return Result{
		Scenario: def.Name, Verdict: Unknown.String(), Status: StatusInputMissing,
		Reason: "report_result_limit_reached", Ceiling: def.Ceiling.String(), Impact: def.Impact,
		Bindings: map[string]any{"_report": map[string]any{"status": Unknown.String(), "reason": "report_result_limit_reached"}},
		Steps: []StepResult{{
			ID: "binding:_report", Verdict: Unknown.String(), Status: StatusInputMissing,
			Reason: "report_result_limit_reached", Missing: []string{"binding:unobserved"}, Evidence: []any{}, Details: map[string]any{},
		}},
		Missing: []string{"binding:unobserved"}, Truncated: true, Reviewed: def.Reviewed, Source: def.Source,
		ExecutionVerified: false,
	}
}

// SummariesByScenario returns deterministic verdict counts grouped by scenario
// name. Definitions with the same name intentionally share one summary row; a
// scenario name is the public grouping key, not a unique definition identity.
// It is useful when one or more definitions produce multiple bound candidates.
func (r Report) SummariesByScenario() []ScenarioSummary {
	byName := map[string]ScenarioSummary{}
	for _, result := range r.Results {
		summary := byName[result.Scenario]
		summary.Scenario = result.Scenario
		summary.Total++
		switch result.Verdict {
		case True.String():
			summary.True++
		case False.String():
			summary.False++
		default:
			summary.Unknown++
		}
		if result.Truncated {
			summary.Truncated++
		}
		byName[result.Scenario] = summary
	}
	out := make([]ScenarioSummary, 0, len(byName))
	for _, summary := range byName {
		out = append(out, summary)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scenario < out[j].Scenario })
	return out
}

func evaluateDefinition(def Definition, provider Provider, binder Binder, opt Options, ceilingMissing []string, budget *evaluationBudget) []Result {
	if len(def.Steps) == 0 {
		return []Result{invalidDefinitionResult(def)}
	}
	candidates, truncated, issue := enumerate(def, binder, opt, budget)
	if issue.Invalid {
		return []Result{invalidBindingDomainResult(def, issue)}
	}
	if len(candidates) == 0 && (issue.Incomplete || truncated) {
		return []Result{incompleteSearchResult(def, issue, truncated)}
	}
	if len(candidates) == 0 {
		reason := "binding_domain_empty"
		return []Result{{
			Scenario: def.Name, Verdict: False.String(), Status: StatusEvaluated, Reason: reason,
			Ceiling: def.Ceiling.String(), Impact: def.Impact, Bindings: map[string]any{},
			Steps: []StepResult{{
				ID: "binding:" + issue.Name, Verdict: False.String(), Status: StatusEvaluated,
				Reason: reason, Missing: []string{}, Evidence: []any{},
				Details: map[string]any{"binding": issue.Name, "source": issue.Source},
			}},
			Missing: []string{}, Truncated: false, Reviewed: def.Reviewed, Source: def.Source,
			ExecutionVerified: false,
		}}
	}

	results := make([]Result, 0, len(candidates))
	for _, bindings := range candidates {
		result := Result{
			Scenario: def.Name, Ceiling: def.Ceiling.String(), Impact: def.Impact,
			Bindings: publicBindings(bindings), Steps: []StepResult{}, Missing: []string{},
			Truncated: false, Reviewed: def.Reviewed, Source: def.Source,
			ExecutionVerified: false,
		}
		stepValues := make([]Value, 0, len(def.Steps))
		hasInvalid := false
		for _, step := range def.Steps {
			r := evalExpressionWithBudget(step.Require, bindings, provider, budget)
			hasInvalid = hasInvalid || r.Status == StatusInputInvalid
			result.Steps = append(result.Steps, newStepResult(step.ID, false, r))
			stepValues = append(stepValues, r.Value)
			result.Missing = append(result.Missing, r.Missing...)
		}
		excludeValues := make([]Value, 0, len(def.Exclude))
		for i, expr := range def.Exclude {
			r := evalExpressionWithBudget(expr, bindings, provider, budget)
			hasInvalid = hasInvalid || r.Status == StatusInputInvalid
			// ':' is outside the authored step-ID grammar, so generated exclusion
			// rows cannot collide with a user-authored step such as exclude-001.
			result.Steps = append(result.Steps, newStepResult("exclude:"+threeDigits(i+1), true, r))
			excludeValues = append(excludeValues, r.Value)
			result.Missing = append(result.Missing, r.Missing...)
		}
		result.Missing = uniqueSorted(result.Missing)
		value, status, reason := scenarioValue(stepValues, excludeValues)
		if value != Unknown {
			result.Missing = []string{}
		}
		if value == Unknown && hasInvalid {
			status, reason = StatusInputInvalid, "evaluation_invalid"
		}
		// A definition that contains external or uncorroborated heuristic facts
		// can never claim a statically verified TRUE result.
		if value == True && def.Ceiling != True {
			value, status, reason = Unknown, StatusInputMissing, "definition_ceiling_unknown"
			result.Missing = uniqueSorted(append(result.Missing, ceilingMissing...))
		}
		result.Verdict, result.Status, result.Reason = value.String(), status, reason
		results = append(results, result)
	}
	if issue.Incomplete || truncated {
		results = append(results, incompleteSearchResult(def, issue, truncated))
	}
	return results
}

func invalidBindingDomainResult(def Definition, issue bindingIssue) Result {
	return Result{
		Scenario: def.Name, Verdict: Unknown.String(), Status: StatusInputInvalid,
		Reason: "binding_domain_invalid", Ceiling: def.Ceiling.String(), Impact: def.Impact,
		Bindings: map[string]any{issue.Name: map[string]any{
			"status": Unknown.String(), "source": issue.Source, "reason": issue.Reason,
		}},
		Steps: []StepResult{{
			ID: "binding:" + issue.Name, Verdict: Unknown.String(), Status: StatusInputInvalid,
			Reason: issue.Reason, Missing: []string{}, Evidence: []any{},
			Details: map[string]any{"binding": issue.Name, "source": issue.Source},
		}},
		Missing: []string{}, Reviewed: def.Reviewed, Source: def.Source,
		ExecutionVerified: false,
	}
}

func invalidDefinitionResult(def Definition) Result {
	return Result{
		Scenario: def.Name, Verdict: Unknown.String(), Status: StatusInputInvalid,
		Reason: "definition_invalid", Ceiling: def.Ceiling.String(), Impact: def.Impact,
		Bindings: map[string]any{}, Steps: []StepResult{{
			ID: "definition", Verdict: Unknown.String(), Status: StatusInputInvalid,
			Reason: "definition_invalid", Missing: []string{}, Evidence: []any{}, Details: map[string]any{},
		}},
		Missing: []string{}, Reviewed: def.Reviewed, Source: def.Source, ExecutionVerified: false,
	}
}

func incompleteSearchResult(def Definition, issue bindingIssue, truncated bool) Result {
	reason := "binding_search_truncated"
	missing := "binding:unobserved"
	bindingName, source, detail := "_search", "", "candidate_limit_reached"
	if issue.Incomplete {
		reason = "binding_domain_incomplete"
		bindingName, source, detail = issue.Name, issue.Source, issue.Reason
		missing = "binding:" + source
		if source == "" {
			missing = "binding:" + bindingName
		}
	} else if issue.Truncated {
		bindingName, source, detail = issue.Name, issue.Source, fallback(issue.Reason, "binding_domain_truncated")
		missing = "binding:" + source
		if source == "" {
			missing = "binding:" + bindingName
		}
	}
	return Result{
		Scenario: def.Name, Verdict: Unknown.String(), Status: StatusInputMissing,
		Reason: reason, Ceiling: def.Ceiling.String(), Impact: def.Impact,
		Bindings: map[string]any{bindingName: map[string]any{
			"status": Unknown.String(), "source": source, "reason": detail,
		}},
		Steps: []StepResult{{
			ID: "binding:" + bindingName, Verdict: Unknown.String(), Status: StatusInputMissing,
			Reason: reason, Missing: []string{missing}, Evidence: []any{},
			Details: map[string]any{"binding": bindingName, "source": source, "reason": detail},
		}},
		Missing: []string{missing}, Truncated: truncated, Reviewed: def.Reviewed, Source: def.Source,
		ExecutionVerified: false,
	}
}

func enumerate(def Definition, binder Binder, opt Options, budget *evaluationBudget) (out []map[string]any, truncated bool, issue bindingIssue) {
	limit := def.MaxBindings
	if limit < 1 {
		limit = defaultMaxBindings
	}
	if limit > maxBindingValues {
		limit = maxBindingValues
	}
	if opt.MaxBindings > 0 && opt.MaxBindings < limit {
		limit = opt.MaxBindings
	}
	names := sortedKeys(def.Bind)
	domains := make(map[string]Domain, len(names))
	var empty, incompleteIssue, blockingIssue, truncatedIssue bindingIssue
	hasEmpty := false
	for _, name := range names {
		binding := def.Bind[name]
		domain := Domain{Values: binding.Values, Complete: true}
		if binding.From != "" {
			if binder == nil {
				domain = Domain{Complete: false, Reason: "binding_provider_unavailable"}
			} else {
				domain = binder.Domain(binding.From, limit)
			}
		}
		if !domain.Complete {
			current := bindingIssue{
				Name: name, Source: binding.From,
				Reason: fallback(domain.Reason, "binding_domain_incomplete"), Incomplete: true,
			}
			if !incompleteIssue.Incomplete {
				incompleteIssue = current
			}
			// An incomplete empty domain is more actionable than a truncated one:
			// increasing a limit cannot repair a collection failure.
			if len(domain.Values) == 0 && !blockingIssue.Incomplete {
				blockingIssue = current
			}
		}
		if domain.Complete && !domain.Truncated && len(domain.Values) == 0 && !hasEmpty {
			empty = bindingIssue{Name: name, Source: binding.From}
			hasEmpty = true
		}
		if domain.Truncated {
			current := bindingIssue{
				Name: name, Source: binding.From,
				Reason: fallback(domain.Reason, "binding_domain_truncated"), Truncated: true,
			}
			if !truncatedIssue.Truncated {
				truncatedIssue = current
			}
			if len(domain.Values) == 0 && !blockingIssue.Incomplete && !blockingIssue.Truncated {
				blockingIssue = current
			}
		}
		truncated = truncated || domain.Truncated
		domains[name] = domain
	}
	totalDomainBytes := 0
	for _, name := range names {
		domain := domains[name]
		if !bindingValuesValid(domain.Values) {
			return nil, truncated, bindingIssue{
				Name: name, Source: def.Bind[name].From, Reason: "binding_value_invalid", Invalid: true,
			}
		}
		domainBytes, ok := bindingValuesByteCount(domain.Values, maxBindingDomainBytes-totalDomainBytes)
		if !ok {
			return nil, truncated, bindingIssue{
				Name: name, Source: def.Bind[name].From, Reason: "binding_value_invalid", Invalid: true,
			}
		}
		totalDomainBytes += domainBytes
	}
	if hasEmpty {
		return nil, false, empty
	}
	if blockingIssue.Incomplete || blockingIssue.Truncated {
		return nil, truncated, blockingIssue
	}
	valueNodes := make(map[string][]int, len(names))
	valueBytes := make(map[string][]int, len(names))
	for _, name := range names {
		domain := domains[name]
		var valuesTruncated bool
		domain.Values, valuesTruncated = sortedValues(domain.Values, limit)
		truncated = truncated || valuesTruncated
		domains[name] = domain
		counts := make([]int, len(domain.Values))
		byteCounts := make([]int, len(domain.Values))
		for i, value := range domain.Values {
			counts[i] = bindingValueNodeCount(value)
			byteCounts[i] = bindingValueByteCount(value)
		}
		valueNodes[name] = counts
		valueBytes[name] = byteCounts
	}
	productTruncated := false
	copyBudgetTruncated := false
	if len(names) == 0 {
		if budget.bindingNodes >= maxBindingCopyNodes || budget.bindingBytes+2 > maxBindingCopyBytes {
			productTruncated, copyBudgetTruncated = true, true
		} else {
			budget.bindingNodes++
			budget.bindingBytes += 2
			out = []map[string]any{{}}
		}
	} else {
		indices := make([]int, len(names))
		for {
			rowNodes := 1 // account for the row map itself
			rowBytes := 2 // braces
			for i, name := range names {
				rowNodes += valueNodes[name][indices[i]]
				rowBytes += jsonStringUpperBound(name) + 2 + valueBytes[name][indices[i]]
			}
			if rowNodes > maxBindingCopyNodes-budget.bindingNodes || rowBytes > maxBindingCopyBytes-budget.bindingBytes {
				productTruncated = true
				copyBudgetTruncated = true
				break
			}
			row := make(map[string]any, len(names))
			for i, name := range names {
				row[name] = cloneBindingValue(domains[name].Values[indices[i]])
			}
			out = append(out, row)
			budget.bindingNodes += rowNodes
			budget.bindingBytes += rowBytes

			cursor := len(indices) - 1
			for cursor >= 0 {
				indices[cursor]++
				if indices[cursor] < len(domains[names[cursor]].Values) {
					break
				}
				indices[cursor] = 0
				cursor--
			}
			if cursor < 0 {
				break
			}
			if len(out) >= limit {
				productTruncated = true
				break
			}
		}
	}
	truncated = truncated || productTruncated
	if incompleteIssue.Incomplete {
		return out, truncated, incompleteIssue
	}
	if truncatedIssue.Truncated {
		return out, truncated, truncatedIssue
	}
	if copyBudgetTruncated {
		return out, truncated, bindingIssue{Name: "_search", Reason: "binding_copy_budget_reached", Truncated: true}
	}
	return out, truncated, bindingIssue{}
}

func evalExpression(expr map[string]any, bindings map[string]any, provider Provider) expressionResult {
	return evalExpressionWithBudget(expr, bindings, provider, &evaluationBudget{})
}

func evalExpressionWithBudget(expr map[string]any, bindings map[string]any, provider Provider, budget *evaluationBudget) expressionResult {
	operators := 0
	for _, name := range []string{"fact", "all", "any"} {
		if _, present := expr[name]; present {
			operators++
		}
	}
	if operators != 1 {
		return invalidExpression()
	}
	if name, _ := expr["fact"].(string); name != "" {
		if strings.HasPrefix(name, "external.") {
			return unknownExpression(name, "outside_static_snapshot")
		}
		if strings.HasPrefix(name, "heuristic.") {
			return unknownExpression(name, "heuristic_not_corroborated")
		}
		args := map[string]any{}
		resolver := bindingResolver{bindings: bindings, paths: map[string]resolvedBinding{}}
		var firstInvalid invalidBinding
		var firstMissing missingBinding
		invalidFound, missingFound := false, false
		for _, key := range sortedKeys(expr) {
			if key != "fact" {
				resolved, invalid, invalidOK, missing, missingOK := resolver.resolve(expr[key])
				// A provider must not be able to mutate a candidate binding or an
				// authored argument through the map it receives.
				args[key] = cloneBindingValue(resolved)
				if invalidOK && !invalidFound {
					firstInvalid, invalidFound = invalid, true
				}
				if missingOK && !missingFound {
					firstMissing, missingFound = missing, true
				}
			}
		}
		if invalidFound {
			return expressionResult{FactResult: FactResult{
				Value: Unknown, Status: StatusInputInvalid, Reason: "binding_input_invalid",
				Evidence: []any{}, Details: map[string]any{"binding": firstInvalid.Name, "reason": firstInvalid.Reason},
			}, Missing: []string{name}}
		}
		if missingFound {
			return expressionResult{FactResult: FactResult{
				Value: Unknown, Status: StatusInputMissing, Reason: "binding_input_missing",
				Evidence: []any{}, Details: map[string]any{"binding": firstMissing.Name, "source": firstMissing.Source, "reason": firstMissing.Reason},
			}, Missing: []string{name}}
		}
		if provider == nil {
			return unknownExpression(name, "fact_provider_unavailable")
		}
		r := provider.Evaluate(name, args)
		r = normalizeFactResultWithBudget(r, budget)
		out := expressionResult{FactResult: r}
		if r.Value == Unknown {
			out.Missing = []string{name}
		}
		return out
	}
	for _, aggregate := range []string{"all", "any"} {
		if raw, ok := expr[aggregate].([]any); ok {
			if len(raw) == 0 {
				return invalidExpression()
			}
			children := make([]expressionResult, 0, len(raw))
			for _, child := range raw {
				childExpr, ok := child.(map[string]any)
				if !ok {
					children = append(children, invalidExpression())
					continue
				}
				children = append(children, evalExpressionWithBudget(childExpr, bindings, provider, budget))
			}
			return reduce(aggregate, children)
		}
	}
	return invalidExpression()
}

func normalizeFactResult(r FactResult) FactResult {
	return normalizeFactResultWithBudget(r, &evaluationBudget{})
}

func normalizeFactResultWithBudget(r FactResult, budget *evaluationBudget) FactResult {
	r.evidenceTotal = len(r.Evidence)
	retained := r.evidenceTotal
	if retained > maxEvidenceItems {
		retained = maxEvidenceItems
	}
	// Providers retain ownership of their result buffers. Always copy the
	// retained evidence so later provider reuse or mutation cannot change an
	// already returned evaluation result.
	cloner := evidenceCloner{seen: map[evidenceContainer]struct{}{}, budget: budget}
	evidence := make([]any, 0, retained)
	for _, value := range r.Evidence[:retained] {
		beforeBytes := budget.evidenceBytes
		cloned, ok := cloner.clone(value, 0)
		if !ok {
			budget.evidenceBytes = beforeBytes
			break
		}
		evidence = append(evidence, cloned)
	}
	r.Evidence = evidence
	details := make(map[string]any, 2)
	detailCloner := evidenceCloner{seen: map[evidenceContainer]struct{}{}, budget: budget}
	detailInvalidReason := ""
	detailKeys := []string(nil)
	if len(r.Details) > maxEvidenceNodes {
		details["detailsTruncated"] = true
		details["detailsLimitReason"] = "details_node_limit"
	} else {
		details = make(map[string]any, len(r.Details)+2)
		detailKeys = sortedKeys(r.Details)
	}
	for _, key := range detailKeys {
		value := r.Details[key]
		switch key {
		case "evidenceTruncated", "evidenceTotal", "evidenceLimitReason", "evidenceError",
			"detailsTruncated", "detailsLimitReason", "detailsError", "providerValue", "providerStatus":
			continue
		}
		beforeBytes := budget.evidenceBytes
		if !detailCloner.reserveBytes(jsonStringUpperBound(key) + 2) {
			budget.evidenceBytes = beforeBytes
			details["detailsTruncated"] = true
			details["detailsLimitReason"] = detailCloner.truncatedReason
			break
		}
		cloned, ok := detailCloner.clone(value, 0)
		if !ok {
			budget.evidenceBytes = beforeBytes
			if detailCloner.invalidReason != "" {
				detailInvalidReason = detailCloner.invalidReason
			} else {
				details["detailsTruncated"] = true
				details["detailsLimitReason"] = detailCloner.truncatedReason
			}
			break
		}
		details[key] = cloned
	}
	r.Details = details
	if detailInvalidReason != "" {
		originalValue, originalStatus := uint8(r.Value), r.Status
		r.Value, r.Status, r.Reason = Unknown, StatusInputInvalid, "provider_details_invalid"
		r.Evidence = []any{}
		r.Details = map[string]any{
			"detailsError": detailInvalidReason, "providerValue": originalValue, "providerStatus": originalStatus,
		}
	} else if cloner.invalidReason != "" {
		originalValue, originalStatus := uint8(r.Value), r.Status
		r.Value, r.Status, r.Reason = Unknown, StatusInputInvalid, "provider_evidence_invalid"
		r.Evidence = []any{}
		r.Details["evidenceError"] = cloner.invalidReason
		r.Details["providerValue"] = originalValue
		r.Details["providerStatus"] = originalStatus
	} else if cloner.truncatedReason != "" {
		r.Details["evidenceTruncated"] = true
		r.Details["evidenceTotal"] = r.evidenceTotal
		r.Details["evidenceLimitReason"] = cloner.truncatedReason
	} else if r.evidenceTotal > maxEvidenceItems {
		r.Details["evidenceTruncated"] = true
		r.Details["evidenceTotal"] = r.evidenceTotal
	}
	if r.Status == "" {
		if r.Value == Unknown {
			r.Status = StatusInputMissing
		} else {
			r.Status = StatusEvaluated
		}
	}
	validValue := r.Value == Unknown || r.Value == False || r.Value == True
	validStatus := (r.Value == Unknown && (r.Status == StatusInputMissing || r.Status == StatusInputInvalid)) ||
		((r.Value == False || r.Value == True) && r.Status == StatusEvaluated)
	if !validValue || !validStatus {
		originalValue, originalStatus := uint8(r.Value), r.Status
		r.Value, r.Status, r.Reason = Unknown, StatusInputInvalid, "provider_result_invalid"
		r.Details["providerValue"] = originalValue
		r.Details["providerStatus"] = originalStatus
	}
	if r.Reason == "" {
		if r.Value == Unknown {
			r.Reason = "provider_returned_unknown"
		} else {
			r.Reason = "provider_evaluated"
		}
	}
	return r
}

type evidenceContainer struct {
	kind     reflect.Kind
	pointer  uintptr
	length   int
	capacity int
}

type evidenceCloner struct {
	nodes           int
	seen            map[evidenceContainer]struct{}
	invalidReason   string
	truncatedReason string
	budget          *evaluationBudget
}

func (c *evidenceCloner) clone(value any, depth int) (any, bool) {
	if depth > maxEvidenceDepth {
		c.truncatedReason = "evidence_depth_limit"
		return nil, false
	}
	c.nodes++
	if c.nodes > maxEvidenceNodes {
		c.truncatedReason = "evidence_node_limit"
		return nil, false
	}
	switch value := value.(type) {
	case map[string]any:
		// Reject a container that cannot fit in the remaining traversal budget
		// before allocating its copy or collecting and sorting its keys.
		if len(value) > maxEvidenceNodes-c.nodes {
			c.truncatedReason = "evidence_node_limit"
			return nil, false
		}
		if !c.claimContainer(reflect.ValueOf(value)) {
			return nil, false
		}
		if !c.reserveBytes(2) {
			return nil, false
		}
		for key := range value {
			if !c.reserveBytes(jsonStringUpperBound(key) + 2) {
				return nil, false
			}
		}
		cloned := make(map[string]any, len(value))
		for _, key := range sortedKeys(value) {
			child, ok := c.clone(value[key], depth+1)
			if !ok {
				return nil, false
			}
			cloned[key] = child
		}
		return cloned, true
	case []any:
		// make([]any, len(value)) is itself proportional to untrusted input, so
		// apply the same remaining-node check before allocating the destination.
		if len(value) > maxEvidenceNodes-c.nodes {
			c.truncatedReason = "evidence_node_limit"
			return nil, false
		}
		if !c.claimContainer(reflect.ValueOf(value)) {
			return nil, false
		}
		if !c.reserveBytes(2 + len(value)) {
			return nil, false
		}
		cloned := make([]any, len(value))
		for i := range value {
			child, ok := c.clone(value[i], depth+1)
			if !ok {
				return nil, false
			}
			cloned[i] = child
		}
		return cloned, true
	case nil, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64:
		if !c.reserveBytes(32) {
			return nil, false
		}
		return value, true
	case string:
		if !c.reserveBytes(jsonStringUpperBound(value)) {
			return nil, false
		}
		return value, true
	case float32:
		if math.IsNaN(float64(value)) || math.IsInf(float64(value), 0) {
			c.invalidReason = "non_json_evidence_value"
			return nil, false
		}
		if !c.reserveBytes(32) {
			return nil, false
		}
		return value, true
	case float64:
		if math.IsNaN(value) || math.IsInf(value, 0) {
			c.invalidReason = "non_json_evidence_value"
			return nil, false
		}
		if !c.reserveBytes(32) {
			return nil, false
		}
		return value, true
	case json.Number:
		if _, err := json.Marshal(value); err != nil {
			c.invalidReason = "non_json_evidence_value"
			return nil, false
		}
		if !c.reserveBytes(len(value)) {
			return nil, false
		}
		return value, true
	default:
		c.invalidReason = "unsupported_evidence_value"
		return nil, false
	}
}

func (c *evidenceCloner) reserveBytes(amount int) bool {
	if c.budget == nil {
		c.budget = &evaluationBudget{}
	}
	if amount < 0 || amount > maxEvidenceBytes-c.budget.evidenceBytes {
		c.truncatedReason = "evidence_byte_limit"
		return false
	}
	c.budget.evidenceBytes += amount
	return true
}

func (c *evidenceCloner) claimContainer(value reflect.Value) bool {
	// Empty slices carry no child identity to protect. Distinct zero-length
	// slices may legally share runtime.zerobase, so tracking their data pointer
	// would misclassify valid evidence as a shared container.
	if value.Kind() == reflect.Slice && value.Len() == 0 {
		return true
	}
	pointer := value.Pointer()
	if pointer == 0 {
		return true
	}
	key := evidenceContainer{kind: value.Kind(), pointer: pointer, length: value.Len()}
	if value.Kind() == reflect.Slice {
		key.capacity = value.Cap()
	}
	if _, exists := c.seen[key]; exists {
		c.invalidReason = "cyclic_or_shared_evidence"
		return false
	}
	c.seen[key] = struct{}{}
	return true
}

// cloneBindingValue detaches public report bindings from Binder- and
// definition-owned snapshots. enumerate validates every value against the
// bounded JSON-shaped contract before calling this helper.
func cloneBindingValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		if value == nil {
			return map[string]any(nil)
		}
		cloned := make(map[string]any, len(value))
		for key, child := range value {
			cloned[key] = cloneBindingValue(child)
		}
		return cloned
	case []any:
		if value == nil {
			return []any(nil)
		}
		cloned := make([]any, len(value))
		for i, child := range value {
			cloned[i] = cloneBindingValue(child)
		}
		return cloned
	default:
		return value
	}
}

func unknownExpression(name, reason string) expressionResult {
	return expressionResult{FactResult: FactResult{
		Value: Unknown, Status: StatusInputMissing, Reason: reason,
		Evidence: []any{}, Details: map[string]any{"fact": name},
	}, Missing: []string{name}}
}

func invalidExpression() expressionResult {
	return expressionResult{FactResult: FactResult{
		Value: Unknown, Status: StatusInputInvalid, Reason: "expression_invalid",
		Evidence: []any{}, Details: map[string]any{},
	}, Missing: []string{"expression"}}
}

func reduce(kind string, children []expressionResult) expressionResult {
	out := expressionResult{FactResult: FactResult{
		Value: True, Status: StatusEvaluated, Reason: "all_true", Evidence: []any{}, Details: map[string]any{},
	}}
	if kind == "any" {
		out.Value, out.Reason = False, "all_false"
	}
	hasUnknown, hasInvalid, decisive := false, false, false
	evidenceTotal := 0
	for _, child := range children {
		hasUnknown = hasUnknown || child.Value == Unknown
		hasInvalid = hasInvalid || child.Status == StatusInputInvalid
		if kind == "all" && child.Value == False {
			out.Value, out.Status, out.Reason, decisive = False, StatusEvaluated, "all_decisive_false", true
		}
		if kind == "any" && child.Value == True {
			out.Value, out.Status, out.Reason, decisive = True, StatusEvaluated, "any_decisive_true", true
		}
	}
	if !decisive && hasUnknown {
		out.Value, out.Status = Unknown, StatusInputMissing
		if hasInvalid {
			out.Status = StatusInputInvalid
		}
		if kind == "all" {
			out.Reason = "all_incomplete"
		} else {
			out.Reason = "any_incomplete"
		}
	}
	for _, child := range children {
		include := false
		switch {
		case out.Value == Unknown:
			include = child.Value == Unknown
		case kind == "all" && out.Value == False:
			include = child.Value == False
		case kind == "any" && out.Value == True:
			include = child.Value == True
		default:
			include = true
		}
		if include {
			childTotal := child.evidenceTotal
			if childTotal < len(child.Evidence) {
				childTotal = len(child.Evidence)
			}
			evidenceTotal += childTotal
			remaining := maxEvidenceItems - len(out.Evidence)
			if remaining > 0 {
				if remaining > len(child.Evidence) {
					remaining = len(child.Evidence)
				}
				out.Evidence = append(out.Evidence, child.Evidence[:remaining]...)
			}
			if out.Value == Unknown {
				out.Missing = append(out.Missing, child.Missing...)
			}
		}
	}
	if evidenceTotal > len(out.Evidence) {
		out.Details["evidenceTruncated"] = true
		out.Details["evidenceTotal"] = evidenceTotal
	}
	out.evidenceTotal = evidenceTotal
	out.Missing = uniqueSorted(out.Missing)
	return out
}

func scenarioValue(steps, excludes []Value) (Value, string, string) {
	for _, value := range steps {
		if value == False {
			return False, StatusEvaluated, "required_step_false"
		}
	}
	for _, value := range excludes {
		if value == True {
			return False, StatusEvaluated, "excluded"
		}
	}
	for _, value := range append(append([]Value{}, steps...), excludes...) {
		if value == Unknown {
			return Unknown, StatusInputMissing, "evaluation_incomplete"
		}
	}
	return True, StatusEvaluated, "requirements_satisfied"
}

func resolve(v any, bindings map[string]any) any {
	resolver := bindingResolver{bindings: bindings, paths: map[string]resolvedBinding{}}
	resolved, _, _, _, _ := resolver.resolve(v)
	return resolved
}

func (r *bindingResolver) resolve(v any) (any, invalidBinding, bool, missingBinding, bool) {
	switch value := v.(type) {
	case string:
		if !strings.HasPrefix(value, "$bindings.") {
			return value, invalidBinding{}, false, missingBinding{}, false
		}
		path := strings.TrimPrefix(value, "$bindings.")
		if cached, ok := r.paths[path]; ok {
			return cached.Value, cached.Invalid, cached.InvalidSet, cached.Missing, cached.MissingSet
		}
		parts := strings.Split(path, ".")
		root, ok := r.bindings[parts[0]]
		if !ok {
			missing := missingBinding{Name: parts[0], Reason: "binding_unavailable:" + path}
			result := resolvedBinding{Value: missing, Missing: missing, MissingSet: true}
			r.paths[path] = result
			return result.Value, result.Invalid, result.InvalidSet, result.Missing, result.MissingSet
		}
		current := root
		for _, part := range parts[1:] {
			row, ok := current.(map[string]any)
			if !ok {
				invalid := invalidBinding{Name: parts[0], Reason: "binding_shape_invalid:" + path}
				result := resolvedBinding{Value: invalid, Invalid: invalid, InvalidSet: true}
				r.paths[path] = result
				return result.Value, result.Invalid, result.InvalidSet, result.Missing, result.MissingSet
			}
			current, ok = row[part]
			if !ok {
				missing := missingBinding{Name: parts[0], Reason: "binding_field_unavailable:" + path}
				result := resolvedBinding{Value: missing, Missing: missing, MissingSet: true}
				r.paths[path] = result
				return result.Value, result.Invalid, result.InvalidSet, result.Missing, result.MissingSet
			}
		}
		if !bindingValueValid(current) {
			invalid := invalidBinding{Name: parts[0], Reason: "binding_shape_invalid:" + path}
			result := resolvedBinding{Value: invalid, Invalid: invalid, InvalidSet: true}
			r.paths[path] = result
			return result.Value, result.Invalid, result.InvalidSet, result.Missing, result.MissingSet
		}
		result := resolvedBinding{Value: current}
		r.paths[path] = result
		return result.Value, result.Invalid, result.InvalidSet, result.Missing, result.MissingSet
	case map[string]any:
		out := map[string]any{}
		var firstInvalid invalidBinding
		var firstMissing missingBinding
		invalidFound, missingFound := false, false
		for _, key := range sortedKeys(value) {
			resolved, invalid, invalidOK, missing, missingOK := r.resolve(value[key])
			out[key] = resolved
			if invalidOK && !invalidFound {
				firstInvalid, invalidFound = invalid, true
			}
			if missingOK && !missingFound {
				firstMissing, missingFound = missing, true
			}
		}
		return out, firstInvalid, invalidFound, firstMissing, missingFound
	case []any:
		out := make([]any, len(value))
		var firstInvalid invalidBinding
		var firstMissing missingBinding
		invalidFound, missingFound := false, false
		for i := range value {
			resolved, invalid, invalidOK, missing, missingOK := r.resolve(value[i])
			out[i] = resolved
			if invalidOK && !invalidFound {
				firstInvalid, invalidFound = invalid, true
			}
			if missingOK && !missingFound {
				firstMissing, missingFound = missing, true
			}
		}
		return out, firstInvalid, invalidFound, firstMissing, missingFound
	default:
		return value, invalidBinding{}, false, missingBinding{}, false
	}
}

func newStepResult(id string, exclude bool, r expressionResult) StepResult {
	return StepResult{
		ID: id, Verdict: r.Value.String(), Status: r.Status, Reason: r.Reason,
		Missing: uniqueSorted(r.Missing), Evidence: r.Evidence, Details: r.Details, Exclude: exclude,
	}
}

func publicBindings(bindings map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range sortedKeys(bindings) {
		if missing, ok := bindings[key].(missingBinding); ok {
			out[key] = map[string]any{
				"status": Unknown.String(), "source": missing.Source, "reason": missing.Reason,
			}
		} else {
			out[key] = bindings[key]
		}
	}
	return out
}

func sortedValues(values []any, limit int) ([]any, bool) {
	type sortableValue struct {
		value any
		key   string
		tie   string
	}
	keyed := make([]sortableValue, len(values))
	for i, value := range values {
		keyed[i] = sortableValue{
			value: value,
			key:   fmt.Sprintf("%T:%s", value, digest(value)),
			tie:   typeAwareKey(value),
		}
	}
	sort.Slice(keyed, func(i, j int) bool {
		if keyed[i].key != keyed[j].key {
			return keyed[i].key < keyed[j].key
		}
		return keyed[i].tie < keyed[j].tie
	})
	truncated := limit > 0 && len(keyed) > limit
	if truncated {
		keyed = keyed[:limit]
	}
	out := make([]any, len(keyed))
	for i := range keyed {
		out[i] = keyed[i].value
	}
	return out, truncated
}

func bindingValueValid(value any) bool {
	valueNodes, domainNodes := 0, 0
	if !inspectBindingValue(value, 0, &valueNodes, &domainNodes) {
		return false
	}
	_, ok := jsonValueUpperBound(value, maxBindingDomainBytes)
	return ok
}

// bindingValueNodeCount is called only after bounded validation succeeds.
// Counting every occurrence mirrors cloneBindingValue, including shared
// subtrees, and makes the aggregate copy budget deterministic.
func bindingValueNodeCount(value any) int {
	nodes := 1
	switch value := value.(type) {
	case map[string]any:
		for _, child := range value {
			nodes += bindingValueNodeCount(child)
		}
	case []any:
		for _, child := range value {
			nodes += bindingValueNodeCount(child)
		}
	}
	return nodes
}

func bindingValueByteCount(value any) int {
	count, _ := jsonValueUpperBound(value, maxBindingDomainBytes)
	return count
}

func bindingValuesByteCount(values []any, limit int) (int, bool) {
	total := 0
	for _, value := range values {
		valueBytes, ok := jsonValueUpperBound(value, limit-total)
		if !ok {
			return 0, false
		}
		total += valueBytes
	}
	return total, true
}

func bindingValuesValid(values []any) bool {
	domainNodes := 0
	domainBytes := 0
	for _, value := range values {
		valueNodes := 0
		if !inspectBindingValue(value, 0, &valueNodes, &domainNodes) {
			return false
		}
		valueBytes, ok := jsonValueUpperBound(value, maxBindingDomainBytes-domainBytes)
		if !ok {
			return false
		}
		domainBytes += valueBytes
	}
	return true
}

func jsonStringUpperBound(value string) int {
	maxInt := int(^uint(0) >> 1)
	if len(value) > (maxInt-2)/6 {
		return maxInt
	}
	return 2 + 6*len(value)
}

// jsonValueUpperBound returns a conservative upper bound for encoded JSON size
// without allocating an encoded copy. Callers validate shape and depth first.
func jsonValueUpperBound(value any, limit int) (int, bool) {
	used := 0
	var walk func(any) bool
	reserve := func(amount int) bool {
		if amount < 0 || amount > limit-used {
			return false
		}
		used += amount
		return true
	}
	walk = func(value any) bool {
		switch value := value.(type) {
		case nil, bool,
			int, int8, int16, int32, int64,
			uint, uint8, uint16, uint32, uint64,
			float32, float64:
			return reserve(32)
		case string:
			return reserve(jsonStringUpperBound(value))
		case json.Number:
			return reserve(len(value))
		case map[string]any:
			if !reserve(2) {
				return false
			}
			for key, child := range value {
				if !reserve(jsonStringUpperBound(key)+2) || !walk(child) {
					return false
				}
			}
			return true
		case []any:
			if !reserve(2 + len(value)) {
				return false
			}
			for _, child := range value {
				if !walk(child) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	if !walk(value) {
		return 0, false
	}
	return used, true
}

// inspectBindingValue bounds every traversal that sort-key construction and
// whole-object binding resolution will perform. Shared subtrees are counted on
// every occurrence, and cycles therefore fail at the depth bound before JSON
// marshaling or recursive key construction can run.
func inspectBindingValue(value any, depth int, valueNodes, domainNodes *int) bool {
	*valueNodes++
	*domainNodes++
	if depth > maxBindingValueDepth || *valueNodes > maxBindingValueNodes || *domainNodes > maxBindingDomainNodes {
		return false
	}
	switch value := value.(type) {
	case nil, bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, json.Number:
		_, err := json.Marshal(value)
		return err == nil
	case map[string]any:
		// Validation does not need deterministic iteration. Reject maps that
		// cannot fit even their direct children before allocating and sorting a
		// key slice; deterministic ordering is applied later by sortedValues.
		if len(value) > maxBindingValueNodes-*valueNodes || len(value) > maxBindingDomainNodes-*domainNodes {
			return false
		}
		for _, item := range value {
			if !inspectBindingValue(item, depth+1, valueNodes, domainNodes) {
				return false
			}
		}
		return true
	case []any:
		for _, item := range value {
			if !inspectBindingValue(item, depth+1, valueNodes, domainNodes) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func typeAwareKey(value any) string {
	switch value := value.(type) {
	case nil:
		return "<nil>"
	case map[string]any:
		var b strings.Builder
		b.WriteString("map[string]any{")
		for _, key := range sortedKeys(value) {
			fmt.Fprintf(&b, "%q:", key)
			b.WriteString(typeAwareKey(value[key]))
			b.WriteByte(';')
		}
		b.WriteByte('}')
		return b.String()
	case []any:
		var b strings.Builder
		b.WriteString("[]any{")
		for _, item := range value {
			b.WriteString(typeAwareKey(item))
			b.WriteByte(';')
		}
		b.WriteByte('}')
		return b.String()
	default:
		return fmt.Sprintf("%T:%#v", value, value)
	}
}

func digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func uniqueSorted(values []string) []string {
	seen := map[string]struct{}{}
	for _, value := range values {
		if value != "" {
			seen[value] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func fallback(value, defaultValue string) string {
	if value == "" {
		return defaultValue
	}
	return value
}

func threeDigits(n int) string {
	return fmt.Sprintf("%03d", n)
}
