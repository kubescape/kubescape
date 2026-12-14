package attackscenario

func trueFact(reason string, evidence []any) FactResult {
	return FactResult{Value: True, Status: StatusEvaluated, Reason: reason, Evidence: evidence, Details: map[string]any{}}
}

func falseFact(reason string) FactResult { return falseFactWithEvidence(reason, []any{}) }

func falseFactWithEvidence(reason string, evidence []any) FactResult {
	return FactResult{Value: False, Status: StatusEvaluated, Reason: reason, Evidence: evidence, Details: map[string]any{}}
}

func unknownFact(reason string, details map[string]any) FactResult {
	return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: reason, Evidence: []any{}, Details: details}
}

func invalidFact(reason string) FactResult {
	return FactResult{Value: Unknown, Status: StatusInputInvalid, Reason: reason, Evidence: []any{}, Details: map[string]any{}}
}
