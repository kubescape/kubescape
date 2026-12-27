package opaprocessor

import (
	"context"
	"fmt"
	"slices"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling"
)

// EvaluateRule runs a single policy rule against resourcesToScan end-to-end:
// resource aggregation, the ResourceEnumerator pre-pass, and Rego/CEL
// evaluation, the same path a real scan takes for one rule. It exists so
// callers outside a full scan session, such as a policy-testing harness, can
// validate a rule's behavior in isolation. The resources are treated as
// manifests.
func (opap *OPAProcessor) EvaluateRule(ctx context.Context, rule *reporthandling.PolicyRule, resourcesToScan []workloadinterface.IMetadata, controlID string) ([]reporthandling.RuleResponse, error) {
	inputResources, err := aggregateRuleInput(ctx, rule, resourcesToScan, true)
	if err != nil {
		return nil, fmt.Errorf("aggregator failed: %w", err)
	}
	if len(inputResources) == 0 {
		if err := opap.validateRule(ctx, rule, controlID); err != nil {
			return nil, err
		}
		return nil, nil
	}

	// Like in a scan, the enumerator and the rule evaluate the same objects, and
	// what the enumerator returns only limits what the rule can report.
	evaluatedObjects, _, err := evaluationInput(ctx, rule, workloadinterface.ListMetaToMap(inputResources), true)
	if err != nil {
		return nil, fmt.Errorf("aggregator failed: %w", err)
	}

	enumeratedData, err := opap.enumerateData(ctx, rule, evaluatedObjects, controlID)
	if err != nil {
		return nil, fmt.Errorf("enumerator failed: %w", err)
	}

	ruleRegoDependenciesData := opap.makeRegoDeps(rule.ControlConfigInputs, nil)
	ruleResponses, outcome, err := opap.runOPAOnSingleRule(ctx, rule, evaluatedObjects, ruleData, ruleRegoDependenciesData, controlID)
	if enumeratedIDs := enumeratedScope(rule, opap.policyResources(enumeratedData)); enumeratedIDs != nil {
		ruleResponses = opap.limitResponses(ruleResponses, enumeratedIDs)
	}
	if err != nil {
		return ruleResponses, err
	}
	if len(outcome.skipped) > 0 {
		first := outcome.skipped[0]
		return ruleResponses, fmt.Errorf("CEL evaluation skipped %d resource(s); first: %s: %w", len(outcome.skipped), celResourceID(first.obj), first.err)
	}
	return ruleResponses, nil
}

// limitResponses removes the failed objects that a scan does not attribute a
// failure to, and the responses that have no other. Related objects are kept.
func (opap *OPAProcessor) limitResponses(responses []reporthandling.RuleResponse, enumeratedIDs map[string]struct{}) []reporthandling.RuleResponse {
	outOfScope := func(object map[string]any) bool {
		return len(opap.attributedResources([]map[string]any{object}, enumeratedIDs)) == 0
	}
	var limited []reporthandling.RuleResponse
	for _, response := range responses {
		response.AlertObject.K8SApiObjects = slices.DeleteFunc(slices.Clone(response.AlertObject.K8SApiObjects), outOfScope)
		if external := response.AlertObject.ExternalObjects; external != nil && outOfScope(external) {
			response.AlertObject.ExternalObjects = nil
		}
		if len(response.AlertObject.K8SApiObjects) > 0 || response.AlertObject.ExternalObjects != nil {
			limited = append(limited, response)
		}
	}
	return limited
}

// validateRule checks rule language and compiles the rule (and any Rego
// ResourceEnumerator or CEL ValidatingAdmissionPolicy) when no resources match,
// so broken rules or unsupported ruleLanguage values still fail evaluation on
// empty inputs.
func (opap *OPAProcessor) validateRule(ctx context.Context, rule *reporthandling.PolicyRule, controlID string) error {
	switch rule.RuleLanguage {
	case reporthandling.RegoLanguage, reporthandling.RegoLanguage2:
		registerOPABuiltins()
		deps := opap.makeRegoDeps(rule.ControlConfigInputs, nil)
		if enumData := ruleEnumeratorData(rule); enumData != "" {
			if _, err := opap.getPreparedQuery(ctx, rule.Name, enumData, deps); err != nil {
				return fmt.Errorf("enumerator failed: %w", err)
			}
		}
		if _, err := opap.getPreparedQuery(ctx, rule.Name, ruleData(rule), deps); err != nil {
			return err
		}
		return nil
	case reporthandling.CELLanguage:
		if ruleEnumeratorData(rule) != "" {
			return fmt.Errorf("rule: '%s', CEL rules must not declare a ResourceEnumerator; they scope via the policy's matchConstraints", rule.Name)
		}
		_, _, err := opap.runCELOnK8s(ctx, rule, nil, ruleData, controlID)
		return err
	default:
		return fmt.Errorf("rule: '%s', language '%v' not supported", rule.Name, rule.RuleLanguage)
	}
}
