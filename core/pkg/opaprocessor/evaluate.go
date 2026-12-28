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
	inputResources, err := aggregateRuleInput(rule, resourcesToScan, true)
	if err != nil {
		return nil, fmt.Errorf("aggregator failed: %w", err)
	}
	if len(inputResources) == 0 {
		return nil, nil
	}

	// Like in a scan, the enumerator and the rule evaluate the same objects, and
	// what the enumerator returns only limits what the rule can report.
	evaluatedObjects, _ := evaluationInput(rule, workloadinterface.ListMetaToMap(inputResources), true)

	enumeratedData, err := opap.enumerateData(ctx, rule, evaluatedObjects, controlID)
	if err != nil {
		return nil, fmt.Errorf("enumerator failed: %w", err)
	}

	ruleRegoDependenciesData := opap.makeRegoDeps(rule.ControlConfigInputs, nil)
	ruleResponses, outcome, err := opap.runOPAOnSingleRule(ctx, rule, evaluatedObjects, ruleData, ruleRegoDependenciesData, controlID)
	if enumeratedIDs := enumeratedScope(rule, opap.policyResources(enumeratedData)); enumeratedIDs != nil {
		ruleResponses = slices.DeleteFunc(ruleResponses, func(response reporthandling.RuleResponse) bool {
			return len(opap.attributedFailedResources(response, enumeratedIDs)) == 0
		})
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
