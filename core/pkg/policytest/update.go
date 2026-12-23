package policytest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
)

const (
	expectedFileName = "expected.json"
	dataFileName     = "data.json"
)

// UpdateResult is the outcome of regenerating one case's expected.json.
type UpdateResult struct {
	RuleName string
	CaseName string
	Changed  bool
	Err      error
}

// EvaluateCase runs rule against the case input and returns the responses the
// evaluator produced. It does not read expected.json, so it works for a case
// that does not have one yet.
func EvaluateCase(ctx context.Context, rule RuleUnderTest, c Case) ([]reporthandling.RuleResponse, error) {
	resourcesToScan, err := LoadCaseInput(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("load input: %w", err)
	}

	data, err := LoadCaseData(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("load data: %w", err)
	}

	// A scan hands the configured control inputs to the processor through
	// the session, and the processor passes each rule only the inputs its
	// controlConfigInputs declare. The cloud provider reaches rules as
	// data.dataControlInputs.cloudProvider from the report, where a scan
	// records the provider it detected.
	sessionObj := cautils.NewOPASessionObjMock()
	sessionObj.RegoInputData = data
	sessionObj.Report.ClusterCloudProvider = data.DataControlInputs["cloudProvider"]
	if rule.Rule.RuleLanguage == reporthandling.CELLanguage {
		sessionObj.CELNamespaceContext = make(map[string]workloadinterface.IMetadata)
		for _, resource := range resourcesToScan {
			if resource.GetKind() == "Namespace" && resource.GetApiVersion() == "v1" && resource.GetName() != "" {
				sessionObj.CELNamespaceContext[resource.GetName()] = resource
			}
		}
	}
	proc := opaprocessor.NewOPAProcessor(sessionObj, &resources.RegoDependenciesData{}, "", "", "", false, nil)

	got, err := proc.EvaluateRule(ctx, &rule.Rule, resourcesToScan, rule.Name)
	if err != nil {
		return nil, fmt.Errorf("evaluate rule: %w", err)
	}
	return got, nil
}

// WriteExpected writes responses to the case's expected.json and reports
// whether it rewrote the file. A file the rule already satisfies is left
// untouched: equality here is the same comparison RunRule applies, so a fixture
// that differs only in field order, path order or an omitted empty list is not
// rewritten for cosmetic reasons.
func WriteExpected(c Case, responses []reporthandling.RuleResponse) (bool, error) {
	if responses == nil {
		responses = []reporthandling.RuleResponse{}
	}

	if existing, err := LoadCaseExpected(c.Dir); err == nil && Compare(responses, existing) == "" {
		return false, nil
	}

	encoded, err := json.MarshalIndent(responses, "", "    ")
	if err != nil {
		return false, fmt.Errorf("encode responses: %w", err)
	}
	encoded = append(encoded, '\n')

	path := filepath.Join(c.Dir, expectedFileName)
	if err := os.WriteFile(path, encoded, filePerm); err != nil {
		return false, fmt.Errorf("write %s: %w", expectedFileName, err)
	}
	return true, nil
}

// expectedDestination resolves the expected.json path that updating c writes
// to, following symlinked case directories and files. If expected.json does not
// exist yet, resolving its directory is enough to compare destinations.
func expectedDestination(c Case) (string, error) {
	path, err := filepath.Abs(filepath.Join(c.Dir, expectedFileName))
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", expectedFileName, err)
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("resolve %s: %w", expectedFileName, err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("resolve case directory: %w", err)
	}
	return filepath.Join(dir, expectedFileName), nil
}

// CheckUpdateDestinations rejects selected updates that would write to an
// expected.json resolved to by another discovered logical case. Symlinked case
// directories are valid for read-only policy test runs, but writing through one
// would overwrite the baseline of a case the update did not select.
func CheckUpdateDestinations(allRules, selectedRules []RuleUnderTest) error {
	owners := make(map[string][]string)
	destinations := make(map[string]string)
	for _, rule := range allRules {
		for _, c := range rule.Cases {
			label := rule.Name + "/" + c.Name
			destination, err := expectedDestination(c)
			if err != nil {
				return fmt.Errorf("case %s: %w", label, err)
			}
			owners[destination] = append(owners[destination], label)
			destinations[label] = destination
		}
	}

	for _, rule := range selectedRules {
		for _, c := range rule.Cases {
			label := rule.Name + "/" + c.Name
			destination := destinations[label]
			if len(owners[destination]) <= 1 {
				continue
			}
			sharedWith := make([]string, 0, len(owners[destination])-1)
			for _, owner := range owners[destination] {
				if owner != label {
					sharedWith = append(sharedWith, owner)
				}
			}
			return fmt.Errorf("cannot update case %s: %s is shared with %s; each logical case must have its own %s",
				label, destination, strings.Join(sharedWith, ", "), expectedFileName)
		}
	}
	return nil
}

// UpdateRule regenerates expected.json for every case under rule.
func UpdateRule(ctx context.Context, rule RuleUnderTest) []UpdateResult {
	results := make([]UpdateResult, 0, len(rule.Cases))
	for _, c := range rule.Cases {
		result := UpdateResult{RuleName: rule.Name, CaseName: c.Name}

		responses, err := EvaluateCase(ctx, rule, c)
		if err != nil {
			result.Err = err
			results = append(results, result)
			continue
		}

		changed, err := WriteExpected(c, responses)
		result.Changed = changed
		result.Err = err
		results = append(results, result)
	}
	return results
}
