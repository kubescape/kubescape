package vap

import (
	"slices"
	"strings"
	"sync"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/spf13/cobra"
	admissionv1 "k8s.io/api/admissionregistration/v1"
)

var (
	embeddedCatalogOnce     sync.Once
	embeddedPolicyNames     []string
	embeddedPolicyControlID []string
)

func embeddedPolicyCatalogValues() (policies []string, controls []string) {
	embeddedCatalogOnce.Do(func() {
		list, err := cel.ListPolicies()
		if err != nil {
			return
		}
		policySet := make(map[string]struct{}, len(list))
		controlSet := make(map[string]struct{}, len(list))
		for _, p := range list {
			if p.PolicyName != "" {
				policySet[p.PolicyName] = struct{}{}
			}
			if p.ControlID != "" {
				controlSet[p.ControlID] = struct{}{}
			}
		}
		embeddedPolicyNames = make([]string, 0, len(policySet))
		for name := range policySet {
			embeddedPolicyNames = append(embeddedPolicyNames, name)
		}
		slices.Sort(embeddedPolicyNames)

		embeddedPolicyControlID = make([]string, 0, len(controlSet))
		for id := range controlSet {
			embeddedPolicyControlID = append(embeddedPolicyControlID, id)
		}
		slices.Sort(embeddedPolicyControlID)
	})
	return embeddedPolicyNames, embeddedPolicyControlID
}

func registerFlagCompletions(cmd *cobra.Command, completions map[string]cobra.CompletionFunc) {
	for flagName, fn := range completions {
		if err := cmd.RegisterFlagCompletionFunc(flagName, fn); err != nil {
			panic(err)
		}
	}
}

func registerVapListPoliciesCompletions(cmd *cobra.Command) {
	registerFlagCompletions(cmd, map[string]cobra.CompletionFunc{
		"format": shared.CompleteValues(listPoliciesFormats),
	})
}

func registerVapPolicyBindingCompletions(cmd *cobra.Command) {
	policies, controls := embeddedPolicyCatalogValues()
	registerFlagCompletions(cmd, map[string]cobra.CompletionFunc{
		"action":  completeValidationActions,
		"control": shared.CompleteValues(controls),
		"policy":  shared.CompleteValues(policies),
	})
}

func completeValidationActions(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	parts := strings.Split(toComplete, ",")
	prefix := strings.Join(parts[:len(parts)-1], ",")
	current := parts[len(parts)-1]

	selected := make(map[string]bool)
	for _, part := range parts[:len(parts)-1] {
		selected[strings.ToLower(strings.TrimSpace(part))] = true
	}
	if cmd.Flags().Changed("action") {
		if existing, err := cmd.Flags().GetStringSlice("action"); err == nil {
			for _, a := range existing {
				selected[strings.ToLower(strings.TrimSpace(a))] = true
			}
		}
	}

	// Deny and Warn cannot be combined in parseValidationActions.
	if selected[strings.ToLower(string(admissionv1.Deny))] {
		selected[strings.ToLower(string(admissionv1.Warn))] = true
	}
	if selected[strings.ToLower(string(admissionv1.Warn))] {
		selected[strings.ToLower(string(admissionv1.Deny))] = true
	}

	actions := []string{
		string(admissionv1.Deny),
		string(admissionv1.Warn),
		string(admissionv1.Audit),
	}

	var results []string
	for _, action := range actions {
		if selected[strings.ToLower(action)] {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(action), strings.ToLower(current)) {
			continue
		}
		if len(parts) == 1 {
			results = append(results, action)
		} else {
			results = append(results, prefix+","+action)
		}
	}

	return results, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
}

func registerVapGeneratePolicyCompletions(cmd *cobra.Command) {
	policies, controls := embeddedPolicyCatalogValues()
	registerFlagCompletions(cmd, map[string]cobra.CompletionFunc{
		"control": shared.CompleteValues(controls),
		"policy":  shared.CompleteValues(policies),
	})
}
