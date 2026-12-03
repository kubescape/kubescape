package scan

import (
	"errors"
	"fmt"
	"strings"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	contractv1alpha1 "github.com/kubescape/kubescape/v4/core/pkg/scancontract/v1alpha1"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	reporthandlingapis "github.com/kubescape/opa-utils/reporthandling/apis"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/spf13/cobra"
)

// loadAndApplyScanContract is the single boundary between the repository-owned
// contract and the existing CLI scan model. Contract values are applied first,
// while flags Cobra marked as changed retain ordinary CLI precedence. Failure
// gates are different: an explicit runner value is a floor that the contract
// may tighten, but never weaken.
func loadAndApplyScanContract(cmd *cobra.Command, scanInfo *cautils.ScanInfo, path, name string, allowSections []string) (*contractv1alpha1.SelectedContract, error) {
	if commandFlagChanged(cmd, "scan-contract") {
		trimmed := strings.TrimSpace(path)
		if trimmed == "" {
			return nil, errors.New("--scan-contract needs a file path")
		}
		path = trimmed
	}

	if path == "" {
		if name != "" || commandFlagChanged(cmd, "contract") {
			return nil, fmt.Errorf("--contract requires --scan-contract")
		}
		if len(allowSections) > 0 || commandFlagChanged(cmd, "contract-allow") {
			return nil, fmt.Errorf("--contract-allow requires --scan-contract")
		}
		return nil, nil
	}

	if commandFlagChanged(cmd, "contract") && strings.TrimSpace(name) == "" {
		return nil, errors.New("--contract needs a contract name")
	}

	allowedMap, err := parseContractAllowlist(allowSections)
	if err != nil {
		return nil, err
	}

	selected, err := contractv1alpha1.LoadFile(path, contractv1alpha1.LoadOptions{
		ContractName:        name,
		RunningVersion:      versioncheck.BuildNumber,
		SupportedFormats:    shared.ScanFormats,
		SupportedSeverities: reporthandlingapis.GetSupportedSeverities(),
	})
	if err != nil {
		return nil, err
	}

	allowedSections, deniedSections := partitionContractSections(selected.Contract, allowedMap)
	for _, section := range deniedSections {
		logSkippedContractSection(section)
	}

	effectiveContract := filterContractSections(selected.Contract, allowedMap)

	if err := validateContractRunnerConflicts(&contractv1alpha1.SelectedContract{Contract: effectiveContract}, scanInfo); err != nil {
		return nil, err
	}
	if err := validateExplicitRunnerGateFloors(cmd, scanInfo); err != nil {
		return nil, err
	}

	applyContractOrdinarySettings(cmd, scanInfo, effectiveContract)
	gateResolution := applyContractGateFloors(cmd, scanInfo, effectiveContract)
	scanInfo.ScanContract = newScanContractMetadata(cmd, selected, path, scanInfo, gateResolution, allowedSections, deniedSections, effectiveContract)
	selected.Contract = effectiveContract
	if !scanCommandEnforcesComplianceGate(cmd, scanInfo.View, selected) && omitUnenforcedComplianceGate(scanInfo.ScanContract) {
		logger.L().Warning("Scan contract compliance gate is not enforced by the security view; it is omitted from the effective contract", helpers.String("view", scanInfo.View))
	}
	return selected, nil
}

// scanCommandEnforcesComplianceGate reports whether the scan that cmd runs
// enforces the compliance gate. It mirrors the routing in the bare scan
// command's RunE, so contract provenance and enforcement are decided by the
// same rule.
//
// The framework, control and workload subcommands always enforce it. The bare
// scan command enforces it for a contract-driven policy scan unless the
// security view was selected explicitly: security is also the default view, so
// the resolved view alone cannot tell a plain contract scan from one that asked
// for the security view's exemption. Any other bare scan keeps its existing
// routing, where only a non-security view reaches the framework runner.
//
// The view is compared normalized because this runs both before RunE, on the
// view as given, and from RunE, after the view has been lower-cased and trimmed.
func scanCommandEnforcesComplianceGate(cmd *cobra.Command, view string, selected *contractv1alpha1.SelectedContract) bool {
	if cmd == nil || cmd.Name() != "scan" {
		return true
	}
	if len(contractPolicyIdentifiers(selected)) > 0 {
		return !explicitSecurityView(cmd, view)
	}
	return normalizedView(view) != string(cautils.SecurityViewType)
}

// explicitSecurityView reports whether --view security was given on the
// command line, in any case, as opposed to being the flag's default.
func explicitSecurityView(cmd *cobra.Command, view string) bool {
	return commandFlagChanged(cmd, "view") && normalizedView(view) == string(cautils.SecurityViewType)
}

// normalizedView is the view the scan command routes on, which is the given
// view lower-cased and trimmed.
func normalizedView(view string) string {
	return strings.ToLower(strings.TrimSpace(view))
}

// validateExplicitRunnerGateFloors preserves the existing CLI validation
// boundary when a contract is present. Contract floors are allowed to tighten
// valid runner values, but must not replace malformed values before the normal
// scan validation gets a chance to reject them.
func validateExplicitRunnerGateFloors(cmd *cobra.Command, scanInfo *cautils.ScanInfo) error {
	if commandFlagChanged(cmd, "severity-threshold") && scanInfo.FailThresholdSeverity != "" {
		if err := shared.ValidateSeverity(scanInfo.FailThresholdSeverity); err != nil {
			return err
		}
	}

	if commandFlagChanged(cmd, "compliance-threshold") || commandFlagChanged(cmd, "fail-coverage-below") {
		if err := shared.ValidateThresholds(scanInfo); err != nil {
			return err
		}
	}

	return nil
}

func validateContractRunnerConflicts(selected *contractv1alpha1.SelectedContract, scanInfo *cautils.ScanInfo) error {
	if selected == nil || selected.Contract.Policy == nil || selected.Contract.Policy.ControlsVersion == nil {
		return nil
	}

	var conflicts []string
	if scanInfo.AccountID != "" {
		conflicts = append(conflicts, "--account")
	}
	if scanInfo.UseArtifactsFrom != "" {
		conflicts = append(conflicts, "--use-artifacts-from")
	}
	if len(scanInfo.UseFrom) > 0 {
		conflicts = append(conflicts, "--use-from")
	}
	if scanInfo.UseDefault {
		conflicts = append(conflicts, "--use-default")
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("scan contract policy.controlsVersion cannot be used with %s because that mode bypasses the versioned policy download", strings.Join(conflicts, ", "))
	}
	return nil
}

func applyContractOrdinarySettings(cmd *cobra.Command, scanInfo *cautils.ScanInfo, contract contractv1alpha1.Contract) {
	if contract.Policy != nil && contract.Policy.ControlsVersion != nil && !commandFlagChanged(cmd, "controls-version") {
		scanInfo.ControlsVersion = strings.TrimSpace(*contract.Policy.ControlsVersion)
	}
	if contract.Scope != nil {
		includeChanged := commandFlagChanged(cmd, "include-namespaces")
		excludeChanged := commandFlagChanged(cmd, "exclude-namespaces")
		if contract.Scope.IncludeNamespaces != nil && !includeChanged && !excludeChanged {
			scanInfo.IncludeNamespaces = strings.Join(*contract.Scope.IncludeNamespaces, ",")
		}
		if contract.Scope.ExcludeNamespaces != nil && !includeChanged && !excludeChanged {
			scanInfo.ExcludedNamespaces = strings.Join(*contract.Scope.ExcludeNamespaces, ",")
		}
	}
	if contract.Evaluation != nil {
		if contract.Evaluation.ScanTimeout != nil && !commandFlagChanged(cmd, "scan-timeout") {
			scanInfo.ScanTimeout = contract.Evaluation.ScanTimeout.Duration
		}
		if contract.Evaluation.ControlTimeout != nil && !commandFlagChanged(cmd, "control-timeout") {
			scanInfo.ControlTimeout = contract.Evaluation.ControlTimeout.Duration
		}
	}
	if contract.Output != nil {
		if contract.Output.Formats != nil && !commandFlagChanged(cmd, "format") {
			scanInfo.Format = shared.NormalizeScanFormats(strings.Join(*contract.Output.Formats, ","))
		}
		if contract.Output.OmitRawResources != nil && !commandFlagChanged(cmd, "omit-raw-resources") {
			scanInfo.OmitRawResources = *contract.Output.OmitRawResources
		}
	}
}

func applyContractGateFloors(cmd *cobra.Command, scanInfo *cautils.ScanInfo, contract contractv1alpha1.Contract) *reporthandlingv2.ScanContractGateResolution {
	if contract.Failure == nil {
		return nil
	}
	resolution := &reporthandlingv2.ScanContractGateResolution{}

	if contract.Failure.SeverityAtLeast != nil {
		contractValue := *contract.Failure.SeverityAtLeast
		resolution.SeverityAtLeast.Contract = stringPointer(contractValue)
		if commandFlagChanged(cmd, "severity-threshold") {
			runnerFloor := scanInfo.FailThresholdSeverity
			resolution.SeverityAtLeast.RunnerFloor = stringPointer(runnerFloor)
			effective, floorWon := stricterSeverity(contractValue, scanInfo.FailThresholdSeverity)
			scanInfo.FailThresholdSeverity = effective
			logIgnoredWeakerGate("severityAtLeast", floorWon)
		} else {
			scanInfo.FailThresholdSeverity = contractValue
		}
		resolution.SeverityAtLeast.Effective = stringPointer(scanInfo.FailThresholdSeverity)
	}
	if contract.Failure.ComplianceBelow != nil {
		contractValue := float32(*contract.Failure.ComplianceBelow)
		contractProvenanceValue := *contract.Failure.ComplianceBelow
		resolution.ComplianceBelow.Contract = float64Pointer(contractProvenanceValue)
		if commandFlagChanged(cmd, "compliance-threshold") {
			runnerFloor := float64(scanInfo.ComplianceThreshold)
			resolution.ComplianceBelow.RunnerFloor = float64Pointer(runnerFloor)
		}
		floorWon := commandFlagChanged(cmd, "compliance-threshold") && scanInfo.ComplianceThreshold > contractValue
		if contractValue > scanInfo.ComplianceThreshold {
			scanInfo.ComplianceThreshold = contractValue
		}
		logIgnoredWeakerGate("complianceBelow", floorWon)
		effective := float64(scanInfo.ComplianceThreshold)
		resolution.ComplianceBelow.Effective = float64Pointer(effective)
	}
	if contract.Failure.CoverageBelow != nil {
		contractValue := float32(*contract.Failure.CoverageBelow)
		contractProvenanceValue := *contract.Failure.CoverageBelow
		resolution.CoverageBelow.Contract = float64Pointer(contractProvenanceValue)
		if commandFlagChanged(cmd, "fail-coverage-below") {
			runnerFloor := float64(scanInfo.FailCoverageThreshold)
			resolution.CoverageBelow.RunnerFloor = float64Pointer(runnerFloor)
		}
		floorWon := commandFlagChanged(cmd, "fail-coverage-below") && scanInfo.FailCoverageThreshold > contractValue
		if contractValue > scanInfo.FailCoverageThreshold {
			scanInfo.FailCoverageThreshold = contractValue
		}
		logIgnoredWeakerGate("coverageBelow", floorWon)
		effective := float64(scanInfo.FailCoverageThreshold)
		resolution.CoverageBelow.Effective = float64Pointer(effective)
	}
	if contract.Failure.DegradedPolicyInput != nil {
		contractFails := *contract.Failure.DegradedPolicyInput == contractv1alpha1.DegradedPolicyInputFail
		resolution.DegradedPolicyInput.Contract = boolPointer(contractFails)
		if commandFlagChanged(cmd, "fail-on-degraded-config") {
			runnerFloor := scanInfo.FailOnDegradedConfig
			resolution.DegradedPolicyInput.RunnerFloor = boolPointer(runnerFloor)
		}
		floorWon := commandFlagChanged(cmd, "fail-on-degraded-config") && scanInfo.FailOnDegradedConfig && !contractFails
		scanInfo.FailOnDegradedConfig = scanInfo.FailOnDegradedConfig || contractFails
		logIgnoredWeakerGate("degradedPolicyInput", floorWon)
		resolution.DegradedPolicyInput.Effective = boolPointer(scanInfo.FailOnDegradedConfig)
	}
	return resolution
}

func commandFlagChanged(cmd *cobra.Command, name string) bool {
	if cmd == nil {
		return false
	}
	if flag := cmd.Flags().Lookup(name); flag != nil {
		return flag.Changed
	}
	if flag := cmd.InheritedFlags().Lookup(name); flag != nil {
		return flag.Changed
	}
	return false
}

func stricterSeverity(contractValue, runnerFloor string) (string, bool) {
	if runnerFloor == "" {
		return contractValue, false
	}
	if severityStrictness(runnerFloor) <= severityStrictness(contractValue) {
		return runnerFloor, !strings.EqualFold(strings.TrimSpace(runnerFloor), strings.TrimSpace(contractValue))
	}
	return contractValue, false
}

// Lower severity boundaries are stricter because they fail on a wider set of
// findings. Unknown is kept last for compatibility with the existing accepted
// severity vocabulary; validation still owns whether it is executable.
func severityStrictness(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "low":
		return 0
	case "medium":
		return 1
	case "high":
		return 2
	case "critical":
		return 3
	default:
		return 4
	}
}

func logIgnoredWeakerGate(field string, ignored bool) {
	if ignored {
		logger.L().Info("Scan contract gate cannot weaken the explicit CLI floor", helpers.String("field", field))
	}
}

func logSkippedContractSection(section string) {
	logger.L().Info("Skipping contract section not permitted by --contract-allow", helpers.String("section", section))
}

func contractPolicyIdentifiers(selected *contractv1alpha1.SelectedContract) []cautils.PolicyIdentifier {
	if selected == nil || selected.Contract.Policy == nil {
		return nil
	}
	policy := selected.Contract.Policy
	var identifiers []cautils.PolicyIdentifier
	if policy.Frameworks != nil {
		identifiers = cautils.AppendPolicyIdentifiers(identifiers, *policy.Frameworks, apisv1.KindFramework)
	}
	if policy.Controls != nil {
		identifiers = cautils.AppendPolicyIdentifiers(identifiers, *policy.Controls, apisv1.KindControl)
	}
	return identifiers
}
