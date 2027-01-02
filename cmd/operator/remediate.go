package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/spf13/cobra"
)

const (
	annotateSubCommand   string = "annotate"
	patchSubCommand      string = "patch"
	quarantineSubCommand string = "quarantine"
	revertSubCommand     string = "revert"

	minOperatorVersionForPatch string = "v0.2.240"
)

// checkOperatorVersion is a test seam over core.CheckOperatorVersion.
var checkOperatorVersion = core.CheckOperatorVersion

// remediateActions is the set of actions the CLI accepts, in help/error order.
var remediateActions = []string{annotateSubCommand, patchSubCommand, quarantineSubCommand, revertSubCommand}

func isSupportedRemediateAction(action string) bool {
	for _, a := range remediateActions {
		if a == action {
			return true
		}
	}
	return false
}

var operatorRemediateExamples = fmt.Sprintf(`
  # Preview (dry-run) annotating a workload as remediated — no changes are made
  %[1]s operator remediate annotate --kind Deployment --target-namespace payments --name api --reason "C-0016"

  # Apply the annotation (the only flag that performs a real cluster write)
  %[1]s operator remediate annotate --kind Deployment --target-namespace payments --name api --reason "C-0016" --confirm

  # Preview (dry-run) quarantining a workload — creates a deny-all NetworkPolicy isolating its pods
  %[1]s operator remediate quarantine --kind Deployment --target-namespace payments --name api --reason "C-0016"

  # Apply the quarantine
  %[1]s operator remediate quarantine --kind Deployment --target-namespace payments --name api --reason "C-0016" --confirm

  # Preview (dry-run) patching a workload — applies a Strategic Merge Patch (requires Kubescape Operator >= v0.2.240)
  %[1]s operator remediate patch --kind Deployment --target-namespace payments --name api --patch '{"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"allowPrivilegeEscalation":false}}]}}}}'

  # Apply the patch (requires Kubescape Operator >= v0.2.240)
  %[1]s operator remediate patch --kind Deployment --target-namespace payments --name api --patch '{"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"allowPrivilegeEscalation":false}}]}}}}' --confirm

  # Apply a JSON Merge Patch (requires Kubescape Operator >= v0.2.240)
  %[1]s operator remediate patch --kind Deployment --target-namespace payments --name api --patch-type merge --patch '{"metadata":{"labels":{"remediated":"true"}}}' --confirm

  # Revert a previously applied action (removes the annotation and/or NetworkPolicy on the target)
  %[1]s operator remediate revert --kind Deployment --target-namespace payments --name api --confirm

  # Findings-driven: preview every workload failing a control at High or above.
  # Targets are resolved from scan results already stored in the cluster — no re-scan.
  %[1]s operator remediate quarantine --control C-0016 --min-severity High

  # Apply it once the previewed plan has been reviewed
  %[1]s operator remediate quarantine --control C-0016 --min-severity High --confirm

`, cautils.ExecName())

// getOperatorRemediateCmd wires the `operator remediate <action>` subcommand.
// The action is a positional argument, matching the proposal's CLI surface;
// remediation reuses the existing operator-scan transport, so the command only
// assembles a RemediationInfo and hands it to the OperatorAdapter. The target is
// either explicit (--kind/--name) or findings-driven (--control/--min-severity),
// the latter resolved in-cluster by the operator from stored scan results.
func getOperatorRemediateCmd(ks meta.IKubescape, operatorInfo cautils.OperatorInfo) *cobra.Command {
	remediationInfo := &cautils.RemediationInfo{}
	strictOperatorVersion := false

	remediateCmd := &cobra.Command{
		Use:     "remediate <action>",
		Short:   "Act on scan findings via the Kubescape Operator (annotate, patch, quarantine, revert — dry-run by default)",
		Long:    ``,
		Example: operatorRemediateExamples,
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var matches []string
			for _, action := range remediateActions {
				if strings.HasPrefix(action, toComplete) {
					matches = append(matches, action)
				}
			}
			return matches, cobra.ShellCompDirectiveNoFileComp
		},
		Args: func(cmd *cobra.Command, args []string) error {
			operatorInfo.Subcommands = append(operatorInfo.Subcommands, cautils.RemediateCommand)
			if len(args) != 1 {
				return fmt.Errorf("for the operator remediate sub-command, you must pass exactly one action (%s). Refer to the examples above", strings.Join(remediateActions, ", "))
			}
			if !isSupportedRemediateAction(args[0]) {
				return fmt.Errorf("for the operator remediate sub-command, only %s are supported. Refer to the examples above", strings.Join(remediateActions, ", "))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return errors.New("for the operator remediate sub-command, you must pass exactly one action. Refer to the examples above")
			}
			remediationInfo.Action = args[0]
			operatorInfo.OperatorScanInfo = remediationInfo

			// Validate the input before touching the cluster so typos (bad action,
			// missing target) fail instantly, instead of after connecting and
			// locating the operator pod. OperatorScan validates again — harmless.
			if err := remediationInfo.ValidatePayload(nil); err != nil {
				return err
			}

			// Enforce minimum operator version for the patch action.
			if remediationInfo.Action == patchSubCommand {
				if err := checkOperatorVersion(cmd.Context(), operatorInfo.Namespace, minOperatorVersionForPatch); err != nil {
					switch {
					case errors.Is(err, core.ErrOperatorVersionUnknown):
						logger.L().Warning(fmt.Sprintf("Kubescape Operator version in namespace %q could not be verified; continuing (%v)", operatorInfo.Namespace, err))
					case errors.Is(err, core.ErrOperatorNotFound):
						if strictOperatorVersion {
							return err
						}
						logger.L().Warning(fmt.Sprintf("Kubescape Operator deployment not found in namespace %q; continuing (pass --strict-operator-version to fail)", operatorInfo.Namespace), helpers.Error(err))
					case errors.Is(err, core.ErrOperatorClusterUnavailable):
						if strictOperatorVersion {
							return err
						}
						logger.L().Warning(fmt.Sprintf("Kubernetes cluster connection unavailable to check Kubescape Operator version in namespace %q; continuing (pass --strict-operator-version to fail)", operatorInfo.Namespace), helpers.Error(err))
					default:
						return err
					}
				}
			}

			// annotate, patch and quarantine write an audit trail; nudge (don't block) for a justification.
			if (remediationInfo.Action == annotateSubCommand || remediationInfo.Action == patchSubCommand || remediationInfo.Action == quarantineSubCommand) && remediationInfo.Reason == "" {
				logger.L().Warning(fmt.Sprintf("no --reason provided; %s records an audit trail, consider adding --reason to justify the action", remediationInfo.Action))
			}

			// Confirmed patches directly mutate the workload spec and cannot be automatically undone by revert.
			if remediationInfo.Action == patchSubCommand && !remediationInfo.IsDryRun() {
				logger.L().Warning("patch modifications cannot be automatically reverted via 'revert'; ensure the workload's prior state is preserved before applying")
			}

			// A confirmed selector run resolves cluster-wide and can write to many
			// workloads at once; say so before it happens, since the caller named
			// no single object and cannot see the resolved set from here.
			if remediationInfo.HasSelector() && !remediationInfo.IsDryRun() {
				logger.L().Warning(fmt.Sprintf("applying %q to every workload matching the selector, across all namespaces", remediationInfo.Action))
			}

			operatorAdapter, err := newOperatorAdapter(operatorInfo.OperatorScanInfo, operatorInfo.Namespace, cmd.Context())
			if err != nil {
				return err
			}

			verb := "Previewing"
			if !remediationInfo.IsDryRun() {
				verb = "Applying"
			}
			// The CLI creates an OperatorCommand and waits for the operator to mark it
			// completed, but the remediation result itself is not returned here. It is emitted as a "KubescapeRemediation" Kubernetes
			// Event on the target namespace and recorded in the operator logs.
			// A selector resolves targets across namespaces, so its audit Events are
			// not confined to the one namespace an explicit target would name.
			eventsScope := fmt.Sprintf("-n %s", remediationInfo.Namespace)
			if remediationInfo.HasSelector() {
				eventsScope = "--all-namespaces"
			}
			eventsHint := fmt.Sprintf("kubectl get events %s --field-selector reason=KubescapeRemediation", eventsScope)

			logger.L().Start(fmt.Sprintf("%s remediation %q via Kubescape Operator", verb, remediationInfo.Action))
			resultPayload, err := operatorAdapter.OperatorScan(cmd.Context())
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(cmd.Context().Err(), context.Canceled) {
					logger.L().StopError(fmt.Sprintf("Remediation submission canceled; submission outcome is unknown. Check remediation events via '%s' or the operator logs before retrying", eventsHint), helpers.Error(err))
				} else {
					logger.L().StopError("Failed to submit remediation to Kubescape Operator", helpers.Error(err))
				}
				return err
			}
			if remediationInfo.IsDryRun() {
				logger.L().StopSuccess(fmt.Sprintf("Submitted remediation (dry-run) — no changes are applied. Check the plan via '%s' or the operator logs; re-run with --confirm to apply.", eventsHint))
				if remediationInfo.Action == patchSubCommand {
					displayPatchPlan(remediationInfo, resultPayload)
				}
			} else {
				logger.L().StopSuccess(fmt.Sprintf("Submitted remediation (apply). Check the result via '%s' or the operator logs.", eventsHint))
			}
			return nil
		},
	}

	remediateCmd.PersistentFlags().StringVar(&operatorInfo.Namespace, "namespace", "kubescape", "namespace of the Kubescape Operator")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.Kind, "kind", "", "target workload kind: Deployment, StatefulSet, DaemonSet or Pod")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.Namespace, "target-namespace", "", "namespace of the target workload")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.Name, "name", "", "name of the target workload")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.Control, "control", "", "act on workloads failing this control, e.g. C-0016 (resolved from stored scan results; mutually exclusive with --kind/--name)")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.MinSeverity, "min-severity", "", "act on workloads with a failing finding at or above this severity: Critical, High, Medium, Low or Unknown (mutually exclusive with --kind/--name)")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.Reason, "reason", "", "human-readable justification recorded in the audit trail")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.FindingRef, "finding-ref", "", "scan-result reference that justifies the action, e.g. workloadconfigurationscansummaries/payments/api")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.Patch, "patch", "", "patch body to apply (JSON object; required for the patch action; requires Kubescape Operator >= v0.2.240)")
	remediateCmd.PersistentFlags().StringVar(&remediationInfo.PatchType, "patch-type", "", "patch type for the patch action: strategic (default) or merge (requires Kubescape Operator >= v0.2.240)")
	remediateCmd.PersistentFlags().BoolVar(&remediationInfo.Confirm, "confirm", false, "perform the real cluster write; without it the action is a dry-run preview")
	remediateCmd.PersistentFlags().BoolVar(&strictOperatorVersion, "strict-operator-version", false, "fail patch when the Kubescape Operator deployment is missing or cluster version check is unavailable")

	registerOperatorRemediateFlagCompletions(remediateCmd)

	return remediateCmd
}

func registerOperatorRemediateFlagCompletions(cmd *cobra.Command) {
	completions := map[string][]string{
		"kind":         {"Deployment", "StatefulSet", "DaemonSet", "Pod"},
		"min-severity": {"Critical", "High", "Medium", "Low", "Unknown"},
		"patch-type":   {"strategic", "merge"},
	}

	for flagName, values := range completions {
		if err := cmd.RegisterFlagCompletionFunc(flagName, shared.CompleteValues(values)); err != nil {
			panic(err)
		}
	}
}

func displayPatchPlan(info *cautils.RemediationInfo, resultPayload string) {
	target := fmt.Sprintf("%s/%s/%s", info.Kind, info.Namespace, info.Name)
	if info.HasSelector() {
		var parts []string
		if info.Control != "" {
			parts = append(parts, fmt.Sprintf("control=%s", info.Control))
		}
		if info.MinSeverity != "" {
			parts = append(parts, fmt.Sprintf("minSeverity=%s", info.MinSeverity))
		}
		target = fmt.Sprintf("selector: %s", strings.Join(parts, " "))
	}
	patchType := info.PatchType
	if patchType == "" {
		patchType = "strategic"
	}

	formattedPatch := info.Patch
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, []byte(info.Patch), "", "  "); err == nil {
		formattedPatch = pretty.String()
	}

	var description string
	if resultPayload != "" && resultPayload != "success" {
		var res struct {
			Description string `json:"description"`
			Patch       string `json:"patch"`
			PatchType   string `json:"patchType"`
			Target      struct {
				Kind      string `json:"kind"`
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"target"`
		}
		if err := json.Unmarshal([]byte(resultPayload), &res); err == nil {
			if res.Description != "" {
				description = res.Description
			}
			if res.Target.Name != "" {
				if info.HasSelector() {
					target = fmt.Sprintf("%s (sample resolved target: %s/%s/%s)", target, res.Target.Kind, res.Target.Namespace, res.Target.Name)
				} else {
					target = fmt.Sprintf("%s/%s/%s", res.Target.Kind, res.Target.Namespace, res.Target.Name)
				}
			}
			if res.PatchType != "" {
				patchType = res.PatchType
			}
			if res.Patch != "" {
				var p bytes.Buffer
				if err := json.Indent(&p, []byte(res.Patch), "", "  "); err == nil {
					formattedPatch = p.String()
				} else {
					formattedPatch = res.Patch
				}
			}
		}
	}

	planMsg := fmt.Sprintf("\n--- Remediation Plan (dry-run) ---\nAction:     patch\nTarget:     %s\nPatch Type: %s", target, patchType)
	if description != "" {
		planMsg += fmt.Sprintf("\nSummary:    %s", description)
	}
	planMsg += fmt.Sprintf("\nPatch:\n%s\n----------------------------------", formattedPatch)

	logger.L().Info(planMsg)
}
