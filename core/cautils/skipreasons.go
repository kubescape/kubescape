package cautils

import "strings"

// Reasons for a Terraform configuration or module call left out of a scan.
// Like the Kustomize ones, they carry no file or resource names; the error
// itself stays in the log.
const (
	terraformNotRenderedReason            = "failed to render Terraform configuration; see scan logs for details"
	terraformOverridesNotAppliedReason    = "some Terraform override blocks could not be applied; see scan logs for details"
	terraformModuleCallNotRenderedReason  = "failed to render Terraform module call; see scan logs for details"
	terraformModuleCallLimitReachedReason = "Terraform module call limit reached; see scan logs for details"

	// terraformUnresolvedResourcesReasonSuffix follows the number of resources
	// left out, see terraformUnresolvedResourcesSkip.
	terraformUnresolvedResourcesReasonSuffix = " Terraform resource(s) not scanned because they use values that can't be resolved, such as other resources, data sources or variables without a value; see scan logs for details"

	// terraformInvalidResourcesReasonSuffix does the same for
	// terraformInvalidResourcesSkip.
	terraformInvalidResourcesReasonSuffix = " Terraform resource(s) not scanned because their manifest is not a valid Kubernetes object; see scan logs for details"
)

// IsFixedSkipReason reports whether reason is one of the loader's own fixed
// explanations for a skipped path. Unlike an error's text, these never quote a
// file or name a resource, so a report that hides error text can still show
// them.
func IsFixedSkipReason(reason string) bool {
	switch reason {
	case kustomizeNotRenderedReason, kustomizeOutsideWorkspaceReason, kustomizeNotInBuildReason, workspaceEscapeReason,
		terraformNotRenderedReason, terraformOverridesNotAppliedReason, terraformModuleCallNotRenderedReason, terraformModuleCallLimitReachedReason,
		terraformModuleOutsideInputReason:
		return true
	}
	count, ok := strings.CutSuffix(reason, terraformUnresolvedResourcesReasonSuffix)
	if !ok {
		count, ok = strings.CutSuffix(reason, terraformInvalidResourcesReasonSuffix)
	}
	return ok && count != "" && strings.Trim(count, "0123456789") == ""
}
