package cautils

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsFixedSkipReason(t *testing.T) {
	for _, reason := range []string{
		kustomizeNotRenderedReason,
		kustomizeOutsideWorkspaceReason,
		kustomizeNotInBuildReason,
		workspaceEscapeReason,
		terraformNotRenderedReason,
		terraformOverridesNotAppliedReason,
		terraformModuleCallNotRenderedReason,
		terraformModuleCallLimitReachedReason,
		terraformModuleOutsideInputReason,
		terraformUnresolvedResourcesSkip("main", []string{"kubernetes_pod.a"}).Reason,
		terraformUnresolvedResourcesSkip("main", make([]string, 12)).Reason,
		terraformInvalidResourcesSkip("main", make([]string, 12)).Reason,
		terraformSkippedEntriesSkip("main", make([]string, 12)).Reason,
	} {
		assert.True(t, IsFixedSkipReason(reason), reason)
	}

	for _, reason := range []string{
		"",
		"parse error: yaml: line 3: password: hunter2",
		"read error: open deploy/a.yaml: permission denied",
		fmt.Sprintf("%s: open secret-dir: permission denied", ErrUnreadableDirectory),
		"failed to load input: open dirB: no such file",
		unrenderedHelmTemplateReason,
		terraformUnresolvedResourcesReasonSuffix,
		"many" + terraformUnresolvedResourcesReasonSuffix,
		terraformInvalidResourcesReasonSuffix,
		"many" + terraformInvalidResourcesReasonSuffix,
		terraformSkippedEntriesReasonSuffix,
		"many" + terraformSkippedEntriesReasonSuffix,
		kustomizeNotInBuildReason + ": overlays/prod",
	} {
		assert.False(t, IsFixedSkipReason(reason), reason)
	}
}
