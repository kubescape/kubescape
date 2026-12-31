package ghworkflows

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The privileged caller must use a pinned shared action without checking out
// contributor code. Behavioral tests live beside the shared action.
func TestContributionPolicyTrustBoundary(t *testing.T) {
	content := workflowFiles(t)["contribution-policy.yaml"]
	require.NotEmpty(t, content)
	var workflow struct {
		On          map[string]interface{} `yaml:"on"`
		Permissions map[string]string      `yaml:"permissions"`
		Concurrency struct {
			Group  string `yaml:"group"`
			Queue  string `yaml:"queue"`
			Cancel bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]struct {
			If          string            `yaml:"if"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []map[string]any  `yaml:"steps"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(content, &workflow))
	require.Equal(t, map[string]string{}, workflow.Permissions)
	require.Contains(t, workflow.On, "pull_request_target")
	require.Contains(t, workflow.On, "issues")
	require.Contains(t, workflow.On, "issue_comment")
	require.Contains(t, workflow.On, "schedule")
	require.Equal(t, "contribution-policy", workflow.Concurrency.Group)
	require.Equal(t, "max", workflow.Concurrency.Queue)
	require.False(t, workflow.Concurrency.Cancel)
	require.Len(t, workflow.Jobs, 1)
	job := workflow.Jobs["policy"]
	require.Equal(t, "github.repository_owner == 'kubescape' && vars.CONTRIBUTION_POLICY_START != '' && "+
		"(github.event_name != 'issue_comment' || github.event.comment.user.type != 'Bot')", strings.TrimSpace(job.If))
	require.Equal(t, map[string]string{
		"contents": "read", "issues": "write", "pull-requests": "write", "checks": "write",
	}, job.Permissions)
	// Review the pin and inputs together. This revision only supports the default policy.
	require.Equal(t, []map[string]any{{
		"uses": "kubescape/workflows/.github/actions/contribution-policy@65085ee5b2cdaabab2ca82aa6d441539f6e67ea6",
		"with": map[string]any{"start": "${{ vars.CONTRIBUTION_POLICY_START }}"},
	}}, job.Steps)
}
