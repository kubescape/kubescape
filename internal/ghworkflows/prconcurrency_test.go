package ghworkflows

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// A workflow's concurrency block decides what a new run does to the run
// already in flight. Keyed on github.ref alone, a scheduled or manual run
// on master shares a group with a PR run against master: one can cancel or
// replace the other, and the cancelled run leaves no verdict. The
// established grouping in 00-pr-scanner.yaml and rbac-parity.yaml keeps PR
// runs grouped (and cancellable) by ref while every other trigger gets a
// group of its own. These tests hold every PR-triggered workflow to that
// grouping, so a new workflow cannot quietly reintroduce the shared-group
// shape (issue #3020).
func TestPRWorkflowsGroupConcurrencyByRefAndCancelOnlyPRRuns(t *testing.T) {
	for _, name := range []string{
		"00-pr-scanner.yaml",
		"rbac-parity.yaml",
		"repo-hygiene.yaml",
		"k8scveindex-feed.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(workflowsDir(t), name))
			require.NoError(t, err)

			var wf struct {
				Concurrency struct {
					Group            string `yaml:"group"`
					CancelInProgress string `yaml:"cancel-in-progress"`
				} `yaml:"concurrency"`
			}
			require.NoError(t, yaml.Unmarshal(raw, &wf))

			assert.Equal(t,
				"${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}",
				wf.Concurrency.Group,
				"a PR's runs must share its ref group while push, schedule and dispatch runs each get their own")
			assert.Equal(t,
				"${{ github.event_name == 'pull_request' }}",
				wf.Concurrency.CancelInProgress,
				"only a superseded PR run may be cancelled; a run of any other trigger keeps its verdict")
		})
	}
}
