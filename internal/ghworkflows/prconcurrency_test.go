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
// already in flight. PR runs target refs/pull/<n>/merge, so they never shared
// github.ref with master; the change here is that overlapping scheduled,
// manual and push runs on master (refs/heads/master) each get their own
// group instead of cancelling or replacing one another. These tests check the
// four fixed workflow filenames listed below, not discovery of new workflows;
// they pin the established grouping from 00-pr-scanner.yaml and
// rbac-parity.yaml (issue #3020).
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

type runConcurrency struct {
	group  string
	cancel bool
}

// loadWorkflowConcurrency reads a workflow's own concurrency block so the
// scenario below evaluates the configured expressions, not a copy of them.
func loadWorkflowConcurrency(t *testing.T, name string) func(concurrencyEvent) runConcurrency {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(workflowsDir(t), name))
	require.NoError(t, err)
	var wf struct {
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress string `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &wf))
	return func(event concurrencyEvent) runConcurrency {
		return runConcurrency{
			group:  evalWorkflowTemplate(t, wf.Concurrency.Group, event),
			cancel: evalWorkflowCondition(t, wf.Concurrency.CancelInProgress, event),
		}
	}
}

// TestConcurrencyScenarioOverlappingRunsKeepTheirVerdicts is the regression
// scenario for the fix: overlapping scheduled, manual and push runs on master
// used to share github.workflow-github.ref and replace each other; the new
// grouping gives each its own group, while superseded PR runs still cancel.
func TestConcurrencyScenarioOverlappingRunsKeepTheirVerdicts(t *testing.T) {
	for _, name := range []string{
		"00-pr-scanner.yaml",
		"rbac-parity.yaml",
		"repo-hygiene.yaml",
		"k8scveindex-feed.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			concurrency := loadWorkflowConcurrency(t, name)

			schedule := func(runID string) concurrencyEvent {
				return concurrencyEvent{eventName: "schedule", ref: "refs/heads/master", runID: runID}
			}
			dispatch := func(runID string) concurrencyEvent {
				return concurrencyEvent{eventName: "workflow_dispatch", ref: "refs/heads/master", runID: runID}
			}

			firstSchedule := concurrency(schedule("101"))
			secondSchedule := concurrency(schedule("102"))
			manual := concurrency(dispatch("103"))
			pushA := concurrency(masterPush("a1a1a1a", "104"))
			pushB := concurrency(masterPush("b2b2b2b", "105"))

			assert.NotEqual(t, firstSchedule.group, secondSchedule.group,
				"overlapping scheduled runs must not cancel or replace each other")
			assert.NotEqual(t, firstSchedule.group, manual.group,
				"a manual run must not replace a scheduled run")
			assert.NotEqual(t, pushA.group, pushB.group,
				"overlapping master pushes must not replace each other")
			assert.False(t, firstSchedule.cancel)
			assert.False(t, manual.cancel)
			assert.False(t, pushA.cancel)

			prA := concurrency(pullRequest(7, "c3c3c3c", "201"))
			prUpdate := concurrency(pullRequest(7, "d4d4d4d", "202"))
			assert.Equal(t, prA.group, prUpdate.group, "runs of the same PR share a group")
			assert.True(t, prA.cancel, "a superseded PR run is still cancelled")
			assert.NotEqual(t, prA.group, firstSchedule.group, "a PR run cannot collide with a master run")
		})
	}
}
