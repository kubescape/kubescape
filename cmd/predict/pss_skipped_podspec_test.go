package predict

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const compliantDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: app
        image: nginx
        securityContext:
          allowPrivilegeEscalation: false
          capabilities:
            drop: ["ALL"]
`

const privilegedRollout = `apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata:
  name: canary
  namespace: shop
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx
        securityContext:
          privileged: true
`

// A workload whose pod template is not evaluated must not disappear from the
// run: its pods are still subject to the level being predicted. The verdict
// covers the evaluated workloads only, so the report and the exit code stay as
// they are, and the warning goes to stderr.
func TestRunPSSWarnsAboutSkippedPodSpecs(t *testing.T) {
	const rolloutWarning = `Warning: workload "argoproj.io/v1alpha1/Rollout shop/canary"`

	for _, tc := range []struct {
		name      string
		manifests string
		namespace string
		workload  string
		// warning is the start of the only line expected on stderr, or empty
		// when nothing may be written.
		warning string
		wantErr string
		total   int
	}{
		{name: "next to an evaluated workload", manifests: compliantDeployment + "---\n" + privilegedRollout, warning: rolloutWarning, total: 1},
		{name: "alone", manifests: privilegedRollout, warning: rolloutWarning},
		{name: "in the selected namespace", manifests: compliantDeployment + "---\n" + privilegedRollout, namespace: "shop", warning: rolloutWarning, total: 1},
		{name: "in another namespace", manifests: strings.Replace(compliantDeployment, "namespace: shop", "namespace: blog", 1) + "---\n" + privilegedRollout, namespace: "blog", total: 1},
		{name: "not the selected workload", manifests: compliantDeployment + "---\n" + privilegedRollout, workload: "Deployment/web", total: 1},
		{name: "the selected workload", manifests: compliantDeployment + "---\n" + privilegedRollout, workload: "Rollout/canary", warning: rolloutWarning, wantErr: "not found in the provided manifests"},
		{name: "control characters are escaped", manifests: strings.Replace(privilegedRollout, "name: canary", `name: "x\n::error::y"`, 1), warning: `Warning: workload "argoproj.io/v1alpha1/Rollout shop/x\n::error::y"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifests.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.manifests), 0600))

			var stdout, stderr bytes.Buffer
			err := runPSS(context.Background(), &pssFlags{
				level:     "Restricted",
				format:    "json",
				namespace: tc.namespace,
				workload:  tc.workload,
				stdout:    &stdout,
				stderr:    &stderr,
			}, []string{path})

			if tc.warning == "" {
				require.Empty(t, stderr.String())
			} else {
				require.True(t, strings.HasPrefix(stderr.String(), tc.warning), "stderr: %q", stderr.String())
				require.Contains(t, stderr.String(), "manifests.yaml:")
				require.Equal(t, 1, strings.Count(stderr.String(), "\n"))
			}

			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			var report jsonOutput
			require.NoError(t, json.Unmarshal(stdout.Bytes(), &report))
			require.Equal(t, tc.total, report.Summary.TotalWorkloads)
			require.Equal(t, tc.total, report.Summary.Passing)
			require.Zero(t, report.Summary.Unevaluated)
			require.Empty(t, report.DecodeWarnings)
		})
	}
}

func TestRunPSSWarnsAboutSkippedPodSpecsFromStdin(t *testing.T) {
	var stdout, stderr bytes.Buffer
	require.NoError(t, runPSS(context.Background(), &pssFlags{
		level:  "Restricted",
		format: "json",
		stdin:  strings.NewReader(privilegedRollout),
		stdout: &stdout,
		stderr: &stderr,
	}, []string{"-"}))
	require.Equal(t, "Warning: workload \"argoproj.io/v1alpha1/Rollout shop/canary\" embeds a PodSpec that is not evaluated\n", stderr.String())
}
