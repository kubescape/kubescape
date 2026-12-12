package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/fleet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadFleetChildStatus(t *testing.T) {
	for _, tc := range []struct {
		name, wire, wantError string
		status                fleet.ClusterScanStatus
		attempts              int
	}{
		{name: "complete after retry", wire: `{"context":"alpha","status":"scanned","attempts":2}`, status: fleet.ClusterScanned, attempts: 2},
		{name: "interrupted before scan", wire: `{"context":"alpha","status":"cancelled","attempts":0}`, status: fleet.ClusterCancelled},
		{name: "unreachable", wire: `{"context":"alpha","status":"unreachable","attempts":2}`, status: fleet.ClusterUnreachable, attempts: 2},
		{name: "wrong context", wire: `{"context":"beta","status":"scanned","attempts":1}`, wantError: "inconsistent"},
		{name: "missing attempts", wire: `{"context":"alpha","status":"cancelled"}`, wantError: "inconsistent"},
		{name: "no attempt for completed scan", wire: `{"context":"alpha","status":"scanned","attempts":0}`, wantError: "inconsistent"},
		{name: "unknown status", wire: `{"context":"alpha","status":"other","attempts":1}`, wantError: "invalid child status"},
		{name: "wrong wire format", wire: `{"clusters":[]}`, wantError: "unknown field"},
		{name: "malformed", wire: `{"context":`, wantError: "unexpected EOF"},
		{name: "trailing document", wire: `{"context":"alpha","status":"scanned","attempts":1}{}`, wantError: "unexpected data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "child.json")
			require.NoError(t, os.WriteFile(path, []byte(tc.wire), 0o600))
			outcome, err := readFleetChildOutcome(path, "alpha", true)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "alpha", outcome.cluster.Context)
			assert.Equal(t, tc.status, outcome.cluster.Status)
			assert.Equal(t, tc.attempts, outcome.attempts)
			assert.Equal(t, tc.status == fleet.ClusterScanned, outcome.scanned)
			assert.False(t, outcome.cluster.Scanned(), "the private completion marker never makes a report-less public result scanned")
		})
	}
	_, err := readFleetChildOutcome(filepath.Join(t.TempDir(), "missing.json"), "alpha", true)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = readFleetChildOutcome(t.TempDir(), "alpha", true)
	require.ErrorIs(t, err, ErrFleetFileNotRegular)
}

func TestCompactFleetChildAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	outcome := runFleetChild(ctx, "alpha", &cautils.ScanInfo{}, nil, filepath.Join(t.TempDir(), "child"))
	require.ErrorIs(t, outcome.err, context.Canceled)
	assert.Equal(t, fleet.ClusterCancelled, outcome.cluster.Status)
	assert.Zero(t, outcome.attempts)
}

func TestFleetE2E_CompactChildExitAndOutput(t *testing.T) {
	useTestBinaryForChildren(t)
	for _, tc := range []struct {
		name        string
		threshold   string
		unreachable bool
		exitCode    int
	}{
		{name: "success"},
		{name: "gate", threshold: "--compliance-threshold=100", exitCode: exitGateFailed},
		{name: "failed after retry", unreachable: true, exitCode: exitIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beta := newFakeAPIServerWithPods(t, 11).URL
			if tc.unreachable {
				beta = deadServerURL(t)
			}
			servers := map[string]string{"alpha": newFakeAPIServerWithPods(t, 3).URL, "beta": beta}
			for _, compact := range []bool{false, true} {
				fleetReport := prepareFleetE2E(t, servers)
				args := []string{"--kube-contexts=alpha,beta", "--parallel=2", "--retries=1"}
				if compact {
					args = append(args, "--fleet-report=")
				}
				if tc.threshold != "" {
					args = append(args, tc.threshold)
				}
				run := scanFleetE2E(t, fleetReport, args...)
				require.Equal(t, tc.exitCode, run.exitCode, "compact=%t", compact)
				if tc.unreachable {
					require.ErrorContains(t, run.err, "(after 2 attempts)")
				} else {
					assert.Equal(t, 11, podsInReport(t, filepath.Join(filepath.Dir(fleetReport), "report.beta.json")))
				}
				assert.Equal(t, 3, podsInReport(t, filepath.Join(filepath.Dir(fleetReport), "report.alpha.json")))
				if compact {
					assert.NoFileExists(t, fleetReport)
				} else {
					cluster := clusterNamed(t, readFleetReport(t, fleetReport), "alpha")
					assert.True(t, cluster.Scanned())
				}
			}
		})
	}
}
