package predict

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Documents the verified anchor-transfer trade-off for ambiguous groups: all
// details share the same value-independent identity (Pod/app, container web,
// portName:http), so only the sorted-first detail can carry the value-
// independent anchor while every other distinct detail carries a value-keyed
// fingerprint. This test compares removing hostPort 443 from {80, 443} and
// adding hostPort 443 to a baseline with only 80.
func TestPSSCodeQualityFingerprint_AnchorTransferOnAmbiguousSiblingChanges(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)
	require.NoError(t, os.MkdirAll("manifests", 0o755))
	podFile := filepath.Join("manifests", "pod.yaml")

	doc := func(hostPort int) string {
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  containers:
    - name: web
      image: nginx
      ports:
        - name: http
          containerPort: 8080
          hostPort: %d
`, hostPort)
	}
	report := func() []pssCodeQualityIssue {
		workloads, err := pss.ParseLocalWorkloadSources([]string{podFile})
		require.NoError(t, err)
		res := pss.AggregateLocal("", workloads, pss.Restricted)
		var buf bytes.Buffer
		require.NoError(t, writeGitLabCodeQuality(&buf, res))
		var issues []pssCodeQualityIssue
		require.NoError(t, json.Unmarshal(buf.Bytes(), &issues))
		return issues
	}
	appIssues := func(issues []pssCodeQualityIssue) []pssCodeQualityIssue {
		var found []pssCodeQualityIssue
		for _, issue := range issues {
			if issue.CheckName == "pss/Restricted/HostPorts" && strings.Contains(issue.Description, "Pod/app") {
				found = append(found, issue)
			}
		}
		return found
	}
	byPort := func(issues []pssCodeQualityIssue, want string) pssCodeQualityIssue {
		for _, issue := range issues {
			if strings.HasSuffix(issue.Description, want) {
				return issue
			}
		}
		t.Fatalf("no Pod/app HostPorts issue ending with %q", want)
		return pssCodeQualityIssue{}
	}
	logState := func(label string, issues []pssCodeQualityIssue) {
		b, err := json.MarshalIndent(appIssues(issues), "", "  ")
		require.NoError(t, err)
		t.Logf("%s:\n%s", label, b)
	}

	writeDocs := func(docs ...string) {
		require.NoError(t, os.WriteFile(podFile, []byte(strings.Join(docs, "---\n")), 0o600))
	}

	// Baseline {80, 443}: 443 sorts first and carries the value-independent
	// anchor A; 80 carries a value-keyed fingerprint D80.
	writeDocs(doc(80), doc(443))
	baseline := appIssues(report())
	logState("baseline {80, 443}", baseline)
	anchorFP := byPort(baseline, "hostPort 443").Fingerprint
	detail80FP := byPort(baseline, "hostPort 80").Fingerprint
	require.NotEqual(t, anchorFP, detail80FP)

	// Removing 443 leaves 80 alone; 80 now receives anchor A (the removed
	// finding's identity) instead of keeping D80.
	writeDocs(doc(80))
	removed443 := appIssues(report())
	logState("removed 443 -> {80}", removed443)
	require.Len(t, removed443, 1)
	assert.Equal(t, anchorFP, removed443[0].Fingerprint, "survivor 80 inherits the anchor from removed 443")
	assert.NotEqual(t, detail80FP, removed443[0].Fingerprint)

	// Adding 443 to a baseline with only 80 assigns anchor A to added 443 and
	// gives unchanged 80 the new value-keyed fingerprint D80.
	writeDocs(doc(80))
	only80 := appIssues(report())
	require.Len(t, only80, 1)
	assert.Equal(t, anchorFP, only80[0].Fingerprint, "single violation uses the value-independent anchor")
	writeDocs(doc(80), doc(443))
	added443 := appIssues(report())
	logState("added 443 to {80} -> {80, 443}", added443)
	assert.Equal(t, anchorFP, byPort(added443, "hostPort 443").Fingerprint, "added 443 receives 80's old anchor")
	assert.Equal(t, detail80FP, byPort(added443, "hostPort 80").Fingerprint, "unchanged 80 receives the new value-keyed fingerprint")
}
