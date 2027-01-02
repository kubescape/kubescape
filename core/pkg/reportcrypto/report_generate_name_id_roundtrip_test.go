package reportcrypto_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	generateNameJob = `apiVersion: batch/v1
kind: Job
metadata:
  generateName: migrate-
  namespace: dev
spec:
  template:
    spec:
      restartPolicy: Never
      containers: [{name: c, image: busybox}]
`
	generateNameSeedJob = `apiVersion: batch/v1
kind: Job
metadata:
  generateName: seed-
  namespace: dev
spec:
  template:
    spec:
      restartPolicy: Never
      containers: [{name: c, image: busybox}]
`
	namedPod = `apiVersion: v1
kind: Pod
metadata:
  name: tool
  namespace: dev
spec:
  containers: [{name: c, image: busybox}]
`
)

// encryptDecryptReport encrypts a report of the given workloads, each failing
// one control, decrypts it again, and returns the resource IDs of the plain
// session and those the decrypted report gives its resources and results.
func encryptDecryptReport(t testing.TB, workloads []workloadinterface.IMetadata) (plain, resources, results []string) {
	t.Helper()
	plain, _, resources, results = encryptDecryptReportIDs(t, workloads)
	return plain, resources, results
}

// encryptDecryptReportIDs is encryptDecryptReport that also returns the
// resource IDs of the encrypted report, before it is decrypted.
func encryptDecryptReportIDs(t testing.TB, workloads []workloadinterface.IMetadata) (plain, encrypted, resources, results []string) {
	t.Helper()
	catalog := make(map[string]workloadinterface.IMetadata, len(workloads))
	resultsByID := make(map[string]resourcesresults.Result, len(workloads))
	for _, workload := range workloads {
		id := workload.GetID()
		plain = append(plain, id)
		catalog[id] = workload
		resultsByID[id] = resourcesresults.Result{
			ResourceID: id,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0057",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		}
	}
	session := &cautils.OPASessionObj{
		ResourcesResult: resultsByID,
		Metadata:        &reporthandlingv2.Metadata{},
		Report:          &reporthandlingv2.PostureReport{},
	}
	session.SetCatalog(cautils.NewMapResourceCatalog(catalog))
	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)
	encrypted = reportResourceIDs(t, encryptedJSON)

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(exceptionTestMasterKey))
	require.NoError(t, err)
	var report struct {
		Resources []struct {
			ResourceID string `json:"resourceID"`
		} `json:"resources"`
		Results []struct {
			ResourceID string `json:"resourceID"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))
	for _, resource := range report.Resources {
		resources = append(resources, resource.ResourceID)
	}
	for _, result := range report.Results {
		results = append(results, result.ResourceID)
	}
	return plain, encrypted, resources, results
}

func reportResourceIDs(t testing.TB, report []byte) []string {
	t.Helper()
	var parsed struct {
		Resources []struct {
			ResourceID string `json:"resourceID"`
		} `json:"resources"`
	}
	require.NoError(t, json.Unmarshal(report, &parsed))
	ids := make([]string, 0, len(parsed.Resources))
	for _, resource := range parsed.Resources {
		ids = append(ids, resource.ResourceID)
	}
	return ids
}

// pathHash is the path= part of a file-scan resource ID, the hash of the
// resource's sourcePath, without the API, namespace, kind and name after it.
func pathHash(t testing.TB, id string) string {
	t.Helper()
	hash, _, found := strings.Cut(id, "/api=")
	require.True(t, found && strings.HasPrefix(hash, "path="), id)
	return hash
}

// loadManifests loads the files the way a directory scan does.
func loadManifests(t *testing.T, files map[string]string) []workloadinterface.IMetadata {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
	}
	loaded, _, err := cautils.LoadResourcesFromFiles(context.Background(), dir, dir, nil)
	require.NoError(t, err)
	var workloads []workloadinterface.IMetadata
	for _, inFile := range loaded {
		workloads = append(workloads, inFile...)
	}
	return workloads
}

// Decrypting a report gives a resource that has only a generateName the ID the
// scan gave it, as it does a named one, so the decrypted report can be compared
// with the plain one (kubescape diff) and its findings are not all new.
func TestDecryptReportRestoresTheIDOfAGenerateNameResource(t *testing.T) {
	tests := []struct {
		name          string
		files         map[string]string
		wantWorkloads int
	}{
		{name: "one manifest", wantWorkloads: 1, files: map[string]string{"job.yaml": generateNameJob}},
		{name: "multi-document file", wantWorkloads: 3, files: map[string]string{"all.yaml": generateNameJob + "---\n" + namedPod + "---\n" + generateNameSeedJob}},
		{name: "multi-document file in the other order", wantWorkloads: 3, files: map[string]string{"all.yaml": generateNameSeedJob + "---\n" + generateNameJob + "---\n" + namedPod}},
		{name: "JSON manifest", wantWorkloads: 1, files: map[string]string{"job.json": `{"apiVersion":"batch/v1","kind":"Job","metadata":{"generateName":"migrate-","namespace":"dev"},"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"busybox"}]}}}}`}},
		{name: "items of a List", wantWorkloads: 3, files: map[string]string{"list.yaml": `apiVersion: v1
kind: List
items:
  - apiVersion: batch/v1
    kind: Job
    metadata: {generateName: migrate-, namespace: dev}
    spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: busybox}]}}}
  - apiVersion: batch/v1
    kind: Job
    metadata: {generateName: seed-, namespace: dev}
    spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: busybox}]}}}
  - apiVersion: v1
    kind: Pod
    metadata: {name: tool, namespace: dev}
    spec: {containers: [{name: c, image: busybox}]}
`}},
		{name: "generateName from an anchor", wantWorkloads: 1, files: map[string]string{"anchors.yaml": `apiVersion: batch/v1
kind: Job
metadata:
  generateName: &prefix migrate-
  namespace: dev
  labels: {prefix: *prefix}
spec:
  template:
    spec:
      restartPolicy: Never
      containers: [{name: c, image: busybox}]
`}},
		{name: "cluster-scoped, no namespace", wantWorkloads: 1, files: map[string]string{"ns.yaml": "apiVersion: v1\nkind: Namespace\nmetadata:\n  generateName: team-\n"}},
		{name: "name and generateName", wantWorkloads: 1, files: map[string]string{"job.yaml": strings.Replace(generateNameJob, "  generateName: migrate-\n", "  name: migrate-x7k2p\n  generateName: migrate-\n", 1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			workloads := loadManifests(t, tt.files)
			require.Len(t, workloads, tt.wantWorkloads, "all manifest workloads must be loaded")
			plain, resources, results := encryptDecryptReport(t, workloads)
			for _, id := range plain {
				require.True(t, strings.HasPrefix(id, "path="), id)
			}
			assert.ElementsMatch(t, plain, resources)
			assert.ElementsMatch(t, plain, results)
		})
	}
}

// A Windows sourcePath is restored with its drive letter, and the rebuilt ID
// hashes it as the scan did.
func TestDecryptReportRestoresTheIDOfAGenerateNameResourceOnWindows(t *testing.T) {
	workload := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"sourcePath": `C:\repo\deploy\jobs.yaml:1`,
		"metadata":   map[string]any{"generateName": "migrate-", "namespace": "dev"},
	})
	plain, resources, results := encryptDecryptReport(t, []workloadinterface.IMetadata{workload})
	assert.Equal(t, plain, resources)
	assert.Equal(t, plain, results)
}

// A resource with neither a name nor a generateName still keeps the ID it had
// in the encrypted report: there is nothing to rebuild one from. Its path= part
// stays the hash of the encrypted sourcePath, which differs from the plain one,
// so an ID rebuilt from the restored sourcePath would fail; the namespace after
// it may still be decrypted in place.
func TestDecryptReportKeepsTheIDOfAResourceWithNoName(t *testing.T) {
	for name, metadata := range map[string]any{
		"empty generateName": map[string]any{"generateName": "", "namespace": "dev"},
		"blank generateName": map[string]any{"generateName": "  ", "namespace": "dev"},
		"null generateName":  map[string]any{"generateName": nil, "namespace": "dev"},
		"non-string":         map[string]any{"generateName": 7, "namespace": "dev"},
		"null metadata":      nil,
		"metadata not a map": "migrate-",
		"no metadata at all": "absent",
	} {
		t.Run(name, func(t *testing.T) {
			object := map[string]any{"apiVersion": "batch/v1", "kind": "Job", "sourcePath": "/repo/job.yaml:0"}
			if metadata != "absent" {
				object["metadata"] = metadata
			}
			plain, encrypted, resources, results := encryptDecryptReportIDs(t, []workloadinterface.IMetadata{localworkload.NewLocalWorkload(object)})
			require.Len(t, plain, 1)
			require.Len(t, encrypted, 1)
			require.Len(t, resources, 1)
			require.Len(t, results, 1)
			encryptedHash := pathHash(t, encrypted[0])
			require.NotEqual(t, pathHash(t, plain[0]), encryptedHash, "the encrypted sourcePath must hash differently, or a rebuilt ID could not be told apart")
			assert.Equal(t, encryptedHash, pathHash(t, resources[0]))
			assert.Equal(t, encryptedHash, pathHash(t, results[0]))
			assert.Equal(t, resources, results)
		})
	}
}

// 5,000 generateName resources all get their IDs back. The time is logged next
// to that of 5,000 named ones rather than asserted, so a busy runner cannot
// fail the test.
func TestDecryptReportGenerateNameResourcesAtScale(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	const count = 5000
	build := func(generate bool) []workloadinterface.IMetadata {
		workloads := make([]workloadinterface.IMetadata, 0, count)
		for i := range count {
			metadata := map[string]any{"name": fmt.Sprintf("job-%d", i), "namespace": "dev"}
			if generate {
				metadata = map[string]any{"generateName": fmt.Sprintf("job-%d-", i), "namespace": "dev"}
			}
			workloads = append(workloads, localworkload.NewLocalWorkload(map[string]any{
				"apiVersion": "batch/v1",
				"kind":       "Job",
				"sourcePath": fmt.Sprintf("/repo/jobs.yaml:%d", i),
				"metadata":   metadata,
			}))
		}
		return workloads
	}
	timed := func(generate bool) time.Duration {
		start := time.Now()
		plain, resources, results := encryptDecryptReport(t, build(generate))
		elapsed := time.Since(start)
		assert.ElementsMatch(t, plain, resources)
		assert.ElementsMatch(t, plain, results)
		return elapsed
	}
	named, generated := timed(false), timed(true)
	t.Logf("%d resources: named %v, generateName %v", count, named, generated)
}
