package printer

import (
	"context"
	"testing"

	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generatedJob is a Job as a file scan reads a manifest that only sets
// generateName: the scan adds an empty name.
func generatedJob(t *testing.T, generateName, path string) workloadinterface.IMetadata {
	t.Helper()
	object := map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   map[string]any{"generateName": generateName, "name": "", "namespace": "prod"},
	}
	if path != "" {
		object["sourcePath"] = path
	}
	workload := workloadinterface.NewWorkloadObj(object)
	require.NotNil(t, workload)
	return workload
}

func TestCodeQualityFingerprintTellsGenerateNameResourcesApart(t *testing.T) {
	job := func(metadata map[string]any) *localworkload.LocalWorkload {
		metadata["namespace"] = "prod"
		return localworkload.NewLocalWorkload(map[string]any{"apiVersion": "batch/v1", "kind": "Job", "metadata": metadata})
	}
	fingerprint := func(resource workloadinterface.IMetadata) string {
		return codeQualityFingerprint("C-0057", resource, "id", "jobs.yaml")
	}

	migrate := fingerprint(job(map[string]any{"generateName": "migrate-", "name": ""}))
	assert.NotEqual(t, migrate, fingerprint(job(map[string]any{"generateName": "seed-", "name": ""})),
		"two generateName prefixes are two resources")
	assert.Equal(t, migrate, fingerprint(job(map[string]any{"generateName": "migrate-"})),
		"a missing name is the same as an empty one")
	assert.NotEqual(t, migrate, fingerprint(job(map[string]any{"name": ""})),
		"a resource with neither name nor generateName is not the generateName one")
	assert.Equal(t,
		fingerprint(job(map[string]any{"name": "migrate"})),
		fingerprint(job(map[string]any{"name": "migrate", "generateName": "migrate-"})),
		"a resource with a name is fingerprinted by its name")
}

func TestExceptionsBaselineCoversGenerateNameResources(t *testing.T) {
	migrate := generatedJob(t, "migrate-", "jobs.yaml:0")
	seed := generatedJob(t, "seed-", "jobs.yaml:1")
	session := &cautils.OPASessionObj{
		Report:       &reporthandlingv2.PostureReport{},
		AllResources: map[string]workloadinterface.IMetadata{"migrate": migrate},
		ResourcesResult: map[string]resourcesresults.Result{
			"migrate": {AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-0057")}},
		},
	}

	policies := buildExceptionPolicies(context.Background(), session)
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Resources, 1)
	assert.Equal(t, map[string]string{
		identifiers.AttributeKind:      "Job",
		identifiers.AttributeName:      "^$",
		identifiers.AttributeNamespace: "prod",
		identifiers.AttributePath:      `jobs\.yaml:0`,
	}, policies[0].Resources[0].Attributes)

	processor := exceptions.NewProcessor()
	assert.NotEmpty(t, processor.GetResourceExceptions(policies, migrate, ""),
		"the resource the exception was generated for must match")
	assert.Empty(t, processor.GetResourceExceptions(policies, seed, ""),
		"another document of the file must not be silenced")
	named := exceptionsWorkloadFromFile(t, "Job", "prod", "migrate-x7k2p", "jobs.yaml:0")
	assert.Empty(t, processor.GetResourceExceptions(policies, named, ""),
		"a named resource in the same document must not be silenced")
}

// Without a source path, as from a cluster, nothing would tell such resources
// apart, so they are still left out.
func TestExceptionsBaselineSkipsGenerateNameResourcesWithoutAPath(t *testing.T) {
	session := &cautils.OPASessionObj{
		Report:       &reporthandlingv2.PostureReport{},
		AllResources: map[string]workloadinterface.IMetadata{"migrate": generatedJob(t, "migrate-", "")},
		ResourcesResult: map[string]resourcesresults.Result{
			"migrate": {AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-0057")}},
		},
	}

	assert.Empty(t, buildExceptionPolicies(context.Background(), session))
}
