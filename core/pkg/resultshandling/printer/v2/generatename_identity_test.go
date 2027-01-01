package printer

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// privilegedJobRule fails every Job whose first container is privileged.
const privilegedJobRule = `package armo_builtins

deny[msga] {
	job := input[_]
	job.kind == "Job"
	job.spec.template.spec.containers[0].securityContext.privileged == true
	path := "spec.template.spec.containers[0].securityContext.privileged"
	msga := {
		"alertMessage": "privileged Job",
		"packagename": "armo_builtins",
		"alertScore": 7,
		"deletePaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [job]},
	}
}
`

// jobManifest is a privileged Job with the given name field.
func jobManifest(nameField string) string {
	return `apiVersion: batch/v1
kind: Job
metadata:
  ` + nameField + `
  namespace: prod
spec:
  template:
    spec:
      containers:
      - name: c
        image: nginx:1.25
        securityContext:
          privileged: true
`
}

// jobDocuments has a document for each generateName.
func jobDocuments(generateNames ...string) string {
	documents := make([]string, len(generateNames))
	for i, generateName := range generateNames {
		documents[i] = jobManifest("generateName: " + generateName)
	}
	return strings.Join(documents, "---\n")
}

// jobList has the same Jobs as items of a List.
func jobList(generateNames ...string) string {
	list := "apiVersion: v1\nkind: List\nitems:\n"
	for _, generateName := range generateNames {
		item := strings.ReplaceAll(strings.TrimSpace(jobManifest("generateName: "+generateName)), "\n", "\n  ")
		list += "- " + item + "\n"
	}
	return list
}

// scanJobs scans files as they are in dir with privilegedJobRule, the way a
// file scan does, and applies policies.
func scanJobs(t *testing.T, dir string, files map[string]string, policies []armotypes.PostureExceptionPolicy) *cautils.OPASessionObj {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	rule := reporthandling.PolicyRule{
		PortalBase:   armotypes.PortalBase{Name: "privileged-job"},
		RuleLanguage: reporthandling.RegoLanguage,
		Rule:         privilegedJobRule,
		Match:        []reporthandling.RuleMatchObjects{{APIGroups: []string{"batch"}, APIVersions: []string{"v1"}, Resources: []string{"jobs"}}},
	}
	framework := reporthandling.Framework{
		PortalBase: armotypes.PortalBase{Name: "test"},
		Controls:   []reporthandling.Control{{ControlID: "C-0057", PortalBase: armotypes.PortalBase{Name: "Privileged container"}, BaseScore: 8, Rules: []reporthandling.PolicyRule{rule}}},
	}
	info := &cautils.ScanInfo{InputPatterns: []string{dir}}
	session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, info, nil)
	k8sResources, all, _, _, err := resourcehandler.NewFileResourceHandler().GetResources(context.Background(), session, info)
	require.NoError(t, err)
	session.K8SResources, session.AllResources = k8sResources, all
	session.Exceptions = policies
	processor := opaprocessor.NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "", "", "", false, nil)
	require.NoError(t, processor.ProcessRulesListener(context.Background(), nil))
	return session
}

// failedJobs returns the display names of the Jobs that session reports as
// failed, sorted.
func failedJobs(session *cautils.OPASessionObj) []string {
	names := []string{}
	for id, result := range session.ResourcesResult {
		if cautils.ResourceStatus(&session.Report.SummaryDetails, &result).IsFailed() {
			resource, _ := session.GetResource(id)
			names = append(names, resourceDisplayName(resource))
		}
	}
	slices.Sort(names)
	return names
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

// Two Jobs of one file never share a fingerprint, also when their generateName
// is the same, and adding a Job keeps the fingerprints there were.
func TestCodeQualityFingerprintsOfGenerateNameJobsAreUnique(t *testing.T) {
	fingerprints := func(generateNames ...string) []string {
		session := scanJobs(t, t.TempDir(), map[string]string{"jobs.yaml": jobDocuments(generateNames...)}, nil)
		var got []string
		for _, issue := range (&GitLabCodeQualityPrinter{}).collectIssues(context.Background(), session) {
			got = append(got, issue.Fingerprint)
		}
		require.Len(t, got, len(generateNames))
		slices.Sort(got)
		assert.Len(t, slices.Compact(slices.Clone(got)), len(generateNames), "%v", generateNames)
		return got
	}

	migrate := fingerprints("migrate-")
	assert.Subset(t, fingerprints("migrate-", "seed-"), migrate)
	assert.Subset(t, fingerprints("seed-", "migrate-"), migrate, "a Job inserted before it")
	twice := fingerprints("migrate-", "migrate-")
	assert.Subset(t, twice, migrate)
	assert.Subset(t, fingerprints("migrate-", "seed-", "migrate-", "migrate-"), twice)
}

func TestCodeQualityFingerprintSurvivesSiblingFix(t *testing.T) {
	failing := jobManifest("generateName: migrate-")
	fixed := strings.Replace(failing, "privileged: true", "privileged: false", 1)
	scan := func(t *testing.T, docs ...string) []codeQualityIssue {
		t.Helper()
		session := scanJobs(t, t.TempDir(), map[string]string{"jobs.yaml": strings.Join(docs, "---\n")}, nil)
		issues := (&GitLabCodeQualityPrinter{}).collectIssues(t.Context(), session)
		slices.SortFunc(issues, func(a, b codeQualityIssue) int { return a.Location.Lines.Begin - b.Location.Lines.Begin })
		return issues
	}

	both := scan(t, failing, failing)
	require.Len(t, both, 2)
	require.Less(t, both[0].Location.Lines.Begin, both[1].Location.Lines.Begin)
	require.NotEqual(t, both[0].Fingerprint, both[1].Fingerprint)

	t.Run("same-prefix Job appended", func(t *testing.T) {
		issues := scan(t, failing, failing, failing)
		require.Len(t, issues, 3)
		for i, original := range both {
			require.Equal(t, original.Fingerprint, issues[i].Fingerprint)
			require.NotEqual(t, original.Fingerprint, issues[2].Fingerprint)
		}
	})

	t.Run("double-digit document indices", func(t *testing.T) {
		docs := slices.Repeat([]string{failing}, 12)
		before := scan(t, docs...)
		// Shift every index by one. Text sorting would place 10 before 2.
		seed := strings.Replace(fixed, "migrate-", "seed-", 1)
		after := scan(t, append([]string{seed}, docs...)...)
		require.Len(t, before, len(docs))
		require.Len(t, after, len(docs))
		for i, original := range before {
			require.Equal(t, original.Fingerprint, after[i].Fingerprint, "Job %d", i+1)
		}
	})

	for _, tt := range []struct {
		name string
		docs []string
		want string
	}{
		{"first fixed", []string{fixed, failing}, both[1].Fingerprint},
		{"second fixed", []string{failing, fixed}, both[0].Fingerprint},
		{"unrelated document inserted", []string{strings.Replace(fixed, "migrate-", "seed-", 1), fixed, failing}, both[1].Fingerprint},
	} {
		t.Run(tt.name, func(t *testing.T) {
			issues := scan(t, tt.docs...)
			require.Len(t, issues, 1)
			require.Equal(t, tt.want, issues[0].Fingerprint)
		})
	}
}

// A baseline must not cover a Job that was not there when it was written.
// Nothing in an exception tells two nameless Jobs apart: a document's index
// changes when another is inserted, and a Helm template can give several of
// them one path. So they are left out, and still reported.
func TestExceptionsBaselineNeverCoversAnotherNamelessJob(t *testing.T) {
	const (
		chart  = "apiVersion: v2\nname: demo\nversion: 0.1.0\n"
		values = "values.yaml"
	)
	ranged := "{{- range .Values.jobs }}\n---\n" + jobManifest("generateName: {{ . }}") + "{{- end }}\n"
	tests := []struct {
		name          string
		before, after map[string]string
		want          []string
	}{
		{"a document added after", map[string]string{"jobs.yaml": jobDocuments("migrate-")}, map[string]string{"jobs.yaml": jobDocuments("migrate-", "seed-")}, []string{"migrate-*", "seed-*"}},
		{"a document inserted before", map[string]string{"jobs.yaml": jobDocuments("migrate-")}, map[string]string{"jobs.yaml": jobDocuments("seed-", "migrate-")}, []string{"migrate-*", "seed-*"}},
		{"reordered, with one more", map[string]string{"jobs.yaml": jobDocuments("migrate-", "clean-")}, map[string]string{"jobs.yaml": jobDocuments("clean-", "seed-", "migrate-")}, []string{"clean-*", "migrate-*", "seed-*"}},
		{"replaced", map[string]string{"jobs.yaml": jobDocuments("migrate-")}, map[string]string{"jobs.yaml": jobDocuments("seed-")}, []string{"seed-*"}},
		{"an item inserted in a List", map[string]string{"jobs.yaml": jobList("migrate-")}, map[string]string{"jobs.yaml": jobList("seed-", "migrate-")}, []string{"migrate-*", "seed-*"}},
		{"a Helm template with two documents", map[string]string{"Chart.yaml": chart, "templates/jobs.yaml": jobDocuments("migrate-")}, map[string]string{"templates/jobs.yaml": jobDocuments("seed-", "migrate-")}, []string{"migrate-*", "seed-*"}},
		// The scan gives both Jobs of the range one ID and keeps the last.
		{"a Helm range", map[string]string{"Chart.yaml": chart, values: "jobs: [migrate-]\n", "templates/jobs.yaml": ranged}, map[string]string{values: "jobs: [migrate-, seed-]\n"}, []string{"seed-*"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A named Job in a file of its own shows that the baseline works.
			named := "named.yaml"
			if _, helm := tt.before["Chart.yaml"]; helm {
				named = "templates/named.yaml"
			}
			tt.before[named] = jobManifest("name: backup")
			dir := t.TempDir()

			baseline := scanJobs(t, dir, tt.before, nil)
			require.Contains(t, failedJobs(baseline), "backup")
			require.Contains(t, failedJobs(baseline), "migrate-*")

			policies := buildExceptionPolicies(context.Background(), baseline)
			assert.Equal(t, tt.want, failedJobs(scanJobs(t, dir, tt.after, policies)))
		})
	}
}

// Kustomize gives everything it renders the overlay's path. It refuses to
// render a resource without a name today, so this one is not from a scan.
func TestExceptionsBaselineNeverCoversANamelessJobOfTheSameOverlay(t *testing.T) {
	job := func(generateName string) *localworkload.LocalWorkload {
		workload := localworkload.NewLocalWorkload(map[string]any{
			"apiVersion": "batch/v1", "kind": "Job",
			"metadata": map[string]any{"generateName": generateName, "namespace": "prod"},
		})
		workload.SetPath("/repo/overlay")
		return workload
	}
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{},
		AllResources: map[string]workloadinterface.IMetadata{
			"migrate": job("migrate-"),
			"backup":  exceptionsWorkloadFromFile(t, "Job", "prod", "backup", "/repo/overlay"),
		},
		ResourcesResult: map[string]resourcesresults.Result{
			"migrate": {AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-0057")}},
			"backup":  {AssociatedControls: []resourcesresults.ResourceAssociatedControl{failedControl("C-0057")}},
		},
	}
	policies := buildExceptionPolicies(context.Background(), session)
	require.Len(t, policies, 1)
	processor := exceptions.NewProcessor()
	assert.NotEmpty(t, processor.GetResourceExceptions(policies, session.AllResources["backup"], ""))
	assert.Empty(t, processor.GetResourceExceptions(policies, job("seed-"), ""))
}
