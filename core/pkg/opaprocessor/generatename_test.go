package opaprocessor

import (
	"context"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Most rules name the resource in their alert message. Rego drops a finding
// whose message reads an undefined metadata.name, so a manifest with only a
// generateName must not pass a rule that the same named manifest fails.
func TestEvaluateRuleFailsManifestWithGenerateName(t *testing.T) {
	rule := &reporthandling.PolicyRule{
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{
			{APIGroups: []string{"batch"}, APIVersions: []string{"v1"}, Resources: []string{"Job"}},
		},
		Rule: `package armo_builtins

import rego.v1

deny contains msga if {
	job := input[_]
	job.spec.template.spec.hostNetwork == true
	msga := {
		"alertMessage": sprintf("%v: %v uses the host network", [job.kind, job.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": ["spec.template.spec.hostNetwork"],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [job]},
	}
}`,
	}
	rule.Name = "host-network"

	const spec = "spec:\n  template:\n    spec:\n      hostNetwork: true\n"
	for _, tc := range []struct {
		name     string
		format   cautils.FileFormat
		manifest string
		wantName string
	}{
		{name: "name", format: cautils.YAML_FILE_FORMAT, manifest: "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: migrate\n" + spec, wantName: "migrate"},
		{name: "name and generateName", format: cautils.YAML_FILE_FORMAT, manifest: "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: migrate\n  generateName: other-\n" + spec, wantName: "migrate"},
		{name: "generateName in YAML", format: cautils.YAML_FILE_FORMAT, manifest: "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: migrate-\n" + spec},
		{name: "generateName in JSON", format: cautils.JSON_FILE_FORMAT, manifest: `{"apiVersion":"batch/v1","kind":"Job","metadata":{"generateName":"migrate-"},"spec":{"template":{"spec":{"hostNetwork":true}}}}`},
		{name: "generateName in a List", format: cautils.JSON_FILE_FORMAT, manifest: `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"batch/v1","kind":"Job","metadata":{"generateName":"migrate-"},"spec":{"template":{"spec":{"hostNetwork":true}}}}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifests, err := cautils.ReadFile([]byte(tc.manifest), tc.format)
			require.NoError(t, err)
			require.Len(t, manifests, 1)
			assert.Equal(t, tc.wantName, manifests[0].GetName())

			opap := NewOPAProcessor(cautils.NewOPASessionObjMock(), &resources.RegoDependenciesData{}, "", "", "", false, nil)
			responses, err := opap.EvaluateRule(context.Background(), rule, manifests, "C-TEST")
			require.NoError(t, err)
			require.Len(t, responses, 1)
			assert.Len(t, responses[0].GetFailedResources(), 1)
		})
	}
}
