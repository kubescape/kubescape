package cautils

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestHasPodTemplate(t *testing.T) {
	for name, tc := range map[string]struct {
		manifest string
		want     bool
	}{
		"rollout":                {`{apiVersion: argoproj.io/v1alpha1, kind: Rollout, spec: {template: {spec: {containers: [{name: a}]}}}}`, true},
		"init containers only":   {`{apiVersion: argoproj.io/v1alpha1, kind: Rollout, spec: {template: {spec: {initContainers: [{name: a}]}}}}`, true},
		"replication controller": {`{apiVersion: v1, kind: ReplicationController, spec: {template: {spec: {containers: [{name: a}]}}}}`, true},
		"removed api version":    {`{apiVersion: extensions/v1beta1, kind: Deployment, spec: {template: {spec: {containers: [{name: a}]}}}}`, true},
		"knative service":        {`{apiVersion: serving.knative.dev/v1, kind: Service, spec: {template: {spec: {containers: [{image: a}]}}}}`, true},
		"deployment":             {`{apiVersion: apps/v1, kind: Deployment, spec: {template: {spec: {containers: [{name: a}]}}}}`, false},
		"job":                    {`{apiVersion: batch/v1, kind: Job, spec: {template: {spec: {containers: [{name: a}]}}}}`, false},
		"service":                {`{apiVersion: v1, kind: Service, spec: {ports: [{port: 80}]}}`, false},
		"rollout of a workload":  {`{apiVersion: argoproj.io/v1alpha1, kind: Rollout, spec: {workloadRef: {name: web}}}`, false},
		"template of no pod":     {`{apiVersion: example.com/v1, kind: Thing, spec: {template: {spec: {size: 3}}}}`, false},
		"template is a string":   {`{apiVersion: example.com/v1, kind: Thing, spec: {template: "{{ .x }}"}}`, false},
		"empty container list":   {`{apiVersion: example.com/v1, kind: Thing, spec: {template: {spec: {containers: []}}}}`, false},
		"template elsewhere":     {`{apiVersion: keda.sh/v1alpha1, kind: ScaledJob, spec: {jobTargetRef: {template: {spec: {containers: [{name: a}]}}}}}`, false},
		"no kind":                {`{apiVersion: example.com/v1, spec: {template: {spec: {containers: [{name: a}]}}}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var object map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(tc.manifest), &object))
			assert.Equal(t, tc.want, HasPodTemplate(object))
		})
	}
	assert.False(t, HasPodTemplate(nil))
}

func TestChecksPodTemplates(t *testing.T) {
	match := func(group, version string, kinds ...string) reporthandling.RuleMatchObjects {
		return reporthandling.RuleMatchObjects{APIGroups: []string{group}, APIVersions: []string{version}, Resources: kinds}
	}
	for name, tc := range map[string]struct {
		language reporthandling.RuleLanguages
		match    []reporthandling.RuleMatchObjects
		want     bool
	}{
		"pods and deployments": {reporthandling.RegoLanguage, []reporthandling.RuleMatchObjects{match("", "v1", "Pod"), match("apps", "v1", "Deployment")}, true},
		"plural names":         {reporthandling.RegoLanguage, []reporthandling.RuleMatchObjects{match("core", "v1", "pods"), match("apps", "*", "deployments")}, true},
		"everything":           {reporthandling.RegoLanguage, []reporthandling.RuleMatchObjects{match("*", "*", "*")}, true},
		"deployments alone":    {reporthandling.RegoLanguage, []reporthandling.RuleMatchObjects{match("apps", "v1", "Deployment")}, false},
		"pods alone":           {reporthandling.RegoLanguage, []reporthandling.RuleMatchObjects{match("", "v1", "Pod")}, false},
		"other version":        {reporthandling.RegoLanguage, []reporthandling.RuleMatchObjects{match("", "v1", "Pod"), match("apps", "v1beta1", "Deployment")}, false},
		"cel":                  {reporthandling.CELLanguage, []reporthandling.RuleMatchObjects{match("", "v1", "Pod"), match("apps", "v1", "Deployment")}, false},
		"no match":             {reporthandling.RegoLanguage, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, ChecksPodTemplates(&reporthandling.PolicyRule{RuleLanguage: tc.language, Match: tc.match}))
		})
	}
}
