package policytest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type parsedVAP struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec struct {
		FailurePolicy    string `yaml:"failurePolicy"`
		MatchConstraints struct {
			ResourceRules []struct {
				APIGroups   []string `yaml:"apiGroups"`
				APIVersions []string `yaml:"apiVersions"`
				Operations  []string `yaml:"operations"`
				Resources   []string `yaml:"resources"`
			} `yaml:"resourceRules"`
		} `yaml:"matchConstraints"`
		Validations []struct {
			Expression string `yaml:"expression"`
			Message    string `yaml:"message"`
		} `yaml:"validations"`
	} `yaml:"spec"`
}

func TestCelSource(t *testing.T) {
	tests := []struct {
		name           string
		kind           string
		wantGroup      string
		wantVersion    string
		wantResource   string
		wantContainers string
	}{
		{
			name:           "core API group Pod",
			kind:           "Pod",
			wantGroup:      "",
			wantVersion:    "v1",
			wantResource:   "pods",
			wantContainers: "object.spec.containers",
		},
		{
			name:           "apps/v1 Deployment",
			kind:           "Deployment",
			wantGroup:      "apps",
			wantVersion:    "v1",
			wantResource:   "deployments",
			wantContainers: "object.spec.template.spec.containers",
		},
		{
			name:           "batch/v1 CronJob",
			kind:           "CronJob",
			wantGroup:      "batch",
			wantVersion:    "v1",
			wantResource:   "cronjobs",
			wantContainers: "object.spec.jobTemplate.spec.template.spec.containers",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wk, ok := workloadKinds[tt.kind]
			require.True(t, ok, "expected workload kind %q to exist", tt.kind)

			raw := celSource("no-privileged", tt.kind, wk, "Disallow privileged containers", "Set securityContext.privileged to false")

			var vap parsedVAP
			require.NoError(t, yaml.Unmarshal([]byte(raw), &vap))

			assert.Equal(t, "admissionregistration.k8s.io/v1", vap.APIVersion)
			assert.Equal(t, "ValidatingAdmissionPolicy", vap.Kind)
			assert.Equal(t, "no-privileged", vap.Metadata.Name)
			assert.Equal(t, "Disallow privileged containers", vap.Metadata.Annotations["kubescape.io/description"])
			assert.Equal(t, "Set securityContext.privileged to false", vap.Metadata.Annotations["kubescape.io/remediation"])
			assert.Equal(t, "Fail", vap.Spec.FailurePolicy)

			require.Len(t, vap.Spec.MatchConstraints.ResourceRules, 1)
			rule := vap.Spec.MatchConstraints.ResourceRules[0]
			assert.Equal(t, []string{tt.wantGroup}, rule.APIGroups)
			assert.Equal(t, []string{tt.wantVersion}, rule.APIVersions)
			assert.Equal(t, []string{"CREATE", "UPDATE"}, rule.Operations)
			assert.Equal(t, []string{tt.wantResource}, rule.Resources)

			require.Len(t, vap.Spec.Validations, 1)
			assert.Equal(t,
				tt.wantContainers+".all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged)",
				vap.Spec.Validations[0].Expression,
			)
			assert.Equal(t, "Containers must not run as privileged", vap.Spec.Validations[0].Message)
		})
	}
}

func TestCelSource_AnnotationEscaping(t *testing.T) {
	wk := workloadKinds["Pod"]
	desc := `Avoid "privileged: true" containers`
	rem := `Set "privileged": false in spec`

	raw := celSource("escape-check", "Pod", wk, desc, rem)

	var vap parsedVAP
	require.NoError(t, yaml.Unmarshal([]byte(raw), &vap))
	assert.Equal(t, desc, vap.Metadata.Annotations["kubescape.io/description"])
	assert.Equal(t, rem, vap.Metadata.Annotations["kubescape.io/remediation"])
}
