package webhook

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFilterAnalysis_WorkloadFilter(t *testing.T) {
	analysis := &webhookcoverage.Analysis{
		SubjectsComplete: true,
		Workloads: []webhookcoverage.WorkloadAnalysis{
			{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "web"},
			{APIVersion: "apps/v1", Kind: "StatefulSet", Namespace: "prod", Name: "web"},
			{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "api"},
		},
	}

	tests := []struct {
		filter string
		want   []string
	}{
		{"web", []string{"Deployment/web", "StatefulSet/web"}},
		{"Deployment/web", []string{"Deployment/web"}},
		{"deployment/web", []string{"Deployment/web"}},
		// kubectl short names and plurals
		{"deploy/web", []string{"Deployment/web"}},
		{"deployments/web", []string{"Deployment/web"}},
		{"sts/web", []string{"StatefulSet/web"}},
		{" deploy / web ", []string{"Deployment/web"}},
	}
	for _, tt := range tests {
		t.Run(tt.filter, func(t *testing.T) {
			got, err := filterAnalysis(analysis, filterOptions{workload: tt.filter})
			require.NoError(t, err)
			var names []string
			for _, wl := range got.Workloads {
				names = append(names, wl.Kind+"/"+wl.Name)
			}
			assert.Equal(t, tt.want, names)
		})
	}
}

func TestFilterAnalysis_FilterThatSelectsNothingIsAnError(t *testing.T) {
	analysis := &webhookcoverage.Analysis{
		SubjectsComplete: true,
		Webhooks: []webhookcoverage.WebhookSummary{
			{Type: webhookcoverage.ValidatingWebhook, Configuration: "policy", Webhook: "validate.example.com"},
		},
		Workloads: []webhookcoverage.WorkloadAnalysis{
			{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "web"},
		},
	}

	for _, tt := range []struct {
		name string
		opts filterOptions
		want string
	}{
		{"unknown workload", filterOptions{workload: "wbe"}, `workload "wbe" not found`},
		// an alias still has to name the right kind
		{"alias for another kind", filterOptions{workload: "ds/web"}, `workload "ds/web" not found`},
		{"workload in another namespace", filterOptions{namespace: "dev", workload: "web"}, `workload "web" not found in namespace "dev"`},
		{"unknown webhook", filterOptions{webhook: "validate.exmaple.com"}, `webhook "validate.exmaple.com" not found`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := filterAnalysis(analysis, tt.opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	// A namespace with no workloads is a legitimate, empty scope.
	got, err := filterAnalysis(analysis, filterOptions{namespace: "dev"})
	require.NoError(t, err)
	assert.Empty(t, got.Workloads)

	// Matching webhook by configuration name still works without workloads.
	got, err = filterAnalysis(&webhookcoverage.Analysis{Webhooks: analysis.Webhooks}, filterOptions{webhook: "policy"})
	require.NoError(t, err)
	assert.Len(t, got.Webhooks, 1)
}

func TestFilterAnalysis_GroupQualifiedWorkloadFilter(t *testing.T) {
	analysis := &webhookcoverage.Analysis{
		SubjectsComplete: true,
		Workloads: []webhookcoverage.WorkloadAnalysis{
			{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "web"},
			{APIVersion: "apps/v1", Kind: "StatefulSet", Namespace: "prod", Name: "web"},
			{APIVersion: "batch/v1", Kind: "Job", Namespace: "prod", Name: "web"},
			{APIVersion: "v1", Kind: "Pod", Namespace: "prod", Name: "web"},
			{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "api"},
			{APIVersion: "example.com/v1", Kind: "Deployment", Namespace: "prod", Name: "web"},
		},
	}

	tests := []workloadFilterCase{
		{"deployment.apps/web", []string{"apps/v1/Deployment/web"}},
		{"deploy.apps/web", []string{"apps/v1/Deployment/web"}},
		{"deployments.apps/web", []string{"apps/v1/Deployment/web"}},
		{"Deployment.APPS/web", []string{"apps/v1/Deployment/web"}},
		{"sts.apps/web", []string{"apps/v1/StatefulSet/web"}},
		{"jobs.batch/web", []string{"batch/v1/Job/web"}},
		{"deployment.example.com/web", []string{"example.com/v1/Deployment/web"}},
		{"deployment.batch/web", nil},
		{"deployment./web", nil},
		{"deployment.apps.v1/web", nil},
		{"deployment.unknown/web", nil},
		{"pod.apps/web", nil},
		{"deployment.apps/missing", nil},
		{"deployment.apps/api", []string{"apps/v1/Deployment/api"}},
		{" deploy.apps / web ", []string{"apps/v1/Deployment/web"}},
		{"deployment/web", []string{
			"apps/v1/Deployment/web",
			"example.com/v1/Deployment/web",
		}},
		{"pod/web", []string{"v1/Pod/web"}},
	}

	assertWorkloadFilterCases(t, analysis, tests)
}

func TestFilterAnalysis_VersionQualifiedWorkloadFilter(t *testing.T) {
	analysis := &webhookcoverage.Analysis{
		SubjectsComplete: true,
		Workloads: []webhookcoverage.WorkloadAnalysis{
			{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "prod", Name: "web"},
			{APIVersion: "apps/v1beta1", Kind: "Deployment", Namespace: "prod", Name: "web"},
			{APIVersion: "apps/v1", Kind: "StatefulSet", Namespace: "prod", Name: "web"},
			{APIVersion: "batch/v1", Kind: "Job", Namespace: "prod", Name: "web"},
			{APIVersion: "v1", Kind: "Pod", Namespace: "prod", Name: "web"},
			{APIVersion: "example.com/v1", Kind: "Deployment", Namespace: "prod", Name: "web"},
			{APIVersion: "example.com/v1beta1", Kind: "Deployment", Namespace: "prod", Name: "web"},
			{APIVersion: "v1.example.com/v2", Kind: "Widget", Namespace: "prod", Name: "web"},
		},
	}

	tests := []workloadFilterCase{
		// Positive version-qualified selectors (kubectl kind.version.group/name)
		{"deployments.v1.apps/web", []string{"apps/v1/Deployment/web"}},
		{"deployment.v1.apps/web", []string{"apps/v1/Deployment/web"}},
		{"deploy.v1.apps/web", []string{"apps/v1/Deployment/web"}},
		{"Deployment.V1.APPS/web", []string{"apps/v1/Deployment/web"}},
		{" deploy.v1.apps / web ", []string{"apps/v1/Deployment/web"}},
		{"deployments.v1beta1.apps/web", []string{"apps/v1beta1/Deployment/web"}},
		{"sts.v1.apps/web", []string{"apps/v1/StatefulSet/web"}},
		{"jobs.v1.batch/web", []string{"batch/v1/Job/web"}},
		{"deployments.v1.example.com/web", []string{"example.com/v1/Deployment/web"}},
		{"deployments.v1beta1.example.com/web", []string{"example.com/v1beta1/Deployment/web"}},
		{"pods.v1./web", []string{"v1/Pod/web"}},
		// Dotted API group whose first label resembles a version
		{"widget.v1.example.com/web", []string{"v1.example.com/v2/Widget/web"}},
		{"widget.v2.v1.example.com/web", []string{"v1.example.com/v2/Widget/web"}},
		// Group-qualified and unqualified forms remain intact
		{"deployment.apps/web", []string{
			"apps/v1/Deployment/web",
			"apps/v1beta1/Deployment/web",
		}},
		{"deployment.example.com/web", []string{
			"example.com/v1/Deployment/web",
			"example.com/v1beta1/Deployment/web",
		}},
		{"deployment/web", []string{
			"apps/v1/Deployment/web",
			"apps/v1beta1/Deployment/web",
			"example.com/v1/Deployment/web",
			"example.com/v1beta1/Deployment/web",
		}},
		// Negative cases: mismatched version, group, reversed order, or malformed selectors
		{"deployments.v2.apps/web", nil},
		{"deployments.v1.batch/web", nil},
		{"deployments.v2.example.com/web", nil},
		{"deployment.apps.v1/web", nil},
		{"deployment.example.com.v1/web", nil},
		{"deployment..apps/web", nil},
		{"deployment.v1./web", nil},
		{"pods.v2./web", nil},
		{"pods.v1/web", nil},
		{"pods.v1.apps/web", nil},
		{"deployment.v1.apps./web", nil},
		{"deployment.v1..apps/web", nil},
		{"widget.v1.v1.example.com/web", nil},
		{"/web", nil},
		{".v1.apps/web", nil},
	}

	assertWorkloadFilterCases(t, analysis, tests)
}

type workloadFilterCase struct {
	filter string
	want   []string
}

func assertWorkloadFilterCases(t *testing.T, analysis *webhookcoverage.Analysis, tests []workloadFilterCase) {
	t.Helper()

	for _, tt := range tests {
		t.Run(tt.filter, func(t *testing.T) {
			got, err := filterAnalysis(
				analysis,
				filterOptions{workload: tt.filter},
			)
			if tt.want == nil {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "not found")
				return
			}
			require.NoError(t, err)

			var names []string
			for _, wl := range got.Workloads {
				names = append(names,
					wl.APIVersion+"/"+wl.Kind+"/"+wl.Name)
			}

			assert.Equal(t, tt.want, names)
		})
	}
}
