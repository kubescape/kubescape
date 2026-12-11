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
		// an alias still has to name the right kind
		{"ds/web", nil},
		{"deploy/missing", nil},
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
