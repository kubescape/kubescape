package imagescan

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryFilters_Matching(t *testing.T) {
	tests := []struct {
		name    string
		filters RegistryFilters
		pkg     string
		tag     string
		wantPkg bool
		wantTag bool
	}{
		{
			name:    "no filters",
			pkg:     "backend-api",
			tag:     "latest",
			wantPkg: true,
			wantTag: true,
		},
		{
			name:    "package filter",
			filters: RegistryFilters{Package: "backend-*"},
			pkg:     "backend-api",
			tag:     "latest",
			wantPkg: true,
			wantTag: true,
		},
		{
			name:    "non matching package",
			filters: RegistryFilters{Package: "backend-*"},
			pkg:     "frontend-web",
			tag:     "latest",
			wantPkg: false,
			wantTag: true,
		},
		{
			name:    "tag filter",
			filters: RegistryFilters{Tag: "v2.*"},
			pkg:     "backend-api",
			tag:     "v2.1",
			wantPkg: true,
			wantTag: true,
		},
		{
			name:    "non matching tag",
			filters: RegistryFilters{Tag: "v2.*"},
			pkg:     "backend-api",
			tag:     "v1.0",
			wantPkg: true,
			wantTag: false,
		},
		{
			name: "combined filters",
			filters: RegistryFilters{
				Package: "backend-*",
				Tag:     "v2.*",
			},
			pkg:     "backend-api",
			tag:     "v2.5",
			wantPkg: true,
			wantTag: true,
		},
		{
			name: "exact matching",
			filters: RegistryFilters{
				Package: "backend-api",
				Tag:     "latest",
			},
			pkg:     "backend-api",
			tag:     "latest",
			wantPkg: true,
			wantTag: true,
		},
		{
			name:    "case sensitive tag",
			filters: RegistryFilters{Tag: "latest"},
			pkg:     "backend-api",
			tag:     "Latest",
			wantPkg: true,
			wantTag: false,
		},
		{
			name:    "nested package",
			filters: RegistryFilters{Package: "backend/*"},
			pkg:     "backend/api",
			tag:     "latest",
			wantPkg: true,
			wantTag: true,
		},
		{
			name:    "wildcard does not cross slash",
			filters: RegistryFilters{Package: "*"},
			pkg:     "backend/api",
			tag:     "latest",
			wantPkg: false,
			wantTag: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.filters.Validate())
			assert.Equal(t, tt.wantPkg,
				tt.filters.MatchesPackage(tt.pkg))
			assert.Equal(t, tt.wantTag,
				tt.filters.MatchesTag(tt.tag))
		})
	}
}

func TestRegistryFilters_Validate(t *testing.T) {
	tests := []struct {
		name    string
		filters RegistryFilters
		wantErr string
	}{
		{
			name: "empty filters",
		},
		{
			name: "valid filters",
			filters: RegistryFilters{
				Package: "backend-*",
				Tag:     "v2.*",
			},
		},
		{
			name:    "invalid package pattern",
			filters: RegistryFilters{Package: "["},
			wantErr: "invalid package filter",
		},
		{
			name:    "invalid tag pattern",
			filters: RegistryFilters{Tag: "["},
			wantErr: "invalid tag filter",
		},
		{
			name:    "invalid package pattern after wildcard",
			filters: RegistryFilters{Package: "*["},
			wantErr: "invalid package filter",
		},
		{
			name:    "invalid tag pattern after wildcard",
			filters: RegistryFilters{Tag: "v2.*["},
			wantErr: "invalid tag filter",
		},
		{
			name:    "invalid package trailing escape",
			filters: RegistryFilters{Package: "backend\\"},
			wantErr: "invalid package filter",
		},
		{
			name:    "invalid tag trailing escape after wildcard",
			filters: RegistryFilters{Tag: "v2.*\\"},
			wantErr: "invalid tag filter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.filters.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}
