package cautils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigScanInfo_ValidatesEffectiveNamespaceFilters(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		include, exclude         []string
		wantInclude, wantExclude []string
		wantErr                  bool
	}{
		{name: "blank include", include: []string{" "}, exclude: []string{"ns-b"}, wantExclude: []string{"ns-b"}},
		{name: "blank exclude", include: []string{"ns-a"}, exclude: []string{" "}, wantInclude: []string{"ns-a"}},
		{name: "both effective", include: []string{" ns-a "}, exclude: []string{" ns-b "}, wantInclude: []string{"ns-a"}, wantExclude: []string{"ns-b"}, wantErr: true},
		{name: "both blank", include: []string{" "}, exclude: []string{"\t"}},
		{name: "both unset"},
		{name: "only include", include: []string{"ns-a"}, wantInclude: []string{"ns-a"}},
		{name: "only exclude", exclude: []string{"ns-b"}, wantExclude: []string{"ns-b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := ConfigScanInfo{IncludedNamespaces: tc.include, ExcludedNamespaces: tc.exclude}
			payload := info.GetRequestPayload()
			request := requireConfigScanRequest(t, payload)
			require.Equal(t, tc.wantInclude, request.IncludeNamespaces)
			require.Equal(t, tc.wantExclude, request.ExcludedNamespaces)
			if tc.wantErr {
				require.ErrorContains(t, info.ValidatePayload(payload), "can't pass together")
			} else {
				require.NoError(t, info.ValidatePayload(payload))
			}
		})
	}
}

func BenchmarkConfigScanInfoValidateNamespaceFilters(b *testing.B) {
	info := ConfigScanInfo{IncludedNamespaces: []string{" prod "}}
	payload := info.GetRequestPayload()
	for b.Loop() {
		if err := info.ValidatePayload(payload); err != nil {
			b.Fatal(err)
		}
	}
}
