package cautils

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsScanningScopeMatchToControlScope(t *testing.T) {
	tests := []struct {
		scanScope    reporthandling.ScanningScopeType
		controlScope reporthandling.ScanningScopeType
		expected     bool
	}{
		{
			scanScope:    reporthandling.ScopeFile,
			controlScope: reporthandling.ScopeFile,
			expected:     true,
		},
		{
			scanScope:    ScopeCluster,
			controlScope: ScopeCluster,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloud,
			controlScope: reporthandling.ScopeCloud,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudAKS,
			controlScope: reporthandling.ScopeCloudAKS,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudEKS,
			controlScope: reporthandling.ScopeCloudEKS,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudGKE,
			controlScope: reporthandling.ScopeCloudGKE,
			expected:     true,
		},
		{
			scanScope:    ScopeCluster,
			controlScope: reporthandling.ScopeCloud,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloud,
			controlScope: ScopeCluster,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudAKS,
			controlScope: ScopeCluster,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudEKS,
			controlScope: ScopeCluster,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudGKE,
			controlScope: ScopeCluster,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloud,
			controlScope: reporthandling.ScopeCloudAKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudAKS,
			controlScope: reporthandling.ScopeCloud,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudEKS,
			controlScope: reporthandling.ScopeCloud,
			expected:     true,
		},
		{
			scanScope:    reporthandling.ScopeCloudGKE,
			controlScope: reporthandling.ScopeCloud,
			expected:     true,
		},
		{
			scanScope:    ScopeCluster,
			controlScope: reporthandling.ScopeCloudAKS,
			expected:     false,
		},
		{
			scanScope:    ScopeCluster,
			controlScope: reporthandling.ScopeCloudEKS,
			expected:     false,
		},
		{
			scanScope:    ScopeCluster,
			controlScope: reporthandling.ScopeCloudGKE,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeFile,
			controlScope: ScopeCluster,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeFile,
			controlScope: reporthandling.ScopeCloud,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeFile,
			controlScope: reporthandling.ScopeCloudAKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeFile,
			controlScope: reporthandling.ScopeCloudEKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeFile,
			controlScope: reporthandling.ScopeCloudGKE,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloud,
			controlScope: reporthandling.ScopeCloudEKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloud,
			controlScope: reporthandling.ScopeCloudGKE,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudAKS,
			controlScope: reporthandling.ScopeCloudEKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudAKS,
			controlScope: reporthandling.ScopeCloudGKE,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudEKS,
			controlScope: reporthandling.ScopeCloudAKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudEKS,
			controlScope: reporthandling.ScopeCloudGKE,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudGKE,
			controlScope: reporthandling.ScopeCloudAKS,
			expected:     false,
		},
		{
			scanScope:    reporthandling.ScopeCloudGKE,
			controlScope: reporthandling.ScopeCloudEKS,
			expected:     false,
		},
	}

	for _, test := range tests {
		result := isScanningScopeMatchToControlScope(test.scanScope, test.controlScope)
		assert.Equal(t, test.expected, result, fmt.Sprintf("scanScope: %v, controlScope: %v", test.scanScope, test.controlScope))
	}
}

func TestIsFrameworkFitToScanScope(t *testing.T) {
	tests := []struct {
		name           string
		framework      reporthandling.Framework
		scanScopeMatch reporthandling.ScanningScopeType
		want           bool
	}{
		{
			name: "Framework with nil ScanningScope should return true",
			framework: reporthandling.Framework{
				PortalBase: armotypes.PortalBase{
					Name: "test-framework",
				},
			},
			scanScopeMatch: reporthandling.ScopeFile,
			want:           true,
		},
		{
			name: "Framework with empty ScanningScope.Matches should return true",
			framework: reporthandling.Framework{
				PortalBase: armotypes.PortalBase{
					Name: "test-framework",
				}, ScanningScope: &reporthandling.ScanningScope{},
			},
			scanScopeMatch: reporthandling.ScopeFile,
			want:           true,
		},
		{
			name: "Framework with matching ScanningScope.Matches should return true",
			framework: reporthandling.Framework{
				PortalBase: armotypes.PortalBase{
					Name: "test-framework",
				}, ScanningScope: &reporthandling.ScanningScope{
					Matches: []reporthandling.ScanningScopeType{reporthandling.ScopeFile},
				},
			},
			scanScopeMatch: reporthandling.ScopeFile,
			want:           true,
		},
		{
			name: "Framework with non-matching ScanningScope.Matches should return false",
			framework: reporthandling.Framework{
				PortalBase: armotypes.PortalBase{
					Name: "test-framework",
				}, ScanningScope: &reporthandling.ScanningScope{
					Matches: []reporthandling.ScanningScopeType{reporthandling.ScopeCluster},
				},
			},
			scanScopeMatch: reporthandling.ScopeFile,
			want:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isFrameworkFitToScanScope(tt.framework, tt.scanScopeMatch); got != tt.want {
				t.Errorf("isFrameworkFitToScanScope() = %v, want %v", got, tt.want)
			}
		})
	}
}

var rule_v1_0_131 = &reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{
	Attributes: map[string]any{"useUntilKubescapeVersion": "v1.0.132"}}}
var rule_v1_0_132 = &reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{
	Attributes: map[string]any{"useFromKubescapeVersion": "v1.0.132", "useUntilKubescapeVersion": "v1.0.133"}}}
var rule_v1_0_133 = &reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{
	Attributes: map[string]any{"useFromKubescapeVersion": "v1.0.133", "useUntilKubescapeVersion": "v1.0.134"}}}
var rule_v1_0_134 = &reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{
	Attributes: map[string]any{"useFromKubescapeVersion": "v1.0.134"}}}
var rule_invalid_from = &reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{
	Attributes: map[string]any{"useFromKubescapeVersion": 1.0135, "useUntilKubescapeVersion": "v1.0.135"}}}
var rule_invalid_until = &reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{
	Attributes: map[string]any{"useFromKubescapeVersion": "v1.0.135", "useUntilKubescapeVersion": 1.0135}}}

func TestIsRuleKubescapeVersionCompatible(t *testing.T) {
	// local build- no build number

	// should not crash when the value of useUntilKubescapeVersion is not a string
	buildNumberMock := "v1.0.135"
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_invalid_from.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_invalid_until.Attributes, buildNumberMock, make(map[string]struct{})))
	// should use only rules that don't have "until"
	buildNumberMock = ""
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_131.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_132.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_133.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.True(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_134.Attributes, buildNumberMock, make(map[string]struct{})))

	// a non-semver build number ("dev" from go build / make build) behaves like a local build
	buildNumberMock = "dev"
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_131.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_132.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_133.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.True(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_134.Attributes, buildNumberMock, make(map[string]struct{})))

	// should only use rules that version is in range of use
	buildNumberMock = "v1.0.130"
	assert.True(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_131.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_132.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_133.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_134.Attributes, buildNumberMock, make(map[string]struct{})))

	// should only use rules that version is in range of use
	buildNumberMock = "v1.0.132"
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_131.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.True(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_132.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_133.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_134.Attributes, buildNumberMock, make(map[string]struct{})))

	// should only use rules that version is in range of use
	buildNumberMock = "v1.0.133"
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_131.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_132.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.True(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_133.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_134.Attributes, buildNumberMock, make(map[string]struct{})))

	// should only use rules that version is in range of use
	buildNumberMock = "v1.0.135"
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_131.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_132.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.False(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_133.Attributes, buildNumberMock, make(map[string]struct{})))
	assert.True(t, isRuleKubescapeVersionCompatible("test-rule", rule_v1_0_134.Attributes, buildNumberMock, make(map[string]struct{})))
}

// TestPoliciesSetDoesNotMutateCallerFrameworks guards against a regression where Set
// filtered a control's rules into a new slice but wrote it back through the caller's
// slice header, permanently deleting excluded rules from the caller's data (e.g.
// PolicyHandler's cached frameworks, reused across scans while POLICIES_CACHE_TTL is set).
func TestPoliciesSetDoesNotMutateCallerFrameworks(t *testing.T) {
	buildFrameworks := func() []reporthandling.Framework {
		return []reporthandling.Framework{
			{
				PortalBase: armotypes.PortalBase{Name: "test-framework"},
				Controls: []reporthandling.Control{
					{
						ControlID: "control-1",
						Rules: []reporthandling.PolicyRule{
							{PortalBase: armotypes.PortalBase{Name: "rule-a"}},
							{PortalBase: armotypes.PortalBase{Name: "rule-b"}},
						},
					},
				},
			},
		}
	}

	frameworks := buildFrameworks()
	originalRuleCount := len(frameworks[0].Controls[0].Rules)

	// first scan excludes "rule-a"
	firstScanPolicies := NewPolicies()
	firstScanPolicies.Set(frameworks, map[string]bool{"rule-a": true}, "")
	assert.Len(t, firstScanPolicies.Controls["control-1"].Rules, 1)

	// the caller's original slice must be untouched by the first Set call
	assert.Len(t, frameworks[0].Controls[0].Rules, originalRuleCount,
		"Set must not mutate the caller's frameworks slice")

	// a second scan reusing the same frameworks slice (e.g. a cache hit) with no
	// exclusions must see all rules, not the previous scan's filtered-down set
	secondScanPolicies := NewPolicies()
	secondScanPolicies.Set(frameworks, nil, "")
	assert.Len(t, secondScanPolicies.Controls["control-1"].Rules, originalRuleCount)
}

func TestGetScanningScope(t *testing.T) {
	tests := []struct {
		name     string
		metadata reporthandlingv2.ContextMetadata
		expected reporthandling.ScanningScopeType
	}{
		{
			name: "ScopeFile without cluster context",
			metadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: nil,
			},
			expected: reporthandling.ScopeFile,
		},
		{
			name: "ScopeCluster with cluster context but no cloud metadata",
			metadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{
					CloudMetadata: nil,
				},
			},
			expected: reporthandling.ScopeCluster,
		},
		{
			name: "CloudProvider matching provider string",
			metadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{
					CloudMetadata: &reporthandlingv2.CloudMetadata{
						CloudProvider: "gke",
					},
				},
			},
			expected: reporthandling.ScanningScopeType("gke"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, GetScanningScope(tt.metadata))
		})
	}
}

func TestIsRuleKubescapeVersionCompatible_BadSemverBounds(t *testing.T) {
	tests := []struct {
		name        string
		attributes  map[string]interface{}
		buildNumber string
		want        bool
	}{
		{
			name:        "invalid useUntilKubescapeVersion excludes the rule (fail-closed)",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "not-a-version"},
			buildNumber: "v1.0.133",
			want:        false,
		},
		{
			name: "valid from, invalid until excludes the rule (mixed case)",
			attributes: map[string]interface{}{
				"useFromKubescapeVersion":  "v1.0.130",
				"useUntilKubescapeVersion": "not-a-version",
			},
			buildNumber: "v1.0.133",
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isRuleKubescapeVersionCompatible("test-rule", tt.attributes, tt.buildNumber, make(map[string]struct{}))
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsRuleKubescapeVersionCompatible_WarnsOnInvalidUntil(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	defer f.Close()
	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	defer logger.L().SetWriter(prev)

	assert.False(t, isRuleKubescapeVersionCompatible("c-0001", map[string]any{"useUntilKubescapeVersion": "not-a-version"}, "v1.0.133", make(map[string]struct{})))

	require.NoError(t, f.Sync())
	b, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	assert.Contains(t, string(b), "invalid useUntilKubescapeVersion")
	assert.Contains(t, string(b), "c-0001")
}

func TestIsRuleKubescapeVersionCompatible_WarnsOnInvalidFrom(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	defer f.Close()
	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	defer logger.L().SetWriter(prev)

	assert.True(t, isRuleKubescapeVersionCompatible("c-0002", map[string]any{"useFromKubescapeVersion": "not-a-version"}, "", make(map[string]struct{})))

	require.NoError(t, f.Sync())
	b, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	assert.Contains(t, string(b), "invalid useFromKubescapeVersion")
	assert.Contains(t, string(b), "c-0002")
}

func TestIsRuleKubescapeVersionCompatible_DedupWarnings(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	defer f.Close()
	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	defer logger.L().SetWriter(prev)

	warned := make(map[string]struct{})
	for range 3 {
		isRuleKubescapeVersionCompatible("dedup-rule", map[string]any{"useUntilKubescapeVersion": "bad-semver"}, "v1.0.133", warned)
	}

	require.NoError(t, f.Sync())
	b, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	assert.Equal(t, 1, bytes.Count(b, []byte("invalid useUntilKubescapeVersion")), "expected exactly one warning, got duplicates")
}

func TestIsRuleKubescapeVersionCompatible_UnparseableBuildNumberAndInvalidUntil(t *testing.T) {
	// when both BuildNumber and useUntilKubescapeVersion are invalid semver,
	// the rule is correctly excluded (fail-closed). Master kept the rule in
	// this scenario because semver.IsValid(normalizedVersion) was false and
	// the comparison was skipped; this branch now consistently fail-closes.
	assert.False(t, isRuleKubescapeVersionCompatible(
		"r", map[string]any{"useUntilKubescapeVersion": "not-a-version"}, "not-a-version", make(map[string]struct{})))
}

func TestNormalizeSemVer(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"1.0.0", "v1.0.0"},
		{"v1.0.0", "v1.0.0"},
		{"1.2.3-rc.1", "v1.2.3-rc.1"},
		{"v1.2.3-rc.1", "v1.2.3-rc.1"},
		{"", ""},
		{"not-a-version", "not-a-version"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeSemVer(tt.input))
		})
	}
}

func TestIsRuleKubescapeVersionCompatible_WithoutVPrefix(t *testing.T) {
	tests := []struct {
		name        string
		attributes  map[string]interface{}
		buildNumber string
		want        bool
	}{
		{
			name:        "useFrom without v prefix is respected when build is older",
			attributes:  map[string]interface{}{"useFromKubescapeVersion": "1.0.132"},
			buildNumber: "v1.0.130",
			want:        false,
		},
		{
			name:        "useFrom without v prefix is respected when build is older without v",
			attributes:  map[string]interface{}{"useFromKubescapeVersion": "1.0.132"},
			buildNumber: "1.0.130",
			want:        false,
		},
		{
			name:        "useFrom without v prefix matches build version",
			attributes:  map[string]interface{}{"useFromKubescapeVersion": "1.0.132"},
			buildNumber: "v1.0.132",
			want:        true,
		},
		{
			name:        "useFrom without v prefix matches build version without v",
			attributes:  map[string]interface{}{"useFromKubescapeVersion": "1.0.132"},
			buildNumber: "1.0.132",
			want:        true,
		},
		{
			name:        "useFrom without v prefix matches newer build",
			attributes:  map[string]interface{}{"useFromKubescapeVersion": "1.0.132"},
			buildNumber: "v1.0.135",
			want:        true,
		},
		{
			name:        "useUntil without v prefix allows older build",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "1.0.134"},
			buildNumber: "v1.0.130",
			want:        true,
		},
		{
			name:        "useUntil without v prefix allows older build without v",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "1.0.134"},
			buildNumber: "1.0.130",
			want:        true,
		},
		{
			name:        "useUntil without v prefix excludes matching build",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "1.0.134"},
			buildNumber: "v1.0.134",
			want:        false,
		},
		{
			name:        "useUntil without v prefix excludes matching build without v",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "1.0.134"},
			buildNumber: "1.0.134",
			want:        false,
		},
		{
			name:        "useUntil without v prefix excludes newer build",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "1.0.134"},
			buildNumber: "v1.0.135",
			want:        false,
		},
		{
			name:        "useUntil without v prefix excludes empty local build",
			attributes:  map[string]interface{}{"useUntilKubescapeVersion": "1.0.134"},
			buildNumber: "",
			want:        false,
		},
		{
			name: "both bounds without v prefix in range",
			attributes: map[string]interface{}{
				"useFromKubescapeVersion":  "1.0.132",
				"useUntilKubescapeVersion": "1.0.134",
			},
			buildNumber: "v1.0.133",
			want:        true,
		},
		{
			name: "both bounds without v prefix in range with build without v",
			attributes: map[string]interface{}{
				"useFromKubescapeVersion":  "1.0.132",
				"useUntilKubescapeVersion": "1.0.134",
			},
			buildNumber: "1.0.133",
			want:        true,
		},
		{
			name: "both bounds without v prefix below range",
			attributes: map[string]interface{}{
				"useFromKubescapeVersion":  "1.0.132",
				"useUntilKubescapeVersion": "1.0.134",
			},
			buildNumber: "v1.0.130",
			want:        false,
		},
		{
			name: "both bounds without v prefix above range",
			attributes: map[string]interface{}{
				"useFromKubescapeVersion":  "1.0.132",
				"useUntilKubescapeVersion": "1.0.134",
			},
			buildNumber: "v1.0.135",
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isRuleKubescapeVersionCompatible("test-rule", tt.attributes, tt.buildNumber, make(map[string]struct{}))
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsRuleKubescapeVersionCompatible_NoWarningForValidSemverWithoutV(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	defer f.Close()
	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	defer logger.L().SetWriter(prev)

	attributes := map[string]any{
		"useFromKubescapeVersion":  "1.0.130",
		"useUntilKubescapeVersion": "1.0.135",
	}
	assert.True(t, isRuleKubescapeVersionCompatible("valid-rule", attributes, "1.0.132", make(map[string]struct{})))

	require.NoError(t, f.Sync())
	b, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	assert.NotContains(t, string(b), "invalid useFromKubescapeVersion")
	assert.NotContains(t, string(b), "invalid useUntilKubescapeVersion")
}

func TestPolicies_Set_NilSafety(t *testing.T) {
	control := reporthandling.Control{
		ControlID: "C-0001",
		Rules: []reporthandling.PolicyRule{
			{PortalBase: armotypes.PortalBase{Name: "test-rule"}},
		},
	}
	framework := reporthandling.Framework{
		PortalBase: armotypes.PortalBase{
			Name: "test-framework",
		},
		Controls: []reporthandling.Control{control},
	}

	// 1. Calling Set on nil policies pointer should not panic.
	var nilPolicies *Policies
	assert.NotPanics(t, func() {
		nilPolicies.Set([]reporthandling.Framework{framework}, nil, reporthandling.ScopeFile)
	})

	// 2. Calling Set on &Policies{} with nil Controls map should not panic and initialize Controls.
	emptyPolicies := &Policies{}
	assert.Nil(t, emptyPolicies.Controls)
	assert.NotPanics(t, func() {
		emptyPolicies.Set([]reporthandling.Framework{framework}, nil, reporthandling.ScopeFile)
	})
	assert.NotNil(t, emptyPolicies.Controls)
	assert.Contains(t, emptyPolicies.Controls, "C-0001")
	assert.Contains(t, emptyPolicies.Frameworks, "test-framework")
}

func TestPolicies_Set_DeduplicatesFrameworkNames(t *testing.T) {
	control1 := reporthandling.Control{
		ControlID: "C-0001",
		Rules: []reporthandling.PolicyRule{
			{Name: "rule-1"},
		},
	}
	control2 := reporthandling.Control{
		ControlID: "C-0002",
		Rules: []reporthandling.PolicyRule{
			{Name: "rule-2"},
		},
	}
	frameworkA1 := reporthandling.Framework{
		Name:     "cis-aks",
		Controls: []reporthandling.Control{control1},
	}
	frameworkA2 := reporthandling.Framework{
		Name:     "cis-aks",
		Controls: []reporthandling.Control{control2},
	}
	frameworkB := reporthandling.Framework{
		Name:     "nsa",
		Controls: []reporthandling.Control{control1},
	}

	policies := NewPolicies()
	// Set with duplicate framework names in input slice
	policies.Set([]reporthandling.Framework{frameworkA1, frameworkA2, frameworkB}, nil, reporthandling.ScopeFile)
	assert.Equal(t, []string{"cis-aks", "nsa"}, policies.Frameworks)

	// Repeated call to Set should not introduce duplicates into existing Frameworks slice
	policies.Set([]reporthandling.Framework{frameworkA1, frameworkB}, nil, reporthandling.ScopeFile)
	assert.Equal(t, []string{"cis-aks", "nsa"}, policies.Frameworks)
}

func TestShouldSkipRuleWithWarned_NilWarnedMap(t *testing.T) {
	ruleInvalidUntil := reporthandling.PolicyRule{
		PortalBase: armotypes.PortalBase{
			Name: "rule-invalid-until",
			Attributes: map[string]any{
				"useUntilKubescapeVersion": "invalid-semver",
			},
		},
	}
	ruleInvalidFrom := reporthandling.PolicyRule{
		PortalBase: armotypes.PortalBase{
			Name: "rule-invalid-from",
			Attributes: map[string]any{
				"useFromKubescapeVersion": "invalid-semver",
			},
		},
	}
	ruleNonStringUntil := reporthandling.PolicyRule{
		PortalBase: armotypes.PortalBase{
			Name: "rule-nonstring-until",
			Attributes: map[string]any{
				"useUntilKubescapeVersion": 123,
			},
		},
	}
	ruleNonStringFrom := reporthandling.PolicyRule{
		PortalBase: armotypes.PortalBase{
			Name: "rule-nonstring-from",
			Attributes: map[string]any{
				"useFromKubescapeVersion": true,
			},
		},
	}

	assert.NotPanics(t, func() {
		assert.True(t, ShouldSkipRuleWithWarned(reporthandling.Control{}, ruleInvalidUntil, reporthandling.ScopeCluster, nil))
		assert.False(t, ShouldSkipRuleWithWarned(reporthandling.Control{}, ruleInvalidFrom, reporthandling.ScopeCluster, nil))
		assert.True(t, ShouldSkipRuleWithWarned(reporthandling.Control{}, ruleNonStringUntil, reporthandling.ScopeCluster, nil))
		assert.True(t, ShouldSkipRuleWithWarned(reporthandling.Control{}, ruleNonStringFrom, reporthandling.ScopeCluster, nil))
	})
}

func TestCheckRequestedControlsScope(t *testing.T) {
	control := func(id string, matches ...reporthandling.ScanningScopeType) reporthandling.Control {
		c := reporthandling.Control{ControlID: id, Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-" + id}}}}
		if matches != nil {
			c.ScanningScope = &reporthandling.ScanningScope{Matches: matches}
		}
		return c
	}
	eks := control("C-EKS", reporthandling.ScopeCloudEKS)
	multi := control("C-MULTI", reporthandling.ScopeCloudAKS, reporthandling.ScopeCloudGKE)
	cluster := control("C-CLUSTER", reporthandling.ScopeCluster)
	unscoped := control("C-UNSCOPED")
	emptyScope := control("C-EMPTY")
	emptyScope.ScanningScope = &reporthandling.ScanningScope{}
	manual := control("C-MANUAL", reporthandling.ScopeCloudAKS)
	manual.Attributes = map[string]any{reporthandling.ActionRequiredAttribute: string(apis.SubStatusManualReview)}

	requested := func(controls ...reporthandling.Control) []reporthandling.Framework {
		return []reporthandling.Framework{{Controls: controls}}
	}
	named := reporthandling.Framework{PortalBase: armotypes.PortalBase{Name: "cis"}, Controls: []reporthandling.Control{eks, cluster}}
	eksFramework := named
	eksFramework.ScanningScope = &reporthandling.ScanningScope{Matches: []reporthandling.ScanningScopeType{reporthandling.ScopeCloudEKS}}
	noneApply := named
	noneApply.Controls = []reporthandling.Control{eks}

	tests := []struct {
		name         string
		frameworks   []reporthandling.Framework
		fileScan     bool
		provider     string
		scanAll      bool
		wantWarnings []string
		wantErr      string
	}{
		{name: "no policies"},
		{name: "in scope", frameworks: requested(cluster, unscoped, emptyScope)},
		{name: "in scope on its cloud provider", frameworks: requested(eks), provider: "EKS"},
		{
			name:         "one of several is out of scope",
			frameworks:   requested(eks, cluster),
			wantWarnings: []string{`control C-EKS applies only to scope EKS, this target is scanned as "cluster": skipped`},
		},
		{
			name:       "none apply",
			frameworks: requested(eks, multi),
			wantWarnings: []string{
				`control C-EKS applies only to scope EKS, this target is scanned as "cluster": skipped`,
				`control C-MULTI applies only to scope AKS, GKE, this target is scanned as "cluster": skipped`,
			},
			wantErr: `none of the requested controls apply to this target, which is scanned as "cluster": C-EKS (EKS), C-MULTI (AKS, GKE)`,
		},
		{
			name:         "cluster control on a file scan",
			frameworks:   requested(cluster),
			fileScan:     true,
			wantWarnings: []string{`control C-CLUSTER applies only to scope cluster, this target is scanned as "file": skipped`},
			wantErr:      `none of the requested controls apply to this target, which is scanned as "file": C-CLUSTER (cluster)`,
		},
		{name: "manual review control stays in the report", frameworks: requested(manual, cluster)},
		{name: "manual review control alone stays in the report", frameworks: requested(manual)},
		{
			name:         "manual review control keeps the scan going",
			frameworks:   requested(eks, manual),
			wantWarnings: []string{`control C-EKS applies only to scope EKS, this target is scanned as "cluster": skipped`},
		},
		{name: "named framework is silent", frameworks: []reporthandling.Framework{named}},
		{
			name:         "named framework keeps the scan going",
			frameworks:   append(requested(eks), named),
			wantWarnings: []string{`control C-EKS applies only to scope EKS, this target is scanned as "cluster": skipped`},
		},
		{
			name:         "named framework out of scope does not count",
			frameworks:   append(requested(eks), eksFramework),
			wantWarnings: []string{`control C-EKS applies only to scope EKS, this target is scanned as "cluster": skipped`},
			wantErr:      `none of the requested controls apply to this target, which is scanned as "cluster": C-EKS (EKS)`,
		},
		{
			name:         "named framework without applicable controls does not count",
			frameworks:   append(requested(eks), noneApply),
			wantWarnings: []string{`control C-EKS applies only to scope EKS, this target is scanned as "cluster": skipped`},
			wantErr:      `none of the requested controls apply to this target, which is scanned as "cluster": C-EKS (EKS)`,
		},
		{name: "named frameworks alone are silent when nothing applies", frameworks: []reporthandling.Framework{eksFramework, noneApply}},
		{name: "scan all is silent", frameworks: requested(eks), scanAll: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Create(filepath.Join(t.TempDir(), "log"))
			require.NoError(t, err)
			defer f.Close()
			prev := logger.L().GetWriter()
			logger.L().SetWriter(f)
			defer logger.L().SetWriter(prev)

			session := &OPASessionObj{Metadata: &reporthandlingv2.Metadata{}, Policies: tt.frameworks}
			if !tt.fileScan {
				session.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{}
				if tt.provider != "" {
					session.Metadata.ContextMetadata.ClusterContextMetadata.CloudMetadata = &reporthandlingv2.CloudMetadata{CloudProvider: apis.CloudProviderName(tt.provider)}
				}
			}

			err = CheckRequestedControlsScope(context.Background(), session, &ScanInfo{ScanAll: tt.scanAll})
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}

			require.NoError(t, f.Sync())
			b, err := os.ReadFile(f.Name())
			require.NoError(t, err)
			log := string(b)
			assert.Equal(t, len(tt.wantWarnings), strings.Count(log, "applies only to scope"), log)
			for _, want := range tt.wantWarnings {
				assert.Contains(t, log, want)
			}

			// The warnings must name exactly the requested controls Policies.Set drops.
			if tt.scanAll {
				return
			}
			for _, framework := range tt.frameworks {
				if framework.Name != "" {
					continue
				}
				policies := NewPolicies()
				policies.Set([]reporthandling.Framework{framework}, nil, GetScanningScope(session.Metadata.ContextMetadata))
				for _, c := range framework.Controls {
					_, kept := policies.Controls[c.ControlID]
					assert.Equal(t, !kept, strings.Contains(log, "control "+c.ControlID+" applies"), c.ControlID)
				}
			}
		})
	}
}
