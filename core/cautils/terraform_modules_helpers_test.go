package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func TestTerraformLocalModuleDir(t *testing.T) {
	callerDir := filepath.Join("workspace", "envs", "prod")

	tests := []struct {
		name     string
		source   cty.Value
		wantPath string
		wantOK   bool
	}{
		{
			name:     "relative child module with ./ prefix",
			source:   cty.StringVal("./modules/app"),
			wantPath: filepath.Join("workspace", "envs", "prod", "modules", "app"),
			wantOK:   true,
		},
		{
			name:     "relative sibling module with ../ prefix",
			source:   cty.StringVal("../shared/net"),
			wantPath: filepath.Join("workspace", "envs", "shared", "net"),
			wantOK:   true,
		},
		{
			name:   "registry module source is not local",
			source: cty.StringVal("hashicorp/consul/aws"),
			wantOK: false,
		},
		{
			name:   "git remote source is not local",
			source: cty.StringVal("git::https://example.com/vpc.git"),
			wantOK: false,
		},
		{
			name:   "absolute path without ./ or ../ prefix is rejected",
			source: cty.StringVal("/opt/modules/app"),
			wantOK: false,
		},
		{
			name:   "bare dot without trailing slash is rejected",
			source: cty.StringVal("."),
			wantOK: false,
		},
		{
			name:   "unknown string is rejected",
			source: cty.UnknownVal(cty.String),
			wantOK: false,
		},
		{
			name:   "null string is rejected",
			source: cty.NullVal(cty.String),
			wantOK: false,
		},
		{
			name:   "non-string value is rejected",
			source: cty.NumberIntVal(42),
			wantOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := terraformLocalModuleDir(callerDir, tt.source)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantPath, got)
		})
	}
}

func TestTerraformFoundModuleDir(t *testing.T) {
	t.Run("exact match in dirs map succeeds immediately", func(t *testing.T) {
		target := filepath.Join("virtual", "modules", "app")
		got, ok := terraformFoundModuleDir(target, map[string]bool{target: true})
		assert.True(t, ok)
		assert.Equal(t, target, got)
	})

	t.Run("missing directory not in dirs returns false", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		got, ok := terraformFoundModuleDir(missing, map[string]bool{})
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	t.Run("existing directory not present in dirs returns false", func(t *testing.T) {
		dirA := filepath.Join(t.TempDir(), "mod-a")
		dirB := filepath.Join(t.TempDir(), "mod-b")
		require.NoError(t, os.MkdirAll(dirA, 0o755))
		require.NoError(t, os.MkdirAll(dirB, 0o755))

		got, ok := terraformFoundModuleDir(dirA, map[string]bool{dirB: true})
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	t.Run("case-folded directory pointing to the same folder returns the map key", func(t *testing.T) {
		base := t.TempDir()
		lowerDir := filepath.Join(base, "modules")
		upperDir := filepath.Join(base, "Modules")
		require.NoError(t, os.MkdirAll(lowerDir, 0o755))

		lowerInfo, err := os.Stat(lowerDir)
		require.NoError(t, err)
		if upperInfo, upperErr := os.Stat(upperDir); upperErr != nil || !os.SameFile(lowerInfo, upperInfo) {
			if err := os.Symlink(lowerDir, upperDir); err != nil {
				t.Skipf("symlinks unavailable on this filesystem: %v", err)
			}
		}

		got, ok := terraformFoundModuleDir(upperDir, map[string]bool{lowerDir: true})
		assert.True(t, ok)
		assert.Equal(t, lowerDir, got)
	})
}
