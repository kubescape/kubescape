package cautils

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerraformDirectory_GetWorkloads_RecordsSourceLocations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.tf")
	require.NoError(t, os.WriteFile(path, []byte(`variable "x" {
  default = 1
}

resource "kubernetes_namespace_v1" "ns" {
  metadata {
    name = "shop"
  }
}

resource "kubernetes_manifest" "cm" {
  count = 2
  manifest = {
    apiVersion = "v1"
    kind       = "ConfigMap"
    metadata   = { name = "cm-${count.index}", namespace = "shop" }
    data = { "app.example/key" = "ok", 123 = "value" }
  }
}

  resource "kubernetes_deployment_v1" "web" {
  metadata {
    name      = "web"
    namespace = "shop"
  }
  spec {
    selector {
      match_labels = { app = "web" }
    }
    template {
      metadata {
        labels = { app = "web" }
      }
      spec {
        host_pid = true
        container {
          name  = "web"
          image = "nginx:1.27"
        }
      }
    }
  }
}
`), 0o600))

	td := NewTerraformDirectory(dir)
	workloads, errs := td.GetWorkloads(dir)
	require.Empty(t, errs)
	require.Len(t, workloads[path], 4)

	// kubernetes_manifest blocks are extracted before typed resources, and
	// each count instance points at its shared resource block.
	want := map[string]SourceLocation{
		"ConfigMap/cm-0": {Line: 11, Column: 1, Instance: "kubernetes_manifest.cm[0]"},
		"ConfigMap/cm-1": {Line: 11, Column: 1, Instance: "kubernetes_manifest.cm[1]"},
		"Namespace/shop": {Line: 5, Column: 1, Instance: "kubernetes_namespace_v1.ns"},
		"Deployment/web": {Line: 21, Column: 3, Instance: "kubernetes_deployment_v1.web"},
	}
	got := map[string]SourceLocation{}
	for _, w := range workloads[path] {
		lw, ok := w.(interface{ GetPath() string })
		require.True(t, ok)
		location, ok := td.SourceLocations()[lw.GetPath()]
		require.True(t, ok, "no source location for %s", lw.GetPath())
		if w.GetKind() == "ConfigMap" {
			field, ok := location.Field("data[app.example/key]")
			require.True(t, ok)
			assert.Equal(t, SourceLocation{Line: 17, Column: 14}, field)
			field, ok = location.Field("data.123")
			require.True(t, ok)
			assert.Equal(t, SourceLocation{Line: 17, Column: 40}, field)
			_, ok = location.Field("data.app.example/key")
			assert.False(t, ok)
		}
		location.tree = nil
		got[w.GetKind()+"/"+w.GetName()] = location
	}
	assert.Equal(t, want, got)
}

// Two scans in one process, such as the MCP server, can produce workloads with
// the same relative path ("main.tf:0"). Each scan keeps its own locations.
func TestTerraformDirectory_SourceLocations_PerScan(t *testing.T) {
	scan := func(leadingLines int) (string, map[string]SourceLocation) {
		dir := t.TempDir()
		src := strings.Repeat("\n", leadingLines) + `resource "kubernetes_namespace_v1" "ns" {
  metadata {
    name = "shop"
  }
}
`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(src), 0o600))
		t.Chdir(dir)
		td := NewTerraformDirectory(".")
		workloads, errs := td.GetWorkloads(".")
		require.Empty(t, errs)
		for _, wls := range workloads {
			require.Len(t, wls, 1)
			return wls[0].(interface{ GetPath() string }).GetPath(), td.SourceLocations()
		}
		require.FailNow(t, "no workloads")
		return "", nil
	}

	firstPath, first := scan(0)
	secondPath, second := scan(9)
	require.Equal(t, firstPath, secondPath, "both scans should use the same relative path")
	assert.Equal(t, 1, first[firstPath].Line)
	assert.Equal(t, 10, second[secondPath].Line)
}

// A directory's locations are those of its last GetWorkloads call.
func TestTerraformDirectory_SourceLocations_ResetOnGetWorkloads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.tf")
	write := func(leadingLines int) {
		require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("\n", leadingLines)+`resource "kubernetes_namespace_v1" "ns" {
  metadata {
    name = "shop"
  }
}
`), 0o600))
	}
	td := NewTerraformDirectory(dir)

	write(0)
	_, errs := td.GetWorkloads(dir)
	require.Empty(t, errs)
	assert.Equal(t, 1, td.SourceLocations()[path+":0"].Line)

	write(4)
	_, errs = td.GetWorkloads(dir)
	require.Empty(t, errs)
	assert.Equal(t, 5, td.SourceLocations()[path+":0"].Line)
}

func TestLoadResourcesFromTerraformWithLocations(t *testing.T) {
	root := t.TempDir()
	for name, leadingLines := range map[string]int{"a": 0, "b": 3} {
		dir := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(strings.Repeat("\n", leadingLines)+`resource "kubernetes_namespace_v1" "ns" {
  metadata {
    name = "`+name+`"
  }
}
`), 0o600))
	}

	workloads, skips, locations, err := LoadResourcesFromTerraformWithLocations(context.Background(), root, nil)
	require.NoError(t, err)
	require.Empty(t, skips)
	require.Len(t, workloads, 2)
	blocks := map[string]SourceLocation{}
	for path, loc := range locations {
		loc.tree = nil
		blocks[path] = loc
	}
	assert.Equal(t, map[string]SourceLocation{
		filepath.Join(root, "a", "main.tf") + ":0": {Line: 1, Column: 1, Instance: "kubernetes_namespace_v1.ns"},
		filepath.Join(root, "b", "main.tf") + ":0": {Line: 4, Column: 1, Instance: "kubernetes_namespace_v1.ns"},
	}, blocks)
}

// A field the source doesn't write falls back to its nearest written ancestor
// only when the rest of the path has no index: an index after the missing
// field names a list item that isn't written either.
func TestSourceLocation_FieldOrAncestor_IndexAfterAMissingField(t *testing.T) {
	const (
		drop0        = "spec.template.spec.containers[1].securityContext.capabilities.drop[0]"
		drop1        = "spec.template.spec.containers[1].securityContext.capabilities.drop[1]"
		runAsNonRoot = "spec.template.spec.containers[1].securityContext.runAsNonRoot"
	)
	// The second container block starts on line 13, column 9; its
	// security_context, if any, on line 15.
	deployment := func(sidecar string) string {
		return `resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    template {
      spec {
        container {
          name  = "web"
          image = "nginx:1.27"
        }

        container {
          name = "sidecar"
` + sidecar + `        }
      }
    }
  }
}
`
	}
	tests := []struct {
		name    string
		sidecar string
		path    string
		want    SourceLocation
		wantOK  bool
	}{
		{
			name: "index after a missing securityContext",
			path: drop0,
		},
		{
			name: "index after a missing capabilities",
			sidecar: `          security_context {
            run_as_non_root = true
          }
`,
			path: drop0,
		},
		{
			name: "missing drop",
			sidecar: `          security_context {
            capabilities {
              add = ["NET_ADMIN"]
            }
          }
`,
			path: drop0,
		},
		{
			name: "drop index not written",
			sidecar: `          security_context {
            capabilities {
              drop = ["ALL"]
            }
          }
`,
			path: drop1,
		},
		{
			name:   "no index after a missing securityContext",
			path:   runAsNonRoot,
			want:   SourceLocation{Line: 13, Column: 9},
			wantOK: true,
		},
		{
			name: "every index written",
			sidecar: `          security_context {
            capabilities {
              drop = ["ALL"]
            }
          }
`,
			path:   drop0,
			want:   SourceLocation{Line: 17, Column: 23},
			wantOK: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "main.tf")
			require.NoError(t, os.WriteFile(path, []byte(deployment(tt.sidecar)), 0o600))
			td := NewTerraformDirectory(dir)
			workloads, errs := td.GetWorkloads(dir)
			require.Empty(t, errs)
			require.Len(t, workloads[path], 1)
			lw, ok := workloads[path][0].(interface{ GetPath() string })
			require.True(t, ok)
			location, ok := td.SourceLocations()[lw.GetPath()]
			require.True(t, ok)

			got, ok := location.FieldOrAncestor(tt.path)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

// The content of a dynamic block is the source of every block it generates, so
// a field missing anywhere below it, in a literal object too, has no location
// of its own. The same field in an ordinary block still gets its ancestor.
func TestSourceLocation_FieldOrAncestor_ObjectInAGeneratedBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.tf")
	require.NoError(t, os.WriteFile(path, []byte(`resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    template {
      spec {
        container {
          name = "web"
          resources {
            limits = { cpu = "100m" }
          }
        }

        dynamic "container" {
          for_each = ["a", "b"]
          content {
            name = container.value
            resources {
              limits = { cpu = "100m" }
            }
          }
        }
      }
    }
  }
}
`), 0o600))
	td := NewTerraformDirectory(dir)
	workloads, errs := td.GetWorkloads(dir)
	require.Empty(t, errs)
	require.Len(t, workloads[path], 1)
	lw, ok := workloads[path][0].(interface{ GetPath() string })
	require.True(t, ok)
	location, ok := td.SourceLocations()[lw.GetPath()]
	require.True(t, ok)

	const containers = "spec.template.spec.containers"
	tests := []struct {
		name   string
		path   string
		want   SourceLocation
		wantOK bool
	}{
		{name: "missing key, ordinary block", path: containers + "[0].resources.limits.memory", want: SourceLocation{Line: 11, Column: 13}, wantOK: true},
		{name: "missing key, first generated block", path: containers + "[1].resources.limits.memory"},
		{name: "missing key, second generated block", path: containers + "[2].resources.limits.memory"},
		{name: "missing attribute, generated block", path: containers + "[1].resources.requests.memory"},
		{name: "written key, generated block", path: containers + "[1].resources.limits.cpu", want: SourceLocation{Line: 20, Column: 26}, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := location.FieldOrAncestor(tt.path)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
			if exact, found := location.Field(tt.path); found {
				assert.Equal(t, exact, got)
			}
		})
	}
}
