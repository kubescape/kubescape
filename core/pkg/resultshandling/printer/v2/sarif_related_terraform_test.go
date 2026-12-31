package printer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// terraformDeployment is the Deployment of TestResolveFixLocation_Terraform,
// after a Namespace: host_pid is on line 25, the second container block on
// line 30.
const terraformDeployment = `variable "x" {
  default = 1
}

resource "kubernetes_namespace_v1" "ns" {
  metadata {
    name = "shop"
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
        container {
          name = "sidecar"
          image = "busybox"
        }
      }
    }
  }
}
`

// terraformSession loads the Terraform files in files the way a file scan
// does and returns the session and the IDs of its resources by kind.
func terraformSession(t *testing.T, files map[string]string) (*cautils.OPASessionObj, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	td := cautils.NewTerraformDirectory(dir)
	workloads, errs := td.GetWorkloads(dir)
	require.Empty(t, errs)

	session := cautils.NewOPASessionObjMock()
	session.TerraformSourceLocations = map[string]cautils.SourceLocation{}
	ids := map[string]string{}
	for _, loaded := range workloads {
		for _, w := range loaded {
			session.AllResources[w.GetID()] = w
			session.TerraformSourceLocations[w.GetID()] = td.SourceLocations()[w.(*localworkload.LocalWorkload).GetPath()]
			ids[w.GetKind()] = w.GetID()
		}
	}
	require.Contains(t, ids, "Deployment")
	return session, ids
}

// A fix path to a field the Terraform source doesn't write gets its nearest
// written ancestor, as in a YAML manifest. It never gets another list item's
// location, nor one in a block that may hold fields the source doesn't show.
// Delete and review paths still need the field itself.
func TestResolveRelatedLocationsOfATerraformResource(t *testing.T) {
	const (
		hostPID          = "spec.template.spec.hostPID"
		sidecarImage     = "spec.template.spec.containers[1].image"
		sidecarEscalates = "spec.template.spec.containers[1].securityContext.allowPrivilegeEscalation"
		sidecarPrivilege = "spec.template.spec.containers[1].securityContext.privileged"
		thirdEscalates   = "spec.template.spec.containers[2].securityContext.allowPrivilegeEscalation"
		sidecarMemory    = "spec.template.spec.containers[1].resources.limits.memory"
		labelTier        = "spec.template.metadata.labels.tier"
	)
	fix := func(path string) armotypes.PosturePaths {
		return armotypes.PosturePaths{FixPath: armotypes.FixPath{Path: path, Value: "false"}}
	}
	dynamicContainers := `resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    selector {
      match_labels = { app = "web" }
    }
    template {
      metadata {
        labels = merge({ app = "web" }, {})
      }
      spec {
        host_pid = true
        dynamic "container" {
          for_each = ["web", "sidecar"]
          content {
            name  = container.value
            image = "busybox"
            resources {
              limits = { cpu = "100m" }
            }
          }
        }
      }
    }
  }
}
`
	tests := []struct {
		name        string
		source      string
		paths       []armotypes.PosturePaths
		otherOwner  bool // the second path is owned by the Namespace
		wantPrimary locationresolver.Location
		wantRelated map[string]locationresolver.Location
	}{
		{
			name:        "absent fix path gets its container",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(sidecarEscalates)},
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
			wantRelated: map[string]locationresolver.Location{sidecarEscalates: {Line: 30, Column: 9}},
		},
		{
			name:        "written fix path gets its field",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(sidecarImage)},
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
			wantRelated: map[string]locationresolver.Location{sidecarImage: {Line: 32, Column: 11}},
		},
		{
			name:        "absent fix path under an object attribute",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(labelTier)},
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
			wantRelated: map[string]locationresolver.Location{labelTier: {Line: 22, Column: 9}},
		},
		{
			name:        "fix path in a container the source doesn't have",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(thirdEscalates)},
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
		},
		{
			name:        "absent delete path",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), {DeletePath: sidecarPrivilege}},
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
		},
		{
			name:        "absent review path",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), {ReviewPath: sidecarPrivilege}},
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
		},
		{
			name:        "absent fix path of a related object",
			source:      terraformDeployment,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(sidecarEscalates)},
			otherOwner:  true,
			wantPrimary: locationresolver.Location{Line: 25, Column: 9},
		},
		{
			// The dynamic block's content is the source of both containers.
			name:        "absent fix path in a container a dynamic block generated",
			source:      dynamicContainers,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(sidecarEscalates)},
			wantPrimary: locationresolver.Location{Line: 14, Column: 9},
		},
		{
			name:        "absent fix path in an object of a container a dynamic block generated",
			source:      dynamicContainers,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(sidecarMemory)},
			wantPrimary: locationresolver.Location{Line: 14, Column: 9},
		},
		{
			// merge() computes the labels, so the tree can't tell which are set.
			name:        "absent fix path under a computed value",
			source:      dynamicContainers,
			paths:       []armotypes.PosturePaths{fix(hostPID), fix(labelTier)},
			wantPrimary: locationresolver.Location{Line: 14, Column: 9},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, ids := terraformSession(t, map[string]string{"main.tf": tt.source})
			paths := append([]armotypes.PosturePaths(nil), tt.paths...)
			if tt.otherOwner {
				require.Contains(t, ids, "Namespace")
				paths[1].ResourceID = ids["Namespace"]
			}
			control := &resourcesresults.ResourceAssociatedControl{
				ControlID: "C-0057",
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:   "rule",
					Status: apis.StatusFailed,
					Paths:  paths,
				}},
			}
			primary := resolveFixLocation(session, nil, control, ids["Deployment"])
			assert.Equal(t, tt.wantPrimary, primary)
			assert.Equal(t, tt.wantRelated, resolveRelatedLocations(session, nil, control, ids["Deployment"], primary))
		})
	}
}
