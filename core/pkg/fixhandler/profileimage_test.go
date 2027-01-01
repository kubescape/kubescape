package fixhandler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
)

// normalizedImage renames only the registry, as node-agent's imageTag names
// Docker Hub, and keeps the repository, tag and digest as written.
func TestNormalizedImage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]string{
		"nginx":                               "docker.io/library/nginx:latest",
		"nginx:1.27":                          "docker.io/library/nginx:1.27",
		"index.docker.io/acme/app:v1":         "docker.io/acme/app:v1",
		"docker.io/acme/index.docker.io-app":  "docker.io/acme/index.docker.io-app:latest",
		"ghcr.io/acme/index.docker.io-app:v1": "ghcr.io/acme/index.docker.io-app:v1",
		"ghcr.io/acme/docker.io-app:v1":       "ghcr.io/acme/docker.io-app:v1",
		"registry.local:5000/team/app:v1":     "registry.local:5000/team/app:v1",
		"nginx@" + digest:                     "docker.io/library/nginx@" + digest,
		"not a reference":                     "not a reference",
	} {
		require.Equal(t, want, normalizedImage(in), in)
	}
}

func TestProfileImageNote(t *testing.T) {
	digestA, digestB := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	const tag = "docker.io/library/nginx:1.27"

	tests := []struct {
		name    string
		tag, id string
		live    string
		running []string
		want    string // part of the note; empty when the profile can be used
	}{
		{name: "same tag", tag: tag, live: "nginx:1.27"},
		{name: "another tag", tag: tag, live: "nginx:1.21", want: `recorded for image "docker.io/library/nginx:1.27", but the container now runs "nginx:1.21"`},
		{name: "another tag with the digest of a running pod", tag: tag, id: "nginx@" + digestA, live: "nginx:1.21", running: []string{"nginx@" + digestA}, want: "was recorded for image"},
		{name: "mirror of the same tag", tag: tag, live: "mirror.local/library/nginx:1.27", want: "was recorded for image"},

		{name: "pinned to the digest of the tag's imageID", tag: tag, id: "docker.io/library/nginx@" + digestA, live: "nginx@" + digestA},
		{name: "pinned with a tag", tag: tag, id: "docker.io/library/nginx@" + digestA, live: "nginx:1.27@" + digestA},
		{name: "pinned on a mirror", tag: tag, id: "docker.io/library/nginx@" + digestA, live: "mirror.local/nginx@" + digestA},
		{name: "pinned, imageID from dockershim", tag: tag, id: "docker-pullable://nginx@" + digestA, live: "nginx@" + digestA},
		{name: "pinned, imageID is a bare digest", tag: tag, id: digestA, live: "nginx@" + digestA},
		{name: "pinned to another digest", tag: tag, id: "docker.io/library/nginx@" + digestA, live: "nginx:1.27@" + digestB, want: "with digest \"" + digestA},
		{name: "pinned, digest only in the recorded image", tag: "docker.io/library/nginx@" + digestA, live: "nginx@" + digestA},
		{name: "pinned, another digest in the recorded image", tag: "docker.io/library/nginx@" + digestA, live: "nginx@" + digestB, want: "with digest"},
		{name: "pinned, no digest recorded", tag: tag, live: "nginx@" + digestA, want: "was recorded for image"},

		{name: "running pod has the recorded digest", tag: tag, id: "nginx@" + digestA, live: "nginx:1.27", running: []string{"docker.io/library/nginx@" + digestA}},
		{name: "tag was pushed again", tag: tag, id: "nginx@" + digestA, live: "nginx:1.27", running: []string{"nginx@" + digestA, "nginx@" + digestB}, want: "the tag was pushed again"},
		{name: "running pod reports no digest", tag: tag, id: "nginx@" + digestA, live: "nginx:1.27", running: []string{"nginx:1.27"}},
		{name: "profile recorded no digest", tag: tag, live: "nginx:1.27", running: []string{"nginx@" + digestB}},

		{name: "no image recorded", live: "nginx:1.27", want: "does not record the image"},
		{name: "no image in the workload", tag: tag, want: "names no image"},

		{name: "Docker Hub alias", tag: tag, live: "index.docker.io/library/nginx:1.27"},
		{name: "tag may be rewritten", tag: "ghcr.io/acme/docker.io-app:v1", live: "ghcr.io/acme/docker.io-app:v1", want: "may have been learned from another image"},
		{name: "tag may be rewritten, pinned to its digest", tag: "ghcr.io/acme/docker.io-app:v1", id: "ghcr.io/acme/index.docker.io-app@" + digestA, live: "ghcr.io/acme/index.docker.io-app@" + digestA},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := &storagev1beta1.ContainerProfile{Spec: storagev1beta1.ContainerProfileSpec{ImageTag: tt.tag, ImageID: tt.id}}
			note := ProfileImageNote(profile, tt.live, func() []string { return tt.running })
			if tt.want == "" {
				require.Empty(t, note)
				return
			}
			require.Contains(t, note, tt.want)
		})
	}

	t.Run("no running pods to read", func(t *testing.T) {
		profile := &storagev1beta1.ContainerProfile{Spec: storagev1beta1.ContainerProfileSpec{ImageTag: tag, ImageID: "nginx@" + digestA}}
		require.Empty(t, ProfileImageNote(profile, "nginx:1.27", nil))
	})
}

// A profile recorded for another image fixes nothing, and the user is told.
func TestPrepareResourcesToFix_ProfileOfAnotherImageIsSkippedWithAWarning(t *testing.T) {
	dir := t.TempDir()
	manifest := writeManifest(t, dir, "deploy.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
`)
	rel, err := filepath.Rel(dir, manifest)
	require.NoError(t, err)
	res := buildWorkloadResource(t, dir, rel, "demo", "app", 0)
	results := []resourcesresults.Result{{
		ResourceID:  res.GetID(),
		RawResource: res,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			failedControl("C-0057", "Privileged container", failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false")),
		},
	}}

	for image, wantDrift := range map[string]bool{
		"docker.io/library/nginx:latest": true,
		"docker.io/library/nginx:1.27":   false,
		"":                               false,
	} {
		t.Run("profile of "+image, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"metadata": map[string]any{"name": "profile", "labels": map[string]string{"kubescape.io/workload-container-name": "app"}},
				"spec":     map[string]any{"imageTag": image},
			})
			require.NoError(t, err)
			profilePath := filepath.Join(t.TempDir(), "profile.json")
			require.NoError(t, os.WriteFile(profilePath, raw, 0o600))

			logged := captureHelmValuesLog(t)

			h := newHandlerForResources(dir, results, nil, false)
			h.fixInfo.ContainerProfilePath = profilePath
			h.containerProfile, err = loadContainerProfile(profilePath, h.controls)
			require.NoError(t, err)
			rtf := h.PrepareResourcesToFix(context.Background())

			require.Len(t, rtf, 1, "the control fix is still planned")
			var drift bool
			for expression := range rtf[0].YamlExpressions {
				drift = drift || strings.Contains(expression, "readOnlyRootFilesystem") || strings.Contains(expression, "capabilities.drop")
			}
			require.Equal(t, wantDrift, drift)

			if wantDrift {
				require.NotContains(t, logged(), "Skipping container profile")
				return
			}
			require.Contains(t, logged(), "Skipping container profile")
			if image != "" {
				require.Contains(t, logged(), image)
				require.Contains(t, logged(), `"nginx"`)
			}
		})
	}
}
