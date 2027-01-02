package fixhandler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling"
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

const profileImageManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.27
`

// profileFixHandler returns a handler for one scanned Deployment, with a failed
// control and a container profile recorded for nginx:1.27.
func profileFixHandler(t *testing.T, dir string, res *reporthandling.Resource) *FixHandler {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"name": "profile", "labels": map[string]string{"kubescape.io/workload-container-name": "app"}},
		"spec":     map[string]any{"imageTag": "docker.io/library/nginx:1.27"},
	})
	require.NoError(t, err)
	profilePath := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(profilePath, raw, 0o600))

	h := newHandlerForResources(dir, []resourcesresults.Result{{
		ResourceID:  res.GetID(),
		RawResource: res,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			failedControl("C-0057", "Privileged container", failedRuleWithFix("spec.template.spec.containers[0].securityContext.privileged", "false")),
		},
	}}, nil, false)
	h.fixInfo.ContainerProfilePath = profilePath
	h.containerProfile, err = loadContainerProfile(profilePath, h.controls)
	require.NoError(t, err)
	return h
}

func plansProfileDrift(fixes []ResourceFixInfo) bool {
	for _, fix := range fixes {
		for expression := range fix.YamlExpressions {
			if strings.Contains(expression, "readOnlyRootFilesystem") || strings.Contains(expression, "capabilities.drop") {
				return true
			}
		}
	}
	return false
}

// The report holds the workload as it was scanned. The file that gets the fixes
// can name another image by then, which the profile says nothing about.
func TestContainerProfileImageChangedAfterScan(t *testing.T) {
	reordered := strings.Replace(profileImageManifest, "        - name: app\n", "        - name: proxy\n          image: envoy:1\n        - name: app\n", 1)
	for name, tt := range map[string]struct {
		file    string
		content string
		drift   bool
	}{
		"same image":            {"deploy.yaml", profileImageManifest, true},
		"another field changed": {"deploy.yaml", strings.Replace(profileImageManifest, "spec:\n", "spec:\n  replicas: 3\n", 1), true},
		"image changed":         {"deploy.yaml", strings.Replace(profileImageManifest, "nginx:1.27", "nginx:1.28", 1), false},
		"container moved":       {"deploy.yaml", reordered, false},
		"image changed in JSON": {"deploy.json", `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"default"},"spec":{"template":{"spec":{"containers":[{"name":"app","image":"nginx:1.28"}]}}}}`, false},
		"same image in JSON":    {"deploy.json", `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo","namespace":"default"},"spec":{"template":{"spec":{"containers":[{"name":"app","image":"nginx:1.27"}]}}}}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tt.file)
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))
			res := buildWorkloadResource(t, dir, tt.file, "demo", "app", 0)
			containers := findContainersInObject(res.GetObject(), "containers")
			containers[0].(map[string]any)["image"] = "nginx:1.27"
			if strings.HasSuffix(tt.file, ".json") {
				res.Source.FileType = reporthandling.SourceTypeJson
			}
			logged := captureHelmValuesLog(t)

			h := profileFixHandler(t, dir, res)
			fixes := h.PrepareResourcesToFix(context.Background())
			require.Len(t, fixes, 1, "the control fix is still planned")
			require.Equal(t, tt.drift, plansProfileDrift(fixes))
			if !tt.drift {
				require.Contains(t, logged(), errImageChanged.Error())
			}
		})
	}
}

// The user confirms the planned fixes before they are written, so the file can
// also change after planning.
func TestContainerProfileImageChangedAfterPlanning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deploy.yaml")
	require.NoError(t, os.WriteFile(path, []byte(profileImageManifest), 0o600))
	res := buildWorkloadResource(t, dir, "deploy.yaml", "demo", "app", 0)
	findContainersInObject(res.GetObject(), "containers")[0].(map[string]any)["image"] = "nginx:1.27"

	h := profileFixHandler(t, dir, res)
	fixes := h.PrepareResourcesToFix(context.Background())
	require.True(t, plansProfileDrift(fixes))

	changed := strings.Replace(profileImageManifest, "nginx:1.27", "nginx:1.28", 1)
	require.NoError(t, os.WriteFile(path, []byte(changed), 0o600))
	_, errs := h.ApplyChanges(context.Background(), fixes)
	require.Len(t, errs, 1)
	require.ErrorIs(t, errs[0], errImageChanged)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, changed, string(got), "the file is not touched")
}

func TestContainerProfileImageChangedInOverlay(t *testing.T) {
	const kustomization = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ../base\n"
	setup := func(t *testing.T) (h *FixHandler, overlay string) {
		dir := t.TempDir()
		overlay = filepath.Join(dir, "overlay")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "base"), 0o755))
		require.NoError(t, os.MkdirAll(overlay, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "base", "deploy.yaml"), []byte(profileImageManifest), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "base", "kustomization.yaml"), []byte("resources:\n  - deploy.yaml\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(overlay, "kustomization.yaml"), []byte(kustomization), 0o600))
		res := buildWorkloadResource(t, dir, "base/deploy.yaml", "demo", "app", 0)
		findContainersInObject(res.GetObject(), "containers")[0].(map[string]any)["image"] = "nginx:1.27"
		res.Source.FileType = reporthandling.SourceTypeKustomizeDirectory
		res.Source.KustomizeDirectoryName = overlay
		return profileFixHandler(t, dir, res), overlay
	}
	newImage := []byte(kustomization + "images:\n  - name: nginx\n    newTag: \"1.28\"\n")

	t.Run("after the scan", func(t *testing.T) {
		h, overlay := setup(t)
		require.NoError(t, os.WriteFile(filepath.Join(overlay, "kustomization.yaml"), newImage, 0o600))
		fixes := h.PrepareResourcesToFix(context.Background())
		require.Len(t, fixes, 1, "the control fix is still planned")
		require.False(t, plansProfileDrift(fixes))
	})
	t.Run("after planning", func(t *testing.T) {
		h, overlay := setup(t)
		fixes := h.PrepareResourcesToFix(context.Background())
		require.True(t, plansProfileDrift(fixes))
		require.NoError(t, os.WriteFile(filepath.Join(overlay, "kustomization.yaml"), newImage, 0o600))
		_, errs := h.ApplyChanges(context.Background(), fixes)
		require.Len(t, errs, 1)
		require.ErrorIs(t, errs[0], errImageChanged)
		require.NoDirExists(t, filepath.Join(overlay, "patches"))
	})
	t.Run("after planning a patch export", func(t *testing.T) {
		h, overlay := setup(t)
		fixes := h.PrepareResourcesToFix(context.Background())
		require.True(t, plansProfileDrift(fixes))
		patch, err := h.BuildPatch(context.Background(), fixes)
		require.NoError(t, err)
		require.NotEmpty(t, patch.Patch, "the same image is exported")

		require.NoError(t, os.WriteFile(filepath.Join(overlay, "kustomization.yaml"), newImage, 0o600))
		patch, err = h.BuildPatch(context.Background(), fixes)
		require.ErrorIs(t, err, errImageChanged)
		require.Nil(t, patch)
	})
	t.Run("not at all", func(t *testing.T) {
		h, overlay := setup(t)
		fixes := h.PrepareResourcesToFix(context.Background())
		require.True(t, plansProfileDrift(fixes))
		_, errs := h.ApplyChanges(context.Background(), fixes)
		require.Empty(t, errs)
		require.DirExists(t, filepath.Join(overlay, "patches"))
	})
}
