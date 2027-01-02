package fixhandler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	idhelpers "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const driftTestManifest = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\nspec:\n  containers:\n  - name: app\n    image: nginx\n"

func driftProfile(annotations map[string]string, caps, syscalls []string) *storagev1beta1.ContainerProfile {
	return &storagev1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "profile", Annotations: annotations},
		Spec: storagev1beta1.ContainerProfileSpec{
			ImageTag:     "docker.io/library/nginx:latest",
			Capabilities: caps,
			Syscalls:     syscalls,
		},
	}
}

func driftKinds(fixes []FixSuggestion) (rootfs, drop bool) {
	for _, f := range fixes {
		rootfs = rootfs || strings.Contains(f.YamlExpression, "readOnlyRootFilesystem")
		drop = drop || strings.Contains(f.YamlExpression, "capabilities.drop")
	}
	return rootfs, drop
}

func TestDetectProfileDrift_ContainerLookup(t *testing.T) {
	const podSpec = `{containers: [{name: app, image: busybox}],
  initContainers: [{name: setup, image: busybox}, {name: sidecar, image: busybox, restartPolicy: Always}]}`

	manifests := map[string]string{
		"Pod":        "apiVersion: v1\nkind: Pod\nspec: " + podSpec,
		"Deployment": "apiVersion: apps/v1\nkind: Deployment\nspec: {template: {spec: " + podSpec + "}}",
		"CronJob":    "apiVersion: batch/v1\nkind: CronJob\nspec: {jobTemplate: {spec: {template: {spec: " + podSpec + "}}}}",
	}
	tests := []struct {
		name      string
		kind      string
		container string
		wantPath  string
	}{
		{name: "regular", kind: "Pod", container: "app", wantPath: "spec.containers[0]"},
		{name: "pod_init", kind: "Pod", container: "setup", wantPath: "spec.initContainers[0]"},
		{name: "deployment_init", kind: "Deployment", container: "setup", wantPath: "spec.template.spec.initContainers[0]"},
		{name: "cronjob_init", kind: "CronJob", container: "setup", wantPath: "spec.jobTemplate.spec.template.spec.initContainers[0]"},
		{name: "native_sidecar_at_index_one", kind: "Pod", container: "sidecar", wantPath: "spec.initContainers[1]"},
		{name: "unknown", kind: "Pod", container: "unknown"},
		{name: "unnamed_with_init", kind: "Pod", wantPath: "spec.containers[0]"},
	}
	completedFull := map[string]string{idhelpers.StatusMetadataKey: idhelpers.Completed, idhelpers.CompletionMetadataKey: idhelpers.Full}
	profile := driftProfile(completedFull, nil, []string{"read"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixes := DetectProfileDrift([]byte(manifests[tt.kind]), profile, tt.kind, tt.container, 0)
			if tt.wantPath == "" {
				require.Empty(t, fixes)
				return
			}

			rootFS := tt.wantPath + ".securityContext.readOnlyRootFilesystem"
			drop := tt.wantPath + ".securityContext.capabilities.drop"
			require.NotEmpty(t, fixes, "expected suggestions for %s", tt.wantPath)
			require.Equal(t, []FixSuggestion{
				{
					YamlExpression: "select(di==0)." + rootFS + " |= true",
					FixPath:        armotypes.FixPath{Path: rootFS, Value: "true"},
				},
				{
					YamlExpression: "select(di==0)." + drop + ` |= ["ALL"]`,
					FixPath:        armotypes.FixPath{Path: drop, Value: `["ALL"]`},
				},
			}, fixes)
		})
	}
}

func TestDetectProfileDrift_EvidencePolicy(t *testing.T) {
	completedFull := map[string]string{idhelpers.StatusMetadataKey: idhelpers.Completed, idhelpers.CompletionMetadataKey: idhelpers.Full}
	tests := []struct {
		name       string
		profile    *storagev1beta1.ContainerProfile
		wantRootfs bool
		wantDrop   bool
	}{
		{
			name:       "missing annotations keep existing behavior",
			profile:    driftProfile(nil, nil, nil),
			wantRootfs: true, wantDrop: true,
		},
		{
			name:       "completed/full with no write evidence keeps existing behavior",
			profile:    driftProfile(completedFull, nil, []string{"read", "write", "openat"}),
			wantRootfs: true, wantDrop: true,
		},
		{
			name:    "learning profile gets no absence-based suggestions",
			profile: driftProfile(map[string]string{idhelpers.StatusMetadataKey: idhelpers.Learning, idhelpers.CompletionMetadataKey: idhelpers.Partial}, nil, nil),
		},
		{
			name:    "completed/partial profile gets no absence-based suggestions",
			profile: driftProfile(map[string]string{idhelpers.StatusMetadataKey: idhelpers.Completed, idhelpers.CompletionMetadataKey: idhelpers.Partial}, nil, nil),
		},
		{
			name:    "incomplete status alone is enough",
			profile: driftProfile(map[string]string{idhelpers.StatusMetadataKey: idhelpers.Incomplete}, nil, nil),
		},
		{
			name:     "recorded filesystem-mutating syscall vetoes only rootfs",
			profile:  driftProfile(completedFull, nil, []string{"unlinkat"}),
			wantDrop: true,
		},
		{
			name:     "descriptor and mount mutations also veto rootfs",
			profile:  driftProfile(completedFull, nil, []string{"fallocate", "mount"}),
			wantDrop: true,
		},
		{
			name:     "syscall match is case-insensitive",
			profile:  driftProfile(completedFull, nil, []string{"Rename"}),
			wantDrop: true,
		},
		{
			name:     "incomplete profile with exercised capabilities keeps the unchanged non-empty branch",
			profile:  driftProfile(map[string]string{idhelpers.CompletionMetadataKey: idhelpers.Partial}, []string{"CHOWN"}, nil),
			wantDrop: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixes := DetectProfileDrift([]byte(driftTestManifest), tt.profile, "Pod", "app", 0)
			rootfs, drop := driftKinds(fixes)
			assert.Equal(t, tt.wantRootfs, rootfs, "readOnlyRootFilesystem suggestion")
			assert.Equal(t, tt.wantDrop, drop, "drop ALL suggestion")
		})
	}
}

// The non-empty capability branch compares against positive evidence and is
// left as it was, so a complete profile keeps getting SYS_ADMIN/NET_ADMIN drops.
func TestDetectProfileDrift_NonEmptyCapabilitiesUnchanged(t *testing.T) {
	profile := driftProfile(map[string]string{idhelpers.StatusMetadataKey: idhelpers.Completed, idhelpers.CompletionMetadataKey: idhelpers.Full}, []string{"CHOWN"}, nil)
	fixes := DetectProfileDrift([]byte(driftTestManifest), profile, "Pod", "app", 0)
	_, drop := driftKinds(fixes)
	assert.True(t, drop)
}

// A container that already drops ALL has no capability left to drop, whether
// or not the profile recorded one: both branches must leave its drop list alone.
func TestDetectProfileDrift_DropAllAlreadyPresent(t *testing.T) {
	manifest := driftTestManifest + `    securityContext:
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
        add: ["NET_BIND_SERVICE"]
`
	complete := map[string]string{idhelpers.StatusMetadataKey: idhelpers.Completed, idhelpers.CompletionMetadataKey: idhelpers.Full}

	for name, caps := range map[string][]string{
		"profile without capabilities":        nil,
		"profile with the capability it adds": {"NET_BIND_SERVICE"},
	} {
		t.Run(name, func(t *testing.T) {
			fixes := DetectProfileDrift([]byte(manifest), driftProfile(complete, caps, nil), "Pod", "app", 0)
			_, drop := driftKinds(fixes)
			assert.False(t, drop, "unexpected capabilities.drop suggestion: %v", fixes)
		})
	}
}

// The drop list keeps the capabilities the container already drops, in
// order, adds what the profile allows, and is written as a JSON list.
func TestDetectProfileDrift_DropListValue(t *testing.T) {
	manifest := driftTestManifest + `    securityContext:
      capabilities:
        drop: ["NET_RAW", "CHOWN"]
`
	complete := map[string]string{idhelpers.StatusMetadataKey: idhelpers.Completed, idhelpers.CompletionMetadataKey: idhelpers.Full}
	for name, tc := range map[string]struct {
		caps []string
		want string
	}{
		"profile without capabilities": {nil, `["CHOWN","NET_RAW","ALL"]`},
		"profile using CHOWN":          {[]string{"CHOWN"}, `["CHOWN","NET_ADMIN","NET_RAW","SYS_ADMIN"]`},
		"profile using SYS_ADMIN":      {[]string{"SYS_ADMIN"}, `["CHOWN","NET_ADMIN","NET_RAW"]`},
		"profile using both admin":     {[]string{"SYS_ADMIN", "NET_ADMIN"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, f := range DetectProfileDrift([]byte(manifest), driftProfile(complete, tc.caps, nil), "Pod", "app", 0) {
				if strings.HasSuffix(f.FixPath.Path, ".capabilities.drop") {
					got = append(got, f.FixPath.Value)
					assert.True(t, strings.HasSuffix(f.YamlExpression, " |= "+f.FixPath.Value), f.YamlExpression)
				}
			}
			if tc.want == "" {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, []string{tc.want}, got)
		})
	}
}

// A suppressed suggestion must not reach the application list of the CLI path.
func TestPrepareResourcesToFix_IncompleteProfileSuppressesDrift(t *testing.T) {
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
			failedControl("C-0057", "Privileged container",
				failedRuleWithFix("spec.containers[0].securityContext.privileged", "false")),
		},
	}}

	tests := []struct {
		name        string
		annotations map[string]string
		wantDrift   bool
	}{
		{name: "unannotated profile", wantDrift: true},
		{name: "learning profile", annotations: map[string]string{idhelpers.StatusMetadataKey: idhelpers.Learning}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := map[string]any{
				"metadata": map[string]any{
					"name":        "profile",
					"annotations": tt.annotations,
					"labels": map[string]string{
						"kubescape.io/workload-kind":           "Deployment",
						"kubescape.io/workload-name":           "demo",
						"kubescape.io/workload-namespace":      "default",
						"kubescape.io/workload-container-name": "app",
					},
				},
				"spec": map[string]any{"imageTag": "docker.io/library/nginx:latest"},
			}
			raw, err := json.Marshal(profile)
			require.NoError(t, err)
			profilePath := filepath.Join(t.TempDir(), "profile.json")
			require.NoError(t, os.WriteFile(profilePath, raw, 0o600))

			h := newHandlerForResources(dir, results, nil, false)
			h.fixInfo.ContainerProfilePath = profilePath
			h.containerProfile, err = loadContainerProfile(profilePath, h.controls)
			require.NoError(t, err)
			rtf := h.PrepareResourcesToFix(context.Background())

			require.Len(t, rtf, 1, "the control fix is still planned")
			var drift int
			for expression := range rtf[0].YamlExpressions {
				if strings.Contains(expression, "readOnlyRootFilesystem") || strings.Contains(expression, "capabilities.drop") {
					drift++
				}
			}
			if tt.wantDrift {
				assert.NotZero(t, drift)
			} else {
				assert.Zero(t, drift)
			}
		})
	}
}

func TestPrepareResourcesToFix_ProfileDriftKustomizeOverlayAndPreview(t *testing.T) {
	tmpDir := t.TempDir()
	overlayDir := filepath.Join(tmpDir, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	writeManifest(t, overlayDir, "deploy.yaml", `apiVersion: apps/v1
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
	writeManifest(t, overlayDir, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deploy.yaml
`)

	res := buildWorkloadResource(t, tmpDir, "overlay/deploy.yaml", "demo", "app", 0)
	res.Source = &reporthandling.Source{
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
		Path:                   tmpDir,
		RelativePath:           "overlay/deploy.yaml",
	}

	results := []resourcesresults.Result{{
		ResourceID:  res.GetID(),
		RawResource: res,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			// Unfixed control whose failedPath is covered by the profile's readOnlyRootFilesystem drift fix.
			failedControl("C-0017", "Immutable container filesystem", resourcesresults.ResourceAssociatedRule{
				Name:   "rule-readonly-rootfs",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{{
					FailedPath: "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem",
				}},
			}),
		},
	}}

	profile := map[string]any{
		"metadata": map[string]any{
			"name": "profile",
			"annotations": map[string]string{
				idhelpers.StatusMetadataKey:     idhelpers.Completed,
				idhelpers.CompletionMetadataKey: idhelpers.Full,
			},
			"labels": map[string]string{
				"kubescape.io/workload-kind":           "Deployment",
				"kubescape.io/workload-name":           "demo",
				"kubescape.io/workload-namespace":      "default",
				"kubescape.io/workload-container-name": "app",
			},
		},
		"spec": map[string]any{"imageTag": "docker.io/library/nginx:latest"},
	}
	raw, err := json.Marshal(profile)
	require.NoError(t, err)
	profilePath := filepath.Join(tmpDir, "profile.json")
	require.NoError(t, os.WriteFile(profilePath, raw, 0o600))

	h := newHandlerForResources(tmpDir, results, nil, false)
	h.fixInfo.ContainerProfilePath = profilePath
	h.containerProfile, err = loadContainerProfile(profilePath, h.controls)
	require.NoError(t, err)
	rtf := h.PrepareResourcesToFix(context.Background())
	require.Len(t, rtf, 1)

	for expr, fp := range rtf[0].YamlExpressions {
		assert.NotContains(t, fp.Path, "select(", "FixPath.Path for %q must be a structured YAML path", expr)
		assert.NotEmpty(t, fp.Value, "FixPath.Value for %q must not be empty", expr)
	}

	t.Setenv("NO_COLOR", "1")
	preview := h.formatExpectedChanges(rtf)
	assert.NotContains(t, preview, "|= true =", "dry-run preview must not render raw yq expression with empty value")
	assert.Contains(t, preview, "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem = true")

	assert.Equal(t, 1, h.fixedControlsCount, "profile drift fix should reconcile overlapping failed control")
	assert.Empty(t, h.unfixedControls)

	patchOut, err := h.BuildPatch(context.Background(), rtf)
	require.NoError(t, err, "BuildPatch on Kustomize overlay with container-profile drift must succeed")
	assert.Contains(t, patchOut.Patch, "readOnlyRootFilesystem")
	assert.Contains(t, patchOut.Patch, "ALL")
}

func TestPrepareResourcesToFix_ProfileDriftDoesNotWeakenPlannedDropAll(t *testing.T) {
	tmpDir := t.TempDir()
	overlayDir := filepath.Join(tmpDir, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	writeManifest(t, overlayDir, "deploy.yaml", `apiVersion: apps/v1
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
	writeManifest(t, overlayDir, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deploy.yaml
`)

	res := buildWorkloadResource(t, tmpDir, "overlay/deploy.yaml", "demo", "app", 0)
	res.Source = &reporthandling.Source{
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
		Path:                   tmpDir,
		RelativePath:           "overlay/deploy.yaml",
	}

	results := []resourcesresults.Result{{
		ResourceID:  res.GetID(),
		RawResource: res,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			failedControl("C-0046", "Insecure capabilities",
				failedRuleWithFix("spec.template.spec.containers[0].securityContext.capabilities.drop", `["ALL"]`)),
		},
	}}

	profile := map[string]any{
		"metadata": map[string]any{
			"name": "profile",
			"annotations": map[string]string{
				idhelpers.StatusMetadataKey:     idhelpers.Completed,
				idhelpers.CompletionMetadataKey: idhelpers.Full,
			},
			"labels": map[string]string{
				"kubescape.io/workload-kind":           "Deployment",
				"kubescape.io/workload-name":           "demo",
				"kubescape.io/workload-namespace":      "default",
				"kubescape.io/workload-container-name": "app",
			},
		},
		"spec": map[string]any{
			"imageTag":     "docker.io/library/nginx:latest",
			"capabilities": []string{"NET_ADMIN"},
		},
	}
	raw, err := json.Marshal(profile)
	require.NoError(t, err)
	profilePath := filepath.Join(tmpDir, "profile.json")
	require.NoError(t, os.WriteFile(profilePath, raw, 0o600))

	h := newHandlerForResources(tmpDir, results, nil, false)
	h.fixInfo.ContainerProfilePath = profilePath
	h.containerProfile, err = loadContainerProfile(profilePath, h.controls)
	require.NoError(t, err)
	rtf := h.PrepareResourcesToFix(context.Background())
	require.Len(t, rtf, 1)

	patchOut, err := h.BuildPatch(context.Background(), rtf)
	require.NoError(t, err)
	assert.Contains(t, patchOut.Patch, "ALL")
	assert.NotContains(t, patchOut.Patch, "SYS_ADMIN", "profile drift must not overwrite planned capabilities.drop: [\"ALL\"]")
}

func TestPrepareResourcesToFix_ProfileDropAllSurvivesIndexedControlFix(t *testing.T) {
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
	res := buildWorkloadResource(t, dir, "deploy.yaml", "demo", "app", 0)
	const dropPath = "spec.template.spec.containers[0].securityContext.capabilities.drop"
	results := []resourcesresults.Result{{
		ResourceID:  res.GetID(),
		RawResource: res,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			failedControl("C-0046", "Insecure capabilities", failedRuleWithFix(dropPath+"[0]", "NET_RAW")),
		},
	}}
	h := newHandlerForResources(dir, results, nil, false)
	h.containerProfile = driftProfile(map[string]string{
		idhelpers.StatusMetadataKey:     idhelpers.Completed,
		idhelpers.CompletionMetadataKey: idhelpers.Full,
	}, nil, nil)
	h.containerProfile.Labels = map[string]string{"kubescape.io/workload-container-name": "app"}

	ctx := context.Background()
	plan := h.PrepareResourcesToFix(ctx)
	require.Len(t, plan, 1)
	for _, fix := range plan[0].YamlExpressions {
		assert.NotEqual(t, dropPath+"[0]", fix.Path, "drop ALL already covers the indexed edit")
	}

	count, errs := h.ApplyChanges(ctx, plan)
	require.Empty(t, errs)
	require.Equal(t, 1, count)
	got, err := os.ReadFile(manifest)
	require.NoError(t, err)
	assert.Contains(t, string(got), "drop:")
	assert.Contains(t, string(got), "- ALL")
	assert.NotContains(t, string(got), "NET_RAW")
}

func TestPrepareResourcesToFix_ProfileDropListKeepsIndexedControlFix(t *testing.T) {
	// C-0211's drop-capability-netraw writes drop[count(drop)] = NET_RAW. A
	// completed profile that saw some capabilities writes the whole list with
	// SYS_ADMIN and NET_ADMIN added; expressions run in sorted order, so the
	// element write used to land on an entry of that list and replace it.
	const dropPath = "spec.template.spec.containers[0].securityContext.capabilities.drop"
	for name, tc := range map[string]struct {
		existing       []any
		fixPath, value string
		want           []string
	}{
		"no drop list":             {nil, dropPath + "[0]", "NET_RAW", []string{"NET_ADMIN", "NET_RAW", "SYS_ADMIN"}},
		"existing drop list":       {[]any{"CHOWN"}, dropPath + "[1]", "NET_RAW", []string{"CHOWN", "NET_ADMIN", "NET_RAW", "SYS_ADMIN"}},
		"capability already added": {nil, dropPath + "[0]", "SYS_ADMIN", []string{"NET_ADMIN", "SYS_ADMIN"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			body := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n  namespace: default\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx\n"
			if tc.existing != nil {
				body += "          securityContext:\n            capabilities:\n              drop: [CHOWN]\n"
			}
			manifest := writeManifest(t, dir, "deploy.yaml", body)
			res := buildWorkloadResource(t, dir, "deploy.yaml", "demo", "app", 0)
			if tc.existing != nil {
				// The scanned object has what the file has.
				container := res.Object.(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
				container["securityContext"] = map[string]any{"capabilities": map[string]any{"drop": tc.existing}}
			}
			results := []resourcesresults.Result{{
				ResourceID:  res.GetID(),
				RawResource: res,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					failedControl("C-0211", "Apply Security Context to Your Pods and Containers", failedRuleWithFix(tc.fixPath, tc.value)),
				},
			}}
			h := newHandlerForResources(dir, results, nil, true)
			h.containerProfile = driftProfile(map[string]string{
				idhelpers.StatusMetadataKey:     idhelpers.Completed,
				idhelpers.CompletionMetadataKey: idhelpers.Full,
			}, []string{"NET_BIND_SERVICE"}, nil)
			h.containerProfile.Labels = map[string]string{"kubescape.io/workload-container-name": "app"}

			ctx := context.Background()
			plan := h.PrepareResourcesToFix(ctx)
			require.Len(t, plan, 1)
			for _, fix := range plan[0].YamlExpressions {
				assert.NotEqual(t, tc.fixPath, fix.Path, "the element write is merged into the profile's list")
			}
			_, errs := h.ApplyChanges(ctx, plan)
			require.Empty(t, errs)
			got, err := os.ReadFile(manifest)
			require.NoError(t, err)
			var doc struct {
				Spec struct {
					Template struct {
						Spec struct {
							Containers []struct {
								SecurityContext struct {
									Capabilities struct {
										Drop []string `yaml:"drop"`
									} `yaml:"capabilities"`
								} `yaml:"securityContext"`
							} `yaml:"containers"`
						} `yaml:"spec"`
					} `yaml:"template"`
				} `yaml:"spec"`
			}
			require.NoError(t, yaml.Unmarshal(got, &doc), string(got))
			require.Len(t, doc.Spec.Template.Spec.Containers, 1)
			assert.Equal(t, tc.want, doc.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Drop, string(got))
		})
	}
}
