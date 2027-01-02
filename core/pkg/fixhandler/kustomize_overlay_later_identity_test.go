package fixhandler

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// checkLaterPatch applies a readOnlyRootFilesystem fix to the app container, which
// has this index in the rendered resource, and compares the outcome with what Kustomize renders afterwards.
func checkLaterPatch(t *testing.T, root, dir string, index int, refuse bool) {
	t.Helper()
	apply := func() (int, []error) {
		count, errs := fixOverlayPathFrom(t, root, dir, "base/deployment.yaml",
			fmt.Sprintf("spec.template.spec.containers[%d].securityContext.readOnlyRootFilesystem", index))
		app := overlayContainersByName(t, renderOverlay(t, dir))["app"]
		ctx, _ := app["securityContext"].(map[string]interface{})
		t.Logf("applied=%d errors=%v rendered readOnlyRootFilesystem=%v", count, errs, ctx["readOnlyRootFilesystem"])
		if count > 0 {
			require.Equal(t, true, ctx["readOnlyRootFilesystem"], "the fix is reported as applied, but the rendered field is not set")
		}
		return count, errs
	}
	if refuse {
		requireRefused(t, dir, apply)
		return
	}
	count, errs := apply()
	require.Empty(t, errs)
	require.Equal(t, 1, count)
}

func TestLaterOverlayIndexSpelling(t *testing.T) {
	const containers = "/spec/template/spec/containers/"
	const removeLast = "- {op: remove, path: " + containers + "-1/securityContext}"
	replaceWithName := func(fieldPath string, create bool) string {
		return "replacements:\n- source: {kind: Deployment, fieldPath: metadata.name}\n  targets:\n" +
			fmt.Sprintf("  - {select: {kind: Deployment}, fieldPaths: [%q], options: {create: %t}}\n", fieldPath, create)
	}
	for _, tc := range []struct {
		name, patch               string
		replacement               string
		index                     int
		sidecar, refuse, existing bool
	}{
		{name: "leading zero", patch: "- {op: remove, path: " + containers + "00/securityContext}", refuse: true},
		{name: "plus sign", patch: "- {op: remove, path: " + containers + "+0/securityContext}", refuse: true},
		{name: "negative index", patch: "- {op: remove, path: " + containers + "-1/securityContext}", refuse: true},
		{name: "negative index of the first of two", patch: "- {op: remove, path: " + containers + "-2/securityContext}", sidecar: true, refuse: true},
		{name: "move from a negative index", patch: "- {op: move, from: " + containers + "-1/securityContext, path: " + containers + "-1/previous}", refuse: true},
		{name: "replace at a leading zero", patch: "- {op: replace, path: " + containers + "00/securityContext, value: {runAsUser: 1}}", refuse: true},
		{name: "insertion before a negative index", patch: "- {op: add, path: " + containers + "-2, value: {name: first, image: busybox}}\n- {op: remove, path: " + containers + "1/securityContext}", index: 1, refuse: true},

		{name: "negative index before a replacement adds a container", patch: removeLast, replacement: "spec.template.spec.containers.[name=extra].image", refuse: true},
		{name: "negative index before a replacement adds a container by index", patch: removeLast, replacement: "spec.template.spec.containers.1.name", refuse: true},

		{name: "negative index before a replacement of an annotation", patch: removeLast, replacement: "spec.template.metadata.annotations.note", sidecar: true},
		{name: "negative index before a replacement in the other container", patch: removeLast, replacement: "spec.template.spec.containers.1.image", existing: true, sidecar: true},
		{name: "negative index of another container", patch: "- {op: remove, path: " + containers + "-1/securityContext}", sidecar: true},
		{name: "negative index after a numeric map key is removed", patch: "- {op: add, path: /spec/template/metadata, value: {annotations: {\"0\": old}}}\n- {op: remove, path: /spec/template/metadata/annotations/0}\n- {op: remove, path: " + containers + "-1/securityContext}", sidecar: true},
		{name: "negative index after another list changes", patch: "- {op: add, path: /spec/template/spec/tolerations, value: []}\n- {op: add, path: /spec/template/spec/tolerations/-, value: {operator: Exists}}\n- {op: remove, path: " + containers + "-1/securityContext}", sidecar: true},
		{name: "leading zero of another container", patch: "- {op: remove, path: " + containers + "01/securityContext}", sidecar: true},
		{name: "another field at a negative index", patch: "- {op: remove, path: " + containers + "-1/image}"},
		{name: "append at a negative index", patch: "- {op: add, path: " + containers + "-1, value: {name: last, image: busybox}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := "patchesJson6902:\n- target: {group: apps, version: v1, kind: Deployment, name: my-app}\n  patch: |-\n    " +
				strings.ReplaceAll(tc.patch, "\n", "\n    ") + "\n"
			if tc.replacement != "" {
				fields += replaceWithName(tc.replacement, !tc.existing)
			}
			root, dir := writeOverlay(t, fields, nil)
			base := overlayContainersBase
			if tc.sidecar {
				base += "        - name: sidecar\n          image: busybox\n          securityContext: {runAsUser: 1}\n"
			}
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			checkLaterPatch(t, root, dir, tc.index, tc.refuse)
		})
	}
}

func TestLaterOverlayNumericMapKey(t *testing.T) {
	root, dir := writeOverlay(t, `patchesJson6902:
- target: {group: apps, version: v1, kind: Deployment, name: my-app}
  patch: |-
    - {op: remove, path: /spec/template/metadata/annotations/00}
`, nil)
	base := strings.Replace(overlayContainersBase, "  template:\n", "  template:\n    metadata:\n      annotations: {\"0\": old, \"00\": old}\n", 1)
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))

	count, errs := fixOverlayValueFrom(t, root, dir, "base/deployment.yaml", `spec.template.metadata.annotations."0"`, "updated")
	require.Empty(t, errs)
	require.Equal(t, 1, count)
	require.Equal(t, map[string]interface{}{"0": "updated"}, valueAt(renderOverlay(t, dir), "spec.template.metadata.annotations"))
}

func TestLaterOverlayIntermediateName(t *testing.T) {
	patch := func(name string, ops ...string) string {
		return "- target: {kind: Deployment, name: " + name + "}\n  patch: |-\n    - " + strings.Join(ops, "\n    - ") + "\n"
	}
	rename := func(from, to string) string {
		return patch(from, "{op: replace, path: /metadata/name, value: "+to+"}")
	}
	remove := func(name string) string {
		return patch(name, "{op: remove, path: /spec/template/spec/containers/0/securityContext}")
	}
	insert := func(name string) string {
		return patch(name, "{op: add, path: /spec/template/spec/containers/0, value: {name: first, image: busybox}}")
	}
	unlabeled := func(entry string) string {
		return strings.Replace(entry, "kind: Deployment,", "kind: Deployment, labelSelector: missing=yes,", 1)
	}
	inNamespace := func(namespace, entry string) string {
		return strings.Replace(entry, "kind: Deployment,", "kind: Deployment, namespace: "+namespace+",", 1)
	}
	labeled := func(entry string) string {
		return strings.Replace(entry, "kind: Deployment,", "kind: Deployment, labelSelector: tier=web,", 1)
	}
	for _, tc := range []struct {
		name, fields, entries string
		refuse                bool
	}{
		{name: "removal between two renames", entries: rename("my-app", "temp") + remove("temp") + rename("temp", "my-app"), refuse: true},
		{name: "removal after a chain of renames", entries: rename("my-app", "one") + rename("one", "two") + remove("two") + rename("two", "my-app"), refuse: true},
		{name: "prefixed name before a rename", fields: "namePrefix: dev-\n", entries: remove("dev-my-app") + rename("dev-my-app", "renamed"), refuse: true},

		{name: "removal before the name is given", entries: remove("temp") + rename("my-app", "temp") + rename("temp", "my-app")},
		{name: "removal after the name is gone", entries: rename("my-app", "temp") + rename("temp", "my-app") + remove("temp")},
		{name: "removal between two renames that the labels select", entries: labeled(rename("my-app", "temp")) + remove("temp") + labeled(rename("temp", "my-app")), refuse: true},

		{name: "prefixed name before the prefix is removed", fields: "namePrefix: dev-\n", entries: remove("dev-my-app") + rename("dev-my-app", "my-app"), refuse: true},
		{name: "insertion before the final name is given", entries: rename("my-app", "one") + insert("my-app-two") + patch("my-app",
			"{op: remove, path: /spec/template/spec/containers/0/securityContext}", "{op: replace, path: /metadata/name, value: my-app-two}"), fields: "nameSuffix: -two\n", refuse: true},
		{name: "insertion in a namespace that may not apply", entries: patch("my-app", "{op: replace, path: /metadata/namespace, value: staging}", "{op: replace, path: /metadata/namespace, value: prod}") +
			inNamespace("staging", insert("my-app")) + remove("my-app"), refuse: true},
		{name: "rename selected by an intermediate namespace", entries: patch("my-app", "{op: replace, path: /metadata/namespace, value: staging}") + inNamespace("staging", rename("my-app", "temp")) + remove("temp") +
			patch("temp", "{op: replace, path: /metadata/name, value: my-app}", "{op: replace, path: /metadata/namespace, value: prod}"), refuse: true},
		{name: "removal selected by an intermediate namespace", entries: patch("my-app", "{op: replace, path: /metadata/namespace, value: staging}") + inNamespace("staging", remove("my-app")) +
			patch("my-app", "{op: replace, path: /metadata/namespace, value: prod}"), refuse: true},

		{name: "removal after the name is gone with matching labels", entries: labeled(rename("my-app", "temp")) + labeled(rename("temp", "my-app")) + remove("temp")},
		{name: "removal after the name is gone with a matching namespace", entries: inNamespace("prod", rename("my-app", "temp")) + inNamespace("prod", rename("temp", "my-app")) + remove("temp")},
		{name: "prefixed name after the prefix is removed", fields: "namePrefix: dev-\n", entries: rename("dev-my-app", "my-app") + remove("dev-my-app")},
		{name: "copy of the namespace", entries: patch("my-app", "{op: copy, from: /metadata/namespace, path: /metadata/labels/copied}") + inNamespace("other", remove("my-app"))},
		{name: "rename in another namespace", entries: inNamespace("other", rename("my-app", "temp")) + remove("temp")},
		{name: "rename that the labels exclude", entries: unlabeled(rename("my-app", "temp")) + remove("temp")},
		{name: "rename that the labels exclude in a chain", entries: unlabeled(rename("my-app", "one")) + rename("one", "two") + remove("two")},
		{name: "rename of another resource", entries: rename("other", "temp") + remove("temp")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, dir := writeOverlay(t, tc.fields+"patchesJson6902:\n"+tc.entries, nil)
			base := strings.Replace(overlayContainersBase, "  name: my-app", "  name: my-app\n  namespace: prod\n  labels: {tier: web}", 1)
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			checkLaterPatch(t, root, dir, 0, tc.refuse)
		})
	}
}
