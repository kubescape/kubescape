package fixhandler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// replacementBase holds the app container that every test below fixes, and a
// sidecar next to it.
const replacementBase = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app
  namespace: prod
  labels:
    tier: web
  annotations:
    owner: me
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            runAsUser: 1000
        - name: sidecar
          image: busybox
          securityContext:
            runAsUser: 1000
`

const replacementSource = `apiVersion: v1
kind: ConfigMap
metadata:
  name: source
  annotations:
    config.kubernetes.io/local-config: "true"
securityContext:
  runAsUser: 7
value: other
`

// replaceField returns a list entry for replacements that copies a field of the
// source to every resource the target (select, and reject if any) allows.
func replaceField(from, target, to string) string {
	return `  - source:
      kind: ConfigMap
      name: source
      fieldPath: ` + from + `
    targets:
      - ` + strings.ReplaceAll(target, "\n", "\n        ") + `
        fieldPaths:
          - '` + to + `'
`
}

func utf16LE(s string) string {
	out := "\xff\xfe"
	for _, b := range []byte(s) {
		out += string([]byte{b, 0})
	}
	return out
}

type replacementCase struct {
	name    string
	overlay string            // fields of the overlay, the replacements included
	base    string            // the base manifest, replacementBase if empty
	files   map[string]string // more files, relative to the overlay
	hit     bool              // Kustomize lets the replacement write the app container
	refused bool
}

func runReplacementCases(t *testing.T, cases []replacementCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			require.False(t, tt.hit && !tt.refused, "a fix that a replacement overwrites must be refused")
			root, overlayDir := writeOverlay(t, "  - source.yaml\n"+tt.overlay, map[string]string{"source.yaml": replacementSource})
			base := tt.base
			if base == "" {
				base = replacementBase
			}
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			for name, content := range tt.files {
				path := filepath.Join(overlayDir, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
				require.NoError(t, os.WriteFile(path, []byte(content), 0600))
			}

			securityContext := func() map[string]interface{} {
				containers := findContainersInObject(renderOverlay(t, overlayDir), "containers")
				return containers[0].(map[string]interface{})["securityContext"].(map[string]interface{})
			}
			require.Equal(t, tt.hit, securityContext()["runAsUser"] == 7, "what Kustomize does with the replacement")

			fix := func() (int, []error) {
				return fixOverlayPath(t, root, overlayDir, "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
			}
			if tt.refused {
				requireRefused(t, overlayDir, fix)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			assert.Equal(t, map[string]interface{}{"runAsUser": 1000, "readOnlyRootFilesystem": true}, securityContext())
		})
	}
}

func TestApplyKustomizeOverlay_ReplacementOfAnotherContainer(t *testing.T) {
	const sel = "select: {kind: Deployment, name: my-app}"
	field := func(element string) string {
		return "replacements:\n" + replaceField("securityContext", sel, "spec.template.spec.containers."+element+".securityContext")
	}
	rename := func(from, to string) string { return strings.Replace(replacementBase, "name: "+from+"\n", to, 1) }
	runReplacementCases(t, []replacementCase{
		{name: "other name", overlay: field("[name=sidecar]")},
		{name: "other name, anchored", overlay: field("[name=^sidecar$]")},
		{name: "other index", overlay: field("1")},
		{name: "same name", overlay: field("[name=app]"), hit: true, refused: true},
		{name: "same index", overlay: field("0"), hit: true, refused: true},
		{name: "every container", overlay: field("*"), hit: true, refused: true},
		{name: "another field than the name", overlay: field("[image=nginx]"), hit: true, refused: true},
		{name: "a pattern", overlay: field("[name=.p]"), hit: true, refused: true},
		{name: "a pattern for the sidecar", overlay: field("[name=side.*]"), refused: true},
		{name: "a part of the name", overlay: field("[name=pp]"), hit: true, refused: true},
		{name: "a part of the name, anchored", overlay: field("[name=^app$]"), base: strings.Replace(rename("app", "name: my-proxy\n"), "name: sidecar\n", "name: app\n", 1)},

		// Kustomize compares the name together with its comment.
		{name: "name in a comment", overlay: field("[name=sidecar]"), base: rename("app", "name: app # not the sidecar\n"), hit: true, refused: true},
		{name: "name at the end of a comment", overlay: field("[name=sidecar$]"), base: rename("app", "name: app # not the sidecar\n"), hit: true, refused: true},
		{name: "name in a comment, anchored", overlay: field("[name=^sidecar$]"), base: rename("app", "name: app # not the sidecar\n")},
		{name: "name in the comment of a quoted patch", hit: true, refused: true, overlay: field("[name=sidecar]"),
			files: map[string]string{"../../base/kustomization.yaml": "resources: [deployment.yaml]\npatches:\n  - patch: \"apiVersion: apps/v1\\nkind: Deployment\\nmetadata: {name: my-app, namespace: prod}\\nspec:\\n  template:\\n    spec:\\n      containers:\\n        - name: app \\u0023 not the sidecar\\n          image: nginx\\n\"\n"}},
		{name: "name in a comment, UTF-16", overlay: field("[name=sidecar]"), base: utf16LE(rename("app", "name: app # not the sidecar\n")), hit: true, refused: true},
		{name: "another comment", overlay: field("[name=sidecar]"), base: rename("app", "name: app # serves the site\n")},
		{name: "name in the comment of an inline patch", hit: true, refused: true, overlay: `patches:
  - patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: my-app
        namespace: prod
      spec:
        template:
          spec:
            containers:
              - name: app # not the sidecar
                image: nginx
` + field("[name=sidecar]")},

		// The replacement ran before the name got its rendered value.
		{name: "another replacement renames the container", hit: true, refused: true,
			overlay: field("[name=app]") + replaceField("value", sel, "spec.template.spec.containers.[name=app].name")},
		{name: "another replacement renames a container of another resource",
			overlay: field("[name=sidecar]") + replaceField("value", "select: {kind: Deployment, name: site}", "spec.template.spec.containers.[name=app].name"),
			files:   map[string]string{"source.yaml": replacementSource + "---\n" + strings.Replace(replacementBase, "my-app", "site", 1)}},
		{name: "a transformer renames the container", hit: true, refused: true,
			overlay: field("[name=app]") + "transformers:\n  - rename.yaml\n",
			files: map[string]string{"rename.yaml": `apiVersion: builtin
kind: PatchTransformer
metadata:
  name: rename
target:
  kind: Deployment
patch: '[{"op": "replace", "path": "/spec/template/spec/containers/0/name", "value": "web"}]'
`}},
	})
}

func TestApplyKustomizeOverlay_ReplacementOfAnotherResource(t *testing.T) {
	const path = "spec.template.spec.containers.*.securityContext"
	// The staging resource keeps the replacement busy, as in a real overlay.
	other := map[string]string{"source.yaml": replacementSource + "---\n" + strings.NewReplacer("namespace: prod", "namespace: staging", "tier: web", "tier: db", "owner: me", "owner: you").Replace(replacementBase)}
	target := func(target string) string {
		return "replacements:\n" + replaceField("securityContext", target, path)
	}
	sel := func(limit string) string {
		return target("select: {kind: Deployment, name: my-app, " + limit + "}")
	}
	reject := func(reject string) string { return target("select: {kind: Deployment}\nreject: [" + reject + "]") }
	setNamespace := func(field string) string {
		return field + `:
  - target: {version: v1, kind: Deployment, name: my-app, namespace: staging}
    patch: '[{"op": "replace", "path": "/metadata/namespace", "value": "prod"}]'
`
	}
	staging := strings.Replace(replacementBase, "namespace: prod", "namespace: staging", 1)
	noNamespace := strings.Replace(replacementBase, "  namespace: prod\n", "", 1)
	const baseKust = "../../base/kustomization.yaml"
	runReplacementCases(t, []replacementCase{
		{name: "other namespace", overlay: sel("namespace: staging"), files: other},
		{name: "same namespace", overlay: sel("namespace: prod"), hit: true, refused: true},
		{name: "namespace pattern", overlay: sel("namespace: staging|prod"), hit: true, refused: true},
		{name: "part of the namespace", overlay: sel("namespace: pro"), files: other},
		{name: "no namespace is not compared", overlay: sel("namespace: staging"), base: noNamespace, refused: true, files: other},
		{name: "default namespace of a renamed resource", overlay: "namePrefix: x-\n" + sel("namespace: default"), base: noNamespace, hit: true, refused: true},
		{name: "renamed, other namespace", overlay: "namePrefix: x-\n" + sel("namespace: staging")},

		// Kustomize still selects a namespace the resource had before.
		{name: "moved by the overlay", overlay: "namespace: prod\n" + sel("namespace: staging"), base: staging, hit: true, refused: true},
		{name: "moved by a base", overlay: sel("namespace: staging"), base: staging, hit: true, refused: true,
			files: map[string]string{baseKust: "namespace: prod\nresources: [deployment.yaml]\n"}},
		{name: "moved by a base of the base", overlay: sel("namespace: staging"), base: staging, hit: true, refused: true,
			files: map[string]string{baseKust: "resources: [inner]\n", "../../base/inner/deployment.yaml": staging, "../../base/inner/kustomization.yml": "namespace: prod\nresources: [deployment.yaml]\n"}},
		{name: "moved by a component", overlay: "components: [move]\n" + sel("namespace: staging"), base: staging, hit: true, refused: true,
			files: map[string]string{"move/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nnamespace: prod\n"}},
		{name: "moved by a patch", overlay: setNamespace("patches") + sel("namespace: staging"), base: staging, hit: true, refused: true},
		{name: "moved by a patch file of a base", overlay: sel("namespace: staging"), base: staging, hit: true, refused: true,
			files: map[string]string{baseKust: "resources: [deployment.yaml]\npatches:\n  - path: move.json\n    target: {kind: Deployment}\n", "../../base/move.json": `[{"op": "add", "path": "/metadata", "value": {"name": "my-app", "namespace": "prod"}}]`}},
		{name: "moved by a later replacement", overlay: sel("namespace: staging") + strings.Replace(replaceField("value", "select: {kind: Deployment, name: my-app}", "metadata.namespace"), "value", "metadata.labels.to", 1), base: staging, hit: true, refused: true,
			files: map[string]string{"source.yaml": strings.Replace(replacementSource, "  name: source\n", "  name: source\n  labels:\n    to: prod\n", 1)}},
		{name: "moved before, by its own annotations", overlay: sel("namespace: staging"), hit: true, refused: true,
			base: strings.Replace(replacementBase, "owner: me", "internal.config.kubernetes.io/previousNames: my-app\n    internal.config.kubernetes.io/previousNamespaces: staging\n    internal.config.kubernetes.io/previousKinds: Deployment", 1)},
		{name: "moved before, by escaped annotations", overlay: sel("namespace: staging"), hit: true, refused: true,
			base: strings.Replace(replacementBase, "owner: me", `"internal.config.kubernetes.\u0069o/previousNames": my-app`+"\n"+`    "internal.config.kubernetes.\u0069o/previousNamespaces": staging`+"\n"+`    "internal.config.kubernetes.\u0069o/previousKinds": Deployment`, 1)},
		{name: "a base patch for another field", overlay: sel("namespace: staging"),
			files: map[string]string{baseKust: "resources: [deployment.yaml]\npatches:\n  - path: replicas.json\n    target: {kind: Deployment}\n", "../../base/replicas.json": `[{"op": "add", "path": "/spec/replicas", "value": 2}]`}},

		// Nothing proves the match if a part of the build is not known.
		{name: "a field of the base is not known", overlay: sel("namespace: staging"), refused: true,
			files: map[string]string{baseKust: "resources: [deployment.yaml]\nbuildMetadata: [managedByLabel]\n"}},

		{name: "other group", overlay: sel("group: batch")},
		{name: "part of the group", overlay: sel("group: app")},
		{name: "same group", overlay: sel("group: apps"), hit: true, refused: true},
		{name: "other version", overlay: sel("version: v1beta1")},
		{name: "version before a later replacement", base: strings.Replace(replacementBase, "apps/v1", "apps/v1beta2", 1), hit: true, refused: true,
			overlay: sel("version: v1beta2") + replaceField("metadata.labels.to", "select: {kind: Deployment, name: my-app}", "apiVersion"),
			files:   map[string]string{"source.yaml": strings.Replace(replacementSource, "  name: source\n", "  name: source\n  labels:\n    to: apps/v1\n", 1)}},
		{name: "reject the kind of a later replacement", base: strings.Replace(replacementBase, "kind: Deployment", "kind: StatefulSet", 1), hit: true, refused: true,
			overlay: target("select: {name: my-app}\nreject: [{kind: Deployment}]") + replaceField("metadata.labels.to", "select: {name: my-app}", "kind"),
			files:   map[string]string{"source.yaml": strings.Replace(replacementSource, "  name: source\n", "  name: source\n  labels:\n    to: Deployment\n", 1)}},
		{name: "same version", overlay: sel("version: v1"), hit: true, refused: true},
		{name: "group pattern", overlay: sel("namespace: staging, group: app|batch")},

		{name: "other label", overlay: sel("labelSelector: tier=db"), files: other},
		{name: "same label", overlay: sel("labelSelector: tier=web"), hit: true, refused: true},
		{name: "label set by the overlay", overlay: "labels: [{pairs: {tier: new}}]\n" + sel("labelSelector: tier=new"), hit: true, refused: true},
		{name: "label before the overlay", overlay: "labels: [{pairs: {tier: new}}]\n" + sel("labelSelector: tier=web")},
		{name: "label changed by a later replacement", hit: true, refused: true,
			overlay: sel("labelSelector: tier=web") + replaceField("value", "select: {kind: Deployment, name: my-app}", "metadata.labels.tier")},
		{name: "other annotation", overlay: sel("annotationSelector: owner=you"), files: other},
		{name: "same annotation", overlay: sel("annotationSelector: owner=me"), hit: true, refused: true},
		{name: "annotation that Kustomize removes", overlay: "namePrefix: x-\nreplacements:\n  - path: limit.yaml\n", hit: true, refused: true,
			files: map[string]string{"limit.yaml": strings.TrimPrefix(sel("annotationSelector: internal.config.kubernetes.io/previousNames"), "replacements:\n")}},

		{name: "reject the name", overlay: reject("{name: my-app}")},
		{name: "reject the namespace", overlay: reject("{namespace: prod}"), files: other},
		{name: "reject a part of the name", overlay: reject("{name: my}"), hit: true, refused: true},
		{name: "reject the other namespace", overlay: reject("{namespace: staging}"), files: other, hit: true, refused: true},
		{name: "reject the label", overlay: reject("{labelSelector: tier=web}")},
		{name: "reject the other label", overlay: reject("{labelSelector: tier=db}"), files: other, hit: true, refused: true},
		{name: "reject the name with the other label", overlay: reject("{name: my-app, labelSelector: tier=db}")},
		{name: "reject the other name with the label", overlay: reject("{name: site, labelSelector: tier=web}")},
		{name: "one of two rejects", overlay: reject("{name: site}, {name: my-app}")},
		{name: "reject an annotation that Kustomize removes", overlay: reject("{annotationSelector: '!internal.config.kubernetes.io/previousNames'}"), hit: false, refused: true},
	})
}

// Kustomize still selects the name and the kind a resource had before a patch or
// a later replacement changed them.
func TestApplyKustomizeOverlay_ReplacementSelectsOldIdentity(t *testing.T) {
	const (
		path        = "spec.template.spec.containers.*.securityContext"
		baseKust    = "../../base/kustomization.yaml"
		inner       = "../../base/inner/"
		setName     = `[{"op": "replace", "path": "/metadata/name", "value": "my-app"}]`
		setReplicas = `[{"op": "add", "path": "/spec/replicas", "value": 2}]`
		setKind     = `[{"op": "replace", "path": "/kind", "value": "Deployment"}]`
		patched     = "apiVersion: apps/v1\n      kind: Deployment\n      metadata: {name: my-app, namespace: prod}\n"
	)
	legacy := strings.Replace(replacementBase, "name: my-app", "name: legacy", 1)
	replicaSet := strings.Replace(replacementBase, "kind: Deployment", "kind: ReplicaSet", 1)
	source := func(field, value string) string {
		return strings.Replace(replacementSource, "value: other", field+": "+value, 1)
	}
	sel := func(target string) string {
		return "replacements:\n" + replaceField("securityContext", "select: {"+target+"}", path)
	}
	base := func(fields string) map[string]string {
		return map[string]string{baseKust: "resources: [deployment.yaml]\n" + fields}
	}
	patches := func(target, patch string) string {
		return "patches:\n  - target: {kind: " + target + "}\n    patch: '" + patch + "'\n"
	}
	old := func(manifest string) string {
		const previous = "    internal.config.kubernetes.io/previous"
		return strings.Replace(manifest, "    owner: me\n", previous+"Names: legacy\n"+previous+"Kinds: Deployment\n"+previous+"Namespaces: prod\n", 1)
	}
	runReplacementCases(t, []replacementCase{
		{name: "renamed by a base", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true, files: base(patches("Deployment", setName))},
		{name: "renamed by a merge patch of a base", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: base("patches:\n  - target: {kind: Deployment}\n    options: {allowNameChange: true}\n    patch: |-\n      " + patched)},
		{name: "renamed by a patch file of a base", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: map[string]string{baseKust: "resources: [deployment.yaml]\npatches:\n  - {path: rename.json, target: {kind: Deployment}}\n", "../../base/rename.json": setName}},
		{name: "renamed by a base of the base", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: map[string]string{baseKust: "resources: [inner]\n", inner + "deployment.yaml": legacy, inner + "kustomization.yaml": "resources: [deployment.yaml]\n" + patches("Deployment", setName)}},
		{name: "renamed by a component", overlay: "components: [rename]\n" + sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: map[string]string{"rename/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n" + patches("Deployment", setName)}},
		{name: "renamed by a base that is not fully known", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: base("buildMetadata: [managedByLabel]\nsortOptions: {order: fifo}\n" + patches("Deployment", setName))},
		{name: "renamed by a base that is not read to the end", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: base("# internal.config.kubernetes.io\n" + patches("Deployment", setName))},
		{name: "renamed before, says the manifest", overlay: sel("name: legacy"), hit: true, refused: true,
			base: old(replacementBase)},
		{name: "renamed before, says a patch file", overlay: sel("name: legacy"), hit: true, refused: true,
			files: map[string]string{baseKust: "resources: [deployment.yaml]\npatches: [{path: old.yaml, target: {kind: Deployment}}]\n", "../../base/old.yaml": strings.Split(old(replacementBase), "spec:")[0]}},
		{name: "renamed by a later replacement", base: legacy, hit: true, refused: true,
			overlay: sel("name: legacy") + replaceField("to", "select: {kind: Deployment}", "metadata.name"),
			files:   map[string]string{"source.yaml": source("to", "my-app")}},
		{name: "renamed by a replacement of a base", overlay: sel("name: legacy"), base: legacy, hit: true, refused: true,
			files: map[string]string{baseKust: "resources: [deployment.yaml, to.yaml]\n" + patches("Deployment", setReplicas) +
				"replacements:\n" + strings.Replace(replaceField("to", "select: {kind: Deployment}", "metadata.name"), "name: source", "name: to", 1),
				"../../base/to.yaml": strings.Replace(source("to", "my-app"), "name: source", "name: to", 1)}},

		{name: "kind changed by a base", overlay: sel("kind: ReplicaSet"), base: replicaSet, hit: true, refused: true, files: base(patches("ReplicaSet", setKind))},
		{name: "kind changed by a merge patch of a base", overlay: sel("kind: ReplicaSet"), base: replicaSet, hit: true, refused: true,
			files: base("patches:\n  - target: {kind: ReplicaSet}\n    options: {allowKindChange: true}\n    patch: |-\n      " + patched)},
		{name: "kind changed by a later replacement", base: replicaSet, hit: true, refused: true,
			overlay: sel("kind: ReplicaSet") + replaceField("to", "select: {name: my-app}", "kind"),
			files:   map[string]string{"source.yaml": source("to", "Deployment")}},

		{name: "name and kind changed by later replacements", base: strings.Replace(legacy, "kind: Deployment", "kind: ReplicaSet", 1), hit: true, refused: true,
			// The patch makes Kustomize remember the first identity.
			overlay: sel("kind: ReplicaSet, name: legacy") + replaceField("to", "select: {name: legacy}", "kind") + replaceField("name", "select: {kind: ReplicaSet}", "metadata.name"),
			files:   map[string]string{"source.yaml": source("to", "Deployment\nname: my-app"), baseKust: "resources: [deployment.yaml]\n" + patches("ReplicaSet", setReplicas)}},

		{name: "another resource renamed by a base", overlay: sel("name: legacy"),
			files: map[string]string{baseKust: "resources: [deployment.yaml, other.yaml]\npatches:\n  - target: {name: legacy}\n    patch: '" + strings.Replace(setName, "my-app", "site", 1) + "'\n", "../../base/other.yaml": legacy}},
		{name: "another resource renamed by a replacement", overlay: sel("name: legacy") + replaceField("to", "select: {kind: ReplicaSet}", "metadata.name"),
			files: map[string]string{"source.yaml": source("to", "site") + "---\n" + strings.Replace(replicaSet, "my-app", "legacy", 1)}},
	})
}

// A replacement that is limited by a label can start to match because of the
// fix itself, or because of another fix for the same resource.
func TestApplyKustomizeOverlay_FixThatChangesTheMatchIsRefused(t *testing.T) {
	root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n"+
		replaceField("value", "select: {kind: Deployment, labelSelector: tier=db}", "metadata.labels.tier"), map[string]string{"source.yaml": replacementSource})
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(replacementBase), 0600))
	requireRefused(t, overlayDir, func() (int, []error) {
		return fixOverlayPath(t, root, overlayDir, "metadata.labels.tier")
	})
}

// A remote or missing part of the build cannot be rendered in a test, so this
// checks directly that it never counts as read.
func TestOverlaySources_NotLocal(t *testing.T) {
	for fields, want := range map[string]bool{
		"resources: [deployment.yaml]":               true,
		"resources: [missing.yaml]":                  false,
		"resources: ['https://example.com/a.yaml']":  false,
		"resources: [github.com/a/b]":                false, // remote, although the directory exists
		"resources: [.]":                             true,  // a loop ends
		"components: [missing]":                      false,
		"patches: [{path: missing.yaml}]":            false,
		"patchesJson6902: [{path: missing.yaml}]":    false,
		"transformers: [deployment.yaml]":            false,
		"replacements: [{path: missing.yaml}]":       false,
		"vars: [{name: A, objref: {kind: Service}}]": false,
		"resources: [":                               false,
	} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deployment.yaml"), []byte(replacementBase), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte(fields), 0600))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "github.com", "a", "b"), 0755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "github.com", "a", "b", "kustomization.yaml"), nil, 0600))
		assert.Equal(t, want, (&overlaySources{}).readDir(dir), fields)
	}
}

// A rename counts even if another part of the build is not understood.
func TestOverlaySources_RenameNextToAnUnclearPart(t *testing.T) {
	for _, fields := range []string{
		"resources: ['https://example.com/a.yaml', inner]",
		"resources: [missing.yaml, inner]",
		"resources: [inner]\nvars: []",
		"resources: [inner]\npatches: [{path: marked.yaml}]",
	} {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "inner"), 0755))
		for name, content := range map[string]string{
			"kustomization.yaml":       fields,
			"marked.yaml":              "metadata: {annotations: {internal.config.kubernetes.io/index: '1'}}",
			"inner/kustomization.yaml": "patches:\n  - patch: '[{\"op\": \"replace\", \"path\": \"/metadata/name\", \"value\": \"my-app\"}]'",
		} {
			require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(content), 0600))
		}
		for range 20 { // the fields are read in random order
			sources := &overlaySources{kind: "Deployment", name: "my-app"}
			require.False(t, sources.readDir(dir), fields)
			require.True(t, sources.renames, fields)
		}
	}
}

// Kustomize does not render these, so they are checked directly. What cannot
// be compared never counts as another resource or container.
func TestReplacementTarget_Uncertain(t *testing.T) {
	path := func(s string) []yamlPathPart {
		parts, err := parseYAMLPath(s)
		require.NoError(t, err)
		return parts
	}
	const app = "spec.template.spec.containers[0]"
	object := map[string]interface{}{"kind": "Deployment", "metadata": map[string]interface{}{"name": "my-app"}, "spec": map[string]interface{}{"template": map[string]interface{}{"spec": map[string]interface{}{
		"containers": []interface{}{map[string]interface{}{"name": "app", "env": []interface{}{map[string]interface{}{"name": "A"}}}, map[string]interface{}{"image": "nginx"}},
	}}}}
	target := &replacementTarget{kind: "Deployment", name: "my-app", object: object, sources: &overlaySources{}}

	assert.True(t, target.isOtherContainer("[name=sidecar]", path(app)))
	assert.False(t, target.isOtherContainer("[name=sidecar]", path("spec.template.spec.containers[1]")), "no name")
	assert.False(t, target.isOtherContainer("[name=sidecar]", path("spec.template.spec.containers[2]")), "no container")
	assert.False(t, target.isOtherContainer("-1", path(app)))
	assert.False(t, target.isOtherContainer("[name=B]", path(app+".env[0]")), "not a container")
	target.fixes = [][]yamlPathPart{path(app + ".name")}
	assert.False(t, target.isOtherContainer("[name=sidecar]", path(app)), "a fix renames the container")

	labels := map[string]interface{}{"select": map[string]interface{}{"labelSelector": "tier=db"}}
	assert.True(t, target.isExcluded(labels))
	assert.False(t, target.isExcluded(map[string]interface{}{"select": map[string]interface{}{"labelSelector": "tier=(db"}}), "invalid label selector")
	assert.False(t, target.isExcluded(map[string]interface{}{"select": map[string]interface{}{"version": "(v"}}), "invalid pattern")
	assert.False(t, target.isExcluded(map[string]interface{}{"select": map[string]interface{}{"kind": "Deployment"}, "reject": []interface{}{nil}}), "empty reject")
	assert.False(t, target.isExcluded(map[string]interface{}{"select": map[string]interface{}{"annotationSelector": "kustomize.config.k8s.io/needs-hash"}}), "removed by Kustomize")
	target.sources = nil
	assert.False(t, target.isExcluded(labels), "unclear sources")
	assert.False(t, target.isOtherContainer("1", path(app)), "unclear sources")
}
