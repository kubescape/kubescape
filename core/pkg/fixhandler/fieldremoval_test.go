package fixhandler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func deleteRule(paths ...string) resourcesresults.ResourceAssociatedRule {
	rule := resourcesresults.ResourceAssociatedRule{Name: "delete", Status: apis.StatusFailed}
	for _, path := range paths {
		rule.Paths = append(rule.Paths, armotypes.PosturePaths{DeletePath: path})
	}
	return rule
}

// scannedManifest writes a manifest and returns a handler for a report of it,
// with the resource of its first document as it was scanned.
func scannedManifest(t *testing.T, name, manifest string, controls ...resourcesresults.ResourceAssociatedControl) (*FixHandler, string) {
	t.Helper()
	dir := t.TempDir()
	path := writeManifest(t, dir, name, manifest)
	var obj map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(strings.ReplaceAll(manifest, `\/`, "/")), &obj))
	// Report objects come from JSON.
	data, err := json.Marshal(obj)
	require.NoError(t, err)
	obj = nil
	require.NoError(t, json.Unmarshal(data, &obj))

	res := buildResource(t, dir, name, "Deployment", "web", 0)
	scanned := res.GetObject()
	for key, value := range obj {
		scanned[key] = value
	}
	res.SetObject(scanned)
	return newHandlerForResources(dir, []resourcesresults.Result{{
		ResourceID: res.GetID(), RawResource: res, AssociatedControls: controls,
	}}, nil, true), path
}

// fixManifest applies the planned fixes and returns the file's new content.
func fixManifest(t *testing.T, h *FixHandler, path string) string {
	t.Helper()
	_, errs := h.ApplyChanges(context.Background(), h.PrepareResourcesToFix(context.Background()))
	require.Empty(t, errs)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(content)
}

const nodeAccess = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  template:
    spec:
      hostPID: true # for the debugger
      hostNetwork: true
      containers:
        # the application
        - name: app
          image: nginx:1.27
          ports:
            - containerPort: 80
              hostPort: 8080
              name: http
          securityContext:
            capabilities:
              add:
                - SYS_ADMIN
                - NET_BIND_SERVICE # port 80
                - NET_ADMIN
              drop: [KILL]
        - name: side
          image: busybox:1
          securityContext:
            capabilities:
              add: [SYS_ADMIN]
`

const template = "spec.template.spec."

func nodeAccessControls() []resourcesresults.ResourceAssociatedControl {
	app, side := template+"containers[0].securityContext.capabilities.add", template+"containers[1].securityContext.capabilities.add"
	return []resourcesresults.ResourceAssociatedControl{
		failedControl("C-0038", "Host PID/IPC privileges", deleteRule(template+"hostPID")),
		failedControl("C-0041", "HostNetwork access", deleteRule(template+"hostNetwork")),
		failedControl("C-0044", "Container hostPort", deleteRule(template+"containers[0].ports[0].hostPort")),
		failedControl("C-0046", "Insecure capabilities", deleteRule(app+"[0]", app+"[2]"), deleteRule(side+"[0]")),
		// Another control on the same item.
		failedControl("C-0057", "Privileged container", deleteRule(app+"[0]")),
	}
}

func TestRemoval_RemovesOnlyTheFlaggedFields(t *testing.T) {
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess, nodeAccessControls()...)

	want := strings.NewReplacer(
		"      hostPID: true # for the debugger\n", "",
		"      hostNetwork: true\n", "",
		"              hostPort: 8080\n", "",
		"                - SYS_ADMIN\n", "",
		"                - NET_ADMIN\n", "",
		"add: [SYS_ADMIN]", "add: []",
	).Replace(nodeAccess)
	assert.Equal(t, want, fixManifest(t, h, path))
	assert.Equal(t, 5, h.FixedControlsCount())
	assert.Empty(t, h.UnfixedControls())
}

func TestRemoval_KeepsTheLineEndingsOfTheFile(t *testing.T) {
	h, path := scannedManifest(t, "deploy.yaml", strings.ReplaceAll(nodeAccess, "\n", "\r\n"), nodeAccessControls()...)

	fixed := fixManifest(t, h, path)
	assert.NotContains(t, fixed, "hostPID")
	assert.Equal(t, strings.Count(fixed, "\n"), strings.Count(fixed, "\r\n"))
}

func TestRemoval_JSONManifest(t *testing.T) {
	for name, image := range map[string]string{
		"edited in place": "nginx:1.27",
		// The YAML editor cannot read this escape, so the file is re-encoded.
		"re-encoded": `docker.io\/nginx:1.27`,
	} {
		t.Run(name, func(t *testing.T) {
			manifest := `{
  "apiVersion": "apps/v1",
  "kind": "Deployment",
  "metadata": {"name": "web", "namespace": "default"},
  "spec": {
    "template": {
      "spec": {
        "hostPID": true,
        "hostNetwork": true,
        "containers": [
          {
            "name": "app",
            "image": "` + image + `",
            "ports": [{"containerPort": 80, "hostPort": 8080}],
            "securityContext": {"capabilities": {"add": ["SYS_ADMIN", "CHOWN", "NET_ADMIN"]}}
          },
          {"name": "side", "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}}
        ]
      }
    }
  }
}
`
			h, path := scannedManifest(t, "deploy.json", manifest, nodeAccessControls()...)

			assert.JSONEq(t, `{
  "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "default"},
  "spec": {"template": {"spec": {"containers": [
    {"name": "app", "image": "`+image+`", "ports": [{"containerPort": 80}], "securityContext": {"capabilities": {"add": ["CHOWN"]}}},
    {"name": "side", "securityContext": {"capabilities": {"add": []}}}
  ]}}}}`, fixManifest(t, h, path))
			assert.Equal(t, 5, h.FixedControlsCount())
		})
	}
}

func resourceOf(apiVersion, kind string) *reporthandling.Resource {
	return &reporthandling.Resource{Object: map[string]any{
		"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": "web"}, "spec": map[string]any{},
	}}
}

func TestCanRemoveField_OnlyInThePodSpecOfAWorkload(t *testing.T) {
	prefixes := []string{"spec.", "template.spec.", "spec.template.spec.", "spec.jobTemplate.spec.template.spec."}
	for _, test := range []struct{ apiVersion, kind, prefix string }{
		{"v1", "Pod", "spec."},
		{"v1", "PodTemplate", "template.spec."},
		{"v1", "ReplicationController", "spec.template.spec."},
		{"apps/v1", "Deployment", "spec.template.spec."},
		{"apps/v1", "StatefulSet", "spec.template.spec."},
		{"apps/v1", "DaemonSet", "spec.template.spec."},
		{"apps/v1", "ReplicaSet", "spec.template.spec."},
		{"extensions/v1beta1", "Deployment", "spec.template.spec."},
		{"batch/v1", "Job", "spec.template.spec."},
		{"batch/v1beta1", "CronJob", "spec.jobTemplate.spec.template.spec."},
		// A custom resource has a schema of its own, whatever its kind is called.
		{"example.com/v1", "Sandbox", ""},
		{"example.com/v1", "Pod", ""},
		{"example.com/v1", "Deployment", ""},
		{"argoproj.io/v1alpha1", "Rollout", ""},
		{"v1", "Deployment", ""},
		{"", "Pod", ""},
		{"apps/", "Deployment", ""},
	} {
		for _, prefix := range prefixes {
			for _, field := range []string{
				"hostPID", "hostIPC", "hostNetwork", "containers[0].securityContext.privileged",
				"initContainers[1].securityContext.capabilities.add[3]", "ephemeralContainers[0].ports[2].hostPort",
			} {
				assert.Equal(t, prefix == test.prefix, CanRemoveField(resourceOf(test.apiVersion, test.kind), prefix+field),
					"%s %s %s", test.apiVersion, test.kind, prefix+field)
			}
		}
	}
	assert.False(t, CanRemoveField(nil, "spec.hostPID"))
}

// A custom control can report the field of a custom resource, which its schema
// can require.
func TestRemoval_CustomResourceStaysManual(t *testing.T) {
	const sandbox = `apiVersion: example.com/v1
kind: Sandbox
metadata:
  name: web
  namespace: default
spec:
  hostPID: true
`
	h, path := scannedManifest(t, "sandbox.yaml", sandbox, failedControl("C-CUSTOM", "Sandbox", deleteRule("spec.hostPID")))
	assert.Equal(t, sandbox, fixManifest(t, h, path))
	assert.Zero(t, h.FixedControlsCount())
	require.Len(t, h.UnfixedControls(), 1)
	assert.Equal(t, noAutoFixReason, h.UnfixedControls()[0].Reason)
}

func TestRemoval_LeavesOtherDeletePathsManual(t *testing.T) {
	for _, path := range []string{
		"",
		"hostPID",
		"spec.volumes[0]",
		"spec.volumes[0].hostPath.path",
		"spec.containers[0].env[0].value",
		"spec.containers[0].securityContext",
		"spec.containers[0].securityContext.capabilities.add",
		"spec.containers[*].securityContext.capabilities.add[0]",
		// Left out, this one defaults to true.
		"spec.containers[0].securityContext.allowPrivilegeEscalation",
		"spec.serviceAccount",
		"roleRef.name",
		"spec.hostPID) | select(di==0).metadata.name |= strenv(HOME",
		"spec.hostPID\n",
	} {
		assert.False(t, CanRemoveField(resourceOf("v1", "Pod"), path), "%q", path)
		assert.Empty(t, removalExpression(resourceOf("v1", "Pod"), path, 0), "%q", path)
	}

	h, path := scannedManifest(t, "deploy.yaml", nodeAccess,
		failedControl("C-0048", "HostPath mount", deleteRule(template+"volumes[0].hostPath.path")))
	assert.Equal(t, nodeAccess, fixManifest(t, h, path))
	require.Len(t, h.UnfixedControls(), 1)
	assert.Equal(t, noAutoFixReason, h.UnfixedControls()[0].Reason)
}

func TestRemoval_FieldAnotherFixWritesIsKept(t *testing.T) {
	const privileged = template + "containers[0].securityContext.privileged"
	manifest := strings.Replace(nodeAccess, "          securityContext:\n", "          securityContext:\n            privileged: true\n", 1)
	h, path := scannedManifest(t, "deploy.yaml", manifest,
		failedControl("C-0016", "Allow privilege escalation", failedRuleWithFix(privileged, "false")),
		failedControl("C-0057", "Privileged container", deleteRule(privileged)))

	assert.Equal(t, strings.Replace(manifest, "privileged: true", "privileged: false", 1), fixManifest(t, h, path))
	assert.Equal(t, 2, h.FixedControlsCount())
}

func TestRemoval_ManifestChangedSinceTheScan(t *testing.T) {
	const changed = "skipped: the field to remove is not in the manifest as it was scanned; re-scan and use the new report"
	add := template + "containers[0].securityContext.capabilities.add"
	for name, test := range map[string]struct{ old, new, path string }{
		"removed already":        {"      hostPID: true # for the debugger\n", "", template + "hostPID"},
		"another item at index":  {"                - SYS_ADMIN\n", "                - CHOWN\n", add + "[0]"},
		"item no longer there":   {"                - NET_ADMIN\n", "", add + "[2]"},
		"another port at index":  {"hostPort: 8080", "hostPort: 9090", template + "containers[0].ports[0].hostPort"},
		"container without port": {"          ports:\n            - containerPort: 80\n              hostPort: 8080\n              name: http\n", "", template + "containers[0].ports[0].hostPort"},
	} {
		t.Run(name, func(t *testing.T) {
			h, path := scannedManifest(t, "deploy.yaml", nodeAccess,
				failedControl("C-DELETE", "delete", deleteRule(test.path)),
				failedControl("C-0034", "token", failedRuleWithFix(template+"automountServiceAccountToken", "false")))
			edited := strings.Replace(nodeAccess, test.old, test.new, 1)
			require.NotEqual(t, nodeAccess, edited)
			require.NoError(t, os.WriteFile(path, []byte(edited), 0o600))

			assert.Equal(t, edited+"      automountServiceAccountToken: false\n", fixManifest(t, h, path), "the other fix is still made")
			require.Len(t, h.UnfixedControls(), 1)
			assert.Equal(t, changed, h.UnfixedControls()[0].Reason)
		})
	}
}

// twoContainers has the same settings in both containers, so nothing but the
// name of a container says which one a finding is about.
func twoContainers(first, second string) string {
	container := func(name string) string {
		return `        - name: ` + name + `
          image: ` + name + `:1
          ports:
            - containerPort: 80
              hostPort: 8080
            - containerPort: 53
              hostPort: 8080
              protocol: UDP
          securityContext:
            privileged: true
            capabilities:
              add: [SYS_ADMIN]
`
	}
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  template:
    spec:
      containers:
` + container(first) + container(second)
}

var perContainerPaths = map[string]string{
	"capability": template + "containers[0].securityContext.capabilities.add[0]",
	"hostPort":   template + "containers[0].ports[0].hostPort",
	"privileged": template + "containers[0].securityContext.privileged",
}

func TestRemoval_ContainersReorderedSinceTheScan(t *testing.T) {
	for name, path := range perContainerPaths {
		t.Run(name, func(t *testing.T) {
			h, file := scannedManifest(t, "deploy.yaml", twoContainers("a", "b"), failedControl("C-DELETE", "delete", deleteRule(path)))
			reordered := twoContainers("b", "a")
			require.NoError(t, os.WriteFile(file, []byte(reordered), 0o600))

			assert.Equal(t, reordered, fixManifest(t, h, file), "container b was not reported")
			assert.Zero(t, h.FixedControlsCount())
			require.Len(t, h.UnfixedControls(), 1)
			assert.Equal(t, "skipped: "+errFieldChanged.Error(), h.UnfixedControls()[0].Reason)
		})
	}
}

func TestRemoval_PortsReorderedSinceTheScan(t *testing.T) {
	manifest := twoContainers("a", "b")
	h, file := scannedManifest(t, "deploy.yaml", manifest, failedControl("C-0044", "Container hostPort", deleteRule(perContainerPaths["hostPort"])))
	reordered := strings.NewReplacer("containerPort: 80\n", "containerPort: 53\n", "containerPort: 53\n", "containerPort: 80\n").Replace(manifest)
	require.NoError(t, os.WriteFile(file, []byte(reordered), 0o600))

	assert.Equal(t, reordered, fixManifest(t, h, file))
	assert.Zero(t, h.FixedControlsCount())
}

// The name identifies a container, so other changes to it don't matter.
func TestRemoval_ContainerEditedSinceTheScan(t *testing.T) {
	for name, path := range perContainerPaths {
		t.Run(name, func(t *testing.T) {
			h, file := scannedManifest(t, "deploy.yaml", twoContainers("a", "b"), failedControl("C-DELETE", "delete", deleteRule(path)))
			edited := strings.Replace(twoContainers("a", "b"), "image: a:1", "image: a:2", 1)
			require.NoError(t, os.WriteFile(file, []byte(edited), 0o600))

			assert.NotEqual(t, edited, fixManifest(t, h, file))
			assert.Equal(t, 1, h.FixedControlsCount())
		})
	}
}

// The manifest can also change after the fixes were planned, for example while
// the command waits for a confirmation.
func TestRemoval_ManifestChangedSincePlanning(t *testing.T) {
	for name, source := range map[string]struct {
		file   string
		encode func(string) string
	}{
		"YAML": {"deploy.yaml", func(s string) string { return s }},
		"JSON": {"deploy.json", func(s string) string { return manifestAsJSON(t, s) }},
		// The YAML editor cannot read this escape, so the file is re-encoded.
		"re-encoded JSON": {"deploy.json", func(s string) string {
			return strings.Replace(manifestAsJSON(t, s), "apps/v1", `apps\/v1`, 1)
		}},
	} {
		planned := source.encode(twoContainers("a", "b"))
		for change, changed := range map[string]string{
			"reordered":  source.encode(twoContainers("b", "a")),
			"capability": source.encode(strings.Replace(twoContainers("a", "b"), "SYS_ADMIN", "CHOWN", 1)),
		} {
			t.Run(name+"/"+change, func(t *testing.T) {
				h, file := scannedManifest(t, source.file, planned, failedControl("C-0046", "Insecure capabilities", deleteRule(perContainerPaths["capability"])))
				fixes := h.PrepareResourcesToFix(context.Background())
				require.Len(t, fixes, 1)
				require.NoError(t, os.WriteFile(file, []byte(changed), 0o600))

				_, _, err := ApplyFixesInPlace(context.Background(), file, changed, fixes)
				if name == "re-encoded JSON" {
					require.Error(t, err, "it does not read such a file")
				} else {
					require.ErrorIs(t, err, errFieldChanged)
				}
				_, errs := h.ApplyChanges(context.Background(), fixes)
				require.Len(t, errs, 1)
				require.ErrorIs(t, errs[0], errFieldChanged)
				content, err := os.ReadFile(file)
				require.NoError(t, err)
				assert.Equal(t, changed, string(content))
			})
		}
	}
}

func manifestAsJSON(t *testing.T, manifest string) string {
	t.Helper()
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(manifest), &object))
	data, err := json.MarshalIndent(object, "", "  ")
	require.NoError(t, err)
	return string(data)
}

func TestSameField(t *testing.T) {
	decode := func(manifest string) any {
		var value any
		require.NoError(t, yaml.Unmarshal([]byte(manifest), &value))
		return value
	}
	for name, test := range map[string]struct {
		scanned any
		current string
		path    string
		want    bool
	}{
		"number from JSON":      {map[string]any{"ports": []any{map[string]any{"hostPort": 8080.0}}}, "ports: [{hostPort: 8080}]", "ports[0].hostPort", true},
		"YAML 1.1 yes":          {map[string]any{"hostPID": true}, "hostPID: yes", "hostPID", true},
		"YAML 1.1 y":            {map[string]any{"hostPID": true}, "hostPID: y", "hostPID", true},
		"YAML 1.1 no":           {map[string]any{"hostPID": true}, "hostPID: no", "hostPID", false},
		"turned off":            {map[string]any{"hostPID": true}, "hostPID: false", "hostPID", false},
		"containers of a name":  {decode("c: [{name: a, image: x, p: true}, {name: a, image: y, p: true}]"), "c: [{name: a, image: y, p: true}, {name: a, image: x, p: true}]", "c[0].p", false},
		"nameless container":    {decode("c: [{image: x, p: true}]"), "c: [{image: y, p: true}]", "c[0].p", false},
		"another type of field": {decode("c: [{name: a, p: true}]"), "c: {name: a, p: true}", "c[0].p", false},
	} {
		t.Run(name, func(t *testing.T) {
			path, err := parseYAMLPath(test.path)
			require.NoError(t, err)
			assert.Equal(t, test.want, sameField(test.scanned, decode(test.current), path))
		})
	}
}

// A field that cannot be edited costs the file only that fix.
func TestRemoval_FieldBehindAnAnchor(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  template:
    spec:
      hostPID: true
      containers:
        - name: app
          ports: &ports
            - containerPort: 80
              hostPort: 8080
        - name: side
          ports: *ports
`
	h, path := scannedManifest(t, "deploy.yaml", manifest,
		failedControl("C-0038", "Host PID/IPC privileges", deleteRule(template+"hostPID")),
		failedControl("C-0044", "Container hostPort", deleteRule(template+"containers[1].ports[0].hostPort")))

	assert.Equal(t, strings.Replace(manifest, "      hostPID: true\n", "", 1), fixManifest(t, h, path))
	assert.Equal(t, 1, h.FixedControlsCount())
	require.Len(t, h.UnfixedControls(), 1)
	assert.Equal(t, "skipped: "+errFieldNotEditable.Error(), h.UnfixedControls()[0].Reason)
}

func TestRemoval_PartlyRemovableControl(t *testing.T) {
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess,
		failedControl("C-MIXED", "mixed", deleteRule(template+"hostPID", template+"volumes[0]")))

	assert.NotContains(t, fixManifest(t, h, path), "hostPID")
	assert.Equal(t, 0, h.FixedControlsCount())
	require.Len(t, h.UnfixedControls(), 1)
	assert.Equal(t, partialReasonPrefix+noAutoFixReason, h.UnfixedControls()[0].Reason)
}

// Removing a field does not satisfy a check that wants to see a value in it.
func TestRemoval_DoesNotCoverAReviewOfTheField(t *testing.T) {
	h, _ := scannedManifest(t, "deploy.yaml", nodeAccess,
		failedControl("C-0041", "HostNetwork access", deleteRule(template+"hostNetwork")),
		failedControl("C-REVIEW", "review", resourcesresults.ResourceAssociatedRule{
			Name: "review", Status: apis.StatusFailed, Paths: []armotypes.PosturePaths{{ReviewPath: template + "hostNetwork"}},
		}))
	h.PrepareResourcesToFix(context.Background())

	assert.Equal(t, 1, h.FixedControlsCount())
	require.Len(t, h.UnfixedControls(), 1)
	assert.Equal(t, noAutoFixReason, h.UnfixedControls()[0].Reason)
}

func TestRemoval_PathOfARelatedObjectIsIgnored(t *testing.T) {
	rule := deleteRule(template + "hostPID")
	rule.Paths[0].ResourceID = "apps/v1/default/Deployment/other"
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess, failedControl("C-0038", "Host PID/IPC privileges", rule))

	assert.Equal(t, nodeAccess, fixManifest(t, h, path))
}

func TestRemoval_SkippedControl(t *testing.T) {
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess, nodeAccessControls()...)
	h.controls = newControlSelector(nil, []string{"C-0041"})

	fixed := fixManifest(t, h, path)
	assert.Contains(t, fixed, "hostNetwork: true")
	assert.NotContains(t, fixed, "hostPID")
}

// Overlapping scan roots report the same document twice. A removal that ran
// twice would take the next item of the list as well.
func TestRemoval_DocumentReportedTwice(t *testing.T) {
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess, nodeAccessControls()...)
	again := h.reportObj.Results[0]
	h.reportObj.Results = append(h.reportObj.Results, again)

	fixed := fixManifest(t, h, path)
	assert.Contains(t, fixed, "- NET_BIND_SERVICE # port 80")
	assert.NotContains(t, fixed, "NET_ADMIN")
}

func TestRemoval_SecondDocument(t *testing.T) {
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess, nodeAccessControls()...)
	first := "# comments only\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n---\n"
	require.NoError(t, os.WriteFile(path, []byte(first+nodeAccess), 0o600))
	object := h.reportObj.Results[0].RawResource.GetObject()
	object["sourcePath"] = filepath.Base(path) + ":1"
	h.reportObj.Results[0].RawResource.SetObject(object)
	h.reportObj.Results[0].RawResource.IMetadata = nil
	h.reportObj.Results[0].RawResource.ResourceID = ""
	h.reportObj.Results[0].ResourceID = h.reportObj.Results[0].RawResource.GetID()

	fixed := fixManifest(t, h, path)
	assert.True(t, strings.HasPrefix(fixed, first))
	assert.NotContains(t, fixed, "hostPID")
	assert.Equal(t, 5, h.FixedControlsCount())
}

// The output of a cluster scan is for kubectl apply, which keeps a live field
// that the manifest only leaves out.
func TestRemoval_ClusterResourceStaysManual(t *testing.T) {
	h, _ := scannedManifest(t, "deploy.yaml", nodeAccess, nodeAccessControls()...)
	rfi := ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}, Resource: h.reportObj.Results[0].RawResource}
	selected := []*resourcesresults.ResourceAssociatedControl{&h.reportObj.Results[0].AssociatedControls[0]}

	for name, mark := range map[string]func(*ResourceFixInfo){
		"cluster":           func(r *ResourceFixInfo) { r.inMemory = true },
		"kustomize overlay": func(r *ResourceFixInfo) { r.isKustomizeOverlay = true },
	} {
		t.Run(name, func(t *testing.T) {
			target := rfi
			mark(&target)
			assert.Empty(t, h.planRemovals(context.Background(), &target, "", selected, map[string]*removalManifest{}))
			assert.Empty(t, target.YamlExpressions)
		})
	}
}

func TestRemoval_ListedInThePreview(t *testing.T) {
	h, _ := scannedManifest(t, "deploy.yaml", nodeAccess,
		failedControl("C-0038", "Host PID/IPC privileges", deleteRule(template+"hostPID")),
		failedControl("C-0034", "token", failedRuleWithFix(template+"automountServiceAccountToken", "false")))

	preview := formatExpectedChangesWithColor(h.PrepareResourcesToFix(context.Background()), false)
	assert.Contains(t, preview, "\t1) spec.template.spec.automountServiceAccountToken = false\n\t2) remove spec.template.spec.hostPID\n")
}

func TestOrderExpressions(t *testing.T) {
	const caps = "spec.containers[0].securityContext.capabilities.add"
	remove := func(index string) string { return removalExpression(resourceOf("v1", "Pod"), caps+"["+index+"]", 0) }
	got := fileFixExpressions([]ResourceFixInfo{
		{YamlExpressions: map[string]armotypes.FixPath{remove("2"): {}, remove("10"): {}, "select(di==0).spec.b |= 1": {}}},
		{YamlExpressions: map[string]armotypes.FixPath{remove("9"): {}, remove("10"): {}, "select(di==1).spec.a |= 1": {}}},
	})
	assert.Equal(t, []string{"select(di==0).spec.b |= 1", "select(di==1).spec.a |= 1", remove("10"), remove("9"), remove("2")}, got)
}

const hostProcessPod = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  template:
    spec:
      hostPID: true
      hostNetwork: true
      containers:
        - name: app
          image: windows:1
`

const (
	bidirectionalMount = "          securityContext:\n            privileged: true\n          volumeMounts:\n" +
		"            - {name: data, mountPath: /data}\n            - {name: plugins, mountPath: /plugins, mountPropagation: Bidirectional}\n"
	neededReason = "skipped: another setting of the workload needs the field: Windows HostProcess needs hostNetwork, and Bidirectional mount propagation needs privileged"
)

// The API server rejects a HostProcess Pod without hostNetwork, and a
// Bidirectional mount in a container that is not privileged.
func TestRemoval_FieldAnotherSettingNeedsIsKept(t *testing.T) {
	const windows = "securityContext: {windowsOptions: {hostProcess: true}}\n"
	for name, test := range map[string]struct {
		manifest, path string
		kept           bool
	}{
		"HostProcess Pod":            {strings.Replace(hostProcessPod, "      containers:\n", "      "+windows+"      containers:\n", 1), "hostNetwork", true},
		"HostProcess container":      {hostProcessPod + "          " + windows, "hostNetwork", true},
		"HostProcess init container": {hostProcessPod + "      initContainers:\n        - name: init\n          image: windows:1\n          " + windows, "hostNetwork", true},
		"HostProcess as YAML 1.1":    {hostProcessPod + "          " + strings.Replace(windows, "true", "yes", 1), "hostNetwork", true},
		"HostProcess off":            {hostProcessPod + "          " + strings.Replace(windows, "true", "false", 1), "hostNetwork", false},
		"Bidirectional mount":        {hostProcessPod + bidirectionalMount, "containers[0].securityContext.privileged", true},
		"other mount propagation":    {hostProcessPod + strings.Replace(bidirectionalMount, "Bidirectional", "HostToContainer", 1), "containers[0].securityContext.privileged", false},
	} {
		t.Run(name, func(t *testing.T) {
			h, path := scannedManifest(t, "deploy.yaml", test.manifest,
				failedControl("C-FIELD", "field", deleteRule(template+test.path)),
				failedControl("C-0038", "Host PID/IPC privileges", deleteRule(template+"hostPID")))

			fixed := fixManifest(t, h, path)
			assert.NotContains(t, fixed, "hostPID", "the other removal is still made")
			field := test.path[strings.LastIndex(test.path, ".")+1:] + ": true"
			if !test.kept {
				assert.NotContains(t, fixed, field)
				assert.Empty(t, h.UnfixedControls())
				return
			}
			assert.Contains(t, fixed, field)
			require.Len(t, h.UnfixedControls(), 1)
			assert.Equal(t, "C-FIELD", h.UnfixedControls()[0].ControlID)
		})
	}
}

// The setting can be added after the scan, or after the fixes were planned.
func TestRemoval_FieldNeededSinceTheScanIsKept(t *testing.T) {
	needed := hostProcessPod + "          securityContext: {windowsOptions: {hostProcess: true}}\n"
	control := failedControl("C-0041", "HostNetwork access", deleteRule(template+"hostNetwork"))

	t.Run("before planning", func(t *testing.T) {
		h, path := scannedManifest(t, "deploy.yaml", hostProcessPod, control)
		require.NoError(t, os.WriteFile(path, []byte(needed), 0o600))
		assert.Equal(t, needed, fixManifest(t, h, path))
		require.Len(t, h.UnfixedControls(), 1)
		assert.Equal(t, neededReason, h.UnfixedControls()[0].Reason)
	})
	t.Run("after planning", func(t *testing.T) {
		h, path := scannedManifest(t, "deploy.yaml", hostProcessPod, control)
		planned := h.PrepareResourcesToFix(context.Background())
		require.Len(t, planned, 1)
		require.NoError(t, os.WriteFile(path, []byte(needed), 0o600))
		_, errs := h.ApplyChanges(context.Background(), planned)
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], errFieldNeeded)
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, needed, string(content))
	})
}

// "[01]" and "[1]" are the same item. Planned as two removals, the second one
// would take the item that moved up.
func TestRemoval_OnlyOneSpellingOfAnIndex(t *testing.T) {
	add := template + "containers[0].securityContext.capabilities.add"
	h, path := scannedManifest(t, "deploy.yaml", nodeAccess,
		failedControl("C-CUSTOM", "capabilities", deleteRule(add+"[00]", add+"[0]", add+"[01]")))
	assert.Equal(t, strings.Replace(nodeAccess, "                - SYS_ADMIN\n", "", 1), fixManifest(t, h, path))

	for _, field := range []string{"containers[00].ports[0].hostPort", "containers[0].ports[01].hostPort",
		"initContainers[010].securityContext.privileged", "containers[0].securityContext.capabilities.add[00]"} {
		assert.False(t, CanRemoveField(resourceOf("v1", "Pod"), "spec."+field), field)
	}
	assert.True(t, CanRemoveField(resourceOf("v1", "Pod"), "spec.containers[10].securityContext.capabilities.add[20]"))
}

// The edits of a plan are made before its removals, so an edit can turn on the
// setting that needs a field, or write the field itself.
func TestRemoval_FieldAPlannedFixNeedsIsKept(t *testing.T) {
	write := func(path, value string) resourcesresults.ResourceAssociatedRule {
		return resourcesresults.ResourceAssociatedRule{Name: "write", Status: apis.StatusFailed,
			Paths: []armotypes.PosturePaths{{FixPath: armotypes.FixPath{Path: path, Value: value}}}}
	}
	manifest := hostProcessPod + strings.Replace(bidirectionalMount, "mountPropagation: Bidirectional", "readOnly: true", 1)
	const container = template + "containers[0]."
	for name, test := range map[string]struct {
		fix, value, field string
		kept              bool
	}{
		"HostProcess in the Pod":       {template + "securityContext.windowsOptions.hostProcess", "true", "hostNetwork", true},
		"HostProcess in the container": {container + "securityContext.windowsOptions.hostProcess", "true", "hostNetwork", true},
		"HostProcess, quoted":          {template + `securityContext.windowsOptions."hostProcess"`, "true", "hostNetwork", true},
		"HostProcess off":              {template + "securityContext.windowsOptions.hostProcess", "false", "hostNetwork", false},
		"Bidirectional":                {container + "volumeMounts[1].mountPropagation", "Bidirectional", "containers[0].securityContext.privileged", true},
		"other mount propagation":      {container + "volumeMounts[1].mountPropagation", "HostToContainer", "containers[0].securityContext.privileged", false},
	} {
		t.Run(name, func(t *testing.T) {
			h, path := scannedManifest(t, "deploy.yaml", manifest,
				failedControl("C-FIELD", "field", deleteRule(template+test.field)),
				failedControl("C-WRITE", "write", write(test.fix, test.value)))
			fixed := fixManifest(t, h, path)
			assert.Contains(t, fixed, test.value, "the edit is still made")
			field := test.field[strings.LastIndex(test.field, ".")+1:] + ": true"
			if !test.kept {
				assert.NotContains(t, fixed, field)
				return
			}
			assert.Contains(t, fixed, field)
			require.Len(t, h.UnfixedControls(), 1)
			assert.Equal(t, neededReason, h.UnfixedControls()[0].Reason)
		})
	}

	t.Run("field written by a quoted path", func(t *testing.T) {
		h, path := scannedManifest(t, "deploy.yaml", manifest,
			failedControl("C-FIELD", "field", deleteRule(container+"securityContext.privileged")),
			failedControl("C-WRITE", "write", write(container+`securityContext."privileged"`, "false")))
		assert.Contains(t, fixManifest(t, h, path), "privileged: false")
	})
}
