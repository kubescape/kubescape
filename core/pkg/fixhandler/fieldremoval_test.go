package fixhandler

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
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

func TestRemoval_EveryPodLocation(t *testing.T) {
	for _, prefix := range []string{"spec.", "template.spec.", "spec.template.spec.", "spec.jobTemplate.spec.template.spec."} {
		for _, field := range []string{
			"hostPID", "hostIPC", "hostNetwork", "containers[0].securityContext.privileged",
			"initContainers[1].securityContext.capabilities.add[3]", "ephemeralContainers[0].ports[2].hostPort",
		} {
			assert.True(t, CanRemoveField(prefix+field), prefix+field)
		}
	}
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
		assert.False(t, CanRemoveField(path), "%q", path)
		assert.Empty(t, removalExpression(path, 0), "%q", path)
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
	remove := func(index string) string { return removalExpression(caps+"["+index+"]", 0) }
	got := fileFixExpressions([]ResourceFixInfo{
		{YamlExpressions: map[string]armotypes.FixPath{remove("2"): {}, remove("10"): {}, "select(di==0).spec.b |= 1": {}}},
		{YamlExpressions: map[string]armotypes.FixPath{remove("9"): {}, remove("10"): {}, "select(di==1).spec.a |= 1": {}}},
	})
	assert.Equal(t, []string{"select(di==0).spec.b |= 1", "select(di==1).spec.a |= 1", remove("10"), remove("9"), remove("2")}, got)
}
