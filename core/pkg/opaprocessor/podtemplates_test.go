package opaprocessor

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

const privilegedTemplate = `
metadata:
  name: web
  namespace: prod
spec:
  template:
    spec:
      serviceAccountName: deployer
      containers:
        - name: app
          image: nginx:1.27
          securityContext:
            privileged: true
`

// Same shape as the Pod controls: the rule lists the kinds it knows.
const privilegedRule = `package armo_builtins
import rego.v1

deny contains msga if {
	wl := input[_]
	wl.kind in {"Deployment", "StatefulSet", "Job"}
	container := wl.spec.template.spec.containers[i]
	container.securityContext.privileged == true
	path := sprintf("spec.template.spec.containers[%d].securityContext.privileged", [i])
	msga := {
		"alertMessage": "privileged container",
		"packagename": "armo_builtins",
		"alertScore": 3,
		"reviewPaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]}
	}
}
`

// Same shape as C-0267: the enumerator lists the workloads, and the rule joins
// them with other objects.
const workloadEnumerator = `package armo_builtins
import rego.v1

deny contains msga if {
	wl := input[_]
	wl.kind in {"Deployment", "StatefulSet", "Job"}
	msga := {
		"alertMessage": "workload",
		"packagename": "armo_builtins",
		"alertScore": 3,
		"alertObject": {"k8sApiObjects": [wl]}
	}
}
`

const accountRule = `package armo_builtins
import rego.v1

deny contains msga if {
	wl := input[_]
	wl.kind == "Deployment"
	account := input[_]
	account.kind == "ServiceAccount"
	wl.spec.template.spec.serviceAccountName == account.metadata.name
	msga := {
		"alertMessage": "workload uses the account",
		"packagename": "armo_builtins",
		"alertScore": 3,
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [{"object": account}]
	}
}
`

// Same shape as C-0042 and C-0256: the finding is about a synthetic object that
// names the workload, and holds it.
const vectorRule = `package armo_builtins
import rego.v1

deny contains msga if {
	wl := input[_]
	wl.kind == "Deployment"
	msga := {
		"alertMessage": "workload is exposed",
		"packagename": "armo_builtins",
		"alertScore": 3,
		"alertObject": {"externalObjects": {
			"kind": wl.kind,
			"name": wl.metadata.name,
			"namespace": wl.metadata.namespace,
			"relatedObjects": [wl]
		}}
	}
}
`

func podTemplateControl(rego, enumerator string, matches ...reporthandling.RuleMatchObjects) reporthandling.Control {
	if len(matches) == 0 {
		matches = []reporthandling.RuleMatchObjects{
			{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod", "ServiceAccount"}},
			{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment", "StatefulSet"}},
			{APIGroups: []string{"batch"}, APIVersions: []string{"*"}, Resources: []string{"Job"}},
		}
	}
	control := reporthandling.Control{ControlID: "TEST-POD"}
	control.Name = "pod control"
	control.Rules = []reporthandling.PolicyRule{{
		PortalBase:         armotypes.PortalBase{Name: "pod-rule"},
		Rule:               rego,
		ResourceEnumerator: enumerator,
		RuleLanguage:       reporthandling.RegoLanguage,
		Match:              matches,
	}}
	return control
}

func workloadManifest(t *testing.T, apiVersion, kind string) workloadinterface.IMetadata {
	t.Helper()
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(privilegedTemplate), &object))
	object["apiVersion"], object["kind"] = apiVersion, kind
	object[localworkload.PathKey] = "web.yaml:0"
	workload := objectsenvelopes.NewObject(object)
	require.NotNil(t, workload)
	return workload
}

func scanPodTemplates(t *testing.T, control reporthandling.Control, target reporthandlingv2.ScanningTarget, objects ...workloadinterface.IMetadata) *OPAProcessor {
	t.Helper()
	frameworks := []reporthandling.Framework{{Controls: []reporthandling.Control{control}}}
	k8sResources := cautils.K8SResources{}
	all := map[string]workloadinterface.IMetadata{}
	for _, object := range objects {
		apiVersion := object.GetApiVersion()
		if !strings.Contains(apiVersion, "/") {
			apiVersion = "/" + apiVersion
		}
		group := apiVersion + "/" + strings.ToLower(object.GetKind()) + "s"
		k8sResources[group] = append(k8sResources[group], object.GetID())
		all[object.GetID()] = object
	}

	session := cautils.NewOPASessionObjMock()
	session.Policies = frameworks
	session.K8SResources = k8sResources
	session.AllResources = all
	session.Metadata.ScanMetadata.ScanningTarget = target
	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "", "", "", false, nil)
	opap.AllPolicies = convertFrameworksToPolicies(frameworks, nil, reporthandling.ScopeCluster)
	require.NoError(t, opap.Process(context.Background(), opap.AllPolicies, nil))
	return opap
}

func podTemplateStatus(opap *OPAProcessor, id string) apis.ScanningStatus {
	result, ok := opap.ResourcesResult[id]
	if !ok {
		return apis.StatusUnknown
	}
	return result.GetStatus(nil).Status()
}

func TestPodTemplate_WorkloadsNoRuleNamesAreChecked(t *testing.T) {
	account := rbacObjects(t, aggregatedServiceAccountManifest)[0]
	// C-0267 is evaluated apart, on the resources of all namespaces.
	wholeCluster := podTemplateControl(accountRule, workloadEnumerator)
	wholeCluster.ControlID = "C-0267"
	for _, workloadType := range [][2]string{
		{"v1", "ReplicationController"},
		{"extensions/v1beta1", "Deployment"},
		{"extensions/v1beta1", "DaemonSet"},
		{"apps/v1beta2", "StatefulSet"},
		{"argoproj.io/v1alpha1", "Rollout"},
		{"apps.openshift.io/v1", "DeploymentConfig"},
		{"serving.knative.dev/v1", "Service"},
		{"apps.kruise.io/v1alpha1", "CloneSet"},
	} {
		for name, control := range map[string]reporthandling.Control{
			"rule":                  podTemplateControl(privilegedRule, ""),
			"enumerated rule":       podTemplateControl(accountRule, workloadEnumerator),
			"whole-cluster control": wholeCluster,
		} {
			t.Run(strings.Join(workloadType[:], " ")+"/"+name, func(t *testing.T) {
				workload := workloadManifest(t, workloadType[0], workloadType[1])
				before, err := json.Marshal(workload.GetObject())
				require.NoError(t, err)

				opap := scanPodTemplates(t, control, reporthandlingv2.Directory, workload, account)

				assert.Equal(t, apis.StatusFailed, podTemplateStatus(opap, workload.GetID()))
				for id := range opap.ResourcesResult {
					assert.NotContains(t, id, "apps/v1/", "the Deployment the rule saw must not be reported")
				}
				after, err := json.Marshal(opap.AllResources[workload.GetID()].GetObject())
				require.NoError(t, err)
				assert.JSONEq(t, string(before), string(after), "the report keeps the manifest")
			})
		}
	}
}

func TestPodTemplate_PathsAreTheManifestsPaths(t *testing.T) {
	workload := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
	opap := scanPodTemplates(t, podTemplateControl(privilegedRule, ""), reporthandlingv2.Directory, workload)
	result, ok := opap.ResourcesResult[workload.GetID()]
	require.True(t, ok)
	require.Len(t, result.AssociatedControls, 1)
	paths := result.AssociatedControls[0].ResourceAssociatedRules[0].Paths
	require.NotEmpty(t, paths)
	for _, path := range paths {
		assert.Equal(t, workload.GetID(), path.ResourceID)
		assert.Equal(t, "spec.template.spec.containers[0].securityContext.privileged", path.ReviewPath+path.FailedPath)
	}
}

func TestPodTemplate_SyntheticFindingNamesTheRealKind(t *testing.T) {
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
	deployment := workloadManifest(t, "apps/v1", "Deployment")
	controller := workloadManifest(t, "v1", "ReplicationController")
	legacy := workloadManifest(t, "extensions/v1beta1", "Deployment")
	// As in the library, where the finding holds a Service and not the workload.
	withoutWorkload := strings.Replace(vectorRule, `"relatedObjects": [wl]`, `"relatedObjects": []`, 1)

	for name, rule := range map[string]string{"holds the workload": vectorRule, "only names it": withoutWorkload} {
		for _, objects := range [][]workloadinterface.IMetadata{
			{rollout},
			{rollout, deployment},
			{deployment, rollout},
			{rollout, controller},
			{rollout, controller, deployment},
			{legacy, deployment},
		} {
			var kinds []string
			for _, object := range objects {
				kinds = append(kinds, object.GetKind())
			}
			t.Run(name+"/"+strings.Join(kinds, "+"), func(t *testing.T) {
				opap := scanPodTemplates(t, podTemplateControl(rule, ""), reporthandlingv2.Directory, objects...)
				report, err := json.Marshal([]any{opap.AllResources, opap.ResourcesResult})
				require.NoError(t, err)
				assert.NotContains(t, string(report), "/template-")

				var want, reported []string
				for _, object := range objects {
					// A Deployment is reported as before. The type of the others is restored.
					id := "/prod/" + object.GetKind() + "/web"
					if object.GetKind() != "Deployment" || object.GetApiVersion() != "apps/v1" {
						id = object.GetApiVersion() + id
					}
					if name == "holds the workload" {
						ids := []string{id, object.GetID()}
						slices.Sort(ids)
						id = strings.Join(ids, "/")
					}
					want = append(want, id)
				}
				for id, result := range opap.ResourcesResult {
					if _, manifest := opap.AllResources[id]; !manifest {
						assert.Equal(t, apis.StatusFailed, result.GetStatus(nil).Status())
						reported = append(reported, id)
					}
				}
				assert.ElementsMatch(t, want, reported, "every workload gets its own finding")
			})
		}
	}
}

func TestPodTemplate_WorkloadsWithOneNameKeepTheirFindings(t *testing.T) {
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
	deployment := workloadManifest(t, "apps/v1", "Deployment")
	opap := scanPodTemplates(t, podTemplateControl(privilegedRule, ""), reporthandlingv2.Directory, rollout, deployment)
	require.Len(t, opap.ResourcesResult, 2)
	for _, workload := range []workloadinterface.IMetadata{rollout, deployment} {
		assert.Equal(t, apis.StatusFailed, podTemplateStatus(opap, workload.GetID()), workload.GetKind())
		assert.Equal(t, "web", opap.AllResources[workload.GetID()].GetName())
	}
}

func TestAsDeployments_RestoresTheNameEverywhere(t *testing.T) {
	rule := &podTemplateControl(privilegedRule, "").Rules[0]
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout").GetObject()
	deployment := workloadManifest(t, "apps/v1", "Deployment").GetObject()
	input, restore := asDeployments(rule, []map[string]any{deployment, rollout})
	assert.Equal(t, "web", nameOf(input[0]).name)
	assert.Equal(t, "web", nameOf(rollout).name, "the manifest is not changed")
	unique := nameOf(input[1]).name
	require.NotEqual(t, "web", unique)
	assert.True(t, strings.HasPrefix(unique, "web"), "rules look for a part of the name")

	remediation := func() reporthandling.AssistedRemediation {
		return reporthandling.AssistedRemediation{
			FailedPaths: []string{"a[" + unique + "]"},
			ReviewPaths: []string{"b[" + unique + "]"},
			DeletePaths: []string{"c[" + unique + "]"},
			FixPaths:    []armotypes.FixPath{{Path: "d", Value: unique}},
			FixCommand:  "kubectl edit " + unique,
		}
	}
	responses := []reporthandling.RuleResponse{{
		AlertMessage:        "Deployment " + unique,
		AssistedRemediation: remediation(),
		AlertObject:         reporthandling.AlertObject{ExternalObjects: map[string]any{"names": []any{unique}}},
		RelatedObjects: []reporthandling.RelatedObject{{Object: map[string]any{
			"kind": "Deployment", "apiVersion": "apps/v1", "namespace": "prod", "name": unique, "relatedObjects": []any{},
		}, AssistedRemediation: remediation()}},
	}}
	restore(responses)
	text, err := json.Marshal(responses)
	require.NoError(t, err)
	assert.NotContains(t, string(text), "/template-")
	assert.Equal(t, "Deployment web", responses[0].AlertMessage)
	assert.Equal(t, "Rollout", responses[0].RelatedObjects[0].Object["kind"])
	assert.Equal(t, "argoproj.io/v1alpha1", responses[0].RelatedObjects[0].Object["apiVersion"])
}

func TestAsDeployments_RestoresNestedWorkloads(t *testing.T) {
	rule := &podTemplateControl(privilegedRule, "").Rules[0]
	manifest := func(apiVersion, kind string) map[string]any {
		object := workloadManifest(t, apiVersion, kind).GetObject()
		object["metadata"].(map[string]any)["annotations"] = map[string]any{"note": "web/template-1/"}
		return object
	}
	deployment, rollout := manifest("apps/v1", "Deployment"), manifest("argoproj.io/v1alpha1", "Rollout")
	input, restore := asDeployments(rule, []map[string]any{deployment, rollout})
	require.Equal(t, "web/template-2/", nameOf(input[1]).name, "the manifests hold web/template-1/")

	// The response is decoded from JSON, so it shares nothing with the input.
	var held map[string]any
	data, err := json.Marshal(map[string]any{"workloads": []any{input[1], map[string]any{"deep": input[1]}, input[0]}})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &held))
	response := []reporthandling.RuleResponse{{AlertObject: reporthandling.AlertObject{ExternalObjects: held}}}
	restore(response)

	want, err := json.Marshal(map[string]any{"workloads": []any{rollout, map[string]any{"deep": rollout}, deployment}})
	require.NoError(t, err)
	got, err := json.Marshal(response[0].AlertObject.ExternalObjects)
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(got), "only the type and the name are restored")
}

// throughJSON returns value as a rule's response holds it, sharing nothing with
// the input.
func throughJSON(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(data, &decoded))
	return decoded
}

func TestAsDeployments_RestoresAPartOfAWorkload(t *testing.T) {
	rule := &podTemplateControl(privilegedRule, "").Rules[0]
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout").GetObject()
	part := func(object map[string]any) map[string]any {
		return map[string]any{"apiVersion": object["apiVersion"], "kind": object["kind"], "metadata": object["metadata"]}
	}
	for name, deployment := range map[string]map[string]any{
		"same name":  workloadManifest(t, "apps/v1", "Deployment").GetObject(),
		"other name": {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "other", "namespace": "prod"}},
	} {
		t.Run(name, func(t *testing.T) {
			input, restore := asDeployments(rule, []map[string]any{deployment, rollout})
			objects := []map[string]any{throughJSON(t, part(input[0])), throughJSON(t, part(input[1]))}
			restore([]reporthandling.RuleResponse{{AlertObject: reporthandling.AlertObject{K8SApiObjects: objects}}})

			assert.Equal(t, throughJSON(t, part(deployment)), objects[0], "a real Deployment is not changed")
			assert.Equal(t, throughJSON(t, part(rollout)), objects[1])
		})
	}
}

func TestPodTemplate_RuleReturnsAPartOfTheWorkload(t *testing.T) {
	rego := strings.Replace(privilegedRule, "[wl]", `[{"apiVersion": wl.apiVersion, "kind": wl.kind, "metadata": wl.metadata}]`, 1)
	require.NotEqual(t, privilegedRule, rego)
	// The ID of a workload from a file has the path of the file, which such a rule
	// doesn't return. A workload from an in-memory manifest has no path.
	inMemory := func(apiVersion, kind string) workloadinterface.IMetadata {
		object := workloadManifest(t, apiVersion, kind).GetObject()
		delete(object, localworkload.PathKey)
		return workloadinterface.NewWorkloadObj(object)
	}
	rollout, deployment := inMemory("argoproj.io/v1alpha1", "Rollout"), inMemory("apps/v1", "Deployment")
	opap := scanPodTemplates(t, podTemplateControl(rego, ""), reporthandlingv2.Directory, rollout, deployment)
	for _, workload := range []workloadinterface.IMetadata{rollout, deployment} {
		assert.Equal(t, apis.StatusFailed, podTemplateStatus(opap, workload.GetID()), workload.GetKind())
	}
}

func TestPodTemplate_FileResponseAttribution(t *testing.T) {
	const partial = `[{"apiVersion": wl.apiVersion, "kind": wl.kind, "metadata": wl.metadata}]`
	projected := strings.Replace(privilegedRule, "[wl]", partial, 1)
	for name, enumerator := range map[string]string{
		"rule":                 "",
		"full enumerator":      workloadEnumerator,
		"projected enumerator": strings.Replace(workloadEnumerator, "[wl]", partial, 1),
	} {
		t.Run(name, func(t *testing.T) {
			deployment := workloadManifest(t, "apps/v1", "Deployment")
			rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
			opap := scanPodTemplates(t, podTemplateControl(projected, enumerator), reporthandlingv2.Directory, deployment, rollout)
			require.Len(t, opap.ResourcesResult, 2)
			for _, obj := range []workloadinterface.IMetadata{deployment, rollout} {
				id := obj.GetID()
				require.Equal(t, apis.StatusFailed, podTemplateStatus(opap, id), id)
				paths := opap.ResourcesResult[id].AssociatedControls[0].ResourceAssociatedRules[0].Paths
				require.NotEmpty(t, paths)
				for _, path := range paths {
					assert.Equal(t, id, path.ResourceID)
				}
			}
		})
	}

	nameOnly := strings.Replace(projected, "wl.metadata}", `{"name": wl.metadata.name}}`, 1)
	for _, tc := range []struct {
		name, rule                            string
		labeled, inMemory, omitOtherNamespace bool
		first, second                         apis.ScanningStatus
	}{
		{name: "ambiguous metadata", rule: projected, first: apis.StatusSkipped, second: apis.StatusSkipped},
		{name: "omitted namespace", rule: nameOnly, omitOtherNamespace: true, first: apis.StatusSkipped, second: apis.StatusSkipped},
		{name: "explicit namespace", rule: projected, omitOtherNamespace: true, first: apis.StatusFailed, second: apis.StatusPassed},
		{name: "distinct labels", rule: projected, labeled: true, first: apis.StatusFailed, second: apis.StatusPassed},
		{name: "exact path", rule: privilegedRule, first: apis.StatusFailed, second: apis.StatusPassed},
		{name: "exact pathless ID", rule: projected, inMemory: true, first: apis.StatusFailed, second: apis.StatusPassed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := workloadManifest(t, "apps/v1", "Deployment")
			if tc.labeled {
				first.GetObject()["metadata"].(map[string]any)["labels"] = map[string]any{"app": "frontend"}
			}
			if tc.inMemory {
				object := first.GetObject()
				delete(object, localworkload.PathKey)
				first = workloadinterface.NewWorkloadObj(object)
			}
			other := workloadManifest(t, "apps/v1", "Deployment").GetObject()
			other[localworkload.PathKey] = "other.yaml:0"
			delete(other, "spec")
			if tc.omitOtherNamespace {
				delete(other["metadata"].(map[string]any), "namespace")
			}
			second := objectsenvelopes.NewObject(other)
			opap := scanPodTemplates(t, podTemplateControl(tc.rule, ""), reporthandlingv2.Directory, first, second)
			require.Len(t, opap.ResourcesResult, 2)
			assert.Equal(t, tc.first, podTemplateStatus(opap, first.GetID()))
			assert.Equal(t, tc.second, podTemplateStatus(opap, second.GetID()))
		})
	}
}

func TestPodTemplate_FileResponseWithoutNamespace(t *testing.T) {
	const partial = `[{"apiVersion": wl.apiVersion, "kind": wl.kind, "metadata": {"name": wl.metadata.name}}]`
	projected := strings.Replace(privilegedRule, "[wl]", partial, 1)
	for _, tc := range []struct {
		name, deploymentName string
		rollout, deployment  apis.ScanningStatus
	}{
		{"ambiguous", "web", apis.StatusSkipped, apis.StatusSkipped},
		{"unique", "other", apis.StatusFailed, apis.StatusPassed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
			var obj map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(strings.Replace(privilegedTemplate, "privileged: true", "privileged: false", 1)), &obj))
			obj["apiVersion"], obj["kind"] = "apps/v1", "Deployment"
			obj["metadata"] = map[string]any{"namespace": "stage", "name": tc.deploymentName}
			obj[localworkload.PathKey] = "deployment.yaml:0"
			deployment := objectsenvelopes.NewObject(obj)
			opap := scanPodTemplates(t, podTemplateControl(projected, ""), reporthandlingv2.Directory, rollout, deployment)
			assert.Equal(t, tc.rollout, podTemplateStatus(opap, rollout.GetID()))
			assert.Equal(t, tc.deployment, podTemplateStatus(opap, deployment.GetID()))
			assert.Len(t, opap.ResourcesResult, 2)
		})
	}
}

func TestAsDeployments_RestoresAWorkloadInsideAnother(t *testing.T) {
	rule := &podTemplateControl(privilegedRule, "").Rules[0]
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout").GetObject()
	controller := workloadManifest(t, "v1", "ReplicationController").GetObject()
	input, restore := asDeployments(rule, []map[string]any{rollout, controller})

	outer := throughJSON(t, input[0])
	outer["related"] = throughJSON(t, input[1])
	restore([]reporthandling.RuleResponse{{AlertObject: reporthandling.AlertObject{K8SApiObjects: []map[string]any{outer}}}})

	want := throughJSON(t, rollout)
	want["related"] = throughJSON(t, controller)
	assert.Equal(t, want, outer)
}

// Nothing in a manifest can pass for a converted workload.
func TestPodTemplate_ManifestCannotChangeTheTypeOfADeployment(t *testing.T) {
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
	for name, forge := range map[string]func(map[string]any){
		"marker": func(object map[string]any) {
			object["kubescape.io/template-type"] = map[string]any{"apiVersion": "", "kind": ""}
		},
		"temporary name": func(object map[string]any) {
			object["metadata"].(map[string]any)["name"] = "web/template-0/"
		},
	} {
		t.Run(name, func(t *testing.T) {
			plain, forged := workloadManifest(t, "apps/v1", "Deployment"), workloadManifest(t, "apps/v1", "Deployment").GetObject()
			forged[localworkload.PathKey] = "forged.yaml:0"
			forge(forged)
			objects := []workloadinterface.IMetadata{rollout, plain, objectsenvelopes.NewObject(forged)}
			opap := scanPodTemplates(t, podTemplateControl(privilegedRule, ""), reporthandlingv2.Directory, objects...)
			for _, object := range objects {
				assert.Equal(t, apis.StatusFailed, podTemplateStatus(opap, object.GetID()), object.GetID())
			}
		})
	}
}

// Text in a manifest can take many of the temporary names.
func TestAsDeployments_ManyTemporaryNamesTaken(t *testing.T) {
	rule := &podTemplateControl(privilegedRule, "").Rules[0]
	deployment := workloadManifest(t, "apps/v1", "Deployment").GetObject()
	rollout := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout").GetObject()
	controller := workloadManifest(t, "v1", "ReplicationController").GetObject()
	var text strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&text, "web/template-%d/ ", i)
	}
	deployment["metadata"].(map[string]any)["annotations"] = map[string]any{"text": text.String() + "/template-1001/template-1002/" + strings.Repeat("/", 1<<16)}

	input, _ := asDeployments(rule, []map[string]any{deployment, rollout, controller})
	assert.Equal(t, "web/template-1000/", nameOf(input[1]).name)
	assert.Equal(t, "web/template-1003/", nameOf(input[2]).name)
}

func TestAsDeployments_WorkloadsWithoutAName(t *testing.T) {
	rule := &podTemplateControl(privilegedRule, "").Rules[0]
	generated := func() map[string]any {
		object := workloadManifest(t, "v1", "ReplicationController").GetObject()
		object["metadata"] = map[string]any{"generateName": "web-", "namespace": "prod"}
		return object
	}
	first, second := generated(), generated()
	input, restore := asDeployments(rule, []map[string]any{first, second})
	objects := []map[string]any{throughJSON(t, input[0]), throughJSON(t, input[1])}
	restore([]reporthandling.RuleResponse{{AlertObject: reporthandling.AlertObject{K8SApiObjects: objects}}})
	assert.Equal(t, []map[string]any{throughJSON(t, first), throughJSON(t, second)}, objects)
}

func TestRuleNamesObject_IrregularPlural(t *testing.T) {
	policy := workloadManifest(t, "example.com/v1", "Policy").GetObject()
	named := podTemplateControl(privilegedRule, "",
		reporthandling.RuleMatchObjects{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
		reporthandling.RuleMatchObjects{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"deployments"}},
		reporthandling.RuleMatchObjects{APIGroups: []string{"example.com"}, APIVersions: []string{"v1"}, Resources: []string{"policies"}},
	)
	input, _ := asDeployments(&named.Rules[0], []map[string]any{policy})
	assert.Equal(t, "Policy", input[0]["kind"], "the rule names the kind")

	other := podTemplateControl(privilegedRule, "")
	input, _ = asDeployments(&other.Rules[0], []map[string]any{policy})
	assert.Equal(t, "Deployment", input[0]["kind"])
}

func TestPodTemplate_LeftAlone(t *testing.T) {
	onlyDeployments := []reporthandling.RuleMatchObjects{
		{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
	}
	rollout := []reporthandling.RuleMatchObjects{
		{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
		{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"Deployment"}},
		{APIGroups: []string{"argoproj.io"}, APIVersions: []string{"*"}, Resources: []string{"Rollout"}},
	}
	for name, tc := range map[string]struct {
		control reporthandling.Control
		target  reporthandlingv2.ScanningTarget
		want    apis.ScanningStatus
	}{
		"cluster scans see the Pods":               {podTemplateControl(privilegedRule, ""), reporthandlingv2.Cluster, apis.StatusUnknown},
		"a rule for Deployments alone":             {podTemplateControl(privilegedRule, "", onlyDeployments...), reporthandlingv2.Directory, apis.StatusUnknown},
		"a rule that names the kind gets it as is": {podTemplateControl(privilegedRule, "", rollout...), reporthandlingv2.Directory, apis.StatusPassed},
		"a rule for Pods checks it in file scans":  {podTemplateControl(privilegedRule, ""), reporthandlingv2.Directory, apis.StatusFailed},
	} {
		t.Run(name, func(t *testing.T) {
			workload := workloadManifest(t, "argoproj.io/v1alpha1", "Rollout")
			opap := scanPodTemplates(t, tc.control, tc.target, workload)
			assert.Equal(t, tc.want, podTemplateStatus(opap, workload.GetID()))
		})
	}
}
