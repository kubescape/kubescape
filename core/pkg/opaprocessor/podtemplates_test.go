package opaprocessor

import (
	"context"
	"encoding/json"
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
	reported := func(objects ...workloadinterface.IMetadata) []string {
		opap := scanPodTemplates(t, podTemplateControl(vectorRule, ""), reporthandlingv2.Directory, objects...)
		report, err := json.Marshal(opap.AllResources)
		require.NoError(t, err)
		assert.NotContains(t, string(report), templateTypeKey)
		var ids []string
		for id := range opap.ResourcesResult {
			if strings.HasPrefix(id, "/prod/") {
				ids = append(ids, id)
			}
		}
		return ids
	}
	ids := reported(rollout)
	require.Len(t, ids, 1)
	assert.True(t, strings.HasPrefix(ids[0], "/prod/Rollout/web/"), ids[0])

	// The finding names only a Deployment called web, and there is one.
	for _, id := range reported(rollout, workloadManifest(t, "apps/v1", "Deployment")) {
		assert.True(t, strings.HasPrefix(id, "/prod/Deployment/web/"), id)
	}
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
