package opaprocessor

import (
	"context"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func TestGetKubernetesObjectsDeduplicatesResourceAliases(t *testing.T) {
	workload := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "agents.x-k8s.io/v1alpha1",
		"kind":       "Sandbox",
		"metadata": map[string]any{
			"name":      "agent-sandbox",
			"namespace": "default",
		},
	})
	resourceID := workload.GetID()
	resources := cautils.K8SResources{
		"agents.x-k8s.io/v1alpha1/sandbox":   {resourceID},
		"agents.x-k8s.io/v1alpha1/sandboxes": {resourceID},
	}
	allResources := map[string]workloadinterface.IMetadata{resourceID: workload}
	match := []reporthandling.RuleMatchObjects{{
		APIGroups:   []string{"agents.x-k8s.io"},
		APIVersions: []string{"v1alpha1"},
		Resources:   []string{"Sandbox", "sandboxes"},
	}}

	objects := getKubernetesObjects(newResourceGroupIndex(resources, allResources), match)
	assert.Equal(t, 1, len(objects))
}

func TestGetKubernetesObjectsMatchesFutureAPIVersionWithWildcards(t *testing.T) {
	workload := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "autoscaling/v99",
		"kind":       "HorizontalPodAutoscaler",
		"metadata": map[string]any{
			"name":      "future-hpa",
			"namespace": "default",
		},
	})
	resourceID := workload.GetID()
	resources := cautils.K8SResources{
		"autoscaling/v99/horizontalpodautoscaler": {resourceID},
	}
	allResources := map[string]workloadinterface.IMetadata{resourceID: workload}
	match := []reporthandling.RuleMatchObjects{{
		APIGroups:   []string{"*"},
		APIVersions: []string{"*"},
		Resources:   []string{"HorizontalPodAutoscaler"},
	}}

	objects := getKubernetesObjects(newResourceGroupIndex(resources, allResources), match)
	require.Len(t, objects, 1)
	assert.Same(t, workload, objects[0])
}

func TestRemoveData(t *testing.T) {
	type args struct {
		w string
	}
	tests := []struct {
		name string
		args args
	}{
		{
			name: "remove data",
			args: args{
				w: `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demoservice-server", "annotations": {"name": "kubectl.kubernetes.io/last-applied-configuration", "value": "blabla"}},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"demoservice-server"}},"template":{"metadata":{"creationTimestamp":null,"labels":{"app":"demoservice-server"}},"spec":{"containers":[{"env":[{"name":"SERVER_PORT","value":"8089"},{"name":"SLEEP_DURATION","value":"1"},{"name":"DEMO_FOLDERS","value":"/app"},{"name":"ARMO_TEST_NAME","value":"auto_attach_deployment"},{"name":"CAA_ENABLE_CRASH_REPORTER","value":"1"}],"image":"quay.io/armosec/demoservice:v25","imagePullPolicy":"IfNotPresent","name":"demoservice","ports":[{"containerPort":8089,"protocol":"TCP"}],"resources":{},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File"}],"dnsPolicy":"ClusterFirst","restartPolicy":"Always","schedulerName":"default-scheduler","securityContext":{},"terminationGracePeriodSeconds":30}}}}`,
			},
		},
		{
			name: "remove data with init containers and ephemeral containers",
			args: args{
				w: `{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "example-pod", "namespace": "default"}, "spec": {"containers": [{"name": "container1", "image": "nginx", "ports": [{"containerPort": 80}], "env": [{"name": "CONTAINER_ENV", "value": "container_value"}]}], "initContainers": [{"name": "init-container1", "image": "busybox", "command": ["sh", "-c", "echo 'Init Container'"], "env": [{"name": "INIT_CONTAINER_ENV", "value": "init_container_value"}]}], "ephemeralContainers": [{"name": "debug-container", "image": "busybox", "command": ["sh", "-c", "echo 'Ephemeral Container'"], "targetContainerName": "container1", "env": [{"name": "EPHEMERAL_CONTAINER_ENV", "value": "ephemeral_container_value"}]}]}}`,
			},
		},
		{
			name: "remove secret data",
			args: args{
				w: `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "example-secret", "namespace": "default", "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}"}}, "type": "Opaque", "data": {"username": "dXNlcm5hbWU=", "password": "cGFzc3dvcmQ="}}`,
			},
		},
		{
			name: "remove secret stringData",
			args: args{
				w: `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "example-secret", "namespace": "default"}, "type": "Opaque", "stringData": {"token": "supersecret", "apiKey": "abc123"}}`,
			},
		},
		{
			name: "remove configMap data and binaryData",
			args: args{
				w: `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "example-configmap", "namespace": "default", "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}"}}, "data": {"exampleKey": "exampleValue"}, "binaryData": {"example.bin": "dGVzdA=="}}`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj, _ := workloadinterface.NewWorkload([]byte(tt.args.w))
			removeData(obj)

			workload := workloadinterface.NewWorkloadObj(obj.GetObject())

			_, found := workload.GetAnnotation("kubectl.kubernetes.io/last-applied-configuration")
			assert.False(t, found)

			_, found = workloadinterface.InspectMap(workload.GetObject(), "metadata", "managedFields")
			assert.False(t, found)

			_, found = workloadinterface.InspectMap(workload.GetObject(), "status")
			assert.False(t, found)

			if d, ok := workloadinterface.InspectMap(workload.GetObject(), "data"); ok {
				data, ok := d.(map[string]any)
				assert.True(t, ok)
				for key := range data {
					assert.Equal(t, "XXXXXX", data[key])
				}
			}

			if sd, ok := workloadinterface.InspectMap(workload.GetObject(), "stringData"); ok {
				stringData, ok := sd.(map[string]any)
				assert.True(t, ok)
				for key := range stringData {
					assert.Equalf(t, "XXXXXX", stringData[key], "stringData[%q] was not redacted", key)
				}
			}

			if bd, ok := workloadinterface.InspectMap(workload.GetObject(), "binaryData"); ok {
				binaryData, ok := bd.(map[string]any)
				assert.True(t, ok)
				for key := range binaryData {
					assert.Equalf(t, "XXXXXX", binaryData[key], "binaryData[%q] was not redacted", key)
				}
			}

			if c, _ := workload.GetContainers(); c != nil {
				for i := range c {
					for _, e := range c[i].Env {
						assert.Equal(t, "XXXXXX", e.Value, e.Name)
					}
				}
			}

			if ic, _ := workload.GetInitContainers(); ic != nil {
				for i := range ic {
					for _, e := range ic[i].Env {
						assert.Equal(t, "XXXXXX", e.Value, e.Name)
					}
				}
			}

			if ec, _ := workload.GetEphemeralContainers(); ec != nil {
				for i := range ec {
					for _, e := range ec[i].Env {
						assert.Equal(t, "XXXXXX", e.Value, e.Name)
					}
				}
			}
		})
	}
}

func newResultWithPaths(resourceID string, deletePaths, reviewPaths []string) resourcesresults.Result {
	var paths []armotypes.PosturePaths
	for _, p := range deletePaths {
		paths = append(paths, armotypes.PosturePaths{DeletePath: p})
	}
	for _, p := range reviewPaths {
		paths = append(paths, armotypes.PosturePaths{ReviewPath: p})
	}
	return resourcesresults.Result{
		ResourceID: resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0012",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{Name: "test-rule", Status: apis.StatusFailed, Paths: paths},
				},
			},
		},
	}
}

//nolint:gosec // G101: test fixture for secret preservation verification
func TestCleanProcessedResource_ShowSecrets(t *testing.T) {
	//nolint:gosec // G101: test fixture for secret preservation verification
	secretRaw := `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "example-secret", "namespace": "default", "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{}"}}, "type": "Opaque", "data": {"key": "dGVzdA=="}, "stringData": {"field": "sensitive-value"}}`
	//nolint:gosec // G101: test fixture for secret preservation verification
	cmRaw := `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "example-cm", "namespace": "default"}, "data": {"setting": "config-value"}}`
	//nolint:gosec // G101: test fixture for secret preservation verification
	podRaw := `{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "example-pod", "namespace": "default"}, "spec": {"containers": [{"name": "app", "image": "nginx", "args": ["--api-key=cli-secret"], "envFrom": [{"secretRef": {"name": "other"}}], "env": [{"name": "APP_CONFIG", "value": "runtime-value"}]}]}}`

	t.Run("secret resource is scrubbed on disk/JSON while evidence paths are captured", func(t *testing.T) {
		obj, err := workloadinterface.NewWorkload([]byte(secretRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:     true,
			AllResources:    map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{resID: newResultWithPaths(resID, []string{"data[key]"}, []string{"stringData[field]"})},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		// In-memory resource must still be completely scrubbed.
		workload := workloadinterface.NewWorkloadObj(obj.GetObject())
		_, found := workload.GetAnnotation("kubectl.kubernetes.io/last-applied-configuration")
		assert.False(t, found)

		d, ok := workloadinterface.InspectMap(workload.GetObject(), "data")
		require.True(t, ok)
		assert.Equal(t, "XXXXXX", d.(map[string]any)["key"])

		sd, ok := workloadinterface.InspectMap(workload.GetObject(), "stringData")
		require.True(t, ok)
		assert.Equal(t, "XXXXXX", sd.(map[string]any)["field"])

		// Evidence paths are captured pre-scrub for evidence printers.
		assert.Equal(t, "dGVzdA==", session.PreservedValuesForResource(resID)["data[key]"])
		assert.Equal(t, "sensitive-value", session.PreservedValuesForResource(resID)["stringData[field]"])
	})

	t.Run("configmap resource is scrubbed while evidence path is captured", func(t *testing.T) {
		obj, err := workloadinterface.NewWorkload([]byte(cmRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:     true,
			AllResources:    map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{resID: newResultWithPaths(resID, []string{"data[setting]"}, nil)},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		workload := workloadinterface.NewWorkloadObj(obj.GetObject())
		d, ok := workloadinterface.InspectMap(workload.GetObject(), "data")
		require.True(t, ok)
		assert.Equal(t, "XXXXXX", d.(map[string]any)["setting"])
		assert.Equal(t, "config-value", session.PreservedValuesForResource(resID)["data[setting]"])
	})

	t.Run("pod env, envFrom, and args are scrubbed while evidence path is captured", func(t *testing.T) {
		obj, err := workloadinterface.NewWorkload([]byte(podRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:     true,
			AllResources:    map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{resID: newResultWithPaths(resID, []string{"spec.containers[0].env[0].value"}, nil)},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		workload := workloadinterface.NewWorkloadObj(obj.GetObject())
		containers, err := workload.GetContainers()
		require.NoError(t, err)
		require.Len(t, containers, 1)
		require.Len(t, containers[0].Env, 1)
		assert.Equal(t, "XXXXXX", containers[0].Env[0].Value)
		assert.Equal(t, []corev1.EnvFromSource{{Prefix: "XXXXXX"}}, containers[0].EnvFrom)
		assert.Equal(t, []string{"--api-key=XXXXXX"}, containers[0].Args)

		assert.Equal(t, "runtime-value", session.PreservedValuesForResource(resID)["spec.containers[0].env[0].value"])
	})

	t.Run("metadata identifier and parent paths are not captured", func(t *testing.T) {
		obj, err := workloadinterface.NewWorkload([]byte(podRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:  true,
			AllResources: map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{
				resID: newResultWithPaths(resID, []string{
					"metadata.name",
					`metadata["name"]`,
					`metadata['namespace']`,
					"metadata",
					"spec.containers[0].env[0].value",
				}, nil),
			},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		preserved := session.PreservedValuesForResource(resID)
		require.NotNil(t, preserved)
		assert.Equal(t, "runtime-value", preserved["spec.containers[0].env[0].value"])
		assert.NotContains(t, preserved, "metadata.name")
		assert.NotContains(t, preserved, `metadata["name"]`)
		assert.NotContains(t, preserved, `metadata['namespace']`)
		assert.NotContains(t, preserved, "metadata")
	})

	t.Run("configmap data key named metadata is captured under --show-secrets", func(t *testing.T) {
		cmWithMetadataKey := `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "app-config", "namespace": "default"}, "data": {"metadata": "secret-config-value"}}`
		obj, err := workloadinterface.NewWorkload([]byte(cmWithMetadataKey))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:  true,
			AllResources: map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{
				resID: newResultWithPaths(resID, []string{`data["metadata"]`}, nil),
			},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		workload := workloadinterface.NewWorkloadObj(obj.GetObject())
		d, ok := workloadinterface.InspectMap(workload.GetObject(), "data")
		require.True(t, ok)
		assert.Equal(t, "XXXXXX", d.(map[string]any)["metadata"])

		assert.Equal(t, "secret-config-value", session.PreservedValuesForResource(resID)[`data["metadata"]`])
	})

	t.Run("JSON-valued environment variable is captured under --show-secrets", func(t *testing.T) {
		podWithJSONEnv := `{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "json-env-pod", "namespace": "default"}, "spec": {"containers": [{"name": "app", "env": [{"name": "CONFIG_JSON", "value": "{\"namespace\":\"production\",\"setting\":\"val123\"}"}]}]}}`
		obj, err := workloadinterface.NewWorkload([]byte(podWithJSONEnv))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:  true,
			AllResources: map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{
				resID: newResultWithPaths(resID, []string{"spec.containers[0].env[0].value"}, nil),
			},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		workload := workloadinterface.NewWorkloadObj(obj.GetObject())
		containers, err := workload.GetContainers()
		require.NoError(t, err)
		require.Len(t, containers, 1)
		require.Len(t, containers[0].Env, 1)
		assert.Equal(t, "XXXXXX", containers[0].Env[0].Value)

		assert.Equal(t, `{"namespace":"production","setting":"val123"}`, session.PreservedValuesForResource(resID)["spec.containers[0].env[0].value"])
	})

	t.Run("whole ConfigMap data map is captured under --show-secrets when control selects data", func(t *testing.T) {
		cmRaw := `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "app-cm", "namespace": "default"}, "data": {"namespace": "production", "setting": "custom-val"}}`
		obj, err := workloadinterface.NewWorkload([]byte(cmRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:  true,
			AllResources: map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{
				resID: newResultWithPaths(resID, []string{"data"}, nil),
			},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		workload := workloadinterface.NewWorkloadObj(obj.GetObject())
		d, ok := workloadinterface.InspectMap(workload.GetObject(), "data")
		require.True(t, ok)
		assert.Equal(t, "XXXXXX", d.(map[string]any)["namespace"])
		assert.Equal(t, "XXXXXX", d.(map[string]any)["setting"])

		preserved := session.PreservedValuesForResource(resID)
		require.NotNil(t, preserved)
		assert.Contains(t, preserved["data"], `"namespace":"production"`)
		assert.Contains(t, preserved["data"], `"setting":"custom-val"`)
	})

	t.Run("env var name paths are not captured under --show-secrets", func(t *testing.T) {
		podRaw := `{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "test-pod", "namespace": "default"}, "spec": {"containers": [{"name": "app", "env": [{"name": "SECRET_KEY", "value": "val123"}]}]}}`
		obj, err := workloadinterface.NewWorkload([]byte(podRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:  true,
			AllResources: map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{
				resID: newResultWithPaths(resID, []string{"spec.containers[0].env[0].name", "spec.containers[0].env[0].value"}, nil),
			},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		preserved := session.PreservedValuesForResource(resID)
		require.NotNil(t, preserved)
		assert.Equal(t, "val123", preserved["spec.containers[0].env[0].value"])
		assert.NotContains(t, preserved, "spec.containers[0].env[0].name")
	})

	t.Run("nothing is captured when ShowSecrets is false", func(t *testing.T) {
		obj, err := workloadinterface.NewWorkload([]byte(podRaw))
		require.NoError(t, err)
		resID := obj.GetID()

		session := &cautils.OPASessionObj{
			ShowSecrets:     false,
			AllResources:    map[string]workloadinterface.IMetadata{resID: obj},
			ResourcesResult: map[string]resourcesresults.Result{resID: newResultWithPaths(resID, []string{"spec.containers[0].env[0].value"}, nil)},
		}
		opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
		opap.cleanProcessedResource(resID, obj)

		assert.Nil(t, session.PreservedValuesForResource(resID))
	})

	t.Run("ancestor paths with ObjectMeta identifiers are preserved when anonymization is disabled and skipped when enabled", func(t *testing.T) {
		//nolint:gosec // G101: test fixture for secret preservation verification
		cronJobRaw := `{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"payroll-cron","namespace":"default"},"spec":{"schedule":"0 * * * *","jobTemplate":{"metadata":{"generateName":"secret-payroll-job-"},"spec":{"template":{"metadata":{"name":"tmpl","namespace":"default","labels":{"app":"payroll"},"annotations":{"team":"fin"}},"spec":{"containers":[{"name":"runner","image":"alpine:3.20","env":[{"name":"PAYROLL_TOKEN","value":"super-secret-token"}]}]}}}}}}`

		for _, anonymize := range []bool{false, true} {
			obj, err := workloadinterface.NewWorkload([]byte(cronJobRaw))
			require.NoError(t, err)
			resID := obj.GetID()

			session := &cautils.OPASessionObj{
				ShowSecrets:  true,
				Anonymize:    anonymize,
				AllResources: map[string]workloadinterface.IMetadata{resID: obj},
				ResourcesResult: map[string]resourcesresults.Result{
					resID: newResultWithPaths(resID, []string{
						"spec.jobTemplate",
						"spec.jobTemplate.spec.template",
					}, nil),
				},
			}
			opap := NewOPAProcessor(session, nil, "test", "", "", false, nil)
			opap.cleanProcessedResource(resID, obj)

			// Underlying CronJob container env must still be scrubbed by removeData.
			containers, err := workloadinterface.NewWorkloadObj(obj.GetObject()).GetContainers()
			require.NoError(t, err)
			require.Len(t, containers, 1)
			require.Len(t, containers[0].Env, 1)
			assert.Equal(t, "XXXXXX", containers[0].Env[0].Value)

			preserved := session.PreservedValuesForResource(resID)
			if !anonymize {
				require.NotNil(t, preserved, "ancestor evidence must be preserved when --show-secrets runs without --hide/--encrypt")
				assert.Contains(t, preserved["spec.jobTemplate"], "super-secret-token")
				assert.Contains(t, preserved["spec.jobTemplate.spec.template"], "super-secret-token")
			} else {
				assert.Nil(t, preserved, "ancestor evidence carrying ObjectMeta identifiers must be excluded when anonymization is active")
			}
		}
	})
}

// TestRemoveData_ReturnsReferenceBackedEnvVarNamesOnly guards the contract
// removeData/removePodData/removeContainersData now carry for kubescape#3567:
// the only signal that survives the scrub for a reference-backed env var is
// its name, never the reference target or a plain env var's name, and it is
// scoped per container name rather than merged across the whole pod.
func TestRemoveData_ReturnsReferenceBackedEnvVarNamesOnly(t *testing.T) {
	raw := `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "app", "namespace": "default"},
		"spec": {
			"containers": [{
				"name": "c1",
				"env": [
					{"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "creds", "key": "password"}}},
					{"name": "LOG_LEVEL", "value": "debug"}
				]
			}],
			"initContainers": [{
				"name": "init",
				"env": [
					{"name": "INIT_TOKEN", "valueFrom": {"configMapKeyRef": {"name": "cfg", "key": "token"}}}
				]
			}]
		}
	}`

	obj, err := workloadinterface.NewWorkload([]byte(raw))
	require.NoError(t, err)

	refsByContainer := removeData(obj)

	require.Len(t, refsByContainer, 2, "must record exactly the two containers that had a reference-backed env var")
	require.Contains(t, refsByContainer, "c1")
	require.Contains(t, refsByContainer, "init")

	_, hasDBPassword := refsByContainer["c1"]["DB_PASSWORD"]
	assert.True(t, hasDBPassword)
	_, hasLogLevel := refsByContainer["c1"]["LOG_LEVEL"]
	assert.False(t, hasLogLevel, "an ordinary env var's name must not be recorded")
	assert.Len(t, refsByContainer["c1"], 1)

	_, hasInitToken := refsByContainer["init"]["INIT_TOKEN"]
	assert.True(t, hasInitToken)
}

// TestRemoveData_SameEnvVarNameAcrossContainersStaysContainerScoped is the
// direct regression test for the cross-container collision matthyx and
// CodeRabbit flagged on PR #3579: an ordinary env var in one container must
// not be recorded just because a different container in the same pod has a
// reference-backed env var with the same name.
func TestRemoveData_SameEnvVarNameAcrossContainersStaysContainerScoped(t *testing.T) {
	raw := `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "app", "namespace": "default"},
		"spec": {
			"containers": [
				{
					"name": "has-ref",
					"env": [
						{"name": "TOKEN", "valueFrom": {"secretKeyRef": {"name": "creds", "key": "token"}}}
					]
				},
				{
					"name": "ordinary",
					"env": [
						{"name": "TOKEN", "value": "not-a-secret-just-a-literal"}
					]
				}
			]
		}
	}`

	obj, err := workloadinterface.NewWorkload([]byte(raw))
	require.NoError(t, err)

	refsByContainer := removeData(obj)

	require.Contains(t, refsByContainer, "has-ref")
	_, recorded := refsByContainer["has-ref"]["TOKEN"]
	assert.True(t, recorded, "the reference-backed container's TOKEN must be recorded")

	_, ordinaryRecorded := refsByContainer["ordinary"]
	assert.False(t, ordinaryRecorded, "the ordinary container must have no entry at all: its TOKEN was never reference-backed")
}

// TestRemoveData_SecretAndConfigMapReturnNil documents that removeData's new
// return value is specific to Pod-shaped workloads: Secret/ConfigMap scrubbing
// has no env vars to report on.
func TestRemoveData_SecretAndConfigMapReturnNil(t *testing.T) {
	for _, raw := range []string{
		`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"default"},"type":"Opaque","data":{"k":"v"}}`,
		`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c","namespace":"default"},"data":{"k":"v"}}`,
	} {
		obj, err := workloadinterface.NewWorkload([]byte(raw))
		require.NoError(t, err)
		assert.Nil(t, removeData(obj))
	}
}

func TestRemoveSecretData(t *testing.T) {
	t.Run("stringData values are redacted", func(t *testing.T) {
		raw := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"default"},"type":"Opaque","stringData":{"token":"supersecret","apiKey":"abc123"}}`
		obj, err := workloadinterface.NewWorkload([]byte(raw))
		assert.NoError(t, err)
		removeData(obj)
		sd, ok := workloadinterface.InspectMap(obj.GetObject(), "stringData")
		assert.True(t, ok, "stringData key must still be present after redaction")
		stringData, ok := sd.(map[string]any)
		assert.True(t, ok)
		assert.Equal(t, "XXXXXX", stringData["token"])
		assert.Equal(t, "XXXXXX", stringData["apiKey"])
	})

	t.Run("data and stringData are both redacted", func(t *testing.T) {
		raw := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"default"},"type":"Opaque","data":{"user":"dXNlcg=="},"stringData":{"pass":"cleartext"}}`
		obj, err := workloadinterface.NewWorkload([]byte(raw))
		assert.NoError(t, err)
		removeData(obj)
		d, ok := workloadinterface.InspectMap(obj.GetObject(), "data")
		assert.True(t, ok)
		data, ok := d.(map[string]any)
		assert.True(t, ok)
		assert.Equal(t, "XXXXXX", data["user"])
		sd, ok := workloadinterface.InspectMap(obj.GetObject(), "stringData")
		assert.True(t, ok)
		stringData, ok := sd.(map[string]any)
		assert.True(t, ok)
		assert.Equal(t, "XXXXXX", stringData["pass"])
	})

	t.Run("absent stringData does not panic", func(t *testing.T) {
		raw := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"default"},"type":"Opaque","data":{"key":"dmFsdWU="}}`
		obj, err := workloadinterface.NewWorkload([]byte(raw))
		assert.NoError(t, err)
		assert.NotPanics(t, func() { removeData(obj) })
		_, ok := workloadinterface.InspectMap(obj.GetObject(), "stringData")
		assert.False(t, ok, "stringData must not appear when it was not present originally")
	})
}

func TestRemoveContainersData(t *testing.T) {
	containers := []corev1.Container{
		{
			Env: []corev1.EnvVar{
				{
					Name:  "TEST_ENV",
					Value: "test_value",
				},
				{
					Name:  "ENV_2",
					Value: "bla",
				},
				{
					Name:  "EMPTY_ENV",
					Value: "",
				},
			},
		},
	}

	removeContainersData(containers)

	for _, c := range containers {
		for _, e := range c.Env {
			assert.Equal(t, "XXXXXX", e.Value)
		}
	}
}

func TestRemoveEphemeralContainersData(t *testing.T) {
	containers := []corev1.EphemeralContainer{
		{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Env: []corev1.EnvVar{
					{
						Name:  "TEST_ENV",
						Value: "test_value",
					},
					{
						Name:  "ENV_2",
						Value: "bla",
					},
					{
						Name:  "EMPTY_ENV",
						Value: "",
					},
				},
			},
		},
	}

	removeEphemeralContainersData(containers)

	for _, c := range containers {
		for _, e := range c.Env {
			assert.Equal(t, "XXXXXX", e.Value)
		}
	}
}

func TestRemoveContainersData_ClearsEnvFrom(t *testing.T) {
	containers := []corev1.Container{
		{
			EnvFrom: []corev1.EnvFromSource{
				{
					SecretRef: &corev1.SecretEnvSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: "my-secret"},
					},
				},
				{
					ConfigMapRef: &corev1.ConfigMapEnvSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: "my-configmap"},
					},
				},
			},
		},
	}

	removeContainersData(containers)

	for _, c := range containers {
		assert.Equal(t, []corev1.EnvFromSource{{Prefix: "XXXXXX"}}, c.EnvFrom, "EnvFrom must keep only a placeholder, no Secret or ConfigMap name")
	}
}

func TestRemoveEphemeralContainersData_ClearsEnvFrom(t *testing.T) {
	containers := []corev1.EphemeralContainer{
		{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				EnvFrom: []corev1.EnvFromSource{
					{
						SecretRef: &corev1.SecretEnvSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "my-secret"},
						},
					},
					{
						ConfigMapRef: &corev1.ConfigMapEnvSource{
							LocalObjectReference: corev1.LocalObjectReference{Name: "my-configmap"},
						},
					},
				},
			},
		},
	}

	removeEphemeralContainersData(containers)

	for _, c := range containers {
		assert.Equal(t, []corev1.EnvFromSource{{Prefix: "XXXXXX"}}, c.EnvFrom, "EnvFrom must keep only a placeholder, no Secret or ConfigMap name")
	}
}

func TestRemoveContainersData_ClearsValueFrom(t *testing.T) {
	containers := []corev1.Container{
		{
			Env: []corev1.EnvVar{
				{
					Name: "SECRET_KEY",
					ValueFrom: &corev1.EnvVarSource{
						SecretKeyRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: "my-secret"},
							Key:                  "password",
						},
					},
				},
				{
					Name: "CONFIG_KEY",
					ValueFrom: &corev1.EnvVarSource{
						ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: "my-configmap"},
							Key:                  "config-key",
						},
					},
				},
			},
		},
	}
	removeContainersData(containers)
	for _, c := range containers {
		for _, env := range c.Env {
			assert.Nil(t, env.ValueFrom, "ValueFrom must be cleared to prevent secret and configmap name leakage")
		}
	}
}

func TestRemoveEphemeralContainersData_ClearsValueFrom(t *testing.T) {
	containers := []corev1.EphemeralContainer{
		{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Env: []corev1.EnvVar{
					{
						Name: "SECRET_KEY",
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: "my-secret"},
								Key:                  "password",
							},
						},
					},
					{
						Name: "CONFIG_KEY",
						ValueFrom: &corev1.EnvVarSource{
							ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: "my-configmap"},
								Key:                  "config-key",
							},
						},
					},
				},
			},
		},
	}
	removeEphemeralContainersData(containers)
	for _, c := range containers {
		for _, env := range c.Env {
			assert.Nil(t, env.ValueFrom, "ValueFrom must be cleared to prevent secret and configmap name leakage")
		}
	}
}
func TestApplyExceptionsToManualControls(t *testing.T) {
	processor := exceptions.NewProcessor()

	manualControl := reportsummary.ControlSummary{
		ControlID: "C-0286",
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusSkipped,
			SubStatus:   apis.SubStatusManualReview,
		},
	}
	nonManualControl := reportsummary.ControlSummary{
		ControlID: "C-0001",
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusFailed,
		},
	}

	exceptionForManual := armotypes.PostureExceptionPolicy{
		PosturePolicies: []armotypes.PosturePolicy{
			{ControlID: "C-0286"},
		},
	}

	_ = exceptionForManual // kept for reference; cluster-scoped variants used in tests below

	makeSummary := func(controls reportsummary.ControlSummaries) *reportsummary.SummaryDetails {
		return &reportsummary.SummaryDetails{Controls: controls}
	}

	// exceptionForManualWithCluster is scoped to prod-cluster only
	exceptionForManualWithCluster := armotypes.PostureExceptionPolicy{
		PosturePolicies: []armotypes.PosturePolicy{
			{ControlID: "C-0286"},
		},
		Resources: []identifiers.PortalDesignator{
			{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"cluster": "prod-cluster"}},
		},
	}

	// exceptionForManualNoCluster has a resource designator but no cluster constraint
	exceptionForManualNoCluster := armotypes.PostureExceptionPolicy{
		PosturePolicies: []armotypes.PosturePolicy{
			{ControlID: "C-0286"},
		},
		Resources: []identifiers.PortalDesignator{
			{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
		},
	}

	t.Run("no exceptions defined", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		applyExceptionsToManualControls(sd, nil, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("exception matches manual control — no cluster constraint", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualNoCluster}, "any-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("exception matches manual control — cluster matches", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualWithCluster}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("exception does not apply — cluster mismatch", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualWithCluster}, "dev-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("exception cluster uses regex — matches", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		regexException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"cluster": "prod-.*"}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{regexException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("exception cluster uses regex — no match", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		regexException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"cluster": "prod-.*"}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{regexException}, "dev-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("exception does not match non-manual control", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0001": nonManualControl})
		// exception explicitly targets C-0001 — the only reason it should be skipped
		// is because the control is not SubStatusManualReview, not because the ID doesn't match
		exceptionForNonManual := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0001"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForNonManual}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0001"]
		assert.Equal(t, apis.SubStatusUnknown, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusFailed, ctrl.GetStatus().Status())
	})

	t.Run("exception does not match different control ID", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{
			"C-0287": {
				ControlID:  "C-0287",
				StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusManualReview},
			},
		})
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualNoCluster}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0287"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("only matching manual control is updated, others unchanged", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{
			"C-0286": manualControl,
			"C-0287": {
				ControlID:  "C-0287",
				StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusManualReview},
			},
		})
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualNoCluster}, "prod-cluster", processor)
		matched := sd.Controls["C-0286"]
		unmatched := sd.Controls["C-0287"]
		assert.Equal(t, apis.SubStatusException, matched.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, matched.GetStatus().Status())
		assert.Equal(t, apis.SubStatusManualReview, unmatched.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, unmatched.GetStatus().Status())
	})

	t.Run("framework controls are updated in sync with top-level controls", func(t *testing.T) {
		sd := &reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{"C-0286": manualControl},
			Frameworks: []reportsummary.FrameworkSummary{
				{Controls: reportsummary.ControlSummaries{"C-0286": manualControl}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualNoCluster}, "prod-cluster", processor)
		topLevel := sd.Controls["C-0286"]
		fwLevel := sd.Frameworks[0].Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, topLevel.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, topLevel.GetStatus().Status())
		assert.Equal(t, apis.SubStatusException, fwLevel.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, fwLevel.GetStatus().Status())
	})

	t.Run("broad exception with empty posturePolicies does not affect manual controls", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		broadException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{}, // empty = matches all resources, not controls
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{broadException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("exception with no Resources field matches any cluster", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		noResourcesException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			// no Resources = no scope constraint, applies everywhere
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{noResourcesException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("empty control summaries", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{})
		assert.NotPanics(t, func() {
			applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{exceptionForManualNoCluster}, "prod-cluster", processor)
		})
	})

	t.Run("case-insensitive controlID match", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		lowerCaseException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "c-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{lowerCaseException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("exception with frameworkName only does not match", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		fwOnlyException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{FrameworkName: "cis-v1.10.0"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{fwOnlyException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
	})

	t.Run("exception with namespace constraint does not apply to manual control", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		namespaceScopedException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"namespace": "kube-system"}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{namespaceScopedException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("exception with WLID does not apply to manual control", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		wlidException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorWlid, WLID: "wlid://cluster-prod/namespace-default/deployment-nginx"},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{wlidException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("regex controlID match applies exception", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		regexControlException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-028.*"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{regexControlException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("WildWLID constraint does not apply to manual control", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		wildWlidException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorWildWlid, WildWLID: "wlid://cluster-prod/*/deployment-*"},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{wildWlidException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})

	t.Run("multiple policies in one exception — second matches", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		multiPolicyException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{
				{ControlID: "C-0001"}, // does not match
				{ControlID: "C-0286"}, // matches
			},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{multiPolicyException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("multiple exceptions — first no match, second matches", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		noMatch := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0001"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		match := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{noMatch, match}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("multiple resources — namespace skipped, cluster matches", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		mixedResourcesException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				// first designator has namespace — should be skipped
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"namespace": "kube-system"}},
				// second designator has only cluster — should match
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"cluster": "prod-cluster"}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{mixedResourcesException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusException, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusPassed, ctrl.GetStatus().Status())
	})

	t.Run("kind constraint does not apply to manual control", func(t *testing.T) {
		sd := makeSummary(reportsummary.ControlSummaries{"C-0286": manualControl})
		kindException := armotypes.PostureExceptionPolicy{
			PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-0286"}},
			Resources: []identifiers.PortalDesignator{
				{DesignatorType: identifiers.DesignatorAttributes, Attributes: map[string]string{"kind": "Deployment"}},
			},
		}
		applyExceptionsToManualControls(sd, []armotypes.PostureExceptionPolicy{kindException}, "prod-cluster", processor)
		ctrl := sd.Controls["C-0286"]
		assert.Equal(t, apis.SubStatusManualReview, ctrl.GetSubStatus())
		assert.Equal(t, apis.StatusSkipped, ctrl.GetStatus().Status())
	})
}

func TestRequiresResourceMatch(t *testing.T) {
	tests := []struct {
		name       string
		designator identifiers.PortalDesignator
		want       bool
	}{
		{
			name:       "empty designator does not require a resource match",
			designator: identifiers.PortalDesignator{},
			want:       false,
		},
		{
			name: "cluster-only attributes do not require a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{identifiers.AttributeCluster: "prod-cluster"},
			},
			want: false,
		},
		{
			name: "wlid requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorWlid,
				WLID:           "wlid://cluster-prod/namespace-default/deployment-nginx",
			},
			want: true,
		},
		{
			name: "wild wlid requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorWildWlid,
				WildWLID:       "wlid://cluster-prod/*/deployment-*",
			},
			want: true,
		},
		{
			name: "namespace attribute requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{identifiers.AttributeNamespace: "kube-system"},
			},
			want: true,
		},
		{
			name: "name attribute requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{identifiers.AttributeName: "nginx"},
			},
			want: true,
		},
		{
			name: "kind attribute requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{identifiers.AttributeKind: "Deployment"},
			},
			want: true,
		},
		{
			name: "path attribute requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{identifiers.AttributePath: "/spec/template"},
			},
			want: true,
		},
		{
			name: "resourceID attribute requires a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{identifiers.AttributeResourceID: "resource-123"},
			},
			want: true,
		},
		{
			name: "labels require a resource match",
			designator: identifiers.PortalDesignator{
				DesignatorType: identifiers.DesignatorAttributes,
				Attributes:     map[string]string{"app": "nginx"},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, requiresResourceMatch(tt.designator))
		})
	}
}

// mockCounters implements reportsummary.ICounters for testing
type mockCounters struct {
	failed, skipped, passed, excluded int
}

func (m mockCounters) Failed() int   { return m.failed }
func (m mockCounters) Skipped() int  { return m.skipped }
func (m mockCounters) Passed() int   { return m.passed + m.excluded }
func (m mockCounters) Excluded() int { return m.excluded }
func (m mockCounters) All() int      { return m.failed + m.skipped + m.passed + m.excluded }

func TestIsEmptyResources(t *testing.T) {
	tests := []struct {
		name     string
		counters mockCounters
		want     bool
	}{
		{
			name:     "all zero — empty",
			counters: mockCounters{},
			want:     true,
		},
		{
			name:     "one failed — not empty",
			counters: mockCounters{failed: 1},
			want:     false,
		},
		{
			name:     "one passed — not empty",
			counters: mockCounters{passed: 1},
			want:     false,
		},
		{
			name:     "one skipped — not empty",
			counters: mockCounters{skipped: 1},
			want:     false,
		},
		{
			name:     "one excluded — not empty (excluded counts as passed)",
			counters: mockCounters{excluded: 1},
			want:     false,
		},
		{
			name:     "mixed non-zero — not empty",
			counters: mockCounters{failed: 2, passed: 3, skipped: 1},
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isEmptyResources(tt.counters))
		})
	}
}

func TestMapControlToInfo(t *testing.T) {
	infoMap := map[string]apis.StatusInfo{
		"resource-with-empty-control": {
			InnerStatus: apis.StatusSkipped,
			InnerInfo:   "external result only",
		},
		"resource-with-k8s-results": {
			InnerStatus: apis.StatusFailed,
			InnerInfo:   "should not override a control with resource counters",
		},
		"resource-with-excluded-results": {
			InnerStatus: apis.StatusPassed,
			InnerInfo:   "excluded resources count as non-empty",
		},
		"resource-with-missing-control": {
			InnerStatus: apis.StatusPassed,
			InnerInfo:   "control is not present in the summary",
		},
		"resource-without-controls": {
			InnerStatus: apis.StatusPassed,
			InnerInfo:   "resource is not mapped to any control",
		},
	}

	got := mapControlToInfo(
		map[string][]string{
			"resource-with-empty-control":    {"C-0001"},
			"resource-with-k8s-results":      {"C-0002"},
			"resource-with-excluded-results": {"C-0003"},
			"resource-with-missing-control":  {"C-9999"},
		},
		infoMap,
		reportsummary.ControlSummaries{
			"C-0001": {
				ControlID: "C-0001",
			},
			"C-0002": {
				ControlID: "C-0002",
				StatusCounters: reportsummary.StatusCounters{
					FailedResources: 1,
				},
			},
			"C-0003": {
				ControlID: "C-0003",
				StatusCounters: reportsummary.StatusCounters{
					ExcludedResources: 2,
				},
			},
		},
	)

	assert.Equal(t, map[string]apis.StatusInfo{
		"C-0001": infoMap["resource-with-empty-control"],
	}, got)
}

func TestFilterExpiredExceptions(t *testing.T) {
	past := time.Now().Add(-24 * time.Hour)
	future := time.Now().Add(24 * time.Hour)

	makePolicy := func(expiration *time.Time) armotypes.PostureExceptionPolicy {
		return armotypes.PostureExceptionPolicy{
			ExpirationDate: expiration,
			PosturePolicies: []armotypes.PosturePolicy{
				{ControlID: "C-0001"},
			},
		}
	}

	tests := []struct {
		name       string
		exceptions []armotypes.PostureExceptionPolicy
		wantLen    int
	}{
		{
			name:       "nil slice is returned as is",
			exceptions: nil,
			wantLen:    0,
		},
		{
			name:       "empty slice is returned as is",
			exceptions: []armotypes.PostureExceptionPolicy{},
			wantLen:    0,
		},
		{
			name: "nil expiration date is kept",
			exceptions: []armotypes.PostureExceptionPolicy{
				makePolicy(nil),
			},
			wantLen: 1,
		},
		{
			name: "future expiration date is kept",
			exceptions: []armotypes.PostureExceptionPolicy{
				makePolicy(&future),
			},
			wantLen: 1,
		},
		{
			name: "past expiration date is filtered out",
			exceptions: []armotypes.PostureExceptionPolicy{
				makePolicy(&past),
			},
			wantLen: 0,
		},
		{
			name: "mixed nil, future, and past — only past is filtered",
			exceptions: []armotypes.PostureExceptionPolicy{
				makePolicy(nil),
				makePolicy(&future),
				makePolicy(&past),
			},
			wantLen: 2,
		},
		{
			name: "all expired are filtered out",
			exceptions: []armotypes.PostureExceptionPolicy{
				makePolicy(&past),
				makePolicy(&past),
			},
			wantLen: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filterExpiredExceptions(tt.exceptions)
			assert.Len(t, got, tt.wantLen)

			for _, e := range got {
				if e.ExpirationDate != nil {
					assert.True(t, e.ExpirationDate.After(time.Now()),
						"filtered exceptions must have future ExpirationDate")
				}
			}
		})
	}
}

func makeTestWorkload(t *testing.T, raw string) workloadinterface.IMetadata {
	t.Helper()
	workload, err := workloadinterface.NewWorkload([]byte(raw))
	require.NoError(t, err)
	require.NotNil(t, workload)
	return workload
}

func TestParseControlList(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
	}{
		{"empty string", "", []string{}},
		{"single id", "C-0016", []string{"C-0016"}},
		{"comma separated with spaces", "C-0016, C-0017 , C-0018", []string{"C-0016", "C-0017", "C-0018"}},
		{"extra commas", ",C-0016,,C-0017,", []string{"C-0016", "C-0017"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, parseControlList(tt.value))
		})
	}
}

func TestInlineExceptionFromResource(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {
			"name": "nginx",
			"namespace": "default",
			"annotations": {
				"kubescape.io/skip-controls": "C-0016, C-0017",
				"kubescape.io/skip-reason":   "accepted by security team",
				"kubescape.io/skip-expiry":   "2026-12-31T23:59:59Z"
			}
		},
		"spec": {"containers": [{"name": "nginx", "image": "nginx"}]}
	}`)

	got := inlineExceptionFromResource(workload, "test-cluster")
	require.Len(t, got, 1)

	ex := got[0]
	assert.Equal(t, "postureExceptionPolicy", ex.PolicyType)
	assert.Equal(t, "inline-"+workload.GetID(), ex.Name)
	require.Len(t, ex.PosturePolicies, 2)
	assert.Equal(t, "C-0016", ex.PosturePolicies[0].ControlID)
	assert.Equal(t, "C-0017", ex.PosturePolicies[1].ControlID)

	require.NotNil(t, ex.Reason)
	assert.Equal(t, "accepted by security team", *ex.Reason)

	require.NotNil(t, ex.ExpirationDate)
	expected, _ := time.Parse(time.RFC3339, "2026-12-31T23:59:59Z")
	assert.Equal(t, expected.UTC(), ex.ExpirationDate.UTC())

	require.Len(t, ex.Resources, 1)
	attrs := ex.Resources[0].Attributes
	assert.Equal(t, "nginx", attrs["name"])
	assert.Equal(t, "Pod", attrs["kind"])
	assert.Equal(t, "default", attrs["namespace"])
	assert.Equal(t, workload.GetID(), attrs["resourceID"])
}

func TestInlineExceptionFromResource_NoSkipAnnotation(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "nginx", "namespace": "default"},
		"spec": {"containers": [{"name": "nginx", "image": "nginx"}]}
	}`)

	assert.Empty(t, inlineExceptionFromResource(workload, "test-cluster"))
}

func TestInlineExceptionFromResource_PodTemplateAnnotations(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "Deployment pod template",
			raw: `{
				"apiVersion": "apps/v1",
				"kind": "Deployment",
				"metadata": {"name": "web", "namespace": "prod"},
				"spec": {
					"template": {
						"metadata": {
							"annotations": {
								"kubescape.io/skip-controls": "C-0016, C-0017",
								"kubescape.io/skip-reason":   "accepted by security team",
								"kubescape.io/skip-expiry":   "2099-12-31T23:59:59Z"
							}
						},
						"spec": {"containers": [{"name": "c", "image": "nginx"}]}
					}
				}
			}`,
		},
		{
			name: "DaemonSet pod template",
			raw:  `{"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016, C-0017","kubescape.io/skip-reason":"accepted by security team","kubescape.io/skip-expiry":"2099-12-31T23:59:59Z"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}}}`,
		},
		{
			name: "StatefulSet pod template",
			raw:  `{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016, C-0017","kubescape.io/skip-reason":"accepted by security team","kubescape.io/skip-expiry":"2099-12-31T23:59:59Z"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}}}`,
		},
		{
			name: "ReplicaSet pod template",
			raw:  `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016, C-0017","kubescape.io/skip-reason":"accepted by security team","kubescape.io/skip-expiry":"2099-12-31T23:59:59Z"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}}}`,
		},
		{
			name: "ReplicationController pod template",
			raw:  `{"apiVersion":"v1","kind":"ReplicationController","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016, C-0017","kubescape.io/skip-reason":"accepted by security team","kubescape.io/skip-expiry":"2099-12-31T23:59:59Z"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}}}`,
		},
		{
			name: "Job pod template",
			raw:  `{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016, C-0017","kubescape.io/skip-reason":"accepted by security team","kubescape.io/skip-expiry":"2099-12-31T23:59:59Z"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}}}}`,
		},
		{
			name: "CronJob pod template",
			raw: `{
				"apiVersion": "batch/v1",
				"kind": "CronJob",
				"metadata": {"name": "web", "namespace": "prod"},
				"spec": {
					"jobTemplate": {
						"spec": {
							"template": {
								"metadata": {
									"annotations": {
										"kubescape.io/skip-controls": "C-0016, C-0017",
										"kubescape.io/skip-reason":   "accepted by security team",
										"kubescape.io/skip-expiry":   "2099-12-31T23:59:59Z"
									}
								},
								"spec": {"containers": [{"name": "c", "image": "nginx"}]}
							}
						}
					}
				}
			}`,
		},
		{
			name: "PodTemplate pod template",
			raw: `{
				"apiVersion": "v1",
				"kind": "PodTemplate",
				"metadata": {"name": "web", "namespace": "prod"},
				"template": {
					"metadata": {
						"annotations": {
							"kubescape.io/skip-controls": "C-0016, C-0017",
							"kubescape.io/skip-reason":   "accepted by security team",
							"kubescape.io/skip-expiry":   "2099-12-31T23:59:59Z"
						}
					},
					"spec": {"containers": [{"name": "c", "image": "nginx"}]}
				}
			}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inlineExceptionFromResource(makeTestWorkload(t, tt.raw), "test-cluster")
			require.Len(t, got, 1)

			assert.Equal(t, "C-0016", got[0].PosturePolicies[0].ControlID)
			assert.Equal(t, "C-0017", got[0].PosturePolicies[1].ControlID)
			require.NotNil(t, got[0].Reason)
			assert.Equal(t, "accepted by security team", *got[0].Reason)
			require.NotNil(t, got[0].ExpirationDate)
			assert.Equal(t, "web", got[0].Resources[0].Attributes["name"])
		})
	}
}

func TestInlineExceptionFromResource_CustomResourceTemplateAnnotationsIgnored(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "unrelated custom resource",
			raw:  `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016","kubescape.io/skip-reason":"not a pod","kubescape.io/skip-expiry":"2099-12-31T23:59:59Z"}}}}}`,
		},
		{
			name: "custom resource reusing Deployment kind",
			raw:  `{"apiVersion":"example.com/v1","kind":"Deployment","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016"}}}}}`,
		},
		{
			name: "custom resource reusing Job kind in another group",
			raw:  `{"apiVersion":"batch.volcano.sh/v1alpha1","kind":"Job","metadata":{"name":"web","namespace":"prod"},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016"}}}}}`,
		},
		{
			name: "custom resource reusing PodTemplate kind",
			raw:  `{"apiVersion":"example.com/v1","kind":"PodTemplate","metadata":{"name":"web","namespace":"prod"},"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0016"}}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Empty(t, inlineExceptionFromResource(makeTestWorkload(t, tt.raw), "test-cluster"))
		})
	}
}

func TestInlineExceptionFromResource_TopLevelAnnotationOnCustomResource(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "unrelated custom resource",
			raw:  `{"apiVersion":"example.com/v1","kind":"Widget","metadata":{"name":"web","namespace":"prod","annotations":{"kubescape.io/skip-controls":"C-0016"}},"spec":{"template":{"metadata":{"annotations":{"kubescape.io/skip-controls":"C-0017"}}}}}`,
		},
		{
			name: "custom resource reusing Deployment kind",
			raw:  `{"apiVersion":"example.com/v1","kind":"Deployment","metadata":{"name":"web","namespace":"prod","annotations":{"kubescape.io/skip-controls":"C-0016"}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inlineExceptionFromResource(makeTestWorkload(t, tt.raw), "test-cluster")
			require.Len(t, got, 1)
			require.Len(t, got[0].PosturePolicies, 1)
			assert.Equal(t, "C-0016", got[0].PosturePolicies[0].ControlID)
		})
	}
}

func TestInlineExceptionFromResource_TopLevelAnnotationTakesPrecedence(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {
			"name": "web",
			"namespace": "prod",
			"annotations": {"kubescape.io/skip-controls": "C-0017"}
		},
		"spec": {
			"template": {
				"metadata": {
					"annotations": {"kubescape.io/skip-controls": "C-0016"}
				}
			}
		}
	}`)

	got := inlineExceptionFromResource(workload, "test-cluster")
	require.Len(t, got, 1)
	require.Len(t, got[0].PosturePolicies, 1)
	assert.Equal(t, "C-0017", got[0].PosturePolicies[0].ControlID)
}

func TestInlineExceptionFromResource_NonStringTopLevelAnnotationTakesPrecedence(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {
			"name": "web",
			"namespace": "prod",
			"annotations": {"kubescape.io/skip-controls": 16}
		},
		"spec": {
			"template": {
				"metadata": {
					"annotations": {"kubescape.io/skip-controls": "C-0016"}
				}
			}
		}
	}`)

	assert.Empty(t, inlineExceptionFromResource(workload, "test-cluster"))
}

func TestInlineExceptionFromResource_PodTemplateReasonAndExpiry(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {
			"name": "web",
			"namespace": "prod",
			"annotations": {"kubescape.io/skip-controls": "C-0016"}
		},
		"spec": {
			"template": {
				"metadata": {
					"annotations": {
						"kubescape.io/skip-reason": "accepted by security team",
						"kubescape.io/skip-expiry": "2099-12-31T23:59:59Z"
					}
				}
			}
		}
	}`)

	got := inlineExceptionFromResource(workload, "test-cluster")
	require.Len(t, got, 1)
	require.NotNil(t, got[0].Reason)
	assert.Equal(t, "accepted by security team", *got[0].Reason)
	require.NotNil(t, got[0].ExpirationDate)
}

func TestInlineExceptionFromResource_MalformedExpiry(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {
			"name": "nginx",
			"namespace": "default",
			"annotations": {
				"kubescape.io/skip-controls": "C-0001",
				"kubescape.io/skip-expiry":   "2026-12-31"
			}
		}
	}`)

	assert.Empty(t, inlineExceptionFromResource(workload, "test-cluster"))
}

func TestInlineExceptionFromResource_NonStringExpiryInvalidatesException(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {
			"name": "web",
			"namespace": "prod",
			"annotations": {
				"kubescape.io/skip-controls": "C-0001",
				"kubescape.io/skip-expiry":   16
			}
		},
		"spec": {
			"template": {
				"metadata": {
					"annotations": {
						"kubescape.io/skip-controls": "C-0016",
						"kubescape.io/skip-expiry": "2099-12-31T23:59:59Z"
					}
				}
			}
		}
	}`)

	assert.Empty(t, inlineExceptionFromResource(workload, "test-cluster"))
}

func TestInlineExceptionFromResource_NullAnnotations(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "top-level skip-controls null overrides template controls",
			raw: `{
				"apiVersion": "apps/v1",
				"kind": "Deployment",
				"metadata": {
					"name": "web",
					"namespace": "prod",
					"annotations": {"kubescape.io/skip-controls": null}
				},
				"spec": {
					"template": {
						"metadata": {
							"annotations": {"kubescape.io/skip-controls": "C-0016"}
						}
					}
				}
			}`,
		},
		{
			name: "top-level skip-expiry null invalidates template controls",
			raw: `{
				"apiVersion": "apps/v1",
				"kind": "Deployment",
				"metadata": {
					"name": "web",
					"namespace": "prod",
					"annotations": {"kubescape.io/skip-expiry": null}
				},
				"spec": {
					"template": {
						"metadata": {
							"annotations": {
								"kubescape.io/skip-controls": "C-0016",
								"kubescape.io/skip-expiry": "2099-12-31T23:59:59Z"
							}
						}
					}
				}
			}`,
		},
		{
			name: "template skip-controls null creates no exception",
			raw: `{
				"apiVersion": "apps/v1",
				"kind": "Deployment",
				"metadata": {"name": "web", "namespace": "prod"},
				"spec": {
					"template": {
						"metadata": {
							"annotations": {"kubescape.io/skip-controls": null}
						}
					}
				}
			}`,
		},
		{
			name: "template skip-expiry null invalidates template controls",
			raw: `{
				"apiVersion": "apps/v1",
				"kind": "Deployment",
				"metadata": {"name": "web", "namespace": "prod"},
				"spec": {
					"template": {
						"metadata": {
							"annotations": {
								"kubescape.io/skip-controls": "C-0016",
								"kubescape.io/skip-expiry": null
							}
						}
					}
				}
			}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Empty(t, inlineExceptionFromResource(makeTestWorkload(t, tt.raw), "test-cluster"))
		})
	}
}

func TestInlineExceptionFromResource_EmptyExpiryIsNoExpiry(t *testing.T) {
	workload := makeTestWorkload(t, `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {
			"name": "nginx",
			"namespace": "default",
			"annotations": {
				"kubescape.io/skip-controls": "C-0001",
				"kubescape.io/skip-expiry":   ""
			}
		}
	}`)

	got := inlineExceptionFromResource(workload, "test-cluster")
	require.Len(t, got, 1)
	assert.Nil(t, got[0].ExpirationDate)
}

func TestGatherInlineExceptions(t *testing.T) {
	withSkip := makeTestWorkload(t, `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {
			"name": "nginx",
			"namespace": "default",
			"annotations": {"kubescape.io/skip-controls": "C-0001"}
		}
	}`)
	withoutSkip := makeTestWorkload(t, `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "redis", "namespace": "default"}
	}`)

	opap := &OPAProcessor{
		OPASessionObj: &cautils.OPASessionObj{
			AllResources: map[string]workloadinterface.IMetadata{
				withSkip.GetID():    withSkip,
				withoutSkip.GetID(): withoutSkip,
			},
		},
		clusterName: "test-cluster",
	}

	got := opap.gatherInlineExceptions()
	require.Len(t, got, 1)
	assert.Equal(t, "C-0001", got[0].PosturePolicies[0].ControlID)
}

func TestUpdateResults_PodTemplateInlineExceptionSkipsFailedControls(t *testing.T) {
	workload := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "web", "namespace": "prod"},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]any{"a": "b"}},
			"template": map[string]any{
				"metadata": map[string]any{
					"labels": map[string]any{"a": "b"},
					"annotations": map[string]any{
						"kubescape.io/skip-controls": "C-0016,C-0017",
					},
				},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "nginx"}}},
			},
		},
		"sourcePath": "/repo/deploy.yaml",
	})

	session := cautils.NewOPASessionObjMock()
	session.AllResources[workload.GetID()] = workload
	session.ResourcesResult[workload.GetID()] = resourcesresults.Result{
		ResourceID: workload.GetID(),
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0016",
				Name:      "control-16",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{Name: "rule-16", Status: apis.StatusFailed},
				},
			},
			{
				ControlID: "C-0017",
				Name:      "control-17",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{Name: "rule-17", Status: apis.StatusFailed},
				},
			},
		},
	}
	session.AllPolicies = &cautils.Policies{
		Controls: map[string]reporthandling.Control{
			"C-0016": {ControlID: "C-0016"},
			"C-0017": {ControlID: "C-0017"},
		},
	}
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0016": {ControlID: "C-0016"},
		"C-0017": {ControlID: "C-0017"},
	}

	opap := &OPAProcessor{
		OPASessionObj: session,
		clusterName:   "test-cluster",
	}
	opap.HonorInlineExceptions = true
	opap.updateResults(context.Background())

	result := opap.ResourcesResult[workload.GetID()]
	require.Len(t, result.AssociatedControls, 2)
	for _, ctrl := range result.AssociatedControls {
		assert.True(t, ctrl.GetStatus(nil).IsPassed(), "%s must be skipped by the pod template annotation", ctrl.ControlID)
		assert.Equal(t, apis.SubStatusException, ctrl.GetStatus(nil).GetSubStatus())
	}
}

func TestUpdateResults_CustomResourceTemplateDoesNotSuppressFailedControls(t *testing.T) {
	workload := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "example.com/v1",
		"kind":       "Widget",
		"metadata":   map[string]any{"name": "web", "namespace": "prod"},
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{
						"kubescape.io/skip-controls": "C-0016",
					},
				},
			},
		},
		"sourcePath": "/repo/widget.yaml",
	})

	session := cautils.NewOPASessionObjMock()
	session.AllResources[workload.GetID()] = workload
	session.ResourcesResult[workload.GetID()] = resourcesresults.Result{
		ResourceID: workload.GetID(),
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0016",
				Name:      "control-16",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{Name: "rule-16", Status: apis.StatusFailed},
				},
			},
		},
	}
	session.AllPolicies = &cautils.Policies{
		Controls: map[string]reporthandling.Control{
			"C-0016": {ControlID: "C-0016"},
		},
	}
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0016": {ControlID: "C-0016"},
	}

	opap := &OPAProcessor{
		OPASessionObj: session,
		clusterName:   "test-cluster",
	}
	opap.HonorInlineExceptions = true
	opap.updateResults(context.Background())

	result := opap.ResourcesResult[workload.GetID()]
	require.Len(t, result.AssociatedControls, 1)
	assert.True(t, result.AssociatedControls[0].GetStatus(nil).IsFailed(),
		"a custom resource's spec.template must not create an inline exception")
}

// End-to-end regression for issue-3368: runs the real updateResults path against
// resource-backed failing controls with scope-less exceptions targeting them,
// including resource IDs with regex metacharacters and RegoResponseVectorObjects
// with ObjectSelector.
func TestUpdateResults_ScopeLessExceptionSuppressesResourceBackedFinding(t *testing.T) {
	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "nginx",
			"namespace": "default",
		},
	})

	newFailingResult := func() resourcesresults.Result {
		return resourcesresults.Result{
			ResourceID: resource.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{
					ControlID: "C-0001",
					Name:      "control-1",
					Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
						{Name: "rule-a", Status: apis.StatusFailed},
					},
				},
			},
		}
	}

	newSession := func(result resourcesresults.Result, scopeLessException armotypes.PostureExceptionPolicy) *cautils.OPASessionObj {
		session := cautils.NewOPASessionObjMock()
		session.AllResources[resource.GetID()] = resource
		session.ResourcesResult[resource.GetID()] = result
		session.Exceptions = []armotypes.PostureExceptionPolicy{scopeLessException}
		session.AllPolicies = &cautils.Policies{
			Controls: map[string]reporthandling.Control{
				"C-0001": {ControlID: "C-0001"},
			},
		}
		session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
			"C-0001": {ControlID: "C-0001"},
		}
		return session
	}

	t.Run("scope-less exception suppresses the matching resource-backed finding", func(t *testing.T) {
		scopeLessException := armotypes.PostureExceptionPolicy{
			PortalBase: armotypes.PortalBase{Name: "scope-less-exception"},
			PosturePolicies: []armotypes.PosturePolicy{
				{ControlID: "C-0001"},
			},
			// Resources deliberately left empty/nil - this is the documented
			// "applies everywhere" shape from #1994.
		}

		opap := &OPAProcessor{OPASessionObj: newSession(newFailingResult(), scopeLessException)}
		opap.updateResults(context.Background())

		result := opap.ResourcesResult[resource.GetID()]
		require.Len(t, result.AssociatedControls, 1)
		ctrl := result.AssociatedControls[0]
		assert.True(t, ctrl.GetStatus(nil).IsPassed(),
			"a scope-less exception must suppress a resource-backed finding the same way it already does for manual controls")
		assert.Equal(t, apis.SubStatusException, ctrl.GetStatus(nil).GetSubStatus())
	})

	t.Run("scope-less exception for a different control does not suppress this one", func(t *testing.T) {
		unrelatedException := armotypes.PostureExceptionPolicy{
			PortalBase: armotypes.PortalBase{Name: "scope-less-unrelated"},
			PosturePolicies: []armotypes.PosturePolicy{
				{ControlID: "C-9999"},
			},
		}

		opap := &OPAProcessor{OPASessionObj: newSession(newFailingResult(), unrelatedException)}
		opap.updateResults(context.Background())

		result := opap.ResourcesResult[resource.GetID()]
		require.Len(t, result.AssociatedControls, 1)
		assert.True(t, result.AssociatedControls[0].GetStatus(nil).IsFailed(),
			"an exception for an unrelated control must not suppress this finding")
	})

	t.Run("scope-less exception suppresses resource whose ID contains regex metacharacters", func(t *testing.T) {
		localRes := localworkload.NewLocalWorkload(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "User",
			"metadata": map[string]any{
				"name": "alice+dev@example.com",
			},
			"sourcePath": "/repo/app(v1)/[prod]/user.yaml",
		})
		resID := localRes.GetID()

		session := cautils.NewOPASessionObjMock()
		session.AllResources[resID] = localRes
		session.ResourcesResult[resID] = resourcesresults.Result{
			ResourceID: resID,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{
					ControlID: "C-0001",
					Name:      "control-1",
					Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
						{Name: "rule-a", Status: apis.StatusFailed},
					},
				},
			},
		}
		session.Exceptions = []armotypes.PostureExceptionPolicy{{
			PortalBase: armotypes.PortalBase{Name: "scope-less-local"},
			PosturePolicies: []armotypes.PosturePolicy{
				{ControlID: "C-0001"},
			},
		}}
		session.AllPolicies = &cautils.Policies{
			Controls: map[string]reporthandling.Control{
				"C-0001": {ControlID: "C-0001"},
			},
		}
		session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
			"C-0001": {ControlID: "C-0001"},
		}

		opap := &OPAProcessor{OPASessionObj: session}
		opap.updateResults(context.Background())

		result := opap.ResourcesResult[resID]
		require.Len(t, result.AssociatedControls, 1)
		ctrl := result.AssociatedControls[0]
		assert.True(t, ctrl.GetStatus(nil).IsPassed(),
			"a scope-less exception must suppress a LocalWorkload even when its ID contains regex metacharacters")
		assert.Equal(t, apis.SubStatusException, ctrl.GetStatus(nil).GetSubStatus())
	})

	t.Run("scope-less exception with ObjectSelector applies to RegoResponseVectorObject related workloads", func(t *testing.T) {
		vector := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
			"apiVersion": "result.vulnscan.com/v1",
			"kind":       "Pod",
			"name":       "web-pod",
			"namespace":  "default",
			"relatedObjects": []any{
				map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"metadata": map[string]any{
						"name":      "web-pod",
						"namespace": "default",
						"labels":    map[string]any{"env": "prod"},
					},
				},
			},
		})
		resID := vector.GetID()

		newVectorSession := func(selectorLabel string) *cautils.OPASessionObj {
			session := cautils.NewOPASessionObjMock()
			session.AllResources[resID] = vector
			session.ResourcesResult[resID] = resourcesresults.Result{
				ResourceID: resID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0001",
						Name:      "control-1",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
						ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
							{Name: "rule-a", Status: apis.StatusFailed},
						},
					},
				},
			}
			session.Exceptions = []armotypes.PostureExceptionPolicy{{
				PortalBase: armotypes.PortalBase{Name: "scope-less-selector"},
				PosturePolicies: []armotypes.PosturePolicy{
					{ControlID: "C-0001"},
				},
				ObjectSelector: &armotypes.LabelSelector{
					MatchLabels: map[string]string{"env": selectorLabel},
				},
			}}
			session.AllPolicies = &cautils.Policies{
				Controls: map[string]reporthandling.Control{
					"C-0001": {ControlID: "C-0001"},
				},
			}
			session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
				"C-0001": {ControlID: "C-0001"},
			}
			return session
		}

		opapMatch := &OPAProcessor{OPASessionObj: newVectorSession("prod")}
		opapMatch.updateResults(context.Background())
		ctrlMatch := opapMatch.ResourcesResult[resID].AssociatedControls[0]
		assert.True(t, ctrlMatch.GetStatus(nil).IsPassed(),
			"a scope-less exception whose ObjectSelector matches a related workload must suppress the RegoResponseVector finding")
		assert.Equal(t, apis.SubStatusException, ctrlMatch.GetStatus(nil).GetSubStatus())

		opapMiss := &OPAProcessor{OPASessionObj: newVectorSession("staging")}
		opapMiss.updateResults(context.Background())
		ctrlMiss := opapMiss.ResourcesResult[resID].AssociatedControls[0]
		assert.True(t, ctrlMiss.GetStatus(nil).IsFailed(),
			"a scope-less exception whose ObjectSelector does not match any related workload must not suppress the finding")
	})
}

// keptControlIDs flattens the control IDs that survive filterFrameworkControls,
// in framework order, so tests can assert on the selected control set.
func keptControlIDs(frameworks []reporthandling.Framework) []string {
	ids := []string{}
	for _, fw := range frameworks {
		for i := range fw.Controls {
			ids = append(ids, fw.Controls[i].ControlID)
		}
	}
	return ids
}

func TestFilterFrameworkControls(t *testing.T) {
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0001", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-a"}}}},
			{ControlID: "C-0002", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-b"}}}},
			{ControlID: "C-0003", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-c"}}}},
		},
	}}

	tests := []struct {
		name    string
		skip    []string
		include []string
		want    []string
	}{
		{
			name: "no filters",
			want: []string{"C-0001", "C-0002", "C-0003"},
		},
		{
			name: "skip one control",
			skip: []string{"C-0002"},
			want: []string{"C-0001", "C-0003"},
		},
		{
			name:    "include only two controls",
			include: []string{"C-0001", "C-0002"},
			want:    []string{"C-0001", "C-0002"},
		},
		{
			name:    "include two and skip one of them",
			include: []string{"C-0001", "C-0002"},
			skip:    []string{"C-0002"},
			want:    []string{"C-0001"},
		},
		{
			name: "unknown control ids are ignored",
			skip: []string{"C-9999"},
			want: []string{"C-0001", "C-0002", "C-0003"},
		},
		{
			name:    "include matches regardless of case",
			include: []string{"c-0002"},
			want:    []string{"C-0002"},
		},
		{
			name: "skip matches regardless of case",
			skip: []string{"c-0002"},
			want: []string{"C-0001", "C-0003"},
		},
		{
			name: "blank entries are ignored",
			skip: []string{" ", "", "C-0002"},
			want: []string{"C-0001", "C-0003"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := filterFrameworkControls(framework, tt.skip, tt.include)
			require.NoError(t, err)
			assert.Equal(t, tt.want, keptControlIDs(got))
		})
	}
}

// TestFilterFrameworkControls_SharedRulesStayWithOtherControls guards the
// reason the filter selects whole controls rather than rule names. The policy
// library shares rules between controls (non-root-containers backs both
// C-0013 and C-0211, for example), so skipping one control must not remove
// the rules of every other control that happens to use them, and including a
// control must keep its rules even when a sibling that shares them is dropped.
func TestFilterFrameworkControls_SharedRulesStayWithOtherControls(t *testing.T) {
	shared := reporthandling.PolicyRule{PortalBase: armotypes.PortalBase{Name: "non-root-containers"}}
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0013", Rules: []reporthandling.PolicyRule{shared}},
			{ControlID: "C-0211", Rules: []reporthandling.PolicyRule{shared, {PortalBase: armotypes.PortalBase{Name: "rule-privilege-escalation"}}}},
			{ControlID: "C-0057", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-privilege-escalation"}}}},
		},
	}}

	t.Run("skip keeps the siblings that share the skipped control's rules", func(t *testing.T) {
		got, err := filterFrameworkControls(framework, []string{"C-0211"}, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"C-0013", "C-0057"}, keptControlIDs(got))
		assert.Equal(t, []string{"non-root-containers"}, ruleNames(got[0].Controls[0]))
		assert.Equal(t, []string{"rule-privilege-escalation"}, ruleNames(got[0].Controls[1]))
	})

	t.Run("include keeps the requested control's rules intact", func(t *testing.T) {
		got, err := filterFrameworkControls(framework, nil, []string{"C-0013"})
		require.NoError(t, err)
		assert.Equal(t, []string{"C-0013"}, keptControlIDs(got))
		assert.Equal(t, []string{"non-root-containers"}, ruleNames(got[0].Controls[0]))
	})

	t.Run("the selected controls survive conversion to policies", func(t *testing.T) {
		got, err := filterFrameworkControls(framework, []string{"C-0211"}, nil)
		require.NoError(t, err)
		policies := convertFrameworksToPolicies(got, nil, reporthandling.ScopeCluster)
		assert.Contains(t, policies.Controls, "C-0013")
		assert.Contains(t, policies.Controls, "C-0057")
		assert.NotContains(t, policies.Controls, "C-0211")
	})
}

func ruleNames(control reporthandling.Control) []string {
	names := make([]string, 0, len(control.Rules))
	for _, rule := range control.Rules {
		names = append(names, rule.Name)
	}
	return names
}

// TestFilterFrameworkControls_DoesNotMutateInput guards the cached policy set:
// the frameworks handed to the processor may be reused across scans, so the
// filter must hand back new Controls slices instead of compacting the
// caller's backing array in place.
func TestFilterFrameworkControls_DoesNotMutateInput(t *testing.T) {
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0001", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-a"}}}},
			{ControlID: "C-0002", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-b"}}}},
		},
	}}

	got, err := filterFrameworkControls(framework, []string{"C-0001"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"C-0002"}, keptControlIDs(got))
	assert.Equal(t, []string{"C-0001", "C-0002"}, keptControlIDs(framework), "input frameworks must be left untouched")
}

func TestFilterFrameworkControls_IncludeNoMatchReturnsError(t *testing.T) {
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0001", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-a"}}}},
			{ControlID: "C-0002", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-b"}}}},
		},
	}}

	_, err := filterFrameworkControls(framework, nil, []string{"C-9999"})
	require.ErrorIs(t, err, errIncludeControlsNoMatch)

	_, err = filterFrameworkControls(framework, nil, []string{"c-9999"})
	require.ErrorIs(t, err, errIncludeControlsNoMatch)

	_, err = filterFrameworkControls(framework, nil, []string{"C-9999", "C-8888"})
	require.ErrorIs(t, err, errIncludeControlsNoMatch)

	// Mixed: one valid + one invalid should NOT error, invalid is warned but valid keeps scan alive
	got, err := filterFrameworkControls(framework, nil, []string{"C-0001", "C-9999"})
	require.NoError(t, err)
	assert.Equal(t, []string{"C-0001"}, keptControlIDs(got))

	// Include valid then skip same => leaves zero controls => noControlsAfterFilter
	_, err = filterFrameworkControls(framework, []string{"C-0001"}, []string{"C-0001"})
	require.ErrorIs(t, err, errNoControlsAfterFilter)

	// Skip all controls via skip alone => leaves zero
	_, err = filterFrameworkControls(framework, []string{"C-0001", "C-0002"}, nil)
	require.ErrorIs(t, err, errNoControlsAfterFilter)
}

// TestFilterFrameworkControls_MatchesCISSectionNumber guards the identifier
// parity between --skip-controls/--include-controls and --exclude-controls.
// CIS controls carry their section number in Control_ID (JSON "id", e.g.
// "CIS-3.1.1") rather than in ControlID; matching only on ControlID made
// --skip-controls CIS-3.1.1 a silent no-op while --exclude-controls CIS-3.1.1
// worked, and made a mixed --include-controls list silently drop the section
// -numbered entry without erroring.
func TestFilterFrameworkControls_MatchesCISSectionNumber(t *testing.T) {
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0286", Control_ID: "CIS-3.1.1", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-a"}}}},
			{ControlID: "C-0287", Control_ID: "CIS-3.1.2", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-b"}}}},
			{ControlID: "C-0003", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-c"}}}},
		},
	}}

	tests := []struct {
		name    string
		skip    []string
		include []string
		want    []string
	}{
		{
			name: "skip by CIS section number",
			skip: []string{"CIS-3.1.1"},
			want: []string{"C-0287", "C-0003"},
		},
		{
			name: "skip by CIS section number regardless of case",
			skip: []string{"cis-3.1.1"},
			want: []string{"C-0287", "C-0003"},
		},
		{
			name:    "include by CIS section number",
			include: []string{"CIS-3.1.1"},
			want:    []string{"C-0286"},
		},
		{
			name: "control ID still matches when a section number is present",
			skip: []string{"C-0286"},
			want: []string{"C-0287", "C-0003"},
		},
		{
			name:    "mixed include list keeps the section-numbered control",
			include: []string{"C-0287", "CIS-3.1.1"},
			want:    []string{"C-0286", "C-0287"},
		},
		{
			name: "naming a control by both its forms at once excludes it exactly once",
			skip: []string{"C-0286", "CIS-3.1.1"},
			want: []string{"C-0287", "C-0003"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := filterFrameworkControls(framework, tt.skip, tt.include)
			require.NoError(t, err)
			assert.Equal(t, tt.want, keptControlIDs(got))
		})
	}
}

// TestFilterFrameworkControls_CISSectionIsAKnownID checks that a section
// number counts as a known identifier, so --include-controls CIS-3.1.1 alone
// is not mistaken for a typo and rejected by errIncludeControlsNoMatch.
func TestFilterFrameworkControls_CISSectionIsAKnownID(t *testing.T) {
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0286", Control_ID: "CIS-3.1.1", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-a"}}}},
			{ControlID: "C-0287", Control_ID: "CIS-3.1.2", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-b"}}}},
		},
	}}

	got, err := filterFrameworkControls(framework, nil, []string{"CIS-3.1.1"})
	require.NoError(t, err)
	assert.Equal(t, []string{"C-0286"}, keptControlIDs(got))

	// A genuinely unknown section number must still be a hard error.
	_, err = filterFrameworkControls(framework, nil, []string{"CIS-9.9.9"})
	require.ErrorIs(t, err, errIncludeControlsNoMatch)
}

func TestControlIdentifiers(t *testing.T) {
	tests := []struct {
		name    string
		control reporthandling.Control
		want    []string
	}{
		{
			name:    "control ID only",
			control: reporthandling.Control{ControlID: "C-0001"},
			want:    []string{"c-0001"},
		},
		{
			name:    "control ID and section number",
			control: reporthandling.Control{ControlID: "C-0286", Control_ID: "CIS-3.1.1"},
			want:    []string{"c-0286", "cis-3.1.1"},
		},
		{
			name:    "surrounding whitespace is trimmed",
			control: reporthandling.Control{ControlID: "  C-0286 ", Control_ID: " CIS-3.1.1"},
			want:    []string{"c-0286", "cis-3.1.1"},
		},
		{
			name:    "identical identifiers are not duplicated",
			control: reporthandling.Control{ControlID: "C-0001", Control_ID: "c-0001"},
			want:    []string{"c-0001"},
		},
		{
			name:    "section number only",
			control: reporthandling.Control{Control_ID: "CIS-3.1.1"},
			want:    []string{"cis-3.1.1"},
		},
		{
			name:    "no identifiers",
			control: reporthandling.Control{},
			want:    []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, controlIdentifiers(&tt.control))
		})
	}
}

// TestFilterFrameworkControls_IdentifierFormsAreInterchangeable asserts the
// two ways of naming one control produce identical control sets. The table
// case above cannot catch a one-sided regression: naming a control by both
// forms at once still passes when only ControlID is honoured, because the
// ControlID half carries the match on its own.
func TestFilterFrameworkControls_IdentifierFormsAreInterchangeable(t *testing.T) {
	framework := []reporthandling.Framework{{
		Controls: []reporthandling.Control{
			{ControlID: "C-0286", Control_ID: "CIS-3.1.1", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-a"}}}},
			{ControlID: "C-0287", Control_ID: "CIS-3.1.2", Rules: []reporthandling.PolicyRule{{PortalBase: armotypes.PortalBase{Name: "rule-b"}}}},
		},
	}}

	byControlID, err := filterFrameworkControls(framework, []string{"C-0286"}, nil)
	require.NoError(t, err)
	bySectionNumber, err := filterFrameworkControls(framework, []string{"CIS-3.1.1"}, nil)
	require.NoError(t, err)
	assert.Equal(t, keptControlIDs(byControlID), keptControlIDs(bySectionNumber), "--skip-controls must treat a control's ID and its section number as the same control")

	includeByControlID, err := filterFrameworkControls(framework, nil, []string{"C-0286"})
	require.NoError(t, err)
	includeBySectionNumber, err := filterFrameworkControls(framework, nil, []string{"CIS-3.1.1"})
	require.NoError(t, err)
	assert.Equal(t, keptControlIDs(includeByControlID), keptControlIDs(includeBySectionNumber), "--include-controls must treat a control's ID and its section number as the same control")
}

func TestMatchesRuleObjects(t *testing.T) {
	matchers := []reporthandling.RuleMatchObjects{
		{
			APIGroups:   []string{""},
			APIVersions: []string{"v1"},
			Resources:   []string{"Pod", "ServiceAccount"},
		},
		{
			APIGroups:   []string{"core"},
			APIVersions: []string{"v1"},
			Resources:   []string{"Endpoints"},
		},
		{
			APIGroups:   []string{"rbac.authorization.k8s.io"},
			APIVersions: []string{"v1"},
			Resources:   []string{"RoleBinding"},
		},
		{
			APIGroups:   []string{"*"},
			APIVersions: []string{"*"},
			Resources:   []string{"wildcardkind"},
		},
	}

	assert.True(t, matchesRuleObjects("", "v1", "pods", "Pod", matchers), "Pod in core/v1 should match")
	assert.True(t, matchesRuleObjects("", "v1", "endpoints", "Endpoints", matchers), "Endpoints with core policy group should match empty object group")
	assert.True(t, matchesRuleObjects("", "v1", "serviceaccounts", "ServiceAccount", matchers), "ServiceAccount in core/v1 should match")
	assert.True(t, matchesRuleObjects("rbac.authorization.k8s.io", "v1", "rolebindings", "RoleBinding", matchers), "RoleBinding in rbac/v1 should match")
	assert.True(t, matchesRuleObjects("any.group", "v2", "wildcardkinds", "wildcardkind", matchers), "Wildcard group/version should match")

	assert.False(t, matchesRuleObjects("", "v1", "configmaps", "ConfigMap", matchers), "ConfigMap should not match")
	assert.False(t, matchesRuleObjects("", "v1", "secrets", "Secret", matchers), "Secret should not match")
	assert.False(t, matchesRuleObjects("apps", "v1", "deployments", "Deployment", matchers), "Deployment should not match")
}

func TestCompileWholeClusterMatchers(t *testing.T) {
	policies := &cautils.Policies{
		Controls: map[string]reporthandling.Control{
			"C-0261": {
				ControlID: "C-0261",
				Rules: []reporthandling.PolicyRule{
					{
						Match: []reporthandling.RuleMatchObjects{
							{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod", "ServiceAccount"}},
							{APIGroups: []string{"rbac.authorization.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"RoleBinding"}},
						},
					},
				},
			},
		},
	}

	matchers := compileWholeClusterMatchers(policies, []string{"C-0261"})
	require.Len(t, matchers, 2)
	assert.Equal(t, []string{"Pod", "ServiceAccount"}, matchers[0].Resources)
	assert.Equal(t, []string{"RoleBinding"}, matchers[1].Resources)

	assert.Empty(t, compileWholeClusterMatchers(nil, []string{"C-0261"}))
	assert.Empty(t, compileWholeClusterMatchers(policies, nil))
	assert.Empty(t, compileWholeClusterMatchers(policies, []string{"C-NONEXISTENT"}))
}

func TestFilterProjectedBatch(t *testing.T) {
	matchers := []reporthandling.RuleMatchObjects{
		{
			APIGroups:   []string{""},
			APIVersions: []string{"v1"},
			Resources:   []string{"Pod"},
		},
	}

	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "p1", "namespace": "ns-1"},
	})
	cm := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "c1", "namespace": "ns-1"},
	})

	k8sResources := cautils.K8SResources{
		"/v1/pods":       {pod.GetID()},
		"/v1/configmaps": {cm.GetID()},
	}
	allResources := map[string]workloadinterface.IMetadata{
		pod.GetID(): pod,
		cm.GetID():  cm,
	}

	projected := filterProjectedBatch(k8sResources, nil, allResources, matchers)
	require.NotNil(t, projected)
	assert.Equal(t, 1, projected.Len(), "only the Pod should be in the projected batch")
	assert.Contains(t, projected.AllResources, pod.GetID())
	assert.NotContains(t, projected.AllResources, cm.GetID())
	assert.Len(t, projected.K8SResources["/v1/pods"], 1)
	assert.Empty(t, projected.K8SResources["/v1/configmaps"])
}

func TestControlHasMatcherEvidence(t *testing.T) {
	assert.False(t, controlHasMatcherEvidence(nil), "nil control has no matcher evidence")
	assert.False(t, controlHasMatcherEvidence(&reporthandling.Control{}), "control without rules has no matcher evidence")

	controlNoMatchers := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{Match: nil, DynamicMatch: nil},
		},
	}
	assert.False(t, controlHasMatcherEvidence(controlNoMatchers), "rule with nil matchers has no matcher evidence")

	controlEmptyResources := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{
				Match: []reporthandling.RuleMatchObjects{
					{APIGroups: []string{""}, APIVersions: []string{"v1"}},
				},
			},
		},
	}
	assert.False(t, controlHasMatcherEvidence(controlEmptyResources), "rule with empty Resources has no matcher evidence")

	controlMissingAPIVersions := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{
				Match: []reporthandling.RuleMatchObjects{
					{APIGroups: []string{""}, Resources: []string{"Pod"}},
				},
			},
		},
	}
	assert.False(t, controlHasMatcherEvidence(controlMissingAPIVersions), "rule with missing APIVersions has no matcher evidence")

	controlMissingAPIGroups := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{
				Match: []reporthandling.RuleMatchObjects{
					{APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
				},
			},
		},
	}
	assert.False(t, controlHasMatcherEvidence(controlMissingAPIGroups), "rule with missing APIGroups has no matcher evidence")

	controlWithMatch := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{
				Match: []reporthandling.RuleMatchObjects{
					{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
				},
			},
		},
	}
	assert.True(t, controlHasMatcherEvidence(controlWithMatch), "rule with Match has matcher evidence")

	controlWithDynamicMatch := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{
				DynamicMatch: []reporthandling.RuleMatchObjects{
					{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Service"}},
				},
			},
		},
	}
	assert.True(t, controlHasMatcherEvidence(controlWithDynamicMatch), "rule with DynamicMatch has matcher evidence")

	controlMixedRules := &reporthandling.Control{
		Rules: []reporthandling.PolicyRule{
			{
				Match: []reporthandling.RuleMatchObjects{
					{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}},
				},
			},
			{
				Match: nil,
			},
		},
	}
	assert.False(t, controlHasMatcherEvidence(controlMixedRules), "control where any rule lacks matchers fails matcher evidence")
}

func TestRemoveContainersData_NoEnvFromStaysEmpty(t *testing.T) {
	containers := []corev1.Container{{Name: "app"}}
	removeContainersData(containers)
	assert.Nil(t, containers[0].EnvFrom, "a container without envFrom must not gain a placeholder")
}

// TestContainerRedactionSharedByRegularAndEphemeralContainers exercises every
// field removeContainerData redacts through both wrappers. They used to have a
// copy each, and a missing redaction had to be added to both (see #2132).
func TestContainerRedactionSharedByRegularAndEphemeralContainers(t *testing.T) {
	execProbe := func(command ...string) *corev1.Probe {
		return &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
			Exec: &corev1.ExecAction{Command: command},
		}}
	}
	httpProbe := func() *corev1.Probe {
		return &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{HTTPHeaders: []corev1.HTTPHeader{
				{Name: "Authorization", Value: "Bearer " + fake},
				{Name: "Accept", Value: "application/json"},
			}},
		}}
	}
	fixture := func() corev1.Container {
		return corev1.Container{
			Name: "app",
			Env: []corev1.EnvVar{
				{Name: "LITERAL", Value: "visible"},
				{Name: "SECRET_KEY", ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "creds"},
						Key:                  "password",
					},
				}},
				{Name: "CONFIG_KEY", ValueFrom: &corev1.EnvVarSource{
					ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "cfg"},
						Key:                  "token",
					},
				}},
			},
			EnvFrom: []corev1.EnvFromSource{{
				SecretRef: &corev1.SecretEnvSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: "creds"},
				},
			}},
			Command: []string{"server", "--password=" + fake},
			Args:    []string{"--db-password=" + fake, "--anonymous-auth=false"},
			Lifecycle: &corev1.Lifecycle{
				PostStart: &corev1.LifecycleHandler{
					Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "export API_TOKEN=" + fake + " && ./run"}},
				},
				PreStop: &corev1.LifecycleHandler{
					HTTPGet: &corev1.HTTPGetAction{HTTPHeaders: []corev1.HTTPHeader{
						{Name: "Authorization", Value: "Bearer " + fake},
						{Name: "Accept", Value: "application/json"},
					}},
				},
			},
			LivenessProbe:  httpProbe(),
			ReadinessProbe: execProbe("curl", "--token", fake),
			StartupProbe:   execProbe("server", "--password="+fake),
		}
	}
	checkRedacted := func(t *testing.T, name string, env []corev1.EnvVar, envFrom []corev1.EnvFromSource, command, args []string, lifecycle *corev1.Lifecycle, liveness, readiness, startup *corev1.Probe) {
		t.Helper()
		assert.Equal(t, "app", name)
		assert.Equal(t, []corev1.EnvVar{
			{Name: "LITERAL", Value: "XXXXXX"},
			{Name: "SECRET_KEY", Value: "XXXXXX"},
			{Name: "CONFIG_KEY", Value: "XXXXXX"},
		}, env)
		assert.Equal(t, []corev1.EnvFromSource{{Prefix: "XXXXXX"}}, envFrom)
		assert.Equal(t, []string{"server", "--password=XXXXXX"}, command)
		assert.Equal(t, []string{"--db-password=XXXXXX", "--anonymous-auth=false"}, args)

		require.NotNil(t, lifecycle)
		require.NotNil(t, lifecycle.PostStart)
		require.NotNil(t, lifecycle.PostStart.Exec)
		assert.Equal(t, []string{"sh", "-c", "export API_TOKEN=XXXXXX && ./run"}, lifecycle.PostStart.Exec.Command)
		require.NotNil(t, lifecycle.PreStop)
		require.NotNil(t, lifecycle.PreStop.HTTPGet)
		assert.Equal(t, []corev1.HTTPHeader{
			{Name: "Authorization", Value: "XXXXXX"},
			{Name: "Accept", Value: "application/json"},
		}, lifecycle.PreStop.HTTPGet.HTTPHeaders)

		require.NotNil(t, liveness)
		require.NotNil(t, liveness.HTTPGet)
		assert.Equal(t, []corev1.HTTPHeader{
			{Name: "Authorization", Value: "XXXXXX"},
			{Name: "Accept", Value: "application/json"},
		}, liveness.HTTPGet.HTTPHeaders)
		require.NotNil(t, readiness)
		require.NotNil(t, readiness.Exec)
		assert.Equal(t, []string{"curl", "--token", "XXXXXX"}, readiness.Exec.Command)
		require.NotNil(t, startup)
		require.NotNil(t, startup.Exec)
		assert.Equal(t, []string{"server", "--password=XXXXXX"}, startup.Exec.Command)
	}
	wantRefs := map[string]map[string]struct{}{
		"app": {"SECRET_KEY": {}, "CONFIG_KEY": {}},
	}

	t.Run("containers", func(t *testing.T) {
		containers := []corev1.Container{fixture()}
		refs := removeContainersData(containers)
		c := containers[0]
		checkRedacted(t, c.Name, c.Env, c.EnvFrom, c.Command, c.Args, c.Lifecycle, c.LivenessProbe, c.ReadinessProbe, c.StartupProbe)
		assert.Equal(t, wantRefs, refs)
	})
	t.Run("ephemeral containers", func(t *testing.T) {
		base := fixture()
		containers := []corev1.EphemeralContainer{{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name:           base.Name,
				Env:            base.Env,
				EnvFrom:        base.EnvFrom,
				Command:        base.Command,
				Args:           base.Args,
				Lifecycle:      base.Lifecycle,
				LivenessProbe:  base.LivenessProbe,
				ReadinessProbe: base.ReadinessProbe,
				StartupProbe:   base.StartupProbe,
			},
		}}
		refs := removeEphemeralContainersData(containers)
		c := containers[0]
		checkRedacted(t, c.Name, c.Env, c.EnvFrom, c.Command, c.Args, c.Lifecycle, c.LivenessProbe, c.ReadinessProbe, c.StartupProbe)
		assert.Equal(t, wantRefs, refs)
	})
}

func TestContainerRedactionRetainsReferencesPerContainer(t *testing.T) {
	app := corev1.Container{Name: "app", Env: []corev1.EnvVar{
		{Name: "DB_PASSWORD", ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{Key: "password"},
		}},
	}}
	worker := corev1.Container{Name: "worker", Env: []corev1.EnvVar{
		{Name: "QUEUE_NAME", ValueFrom: &corev1.EnvVarSource{
			ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "queue"},
		}},
	}}
	wantRefs := map[string]map[string]struct{}{
		"app":    {"DB_PASSWORD": {}},
		"worker": {"QUEUE_NAME": {}},
	}
	wantApp := []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "XXXXXX"}}
	wantWorker := []corev1.EnvVar{{Name: "QUEUE_NAME", Value: "XXXXXX"}}

	t.Run("containers", func(t *testing.T) {
		containers := []corev1.Container{*app.DeepCopy(), *worker.DeepCopy()}
		assert.Equal(t, wantRefs, removeContainersData(containers))
		assert.Equal(t, wantApp, containers[0].Env)
		assert.Equal(t, wantWorker, containers[1].Env)
	})
	t.Run("ephemeral containers", func(t *testing.T) {
		containers := []corev1.EphemeralContainer{
			{EphemeralContainerCommon: corev1.EphemeralContainerCommon(*app.DeepCopy())},
			{EphemeralContainerCommon: corev1.EphemeralContainerCommon(*worker.DeepCopy())},
		}
		assert.Equal(t, wantRefs, removeEphemeralContainersData(containers))
		assert.Equal(t, wantApp, containers[0].Env)
		assert.Equal(t, wantWorker, containers[1].Env)
	})
}
