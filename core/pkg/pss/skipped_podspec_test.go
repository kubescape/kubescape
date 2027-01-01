package pss

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	rolloutManifest = `apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata:
  name: rollout
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx
`
	scaledJobManifest = `apiVersion: keda.sh/v1alpha1
kind: ScaledJob
metadata:
  name: scaled-job
spec:
  jobTargetRef:
    template:
      spec:
        initContainers:
        - name: init
          image: busybox
`
	customCronJobManifest = `apiVersion: example.com/v1
kind: CronJob
metadata:
  name: custom-cronjob
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: app
            image: nginx
`
	kruiseStatefulSetManifest = `apiVersion: apps.kruise.io/v1beta1
kind: StatefulSet
metadata:
  name: kruise-sts
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx
`
)

func TestParseLocalManifests_ReturnsSkippedPodSpecs(t *testing.T) {
	for _, tc := range []struct {
		name          string
		manifests     string
		wantWorkloads []string
		wantSkipped   []string
	}{
		{
			name:          "every pod template location",
			manifests:     replicationControllerManifest + "---\n" + rolloutManifest + "---\n" + scaledJobManifest + "---\n" + customCronJobManifest,
			wantWorkloads: []string{"ReplicationController/legacy-rc"},
			wantSkipped:   []string{"Rollout/rollout", "ScaledJob/scaled-job", "CronJob/custom-cronjob"},
		},
		{
			name:        "custom resource reusing a workload kind name",
			manifests:   kruiseStatefulSetManifest,
			wantSkipped: []string{"StatefulSet/kruise-sts"},
		},
		{
			name:          "generic List",
			manifests:     "apiVersion: v1\nkind: List\nitems:\n" + listItems(replicationControllerManifest, rolloutManifest),
			wantWorkloads: []string{"ReplicationController/legacy-rc"},
			wantSkipped:   []string{"Rollout/rollout"},
		},
		{
			name:        "typed list",
			manifests:   "apiVersion: argoproj.io/v1alpha1\nkind: RolloutList\nitems:\n" + listItems(rolloutManifest),
			wantSkipped: []string{"Rollout/rollout"},
		},
		{
			name: "objects without a PodSpec",
			manifests: `apiVersion: v1
kind: ConfigMap
metadata:
  name: config
---
apiVersion: argoproj.io/v1alpha1
kind: Rollout
metadata:
  name: references-a-deployment
spec:
  workloadRef:
    apiVersion: apps/v1
    kind: Deployment
    name: web
---
apiVersion: cluster.x-k8s.io/v1beta1
kind: MachineDeployment
metadata:
  name: nodes
spec:
  template:
    spec:
      clusterName: prod
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workloads, skipped, err := ParseLocalManifestsFromReader(strings.NewReader(tc.manifests), "test")
			require.NoError(t, err)
			require.Equal(t, tc.wantWorkloads, kindNames(workloads))
			require.Equal(t, tc.wantSkipped, kindNames(skipped))

			// The existing entry points keep returning evaluated workloads only.
			workloads, err = ParseLocalWorkloadSourcesFromReader(strings.NewReader(tc.manifests), "test")
			require.NoError(t, err)
			require.Equal(t, tc.wantWorkloads, kindNames(workloads))
		})
	}
}

func kindNames(workloads []LocalWorkload) []string {
	var names []string
	for _, w := range workloads {
		names = append(names, w.GetKind()+"/"+w.GetName())
	}
	return names
}
