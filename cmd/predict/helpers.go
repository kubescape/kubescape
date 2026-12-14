package predict

import "github.com/kubescape/k8s-interface/k8sinterface"

// fetchClusterWorkloadsFn is a test seam for mocking cluster workload fetching in unit tests.
var fetchClusterWorkloadsFn = fetchClusterWorkloads

var fetchNamespaceEnforceLevelsFn = fetchNamespaceEnforceLevelsWithWarnings

var clusterConfigFn = k8sinterface.GetK8sConfig
