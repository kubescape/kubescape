package policytest

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

func celSource(name, kind string, workload workloadKind, description, remediation string) string {
	groupVersion, _ := schema.ParseGroupVersion(workload.apiVersion)
	containers := "object." + workload.failedPathBase + "containers"
	expression := containers + ".all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged)"
	const policy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: %s
  annotations:
    kubescape.io/description: %q
    kubescape.io/remediation: %q
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [%q]
        apiVersions: [%q]
        operations: ["CREATE", "UPDATE"]
        resources: [%q]
  validations:
    - expression: %q
      message: "Containers must not run as privileged"
`
	return fmt.Sprintf(policy, name, description, remediation, groupVersion.Group, groupVersion.Version, strings.ToLower(kind)+"s", expression)
}
