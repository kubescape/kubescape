package webhookcoverage

import (
	"maps"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

// SubjectFromResource retains only the identity and labels needed by admission matching.
func SubjectFromResource(res workloadinterface.IMetadata) Subject {
	s := Subject{APIVersion: res.GetApiVersion(), Kind: res.GetKind(), Namespace: res.GetNamespace(), Name: res.GetName()}
	if basic, ok := res.(workloadinterface.IBasicWorkload); ok {
		s.Labels = maps.Clone(basic.GetLabels())
		s.LabelsKnown = true
	}
	return s
}
