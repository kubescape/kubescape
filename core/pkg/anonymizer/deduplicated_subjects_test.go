package anonymizer

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/stretchr/testify/require"
)

func TestTransformDeduplicatedSubjects(t *testing.T) {
	subject := webhookcoverage.Subject{
		APIVersion: "v1", Kind: "Pod", Name: "fixture", Namespace: "testing", LabelsKnown: true,
		Labels: map[string]string{"app": "demo"},
	}
	session := &cautils.OPASessionObj{WebhookDeduplicatedSubjects: []webhookcoverage.Subject{subject}}
	transformer := NewMappingTransformer()
	require.NoError(t, transformSession(session, nil, transformer))
	expected := subject
	expected.Name, _ = transformer.Transform("res", "fixture")
	expected.Namespace, _ = transformer.Transform("ns", "testing")
	label, _ := transformer.Transform("lbl", "demo")
	expected.Labels = map[string]string{"app": label}
	require.Equal(t, []webhookcoverage.Subject{expected}, session.WebhookDeduplicatedSubjects)
	require.Equal(t, map[string]string{"app": "demo"}, subject.Labels)
}
