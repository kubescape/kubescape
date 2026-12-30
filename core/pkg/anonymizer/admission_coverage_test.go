package anonymizer

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/vapreconcile"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAdmissionCoveragePreservesDecisions(t *testing.T) {
	const childID = "/v1/testing/Pod/fixture"
	const control = "C-0100"
	exact := admissionv1.Exact
	original := &vapreconcile.ControlCoverage{ControlID: control, PolicyName: "fixture-policy", Bound: true,
		Resources: []vapreconcile.ResourceCoverage{{ResourceID: childID, Covered: true}},
	}
	session := &cautils.OPASessionObj{
		VAPCoverage: map[string]*vapreconcile.ControlCoverage{control: original},
		WebhookDeduplicatedSubjects: []webhookcoverage.Subject{{
			APIVersion: "v1", Kind: "Pod", Name: "fixture", Namespace: "testing",
			LabelsKnown: true, Labels: map[string]string{"app": "demo"},
		}},
		WebhookConfigurations: &webhookcoverage.Collection{
			ValidatingSource: webhookcoverage.Source{Available: true},
			Validating: []admissionv1.ValidatingWebhookConfiguration{{
				ObjectMeta: metav1.ObjectMeta{Name: "fixture"},
				Webhooks: []admissionv1.ValidatingWebhook{{
					Name: "validate.example", MatchPolicy: &exact,
					ObjectSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "demo"}},
					Rules: []admissionv1.RuleWithOperations{{
						Operations: []admissionv1.OperationType{admissionv1.Create},
						Rule:       admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
					}},
				}},
			}},
		},
	}
	handler := &resultshandling.ResultsHandler{ScanData: session}
	transformer := NewMappingTransformer()
	require.NoError(t, applyWithTransformer(handler, transformer))
	handler.PrepareWebhookReport(&cautils.ScanInfo{})
	require.Len(t, session.WebhookCoverage.Workloads, 1)
	workload := session.WebhookCoverage.Workloads[0]
	name, _ := transformer.Transform("res", "fixture")
	require.Equal(t, name, workload.Name)
	require.Len(t, workload.Results, 1)
	require.Equal(t, webhookcoverage.Matched, workload.Results[0].Verdict)
	cid, _ := transformer.Transform("control", control)
	id, _ := transformer.Transform("ref", childID)
	require.Len(t, session.VAPCoverage, 1)
	require.NotNil(t, session.VAPCoverage[cid])
	require.Equal(t, cid, session.VAPCoverage[cid].ControlID)
	require.Equal(t, []vapreconcile.ResourceCoverage{{ResourceID: id, Covered: true}}, session.VAPCoverage[cid].Resources)
	require.Equal(t, childID, original.Resources[0].ResourceID, "the caller's original coverage entry is not mutated")
}

func TestAdmissionCoverageTransformIsTransactional(t *testing.T) {
	const childID = "/v1/testing/Pod/fixture"
	original := &vapreconcile.ControlCoverage{ControlID: "C-0100", PolicyName: "fixture-policy", Bound: true,
		Resources: []vapreconcile.ResourceCoverage{{ResourceID: childID, Covered: true}},
	}
	session := &cautils.OPASessionObj{VAPCoverage: map[string]*vapreconcile.ControlCoverage{"C-0100": original}}
	err := transformSession(session, nil, &selectiveFailTransformer{
		delegate: NewMappingTransformer(), failPrefix: "ref", failValue: childID,
	})
	require.ErrorIs(t, err, errInjectedTransform)
	require.Same(t, original, session.VAPCoverage["C-0100"])
	require.Equal(t, "C-0100", original.ControlID)
	require.Equal(t, []vapreconcile.ResourceCoverage{{ResourceID: childID, Covered: true}}, original.Resources)
}
