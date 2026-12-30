package printer

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/require"
)

// Count kind reads made while rendering remediation evidence for each finding.
type annotationEvidenceResource struct {
	workloadinterface.IMetadata
	kindReads int
}

func (r *annotationEvidenceResource) GetKind() string {
	r.kindReads++
	return r.IMetadata.GetKind()
}

func boundedAnnotationFixture(t testing.TB, resources int) (*cautils.OPASessionObj, *annotationEvidenceResource) {
	t.Helper()
	const id = "apps/v1/Deployment/default/demo"
	session := ghSessionFixture(t, "C-0001", 9)
	result := session.ResourcesResult[id]
	control := result.AssociatedControls[0]
	summary := session.Report.SummaryDetails.Controls[control.ControlID]
	for i := 1; i < 10; i++ {
		key := fmt.Sprintf("C-%06d", i+100)
		control.ControlID = key
		summary.ControlID = key
		result.AssociatedControls = append(result.AssociatedControls, control)
		session.Report.SummaryDetails.Controls[key] = summary
	}
	counted := &annotationEvidenceResource{IMetadata: session.AllResources[id]}
	for i := range resources {
		key := fmt.Sprintf("%s-%05d", id, i)
		result.ResourceID = key
		session.ResourcesResult[key] = result
		session.ResourceSource[key] = session.ResourceSource[id]
		session.AllResources[key] = counted
	}
	delete(session.ResourcesResult, id)
	return session, counted
}

func TestGitHubActionsPrinter_RendersEvidenceOnlyForSelectedAnnotations(t *testing.T) {
	selected, selectedEvidence := boundedAnnotationFixture(t, 1)
	require.Equal(t, 10, strings.Count(ghOutputFor(t, selected), "::error "))
	require.Positive(t, selectedEvidence.kindReads, "the fixture must exercise evidence rendering")

	candidates, candidateEvidence := boundedAnnotationFixture(t, 10)
	output := ghOutputFor(t, candidates)
	require.Equal(t, 10, strings.Count(output, "::error "))
	require.Contains(t, output, "10 of 100 High/Critical")
	require.Contains(t, output, "90 suppressed")
	t.Logf("remediation evidence kind reads: 10 eligible=%d, 100 eligible=%d", selectedEvidence.kindReads, candidateEvidence.kindReads)
	require.Equal(t, selectedEvidence.kindReads, candidateEvidence.kindReads, "suppressed findings must not render evidence")
}

func BenchmarkGitHubActionsPrinter_LargeReport(b *testing.B) {
	for _, resources := range []int{100, 1000} {
		b.Run(fmt.Sprintf("findings=%d", resources*10), func(b *testing.B) {
			session, _ := boundedAnnotationFixture(b, resources)
			writer, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
			require.NoError(b, err)
			b.Cleanup(func() { _ = writer.Close() })
			printer := NewGitHubActionsPrinter()
			printer.writer = writer
			b.ReportAllocs()
			for b.Loop() {
				if err := printer.ActionPrint(b.Context(), session, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
