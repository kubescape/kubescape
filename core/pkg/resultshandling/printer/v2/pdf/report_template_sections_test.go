package pdf_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/johnfercher/go-tree/node"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/props"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/pdf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// texts returns the value of every text component in the document, in order.
func texts(n *node.Node[core.Structure]) []string {
	var out []string
	if d := n.GetData(); d.Type == "text" {
		out = append(out, fmt.Sprint(d.Value))
	}
	for _, next := range n.GetNexts() {
		out = append(out, texts(next)...)
	}
	return out
}

// textDetails returns the properties of the first text component with value.
func textDetails(n *node.Node[core.Structure], value string) map[string]any {
	if d := n.GetData(); d.Type == "text" && fmt.Sprint(d.Value) == value {
		return d.Details
	}
	for _, next := range n.GetNexts() {
		if found := textDetails(next, value); found != nil {
			return found
		}
	}
	return nil
}

func black(string) *props.Color { return &props.BlackColor }

func red(string) *props.Color { return &props.RedColor }

func TestGenerateSectionTitle(t *testing.T) {
	template := pdf.NewReportTemplate().GenerateSectionTitle("Skipped controls")
	assert.Contains(t, texts(template.GetStructure()), "Skipped controls")
}

func TestGenerateImageTable(t *testing.T) {
	rows := []pdf.ImageTableObject{
		*pdf.NewImageTableRow("CVE-2024-0001", "Yes", "0.97", "openssl", "3.0.1", "Critical", "3.0.2", black),
		*pdf.NewImageTableRow("CVE-2024-0002", "", "0.01", "zlib", "1.2.11", "Low", "", black),
	}
	template := pdf.NewReportTemplate()
	require.NoError(t, template.GenerateImageTable(&rows, 2, 1))

	got := texts(template.GetStructure())
	for _, want := range []string{
		"Severity", "CVE ID", "KEV", "EPSS", "Package", "Version", "Fixed in",
		"CVE-2024-0001", "Yes", "0.97", "openssl", "3.0.1", "Critical", "3.0.2",
		"CVE-2024-0002", "zlib", "Low",
		"Vulnerability summary", "2 CVEs", "1 fixable",
	} {
		assert.Contains(t, got, want)
	}

	_, err := template.GetPdf()
	assert.NoError(t, err)
}

func TestGenerateSkippedControlsTable(t *testing.T) {
	rows := []pdf.SkippedControlTableObject{
		*pdf.NewSkippedControlTableRow("High", "C-0057", "Privileged container", "excluded by --skip-controls", red),
		// A row without a color function falls back to black instead of panicking.
		*pdf.NewSkippedControlTableRow("Medium", "C-0017", "Immutable container filesystem", "timed out", nil),
	}
	template := pdf.NewReportTemplate()
	require.NoError(t, template.GenerateSkippedControlsTable(&rows))

	got := texts(template.GetStructure())
	for _, want := range []string{
		"Control reference", "Control name", "Skip reason",
		"C-0057", "Privileged container", "excluded by --skip-controls",
		"C-0017", "timed out",
	} {
		assert.Contains(t, got, want)
	}

	// The severity takes the color the row's function gives, or black without one.
	structure := template.GetStructure()
	require.NotNil(t, textDetails(structure, "High"))
	assert.Equal(t, props.RedColor.ToString(), textDetails(structure, "High")["prop_color"])
	require.NotNil(t, textDetails(structure, "Medium"))
	assert.Equal(t, props.BlackColor.ToString(), textDetails(structure, "Medium")["prop_color"])

	_, err := template.GetPdf()
	assert.NoError(t, err)
}

func TestGenerateCoverageSummaryRow(t *testing.T) {
	t.Run("without unexamined kinds", func(t *testing.T) {
		template := pdf.NewReportTemplate()
		template.GenerateCoverageSummaryRow(8, 10, 80, false, nil)

		got := texts(template.GetStructure())
		assert.Contains(t, got, "Scan coverage")
		assert.Contains(t, got, "8 evaluated")
		assert.Contains(t, got, "10 total")
		assert.Contains(t, got, "80.00%")
		assert.NotContains(t, got, "Unexamined resource kinds:")
	})

	t.Run("degraded with unexamined kinds", func(t *testing.T) {
		template := pdf.NewReportTemplate()
		template.GenerateCoverageSummaryRow(5, 10, 45.5, true, []cautils.UnexaminedKind{
			{Kind: "Gateway", GroupVersionResource: "gateway.networking.k8s.io/v1/gateways"},
			{Kind: "Widget"},
			{GroupVersionResource: "example.com/v1/things"},
			{}, // neither field set: left out
		})

		got := texts(template.GetStructure())
		assert.Contains(t, got, "45.50% (Degraded)")
		assert.Contains(t, got, "Unexamined resource kinds:")
		assert.Contains(t, got, "  • Gateway (gateway.networking.k8s.io/v1/gateways)")
		assert.Contains(t, got, "  • Widget")
		assert.Contains(t, got, "  • example.com/v1/things")

		bullets := 0
		for _, s := range got {
			if strings.HasPrefix(s, "  • ") {
				bullets++
			}
		}
		assert.Equal(t, 3, bullets)
	})
}
