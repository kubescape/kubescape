package pdf_test

import (
	"fmt"
	"testing"

	"github.com/johnfercher/go-tree/node"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/props"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/pdf"
	"github.com/stretchr/testify/require"
)

func severityColorDetails(n *node.Node[core.Structure], severity string) map[string]any {
	if d := n.GetData(); d.Type == "text" && fmt.Sprint(d.Value) == severity {
		return d.Details
	}
	for _, child := range n.GetNexts() {
		if details := severityColorDetails(child, severity); details != nil {
			return details
		}
	}
	return nil
}

func TestTableRows_SeverityColor(t *testing.T) {
	const severity = "Critical"

	customColor := props.Color{
		Red:   17,
		Green: 83,
		Blue:  149,
	}

	type colorCallback = func(string) *props.Color

	rowTypes := []struct {
		name  string
		build func(*pdf.Template, colorCallback) error
	}{
		{
			name: "resource",
			build: func(template *pdf.Template, callback colorCallback) error {
				rows := []pdf.TableObject{
					*pdf.NewTableRow("C-0001", "Control", "1", "2", severity, "50%", callback),
				}
				return template.GenerateTable(&rows, 1, 2, 50)
			},
		},
		{
			name: "image",
			build: func(template *pdf.Template, callback colorCallback) error {
				rows := []pdf.ImageTableObject{
					*pdf.NewImageTableRow("CVE-2026-0001", "Yes", "0.90", "openssl", "3.0.0", severity, "3.0.1", callback),
				}
				return template.GenerateImageTable(&rows, 1, 1)
			},
		},
		{
			name: "skipped_control",
			build: func(template *pdf.Template, callback colorCallback) error {
				rows := []pdf.SkippedControlTableObject{
					*pdf.NewSkippedControlTableRow(severity, "C-0001", "Control", "Skipped", callback),
				}
				return template.GenerateSkippedControlsTable(&rows)
			},
		},
	}

	cases := []struct {
		name      string
		callback  colorCallback
		want      props.Color
		wantCalls int
	}{
		{
			name: "missing_callback",
			want: props.Color{},
		},
		{
			name: "callback_returns_nil",
			callback: func(string) *props.Color {
				return nil
			},
			want:      props.Color{},
			wantCalls: 1,
		},
		{
			name: "callback_color_preserved",
			callback: func(string) *props.Color {
				return &customColor
			},
			want:      customColor,
			wantCalls: 1,
		},
	}

	for _, rowType := range rowTypes {
		t.Run(rowType.name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					calls := 0
					var callback colorCallback

					if tc.callback != nil {
						callback = func(gotSeverity string) *props.Color {
							calls++
							require.Equal(t, severity, gotSeverity)
							return tc.callback(gotSeverity)
						}
					}

					template := pdf.NewReportTemplate()
					require.NoError(t, rowType.build(template, callback))

					details := severityColorDetails(template.GetStructure(), severity)
					require.NotNil(t, details, "severity text component must exist")
					require.Contains(t, details, "prop_color")
					require.Equal(t, tc.want.ToString(), details["prop_color"])
					require.Equal(t, tc.wantCalls, calls)

					t.Logf("Severity color: %v", details["prop_color"])
				})
			}
		})
	}
}
