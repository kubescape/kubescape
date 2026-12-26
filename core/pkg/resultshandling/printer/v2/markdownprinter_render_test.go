package printer

import (
	"bytes"
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	goldmarkhtml "github.com/yuin/goldmark/renderer/html"
)

// mdRenderRefDefinition defines the reference used by "[text][ref]" and
// "[ref]" inputs, so that a reference link would resolve if it were parsed.
const mdRenderRefDefinition = "\n\n[ref]: https://example.com\n"

// mdRenderHTML includes GFM autolinks and keeps raw HTML so a name that
// produces a link or a tag is visible to the assertions below.
func mdRenderHTML(t *testing.T, markdown string) string {
	t.Helper()
	md := goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithRendererOptions(goldmarkhtml.WithUnsafe()),
	)
	var buf bytes.Buffer
	require.NoError(t, md.Convert([]byte(markdown+mdRenderRefDefinition), &buf))
	return buf.String()
}

var (
	mdRenderTags = regexp.MustCompile(`<[^>]*>`)

	mdRenderSummaryCell = regexp.MustCompile(
		`<tr>\n<td>High</td>\n<td>(.*?)</td>\n<td>C-0057</td>\n<td>❌ Failed</td>\n<td>1</td>\n<td>0</td>\n</tr>`)
	mdRenderHeading = regexp.MustCompile(
		`<h3>(.*?) — High \(<code>C-0057</code>\)</h3>`)
	mdRenderResourceCell = regexp.MustCompile(
		`<tr>\n<td>(.*?)</td>\n<td>Pod</td>\n<td>default</td>\n</tr>`)
)

// mdRenderVisibleText is the text a reader sees: the HTML without its tags,
// with character references decoded.
func mdRenderVisibleText(fragment string) string {
	return html.UnescapeString(mdRenderTags.ReplaceAllString(fragment, ""))
}

// mdRenderReport prints a report with one failed control named name, failed
// by one Pod named name, and renders it.
func mdRenderReport(t *testing.T, name string) (markdown, rendered string) {
	t.Helper()
	resourceID := "/v1/default/Pod/" + name
	session := cautils.NewOPASessionObjMock()
	session.AllResources[resourceID] = localworkload.NewLocalWorkload(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]interface{}{"name": name, "namespace": "default"},
	})
	ctrl := &reportsummary.ControlSummary{
		ControlID:   "C-0057",
		Name:        name,
		ScoreFactor: 8.0,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, resourceID)
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{"C-0057": *ctrl},
		},
	}
	markdown = mdRunActionPrint(t, session)
	return markdown, mdRenderHTML(t, markdown)
}

// mdRenderMarkupTags are elements that only appear when Markdown or HTML in a
// name was interpreted instead of shown as text.
var mdRenderMarkupTags = []string{"<img", "<a ", "<a>", "<em>", "<strong>", "<del>", "<code>", "<b>", "<i>", "<script"}

// TestMarkdownPrinter_RenderedNamesShowAsWritten renders the report and checks
// that a name from a scanned file is shown exactly as written, and creates no
// markup, in the summary cell, the failed-control heading and the resource
// cell.
func TestMarkdownPrinter_RenderedNamesShowAsWritten(t *testing.T) {
	cases := []struct {
		group string
		names []string
	}{
		{"image", []string{
			"![alt](https://example.com/image)",
			"`![alt](https://example.com/image)`",
		}},
		{"link", []string{
			"[text](https://example.com)",
			"`[text](https://example.com)`",
			"[text][ref]",
			"[ref]",
			"<https://example.com>",
		}},
		{"bare URL", []string{
			"https://example.com/a_b",
			"check http://example.com/a_b?x=1&y=2",
			"www.example.com/a_b",
			"`https://example.com/a_b`",
			"https://example.com/a_b|<img src=x>",
		}},
		{"emphasis", []string{
			"a*b*",
			"`a*b*`",
			"**x**",
			"_x_",
			"__x__",
			"~~x~~",
			"Check `a*b*`",
		}},
		{"html, ampersand, pipe and backtick", []string{
			"<b>x</b>",
			"web<img src=x>",
			"<!--",
			"a&b",
			"a&lt;b",
			"a&#96;b",
			"a|b",
			"Check `a&b`",
			"a`b",
		}},
		{"backslash before special character", []string{
			`x\\y`,
			"x\\`y`",
			`x\*y*`,
			`x\_y_`,
			`x\[y](https://example.com)`,
			`x\]y`,
			`x\![y](https://example.com/image)`,
			`x\~~y~~`,
			`x\<b>y`,
			`x\>y`,
			`x\&amp;y`,
			`x\|y`,
		}},
		{"plain name", []string{
			"my_app-v1.2",
			"nginx",
			"kube-system",
			"Privileged container",
			"snake_case_name",
		}},
	}

	for _, group := range cases {
		for _, name := range group.names {
			t.Run(group.group+"/"+name, func(t *testing.T) {
				markdown, rendered := mdRenderReport(t, name)

				locations := []struct {
					where string
					re    *regexp.Regexp
				}{
					{"summary cell", mdRenderSummaryCell},
					{"failed-control heading", mdRenderHeading},
					{"resource cell", mdRenderResourceCell},
				}
				for _, loc := range locations {
					m := loc.re.FindStringSubmatch(rendered)
					if !assert.NotNilf(t, m, "%s not found; the cells or the heading were broken up.\nMarkdown:\n%s\nHTML:\n%s", loc.where, markdown, rendered) {
						continue
					}
					assert.Equalf(t, name, mdRenderVisibleText(m[1]), "%s: visible text", loc.where)
					for _, tag := range mdRenderMarkupTags {
						assert.NotContainsf(t, m[1], tag, "%s: HTML", loc.where)
					}
				}
			})
		}
	}
}

// TestMarkdownPrinter_RenderedPlainNamesKeepTheirMarkdown checks that a name
// without special characters is written to the Markdown unchanged.
func TestMarkdownPrinter_RenderedPlainNamesKeepTheirMarkdown(t *testing.T) {
	for _, name := range []string{"nginx", "kube-system", "Privileged container", "v1.2"} {
		markdown, _ := mdRenderReport(t, name)
		assert.Contains(t, markdown, "| "+name+" | Pod | default |")
		assert.True(t, strings.Contains(markdown, "### "+name+" — High"))
	}
}
