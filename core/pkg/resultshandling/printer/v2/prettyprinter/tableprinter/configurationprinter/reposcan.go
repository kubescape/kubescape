package configurationprinter

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jwalton/gchalk"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/utils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
)

type RepoPrinter struct {
	inputPatterns []string
}

func NewRepoPrinter(inputPatterns []string) *RepoPrinter {
	return &RepoPrinter{
		inputPatterns: inputPatterns,
	}
}

var _ TablePrinter = &RepoPrinter{}

func (rp *RepoPrinter) PrintSummaryTable(_ io.Writer, _ *reportsummary.SummaryDetails, _ [][]string) {

}

func (rp *RepoPrinter) PrintCategoriesTables(writer io.Writer, summaryDetails *reportsummary.SummaryDetails, _ [][]string) {
	if rp == nil || writer == nil || summaryDetails == nil {
		return
	}

	categoriesToCategoryControls := bucketControlsByCategory(summaryDetails.ListControls())

	tableRendered := false
	for _, id := range categoryRenderOrder(repoCategoriesDisplayOrder, categoriesToCategoryControls) {
		categoryControl := categoriesToCategoryControls[id]

		if categoryControl.Status != apis.StatusFailed {
			continue
		}

		categoryType, ok := mapCategoryToType[id]
		if !ok {
			categoryType = TypeCounting
		}

		if rp.renderSingleCategoryTable(categoryControl.CategoryName, categoryType, writer, categoryControl.controlSummaries, utils.MapInfoToPrintInfoFromIface(categoryControl.controlSummaries)) {
			tableRendered = true
		}
	}

	if len(summaryDetails.Controls) == 0 {
		fmt.Fprintln(writer, "No controls were evaluated")
	} else if !tableRendered {
		fmt.Fprintln(writer, gchalk.WithGreen().Bold("All controls passed. No issues found"))
	}

}

func (rp *RepoPrinter) renderSingleCategoryTable(categoryName string, categoryType CategoryType, writer io.Writer, controlSummaries []reportsummary.IControlSummary, infoToPrintInfo []utils.InfoStars) bool {
	sortControlSummaries(controlSummaries)

	headers, columnAlignments := initCategoryTableData(categoryType)

	tableWriter := getCategoryTableWriter(writer, headers, columnAlignments)

	var rows []table.Row
	for _, ctrls := range controlSummaries {
		if ctrls == nil {
			continue
		}
		if numRes := ctrls.NumberOfResources(); numRes != nil && numRes.Failed() == 0 {
			continue
		}

		var row table.Row
		if categoryType == TypeCounting {
			row = rp.generateCountingCategoryRow(ctrls, rp.inputPatterns)
		} else {
			row = generateCategoryStatusRow(ctrls)
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
	}

	if len(rows) == 0 {
		return false
	}

	renderSingleCategory(writer, categoryName, tableWriter, rows, infoToPrintInfo)
	return true
}

func (rp *RepoPrinter) generateCountingCategoryRow(controlSummary reportsummary.IControlSummary, inputPatterns []string) table.Row {
	if controlSummary == nil {
		return table.Row{}
	}
	rows := make(table.Row, 3)

	rows[0] = controlSummary.GetName()

	failedResources := 0
	if numRes := controlSummary.NumberOfResources(); numRes != nil {
		failedResources = numRes.Failed()
	}
	if failedResources > 0 {
		rows[1] = gchalk.WithYellow().Bold(fmt.Sprintf("%d", failedResources))
	} else {
		rows[1] = fmt.Sprintf("%d", failedResources)
	}

	rows[2] = rp.generateTableNextSteps(controlSummary, inputPatterns)

	return rows
}

func (rp *RepoPrinter) generateTableNextSteps(controlSummary reportsummary.IControlSummary, inputPatterns []string) string {
	// Custom controls cannot be looked up by the standalone scan control command.
	if controlSummary == nil || isCustomControlID(controlSummary.GetID()) {
		return ""
	}
	// With a part of the input hidden, the command would scan something else.
	if slices.ContainsFunc(inputPatterns, cautils.IsInputHidden) {
		return ""
	}
	return fmt.Sprintf("$ kubescape scan control %s %s -v", controlSummary.GetID(), strings.Join(inputPatterns, ","))
}
