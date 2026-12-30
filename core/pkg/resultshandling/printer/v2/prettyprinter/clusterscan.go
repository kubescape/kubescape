package prettyprinter

import (
	"fmt"
	"os"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/configurationprinter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
)

type ClusterPrinter struct {
	writer                 *os.File
	categoriesTablePrinter configurationprinter.TablePrinter
	imageTablePrinter      imageprinter.TablePrinter
	verboseMode            bool
}

func NewClusterPrinter(writer *os.File, verboseMode bool) *ClusterPrinter {
	return &ClusterPrinter{
		writer:                 writer,
		categoriesTablePrinter: configurationprinter.NewClusterPrinter(),
		imageTablePrinter:      imageprinter.NewTableWriter(),
		verboseMode:            verboseMode,
	}
}

var _ MainPrinter = &ClusterPrinter{}

func (cp *ClusterPrinter) PrintImageScanning(summary *imageprinter.ImageScanSummary) {
	if cp == nil || cp.writer == nil || summary == nil {
		return
	}
	if cp.verboseMode {
		cp.imageTablePrinter.PrintImageScanningTable(cp.writer, *summary)
		cautils.SimpleDisplay(cp.writer, "\n")
	}
	printImageScanningSummary(cp.writer, *summary, cp.verboseMode)
	if !cp.verboseMode {
		printImagesCommands(cp.writer, *summary)
	}
}

func (cp *ClusterPrinter) PrintConfigurationsScanning(summaryDetails *reportsummary.SummaryDetails, sortedControlIDs [][]string, topWorkloadsByScore []reporthandling.IResource) {
	if cp == nil || cp.writer == nil || summaryDetails == nil {
		return
	}
	cp.categoriesTablePrinter.PrintCategoriesTables(cp.writer, summaryDetails, sortedControlIDs)

	if len(topWorkloadsByScore) > 0 {
		cp.printTopWorkloads(topWorkloadsByScore)
	}

	printComplianceScore(cp.writer, filterComplianceFrameworks(summaryDetails.ListFrameworks()))
}

func (cp *ClusterPrinter) PrintNextSteps() {
	if cp == nil || cp.writer == nil {
		return
	}
	printNextSteps(cp.writer, cp.getNextSteps(), true)
}

func (cp *ClusterPrinter) getNextSteps() []string {
	return []string{
		runCommandsText,
		scanWorkloadText,
		installKubescapeText,
	}
}

func (cp *ClusterPrinter) printTopWorkloads(topWorkloadsByScore []reporthandling.IResource) {
	txt := getTopWorkloadsTitle(len(topWorkloadsByScore))

	cautils.SectionHeadingDisplay(cp.writer, txt)
	cautils.SimpleDisplay(cp.writer, highStakesWlsText)

	for i, wl := range topWorkloadsByScore {
		if wl == nil {
			continue
		}
		ns := wl.GetNamespace()
		name := wl.GetName()
		kind := wl.GetKind()
		cmdPrefix := getWorkloadPrefixForCmd(ns, kind, name)
		cautils.SimpleDisplay(cp.writer, "%d. %s\n", i+1, cmdPrefix)
		cautils.SimpleDisplay(cp.writer, "   '%s'\n", getCallToActionString(cp.getWorkloadScanCommand(ns, kind, name)))
	}

	cautils.SimpleDisplay(cp.writer, "\n")
}

func (cp *ClusterPrinter) getWorkloadScanCommand(namespace, kind, name string) string {
	if namespace == "" {
		return fmt.Sprintf("$ kubescape scan workload %s/%s", kind, name)
	}
	return fmt.Sprintf("$ kubescape scan workload %s/%s --namespace %s", kind, name, namespace)
}
