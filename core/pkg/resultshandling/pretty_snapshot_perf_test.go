package resultshandling

import (
	"fmt"
	"os"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

func BenchmarkPrettyUnfiltered(b *testing.B) {
	const width = 50
	s := benchmarkSession(10000, width)
	s.ResourcesResult = make(map[string]resourcesresults.Result, len(s.AllResources))
	for id := range s.AllResources {
		controls := make([]resourcesresults.ResourceAssociatedControl, width)
		for i := range controls {
			controls[i].ControlID = fmt.Sprintf("C-%04d", i)
		}
		s.ResourcesResult[id] = resourcesresults.Result{ResourceID: id, AssociatedControls: controls}
	}
	info := &cautils.ScanInfo{ScanType: cautils.ScanTypeCluster}
	b.ReportAllocs()
	for b.Loop() {
		pp := printerv2.NewPrettyPrinter(false, "v2", false, cautils.ResourceViewType, info.ScanType, nil, "demo", false, false)
		if err := pp.SetWriter(b.Context(), os.DevNull); err != nil {
			b.Fatal(err)
		}
		rh := &ResultsHandler{ScanData: s, UiPrinter: pp}
		if err := rh.HandleResults(b.Context(), info); err != nil {
			b.Fatal(err)
		}
	}
}
