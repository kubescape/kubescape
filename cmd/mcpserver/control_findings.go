package mcpserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// configurationSummaryLister lists WorkloadConfigurationScanSummaries.
type configurationSummaryLister interface {
	List(ctx context.Context, opts metav1.ListOptions) (*storagev1beta1.WorkloadConfigurationScanSummaryList, error)
}

// listConfigurationSummaries lists every WorkloadConfigurationScanSummary
// with its spec (a plain list returns metadata only), page by page.
func listConfigurationSummaries(ctx context.Context, client configurationSummaryLister) ([]storagev1beta1.WorkloadConfigurationScanSummary, error) {
	var result []storagev1beta1.WorkloadConfigurationScanSummary
	options := metav1.ListOptions{ResourceVersion: softwarecomposition.ResourceVersionFullSpec, Limit: exposureManifestPageSize}
	seen := make(map[string]struct{})
	for page := 0; page < maxExposureManifestPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chunk, err := client.List(ctx, options)
		if err != nil {
			return nil, fmt.Errorf("configuration scan summary page %d: %w", page+1, err)
		}
		if chunk == nil {
			return nil, fmt.Errorf("configuration scan summary page %d returned a nil list", page+1)
		}
		result = append(result, chunk.Items...)
		next := chunk.GetContinue()
		if next == "" {
			return result, nil
		}
		if _, duplicate := seen[next]; duplicate {
			return nil, fmt.Errorf("configuration scan summary pagination repeated a continuation token")
		}
		seen[next] = struct{}{}
		options.Continue = next
	}
	return nil, fmt.Errorf("configuration scan summary collection exceeded the %d-page safety limit", maxExposureManifestPages)
}

// controlFindingsFromSummaries turns the failing controls of workload
// configuration scan summaries into findings (proposal section 7.12), keeping
// workloads in namespace (all when empty) and controls at or above
// minSeverity.
//
// A failing control is part of the running workload, so it is loaded, and
// every control has a remediation, so it is fixable. Exposure and blast
// radius are the workload's own, as for its vulnerabilities.
//
// The workload is read from the summary's WLID, as for vulnerability reports,
// so both kinds of finding land on the same workload. Summaries of RBAC and
// cluster-scoped resources are skipped: an RBAC summary's WLID names the
// binding, not the scanned subject, and neither is a workload.
//
// Statuses are the ones the scanner writes into the summary
// (httphandler/storage/apiserver.go, getControlsMapFromResult):
//   - failed is ranked, also with subStatus w/exceptions: an exception covers
//     the control in one framework while another framework it was scanned
//     with still fails it;
//   - passed with subStatus w/exceptions is a failure every framework's
//     exception covers, and excluded the status older scans wrote for it:
//     accepted risk, counted per workload rather than ranked, so it is never
//     hidden;
//   - every other status (passed, skipped) is not a finding.
//
// min_severity applies to accepted controls too.
func controlFindingsFromSummaries(items []storagev1beta1.WorkloadConfigurationScanSummary, namespace string, minSeverity vulnexposure.Severity) *controlEvidence {
	ev := &controlEvidence{
		findings:  map[vulnexposure.Workload][]prioritize.Finding{},
		accepted:  map[vulnexposure.Workload]int{},
		known:     map[vulnexposure.Workload]bool{},
		scannedAt: map[vulnexposure.Workload]time.Time{},
	}
	for i := range items {
		item := &items[i]
		w, ok := workloadFromWlidAnnotation(item.Annotations)
		if _, resolvable := workloadKindGVRs[w.Kind]; !ok || !resolvable {
			continue
		}
		if kind := item.Labels[helpers.RelatedKindMetadataKey]; kind != "" && !strings.EqualFold(kind, w.Kind) {
			continue
		}
		if namespace != "" && w.Namespace != namespace {
			continue
		}
		ev.known[w] = true
		// The scan that last wrote the summary; without it (older
		// scanners) it cannot be told apart from an earlier workload of
		// the same name.
		if at, err := time.Parse(time.RFC3339Nano, item.Annotations[reportCreatedAtAnnotation]); err == nil && at.After(ev.scannedAt[w]) {
			ev.scannedAt[w] = at
		}
		for id, control := range item.Spec.Controls {
			status := apis.ScanningStatus(strings.ToLower(control.Status.Status))
			exception := apis.ScanningSubStatus(strings.ToLower(control.Status.SubStatus)) == apis.SubStatusException
			isAccepted := status == apis.StatusExcluded || (status == apis.StatusPassed && exception)
			if status != apis.StatusFailed && !isAccepted {
				continue
			}
			sev := vulnexposure.ParseSeverity(control.Severity.Severity)
			if sev == vulnexposure.SeverityUnknown || sev < minSeverity {
				continue
			}
			if isAccepted {
				ev.accepted[w]++
				continue
			}
			if control.ControlID != "" {
				id = control.ControlID
			}
			ev.findings[w] = append(ev.findings[w], prioritize.Finding{
				Kind:     prioritize.FindingKindControl,
				ID:       id,
				Severity: sev.String(),
				Fixable:  true,
				Loaded:   prioritize.LoadedYes,
			})
		}
	}
	return ev
}

// controlEvidence is what the configuration scan summaries in scope say, per
// workload.
type controlEvidence struct {
	findings map[vulnexposure.Workload][]prioritize.Finding
	// accepted counts the controls a posture exception covers.
	accepted map[vulnexposure.Workload]int
	// known holds every workload a summary names, with or without failing
	// controls, so explain_workload_risk can find it.
	known map[vulnexposure.Workload]bool
	// scannedAt is when the scan that last wrote the summary ran.
	scannedAt map[vulnexposure.Workload]time.Time
}

// totalAccepted adds up the accepted controls of every workload.
func (ev *controlEvidence) totalAccepted() int {
	n := 0
	for _, a := range ev.accepted {
		n += a
	}
	return n
}

// lookup finds a workload a summary names; the kind is compared without case,
// as the caller may write it either way.
func (ev *controlEvidence) lookup(want vulnexposure.Workload) (vulnexposure.Workload, bool) {
	for w := range ev.known {
		if w.Namespace == want.Namespace && w.Name == want.Name && strings.EqualFold(w.Kind, want.Kind) {
			return w, true
		}
	}
	return vulnexposure.Workload{}, false
}

// reportCreatedAtAnnotation is when the scan that last wrote a configuration
// scan summary ran (httphandler/storage/apiserver.go).
const reportCreatedAtAnnotation = "kubescape.io/report-created-at"
