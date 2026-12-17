package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	controllerv1 "github.com/kubescape/kubescape/v4/core/pkg/controller/apis/v1"
)

const (
	// ConditionCompleted is the condition that reports how a request ended.
	ConditionCompleted = "Completed"

	// reportChunkSize keeps each report ConfigMap under the API server's 1 MiB
	// object limit. Kubescape reports on a large cluster are routinely several
	// megabytes, so one ConfigMap per report would fail on exactly the scans
	// that matter.
	reportChunkSize = 900 << 10
	// maxConfigMapNameLength is the DNS-subdomain limit for object names.
	maxConfigMapNameLength = 253

	// managedByLabel marks the ConfigMaps this controller writes. The
	// reconciler refuses to replace a ConfigMap without it: a name alone does
	// not prove the object is ours.
	managedByLabel   = "kubescape.io/managed-by"
	managedByValue   = "kubescape-scan-controller"
	scanRequestLabel = "kubescape.io/scan-request"
	// scanRequestUIDLabel ties a ScanResult and its report chunks to the exact
	// request object that produced them. A recreated request with the same
	// name has a new UID, so nothing left by the old request is overwritten,
	// reused or pruned by the new one.
	scanRequestUIDLabel = "kubescape.io/scan-request-uid"
	// reportIDLabel identifies one written report set. A retry of the same
	// generation writes a new set under a new id, so the published set is
	// never modified in place while its result is still being updated.
	reportIDLabel = "kubescape.io/report-id"

	reasonSucceeded    = "ScanSucceeded"
	reasonPartial      = "PartialScan"
	reasonFailed       = "ScanFailed"
	reasonInvalid      = "InvalidRequest"
	reasonConflict     = "ResultNameConflict"
	reasonRunning      = "ScanRunning"
	defaultRequeueWait = 15 * time.Second
)

// ScanRequestReconciler runs the scans ScanRequests ask for. It owns the
// request's status lifecycle and records each outcome as a ScanResult.
type ScanRequestReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Executor runs the scan. It is required.
	Executor ScanExecutor
	// Limiter bounds concurrent scans. It is required.
	Limiter *ScanLimiter
	// RequeueAfter is how long to wait before retrying a request that found
	// no free scan slot. Zero means defaultRequeueWait.
	RequeueAfter time.Duration
}

// Reconcile drives one ScanRequest to a terminal phase.
//
// A request found in Running is run again rather than skipped: controller-
// runtime runs one worker per key at a time, so a second sighting means the
// previous attempt died. Re-running costs a scan, while skipping leaves the
// request stuck in Running with nothing left to move it, which is worse.
func (r *ScanRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var request controllerv1.ScanRequest
	if err := r.Get(ctx, req.NamespacedName, &request); err != nil {
		// A deleted request has nothing to run; its result, if any, stands.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if isTerminal(&request) {
		// Completion is recorded before stale-chunk cleanup. If cleanup
		// failed, retry it from the published result; never run the scan
		// again for an already completed request.
		return ctrl.Result{}, r.cleanupPublishedReport(ctx, &request)
	}

	if err := validateScanRequest(&request); err != nil {
		return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseFailed, reasonInvalid, err.Error(), nil)
	}

	// A recreated request with the same name cannot own the ScanResult the
	// deleted request left behind. Fail terminally before scanning or writing
	// chunks: retrying would scan again and leave an orphaned chunk set on
	// every attempt while the result name stays occupied. A transient read
	// failure is not a conflict: return it so the workqueue retries instead
	// of recording a permanent failure.
	if err := r.checkResultNameAvailable(ctx, &request); err != nil {
		if errors.Is(err, ErrResultNameConflict) {
			return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseFailed, reasonConflict, err.Error(), nil)
		}
		return ctrl.Result{}, err
	}

	if !r.Limiter.TryAcquire() {
		// Requeue instead of holding this worker for the length of someone
		// else's scan.
		wait := r.RequeueAfter
		if wait == 0 {
			wait = defaultRequeueWait
		}
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	defer r.Limiter.Release()

	request.Status.Phase = controllerv1.ScanPhaseRunning
	request.Status.ObservedGeneration = request.Generation
	meta.SetStatusCondition(&request.Status.Conditions, metav1.Condition{
		Type:               ConditionCompleted,
		Status:             metav1.ConditionFalse,
		Reason:             reasonRunning,
		Message:            "the scan is running",
		ObservedGeneration: request.Generation,
	})
	if err := r.Status().Update(ctx, &request); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to record the running phase for %s/%s: %w", request.Namespace, request.Name, err)
	}

	execution, execErr := r.Executor.Execute(ctx, &request)
	if execErr != nil {
		return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseFailed, reasonFailed, execErr.Error(), nil)
	}
	if execution.CompletedAt.IsZero() {
		execution.CompletedAt = time.Now()
	}
	return ctrl.Result{}, r.finish(ctx, &request, controllerv1.ScanPhaseSucceeded, reasonSucceeded, "", &execution)
}

// finish records the terminal phase, writes the ScanResult, and links it from
// the request. A failed scan gets no ScanResult: an object that says "failed"
// carries nothing a reader can act on, and the reason is on the request.
func (r *ScanRequestReconciler) finish(ctx context.Context, request *controllerv1.ScanRequest, phase controllerv1.ScanPhase, reason, message string, execution *ExecutionResult) error {
	request.Status.Phase = phase
	request.Status.ObservedGeneration = request.Generation
	// A previous generation's result is not this generation's outcome: leaving
	// the reference in place would let a Failed request point at a Succeeded
	// result from an older spec.
	if execution == nil {
		request.Status.ResultRef = nil
	}

	condition := metav1.Condition{
		Type:               ConditionCompleted,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		ObservedGeneration: request.Generation,
	}
	if phase == controllerv1.ScanPhaseFailed {
		condition.Status = metav1.ConditionFalse
		if message == "" {
			message = "the scan failed"
		}
		condition.Message = message
	} else if execution != nil && execution.Partial {
		condition.Reason = reasonPartial
		condition.Message = "the scan stopped early; the report is usable but incomplete"
		if execution.PartialReason != "" {
			condition.Message = execution.PartialReason
		}
	} else {
		condition.Message = "the scan completed"
	}
	meta.SetStatusCondition(&request.Status.Conditions, condition)

	prune := &reportSet{
		identity: scanRequestIdentity(request.Name),
		uid:      string(request.UID),
	}
	if execution != nil {
		result := &controllerv1.ScanResult{
			ObjectMeta: metav1.ObjectMeta{
				Name:      request.Name,
				Namespace: request.Namespace,
				Labels: map[string]string{
					scanRequestUIDLabel: string(request.UID),
				},
			},
			Spec: controllerv1.ScanResultSpec{
				RequestRef: &controllerv1.ScanResultReference{Name: request.Name, Namespace: request.Namespace},
				Phase:      phase,
				Summary:    execution.Summary,
			},
			Status: controllerv1.ScanResultStatus{
				ObservedGeneration: request.Generation,
			},
		}
		meta.SetStatusCondition(&result.Status.Conditions, condition)

		if len(execution.Report) > 0 {
			reportID := reportIDForReport(execution.Report)
			first, err := r.writeReport(ctx, request, execution.Report, reportID)
			if err != nil {
				return err
			}
			result.Spec.ReportConfigMapRef = first
			prune.reportID = reportID
			prune.chunks = len(chunkReport(execution.Report, reportChunkSize))
		}
		if err := r.upsertResult(ctx, result); err != nil {
			return err
		}
		request.Status.ResultRef = &controllerv1.ScanResultReference{Name: result.Name, Namespace: result.Namespace}
	}

	// Persist the terminal phase before deleting stale chunks. If cleanup
	// fails, the request is already terminal and the next reconcile retries
	// cleanup from the published result instead of running the scan again.
	if err := r.Status().Update(ctx, request); err != nil {
		return fmt.Errorf("failed to record the %s phase for %s/%s: %w", phase, request.Namespace, request.Name, err)
	}

	if execution != nil {
		// The older set is removed only after the result and the request both
		// point at the new one: deleting first would leave the published
		// reference dangling if either write failed. An empty replacement
		// prunes too, so old chunks do not outlive the result that referenced
		// them.
		if err := r.pruneStaleChunks(ctx, request, prune); err != nil {
			return err
		}
	}
	return nil
}

// cleanupPublishedReport retries stale-chunk cleanup for a terminal request
// from its published ReportConfigMapRef. It is a no-op when no result was
// published, so a terminal failed request is never scanned again.
func (r *ScanRequestReconciler) cleanupPublishedReport(ctx context.Context, request *controllerv1.ScanRequest) error {
	if request.Status.ResultRef == nil {
		return nil
	}
	resultKey := types.NamespacedName{
		Namespace: request.Status.ResultRef.Namespace,
		Name:      request.Status.ResultRef.Name,
	}
	if resultKey.Namespace == "" {
		resultKey.Namespace = request.Namespace
	}
	var result controllerv1.ScanResult
	if err := r.Get(ctx, resultKey, &result); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("failed to read published scan result %s/%s: %w", resultKey.Namespace, resultKey.Name, err)
	}

	set := &reportSet{
		identity: scanRequestIdentity(request.Name),
		uid:      string(request.UID),
	}
	if ref := result.Spec.ReportConfigMapRef; ref != nil {
		chunkKey := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
		if chunkKey.Namespace == "" {
			chunkKey.Namespace = request.Namespace
		}
		var first corev1.ConfigMap
		if err := r.Get(ctx, chunkKey, &first); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("failed to read published scan report chunk %s/%s: %w", chunkKey.Namespace, chunkKey.Name, err)
		}
		chunks, err := strconv.Atoi(first.Data["chunkCount"])
		if err != nil || chunks < 1 {
			return fmt.Errorf("published scan report chunk %s/%s has an invalid chunk count %q", chunkKey.Namespace, chunkKey.Name, first.Data["chunkCount"])
		}
		set.reportID = first.Labels[reportIDLabel]
		set.chunks = chunks
	}
	return r.pruneStaleChunks(ctx, request, set)
}

// ErrResultNameConflict marks a confirmed conflict with an earlier request's
// ScanResult. It is distinct from a transient read error, so the reconciler
// can tell the two apart and only record a terminal failure for the former.
var ErrResultNameConflict = errors.New("scan result is owned by an earlier ScanRequest")

// checkResultNameAvailable reports whether this request can own the ScanResult
// named after it. An existing result with another request's UID stays in place;
// the caller records the conflict and stops. A read error is returned as-is so
// the workqueue retries instead of treating it as a conflict.
func (r *ScanRequestReconciler) checkResultNameAvailable(ctx context.Context, request *controllerv1.ScanRequest) error {
	var existing controllerv1.ScanResult
	err := r.Get(ctx, types.NamespacedName{Namespace: request.Namespace, Name: request.Name}, &existing)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read scan result %s/%s: %w", request.Namespace, request.Name, err)
	}
	if existing.Labels[scanRequestUIDLabel] != string(request.UID) {
		return fmt.Errorf("scan result %s/%s is not owned by request %s/%s: it belongs to an earlier ScanRequest; delete the result or use a different request name: %w", existing.Namespace, existing.Name, request.Namespace, request.Name, ErrResultNameConflict)
	}
	return nil
}

// upsertResult creates the result, or updates the one a previous attempt
// wrote: a reconcile that failed between writing the result and the request
// status must be able to finish, not collide with its own work.
func (r *ScanRequestReconciler) upsertResult(ctx context.Context, result *controllerv1.ScanResult) error {
	var existing controllerv1.ScanResult
	err := r.Get(ctx, types.NamespacedName{Namespace: result.Namespace, Name: result.Name}, &existing)
	if apierrors.IsNotFound(err) {
		status := result.Status
		// A status subresource ignores status on create; the conditions and
		// observedGeneration are written in a second call with the resource
		// version the create returned.
		result.Status = controllerv1.ScanResultStatus{}
		if err := r.Create(ctx, result); err != nil {
			return fmt.Errorf("failed to create scan result %s/%s: %w", result.Namespace, result.Name, err)
		}
		result.Status = status
		if err := r.Status().Update(ctx, result); err != nil {
			return fmt.Errorf("failed to record the status of scan result %s/%s: %w", result.Namespace, result.Name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read scan result %s/%s: %w", result.Namespace, result.Name, err)
	}
	if existing.Labels[scanRequestUIDLabel] != result.Labels[scanRequestUIDLabel] {
		return fmt.Errorf("scan result %s/%s is not owned by request %s/%s", existing.Namespace, existing.Name, result.Namespace, result.Name)
	}
	status := result.Status
	existing.Spec = result.Spec
	if err := r.Update(ctx, &existing); err != nil {
		return fmt.Errorf("failed to update scan result %s/%s: %w", existing.Namespace, existing.Name, err)
	}
	existing.Status = status
	if err := r.Status().Update(ctx, &existing); err != nil {
		return fmt.Errorf("failed to record the status of scan result %s/%s: %w", existing.Namespace, existing.Name, err)
	}
	return nil
}

// scanRequestIdentity is the label value that ties a stored chunk back to its
// request. A ScanRequest name can be longer than the 63-character label value
// limit, so the identity is a bounded, hashed form of it rather than the raw
// name.
func scanRequestIdentity(requestName string) string {
	sum := sha256.Sum256([]byte(requestName))
	prefix := requestName
	if len(prefix) > 20 {
		prefix = prefix[:20]
	}
	prefix = strings.TrimRight(prefix, "-.")
	if prefix == "" {
		prefix = "scan"
	}
	return prefix + "-" + hex.EncodeToString(sum[:])[:16]
}

// reportIDForReport gives a written report set its stable identity. A retry
// that produces different bytes gets a different id, so its chunks have new
// names and the previously published set is not modified in place.
func reportIDForReport(report []byte) string {
	sum := sha256.Sum256(report)
	return hex.EncodeToString(sum[:])[:12]
}

// reportConfigMapName is where one chunk of one report set is stored. The name
// includes a hash of request name and UID, and the report id, so:
//   - two long request names sharing a prefix do not collide after truncation,
//   - a recreated request with the same name and generation writes new names
//     and cannot overwrite the old request's chunks,
//   - a same-generation retry with a changed report writes a new set and
//     leaves the published set intact until the new one is referenced.
//
// The generation and chunk index suffix is reserved before truncating so a
// maximum-length request name still yields a legal object name.
func reportConfigMapName(requestName, requestUID, reportID string, generation int64, index int) string {
	suffix := fmt.Sprintf("-%s-g%d-report-%d", reportID, generation, index)
	sum := sha256.Sum256([]byte(requestName + "\x00" + requestUID))
	key := hex.EncodeToString(sum[:])[:12]
	base := requestName
	if max := maxConfigMapNameLength - len(suffix) - len(key) - 1; len(base) > max {
		base = strings.TrimRight(base[:max], "-.")
	}
	if base == "" {
		base = "scan"
	}
	return base + "-" + key + suffix
}

// reportSet is the storage identity of one published report: the request
// label values its chunks carry, the report id, and how many chunks it has.
type reportSet struct {
	identity string
	uid      string
	reportID string
	chunks   int
}

// writeReport stores the report in as many ConfigMaps as its size needs, in
// order, and returns a reference to the first chunk. Each chunk records the
// chunk count, so a reader can reassemble without listing.
func (r *ScanRequestReconciler) writeReport(ctx context.Context, request *controllerv1.ScanRequest, report []byte, reportID string) (*controllerv1.ScanResultReference, error) {
	chunks := chunkReport(report, reportChunkSize)
	identity := scanRequestIdentity(request.Name)
	uid := string(request.UID)
	ref := &controllerv1.ScanResultReference{
		Name:      reportConfigMapName(request.Name, uid, reportID, request.Generation, 0),
		Namespace: request.Namespace,
	}
	for i, chunk := range chunks {
		configMap := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      reportConfigMapName(request.Name, uid, reportID, request.Generation, i),
				Namespace: request.Namespace,
				Labels: map[string]string{
					managedByLabel:      managedByValue,
					scanRequestLabel:    identity,
					scanRequestUIDLabel: uid,
					reportIDLabel:       reportID,
				},
			},
			Data: map[string]string{
				"report.json": string(chunk),
				"chunkIndex":  strconv.Itoa(i),
				"chunkCount":  strconv.Itoa(len(chunks)),
			},
		}
		var existing corev1.ConfigMap
		err := r.Get(ctx, types.NamespacedName{Namespace: configMap.Namespace, Name: configMap.Name}, &existing)
		switch {
		case apierrors.IsNotFound(err):
			if err := r.Create(ctx, configMap); err != nil {
				return nil, fmt.Errorf("failed to store the scan report for %s/%s: %w", request.Namespace, request.Name, err)
			}
		case err != nil:
			return nil, fmt.Errorf("failed to read the scan report for %s/%s: %w", request.Namespace, request.Name, err)
		default:
			// An object with this name that this controller did not write for
			// this exact request and report set is someone else's data: refuse
			// instead of replacing it. A recreated request has a different UID
			// and therefore different names, but check the labels too.
			if existing.Labels[managedByLabel] != managedByValue ||
				existing.Labels[scanRequestLabel] != identity ||
				existing.Labels[scanRequestUIDLabel] != uid ||
				existing.Labels[reportIDLabel] != reportID {
				return nil, fmt.Errorf("refusing to replace ConfigMap %s/%s with the scan report: it is not owned by this controller", request.Namespace, configMap.Name)
			}
			existing.Data = configMap.Data
			if err := r.Update(ctx, &existing); err != nil {
				return nil, fmt.Errorf("failed to update the scan report for %s/%s: %w", request.Namespace, request.Name, err)
			}
		}
	}
	return ref, nil
}

// pruneStaleChunks removes report sets this request no longer references:
// earlier genarations, earlier retries of the same generation, and higher
// indices than the published count. Only chunks of this exact request UID are
// listed, so a recreated request never removes the old request's chunks.
// Objects with an unrecognised name are kept: a labelled object that does not
// parse as a chunk is not something this controller can prove it wrote.
func (r *ScanRequestReconciler) pruneStaleChunks(ctx context.Context, request *controllerv1.ScanRequest, set *reportSet) error {
	var owned corev1.ConfigMapList
	if err := r.List(ctx, &owned, client.InNamespace(request.Namespace), client.MatchingLabels{
		managedByLabel:      managedByValue,
		scanRequestLabel:    set.identity,
		scanRequestUIDLabel: set.uid,
	}); err != nil {
		return fmt.Errorf("failed to list the stored scan report chunks for %s/%s: %w", request.Namespace, request.Name, err)
	}
	for i := range owned.Items {
		configMap := owned.Items[i]
		generation, index, ok := parseReportChunkName(configMap.Name)
		if !ok {
			continue
		}
		if configMap.Labels[reportIDLabel] == set.reportID && generation == request.Generation && index < set.chunks {
			continue
		}
		if err := r.Delete(ctx, &configMap); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to remove the stale scan report chunk %s/%s: %w", configMap.Namespace, configMap.Name, err)
		}
	}
	return nil
}

// parseReportChunkName reads the generation and index out of a chunk name
// this controller wrote. It reports false for a name it does not recognise,
// which keeps an unrelated labelled object from being swept by the prune step.
func parseReportChunkName(name string) (int64, int, bool) {
	i := strings.LastIndex(name, "-g")
	if i < 0 {
		return 0, 0, false
	}
	rest := name[i+len("-g"):]
	genPart, indexPart, ok := strings.Cut(rest, "-report-")
	if !ok {
		return 0, 0, false
	}
	generation, err := strconv.ParseInt(genPart, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	index, err := strconv.Atoi(indexPart)
	if err != nil {
		return 0, 0, false
	}
	return generation, index, true
}

// chunkReport splits report into chunks of at most size bytes.
func chunkReport(report []byte, size int) [][]byte {
	if size < 1 {
		size = reportChunkSize
	}
	if len(report) <= size {
		return [][]byte{report}
	}
	chunks := make([][]byte, 0, (len(report)+size-1)/size)
	for start := 0; start < len(report); {
		end := start + size
		if end > len(report) {
			end = len(report)
		}
		// ConfigMap.Data holds strings, so a chunk must end on a rune
		// boundary: splitting a multibyte character would corrupt the report
		// through JSON serialization.
		for end > start && end < len(report) && report[end]&0xC0 == 0x80 {
			end--
		}
		if end == start {
			// size is smaller than this rune: take the whole rune so the loop
			// always advances and no byte is skipped.
			end = start + 1
			for end < len(report) && report[end]&0xC0 == 0x80 {
				end++
			}
		}
		chunks = append(chunks, report[start:end])
		start = end
	}
	return chunks
}

// isTerminal reports whether the request already reached a phase the
// reconciler must not change.
func isTerminal(request *controllerv1.ScanRequest) bool {
	switch request.Status.Phase {
	case controllerv1.ScanPhaseSucceeded, controllerv1.ScanPhaseFailed:
		return request.Status.ObservedGeneration == request.Generation
	}
	return false
}

// SetupWithManager registers the reconciler with mgr.
func (r *ScanRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Executor == nil {
		return fmt.Errorf("ScanRequestReconciler needs a ScanExecutor")
	}
	if r.Limiter == nil {
		return fmt.Errorf("ScanRequestReconciler needs a ScanLimiter")
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&controllerv1.ScanRequest{}).
		Owns(&controllerv1.ScanResult{}).
		Complete(r)
}
