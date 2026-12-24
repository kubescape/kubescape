package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/anchore/grype/grype/vulnerability"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	defaultImageScanTimeout   = 5 * time.Minute
	defaultImageScanSyncGrace = 15 * time.Second
)

var errTooManyRunningImageScans = errors.New("too many concurrent image scans in progress; try again after an active scan finishes")

type imageScanner interface {
	ScanWithOptions(ctx context.Context, userInput string, creds imagescan.RegistryCredentials, vulnerabilityExceptions, severityExceptions []string, options imagescan.ScanOptions) (*cautils.ImageScanData, error)
	VulnDBStatus() *vulnerability.ProviderStatus
	DBUpdateFailed() bool
	Close()
}

type imageScanInitState struct {
	done    chan struct{}
	svc     imageScanner
	err     error
	users   sync.WaitGroup
	retired chan struct{}
}

type scanImageArgs struct {
	image       string
	platform    string
	minSeverity vulnexposure.Severity
	onlyFixable bool
	limit       int
	async       bool
}

type imageSeverityCounts struct {
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Negligible int `json:"negligible"`
	Unknown    int `json:"unknown,omitempty"`
}

type imageVulnerabilityEntry struct {
	CVEID            string   `json:"cve_id"`
	Severity         string   `json:"severity"`
	Package          string   `json:"package"`
	Version          string   `json:"version"`
	FixedIn          []string `json:"fixed_in,omitempty"`
	IsKEV            bool     `json:"is_kev"`
	EPSSScore        *float64 `json:"epss_score,omitempty"`
	VEXStatus        string   `json:"vex_status,omitempty"`
	VEXJustification string   `json:"vex_justification,omitempty"`
}

type imageScanResponse struct {
	VulnerabilitySummary    *vulnerabilitySummary     `json:"vulnerability_summary,omitempty"`
	Status                  string                    `json:"status"`
	Image                   string                    `json:"image"`
	Platform                string                    `json:"platform,omitempty"`
	TotalVulnerabilities    int                       `json:"total_vulnerabilities"`
	ReturnedVulnerabilities int                       `json:"returned_vulnerabilities"`
	Truncated               bool                      `json:"truncated"`
	SeverityCounts          imageSeverityCounts       `json:"severity_counts"`
	FixableCount            int                       `json:"fixable_count"`
	KEVCount                int                       `json:"kev_count"`
	Degraded                bool                      `json:"degraded"`
	Warning                 string                    `json:"warning,omitempty"`
	VulnDBBuilt             *time.Time                `json:"vuln_db_built,omitempty"`
	Vulnerabilities         []imageVulnerabilityEntry `json:"vulnerabilities"`
	ScanID                  string                    `json:"scan_id,omitempty"`
	NextOffset              *int                      `json:"next_offset,omitempty"`
	ExpiresAt               *time.Time                `json:"expires_at,omitempty"`
	PaginationWarning       string                    `json:"pagination_warning,omitempty"`
}

type imageScanSnapshot struct {
	owner             string
	expires           time.Time
	done              chan struct{}
	status            string
	image             string
	platform          string
	response          *imageScanResponse
	err               error
	size              int
	released          bool
	rejectedPromotion bool
}

type imageScanStore struct {
	mu       sync.Mutex
	entries  map[string]*imageScanSnapshot
	inflight map[string]*imageScanSnapshot
	running  int
	bytes    int
}

func (s *imageScanStore) releaseRunningLocked(snap *imageScanSnapshot) {
	if snap != nil && !snap.released {
		snap.released = true
		if s.running > 0 {
			s.running--
		}
	}
}

func (s *imageScanStore) admitJob(owner, image, platform string, now time.Time) (jobID string, scanID string, err error) {
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", "", err
	}
	jobID = hex.EncodeToString(token[:])
	if owner != "" {
		scanID = jobID
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running >= scanResultsMaxSnapshots {
		return "", "", errTooManyRunningImageScans
	}
	if s.inflight == nil {
		s.inflight = make(map[string]*imageScanSnapshot)
	}
	s.inflight[jobID] = &imageScanSnapshot{
		owner:    owner,
		expires:  now.Add(scanResultsTTL),
		done:     make(chan struct{}),
		status:   "running",
		image:    image,
		platform: platform,
	}
	s.running++
	return jobID, scanID, nil
}

func (s *imageScanStore) cancelInflight(jobID string) {
	if jobID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap, ok := s.inflight[jobID]; ok {
		s.releaseRunningLocked(snap)
		delete(s.inflight, jobID)
	}
}

func (s *imageScanStore) discardInflight(jobID string) {
	if jobID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap, ok := s.inflight[jobID]; ok {
		s.releaseRunningLocked(snap)
		delete(s.inflight, jobID)
	}
}

func boundImageScanResponse(id string, resp *imageScanResponse) (*imageScanResponse, int) {
	if resp == nil {
		return nil, 0
	}
	var encodedSize int
	if raw, mErr := jsonMarshal(resp); mErr == nil {
		encodedSize = len(raw)
	}
	if encodedSize <= scanResultsMaxBytes {
		return resp, encodedSize
	}
	bounded := *resp
	bounded.Vulnerabilities = []imageVulnerabilityEntry{}
	bounded.ReturnedVulnerabilities = 0
	bounded.Truncated = resp.TotalVulnerabilities > 0
	bounded.NextOffset = nil
	bounded.ScanID = id
	bounded.PaginationWarning = fmt.Sprintf(
		"Scan found %d vulnerabilities, exceeding the %d MiB result cache limit; vulnerability details were omitted. Narrow the scan with min_severity or only_fixable.",
		resp.TotalVulnerabilities,
		scanResultsMaxBytes/(1024*1024),
	)
	encodedSize = 0
	if raw, mErr := jsonMarshal(&bounded); mErr == nil {
		encodedSize = len(raw)
	}
	return &bounded, encodedSize
}

func (s *imageScanStore) storeCompletedLocked(id string, snap *imageScanSnapshot, resp *imageScanResponse, encodedSize int, now time.Time) bool {
	if encodedSize > scanResultsMaxBytes {
		s.removeLocked(id)
		return false
	}
	if s.entries == nil {
		s.entries = make(map[string]*imageScanSnapshot)
	}
	s.expireLocked(now)
	for len(s.entries) > scanResultsMaxSnapshots || (len(s.entries) == scanResultsMaxSnapshots && s.entries[id] == nil) || s.bytes > scanResultsMaxBytes-encodedSize {
		if !s.evictOldestExceptLocked(id) {
			break
		}
	}
	if s.entries[id] == nil && len(s.entries) >= scanResultsMaxSnapshots {
		return false
	}
	snap.expires = now.Add(scanResultsTTL)
	snap.status = "completed"
	snap.response = resp
	snap.size = encodedSize
	s.entries[id] = snap
	s.bytes += encodedSize
	return true
}

func (s *imageScanStore) promoteToPollable(id string, now time.Time) *time.Time {
	if id == "" {
		return nil
	}
	s.mu.Lock()
	if entry, ok := s.entries[id]; ok {
		exp := entry.expires
		s.mu.Unlock()
		return &exp
	}
	snap, ok := s.inflight[id]
	if !ok || snap.owner == "" || snap.rejectedPromotion {
		s.mu.Unlock()
		return nil
	}
	s.expireLocked(now)
	if s.entries == nil {
		s.entries = make(map[string]*imageScanSnapshot)
	}
	for len(s.entries) >= scanResultsMaxSnapshots {
		if !s.evictOldestLocked() {
			break
		}
	}
	if len(s.entries) >= scanResultsMaxSnapshots {
		if snap.status == "running" {
			// Still running: mark rejected so completeJob discards its response and releases its slot once.
			snap.rejectedPromotion = true
		} else {
			// Already completed/failed: do not retain response in inflight; release slot now.
			snap.response = nil
			s.releaseRunningLocked(snap)
			delete(s.inflight, id)
		}
		s.mu.Unlock()
		return nil
	}
	if snap.status == "completed" && snap.response != nil {
		respToEncode := snap.response
		s.mu.Unlock()
		bounded, encodedSize := boundImageScanResponse(id, respToEncode)
		s.mu.Lock()
		snap, ok = s.inflight[id]
		if !ok || snap.rejectedPromotion {
			s.mu.Unlock()
			return nil
		}
		delete(s.inflight, id)
		if !s.storeCompletedLocked(id, snap, bounded, encodedSize, now) {
			s.releaseRunningLocked(snap)
			snap.response = nil
			s.mu.Unlock()
			return nil
		}
		exp := snap.expires
		s.mu.Unlock()
		return &exp
	}
	delete(s.inflight, id)
	s.entries[id] = snap
	exp := snap.expires
	s.mu.Unlock()
	return &exp
}

func (s *imageScanStore) retainInflight(id string, now time.Time) (bool, *time.Time) {
	if id == "" {
		return false, nil
	}
	s.mu.Lock()
	if entry, ok := s.entries[id]; ok {
		exp := entry.expires
		retainedRows := entry.response != nil && entry.response.PaginationWarning == ""
		s.mu.Unlock()
		return retainedRows, &exp
	}
	snap, ok := s.inflight[id]
	if !ok || snap.owner == "" || snap.rejectedPromotion || snap.response == nil {
		s.mu.Unlock()
		return false, nil
	}
	respToEncode := snap.response
	s.mu.Unlock()

	bounded, encodedSize := boundImageScanResponse(id, respToEncode)

	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.entries[id]; ok {
		exp := entry.expires
		retainedRows := entry.response != nil && entry.response.PaginationWarning == ""
		return retainedRows, &exp
	}
	snap, ok = s.inflight[id]
	if !ok || snap.owner == "" || snap.rejectedPromotion || snap.response == nil {
		return false, nil
	}
	delete(s.inflight, id)
	if !s.storeCompletedLocked(id, snap, bounded, encodedSize, now) {
		s.releaseRunningLocked(snap)
		snap.response = nil
		return false, nil
	}
	exp := snap.expires
	retainedRows := snap.response != nil && snap.response.PaginationWarning == ""
	return retainedRows, &exp
}

// retainedState atomically inspects the store entry under s.mu so the caller's
// continuation decision (scan_id/next_offset vs. unavailable) and expiry
// timestamp observe the exact same store state.
func (s *imageScanStore) retainedState(id string) (retainedRows bool, expires *time.Time) {
	if id == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[id]
	if !ok {
		return false, nil
	}
	exp := entry.expires
	retainedRows = entry.response != nil && entry.response.PaginationWarning == ""
	return retainedRows, &exp
}

func (s *imageScanStore) completeJob(id string, resp *imageScanResponse, err error, now time.Time) {
	if id == "" {
		return
	}

	s.mu.Lock()
	if snap, ok := s.inflight[id]; ok {
		s.releaseRunningLocked(snap)
		if snap.rejectedPromotion {
			delete(s.inflight, id)
			close(snap.done)
			s.mu.Unlock()
			return
		}
		if err != nil {
			snap.status = "failed"
			snap.err = err
			snap.expires = now.Add(scanResultsTTL)
		} else {
			snap.status = "completed"
			snap.response = resp
		}
		close(snap.done)
		s.mu.Unlock()
		return
	}

	snap, ok := s.entries[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	s.releaseRunningLocked(snap)
	if err != nil {
		snap.status = "failed"
		snap.err = err
		snap.expires = now.Add(scanResultsTTL)
		close(snap.done)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	// Only encode the full response outside s.mu when the job was promoted to entries.
	bounded, encodedSize := boundImageScanResponse(id, resp)

	s.mu.Lock()
	snap, ok = s.entries[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	s.storeCompletedLocked(id, snap, bounded, encodedSize, now)
	close(snap.done)
	s.mu.Unlock()
}

func (s *imageScanStore) evictOldestLocked() bool {
	return s.evictOldestExceptLocked("")
}

func (s *imageScanStore) evictOldestExceptLocked(keepID string) bool {
	var oldest string
	for key, entry := range s.entries {
		if key == keepID || entry.status == "running" {
			continue
		}
		if oldest == "" || entry.expires.Before(s.entries[oldest].expires) ||
			(entry.expires.Equal(s.entries[oldest].expires) && key < oldest) {
			oldest = key
		}
	}
	if oldest == "" {
		return false
	}
	s.removeLocked(oldest)
	return true
}

func (s *imageScanStore) expireLocked(now time.Time) {
	for id, entry := range s.entries {
		if entry.status != "running" && !now.Before(entry.expires) {
			s.removeLocked(id)
		}
	}
}

func (s *imageScanStore) removeLocked(id string) {
	if entry, ok := s.entries[id]; ok {
		s.bytes -= entry.size
		delete(s.entries, id)
	}
}

func (s *imageScanStore) page(owner, id string, offset, limit int, now time.Time) ([]byte, bool, *mcp.CallToolResult) {
	s.mu.Lock()
	s.expireLocked(now)
	entry, ok := s.entries[id]
	if !ok {
		s.mu.Unlock()
		return nil, false, nil
	}
	if owner == "" || owner != entry.owner {
		s.mu.Unlock()
		return nil, true, mcpToolError(ErrCodeScanResultsUnavailable, errScanResultsUnavailable.Error(), nil)
	}
	status := entry.status
	image := entry.image
	platform := entry.platform
	expires := entry.expires
	scanErr := entry.err
	resp := entry.response
	s.mu.Unlock()

	switch status {
	case "running":
		pending := imageScanResponse{
			Status:          "running",
			Image:           image,
			Platform:        platform,
			ScanID:          id,
			ExpiresAt:       &expires,
			Vulnerabilities: []imageVulnerabilityEntry{},
		}
		data, err := jsonMarshal(pending)
		if err != nil {
			return nil, true, mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal image scan status: %v", err), nil)
		}
		return data, true, nil
	case "failed":
		code := classifyScanError(scanErr)
		msg := classifyScanErrorMessage(code, "image", scanErr)
		return nil, true, mcpToolError(code, msg, nil)
	default:
		if resp == nil {
			return nil, true, mcpToolError(ErrCodeScanResultsUnavailable, errScanResultsUnavailable.Error(), nil)
		}
		if offset > len(resp.Vulnerabilities) {
			return nil, true, mcpToolError(ErrCodeInvalidArgument, "offset must be between 0 and total_vulnerabilities", nil)
		}
		paged := applyImageScanPage(*resp, id, &expires, offset, limit)
		data, err := jsonMarshal(paged)
		if err != nil {
			return nil, true, mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal image scan results: %v", err), nil)
		}
		return data, true, nil
	}
}

func createImageScanningTools(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool(
		"scan_image",
		mcp.WithDescription("Run an on-demand container image vulnerability scan against a remote registry image without requiring a Kubernetes cluster or the Kubescape Operator. Returns severity summary counts, KEV/EPSS/fixable metadata, and the highest-severity vulnerabilities; long-running scans return status='running' with a scan_id that can be polled and paged via get_scan_results."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("image",
			mcp.Required(),
			mcp.Description("Container image registry reference to scan (e.g. \"python:3.11-slim\", \"ghcr.io/kubescape/kubescape:v3.0.0\"). Local filesystem paths and archive schemes are rejected."),
		),
		mcp.WithString("platform",
			mcp.Description("Target OCI platform (optional, e.g. \"linux/amd64\", \"linux/arm64\", or \"arm64\")"),
		),
		mcp.WithString("min_severity",
			mcp.Description("Minimum vulnerability severity to include: Critical, High, Medium, Low, Negligible (optional, default High)"),
		),
		mcp.WithBoolean("only_fixable",
			mcp.Description("Only include vulnerabilities that have a fixed version (optional, default false)"),
		),
		mcp.WithNumber("limit",
			mcp.Description("Maximum number of vulnerabilities to return per page, 1–100 (optional, default 100)"),
		),
		mcp.WithBoolean("async",
			mcp.Description("Return immediately with status='running' and scan_id for polling via get_scan_results (optional, default false)"),
		),
	)
	ksServer.s.AddTool(tool, ksServer.toolHandler(tool.Name))
}

func (ksServer *KubescapeMcpserver) callScanImage(ctx context.Context, arguments map[string]any) (*mcp.CallToolResult, error) {
	parsed, toolErr := parseScanImageArgs(arguments)
	if toolErr != nil {
		return toolErr, nil
	}

	key := fmt.Sprintf("scan_image:%s:%s:%s:%t",
		url.QueryEscape(parsed.image),
		url.QueryEscape(parsed.platform),
		url.QueryEscape(parsed.minSeverity.String()),
		parsed.onlyFixable,
	)

	owner := scanResultOwner(ctx)
	if parsed.async && owner == "" {
		return mcpToolError(ErrCodeInvalidArgument, "async=true requires an active MCP session to poll results via get_scan_results", map[string]any{"argument": "async"}), nil
	}
	now := time.Now()
	jobID, scanID, err := ksServer.imageScans.admitJob(owner, parsed.image, parsed.platform, now)
	if err != nil {
		return mcpToolError(ErrCodeScanFailed, fmt.Sprintf("failed to initialize image scan job: %v", err), nil), nil
	}

	// Run the underlying scan on a server-tracked background goroutine so a
	// short client grace timeout can return status="running" + scan_id while the
	// scan finishes and populates imageScanStore for get_scan_results.
	type scanOutcome struct {
		resp *imageScanResponse
		err  error
	}
	outcomeCh := make(chan scanOutcome, 1)
	waitCtx, waitCancel := context.WithTimeout(ksServer.work.context(), defaultImageScanTimeout)
	ksServer.work.beginShared()
	go func() {
		defer ksServer.work.end()
		defer waitCancel()

		// Not doScanChan: runImageScan takes the scan slot itself, once the
		// image scanner is ready.
		v, scanErr := ksServer.doSharedChan(waitCtx, key, false, func(sharedCtx context.Context) (interface{}, error) {
			return ksServer.runImageScan(sharedCtx, parsed)
		})
		var fullResp *imageScanResponse
		if scanErr == nil {
			var ok bool
			fullResp, ok = v.(*imageScanResponse)
			if !ok {
				scanErr = fmt.Errorf("unexpected image scan response type")
			}
		}
		ksServer.imageScans.completeJob(jobID, fullResp, scanErr, time.Now())
		outcomeCh <- scanOutcome{resp: fullResp, err: scanErr}
	}()

	if parsed.async {
		return ksServer.pendingImageScanResult(parsed, scanID), nil
	}

	grace := ksServer.imageScanSyncGrace
	if grace <= 0 {
		grace = defaultImageScanSyncGrace
	}

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		waitCancel()
		ksServer.imageScans.cancelInflight(jobID)
		code := classifyScanError(ctx.Err())
		msg := classifyScanErrorMessage(code, "image", ctx.Err())
		return mcpToolError(code, msg, nil), nil
	case res := <-outcomeCh:
		if res.err != nil {
			ksServer.imageScans.discardInflight(jobID)
			code := classifyScanError(res.err)
			msg := classifyScanErrorMessage(code, "image", res.err)
			return mcpToolError(code, msg, nil), nil
		}
		var paged imageScanResponse
		if scanID == "" {
			ksServer.imageScans.discardInflight(jobID)
			paged = applyImageScanPage(*res.resp, "", nil, 0, parsed.limit)
			if paged.Truncated {
				paged.PaginationWarning = "Full results could not be retained (missing session); narrow the scan by raising min_severity or enabling only_fixable."
			}
		} else {
			firstPage := applyImageScanPage(*res.resp, "", nil, 0, parsed.limit)
			if !firstPage.Truncated {
				ksServer.imageScans.discardInflight(jobID)
				paged = firstPage
			} else {
				retainedRows, expiresPtr := ksServer.imageScans.retainInflight(jobID, time.Now())
				if retainedRows && expiresPtr != nil {
					paged = applyImageScanPage(*res.resp, scanID, expiresPtr, 0, parsed.limit)
				} else {
					paged = firstPage
					if expiresPtr == nil {
						paged.PaginationWarning = "Remaining results are unavailable because the cached scan was evicted; narrow the scan by raising min_severity or enabling only_fixable."
					} else {
						paged.PaginationWarning = "Remaining results are unavailable because the full scan exceeded the 32 MiB cache limit; narrow the scan by raising min_severity or enabling only_fixable."
					}
				}
			}
		}
		data, err := jsonMarshal(paged)
		if err != nil {
			return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal image scan results: %v", err), nil), nil
		}
		return mcp.NewToolResultText(string(data)), nil
	case <-timer.C:
		if scanID == "" {
			// No session owner: wait for completion rather than returning an unretrievable scan_id.
			select {
			case <-ctx.Done():
				waitCancel()
				ksServer.imageScans.cancelInflight(jobID)
				code := classifyScanError(ctx.Err())
				msg := classifyScanErrorMessage(code, "image", ctx.Err())
				return mcpToolError(code, msg, nil), nil
			case res := <-outcomeCh:
				ksServer.imageScans.discardInflight(jobID)
				if res.err != nil {
					code := classifyScanError(res.err)
					msg := classifyScanErrorMessage(code, "image", res.err)
					return mcpToolError(code, msg, nil), nil
				}
				paged := applyImageScanPage(*res.resp, "", nil, 0, parsed.limit)
				if paged.Truncated {
					paged.PaginationWarning = "Full results could not be retained (missing session); narrow the scan by raising min_severity or enabling only_fixable."
				}
				data, err := jsonMarshal(paged)
				if err != nil {
					return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal image scan results: %v", err), nil), nil
				}
				return mcp.NewToolResultText(string(data)), nil
			}
		}
		return ksServer.pendingImageScanResult(parsed, scanID), nil
	}
}

func (ksServer *KubescapeMcpserver) pendingImageScanResult(parsed scanImageArgs, scanID string) *mcp.CallToolResult {
	expiresPtr := ksServer.imageScans.promoteToPollable(scanID, time.Now())
	if expiresPtr == nil {
		return mcpToolError(ErrCodeScanResultsUnavailable, "unable to retain image scan job for polling; too many retained results", nil)
	}
	pending := imageScanResponse{
		Status:          "running",
		Image:           parsed.image,
		Platform:        parsed.platform,
		ScanID:          scanID,
		ExpiresAt:       expiresPtr,
		Vulnerabilities: []imageVulnerabilityEntry{},
	}
	data, err := jsonMarshal(pending)
	if err != nil {
		return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal image scan status: %v", err), nil)
	}
	return mcp.NewToolResultText(string(data))
}

func parseScanImageArgs(arguments map[string]any) (scanImageArgs, *mcp.CallToolResult) {
	var parsed scanImageArgs

	imageRef, toolErr := mcpRequiredStringArg(arguments, "image")
	if toolErr != nil {
		return parsed, toolErr
	}
	if err := validateRemoteImageReference(imageRef); err != nil {
		return parsed, mcpToolError(ErrCodeInvalidArgument, err.Error(), map[string]any{"argument": "image"})
	}
	parsed.image = imageRef

	rawPlatform, toolErr := mcpStringArg(arguments, "platform")
	if toolErr != nil {
		return parsed, toolErr
	}
	if rawPlatform != "" {
		normPlatform, err := imagescan.NormalizePlatform(rawPlatform)
		if err != nil {
			return parsed, mcpToolError(ErrCodeInvalidArgument, err.Error(), map[string]any{"argument": "platform"})
		}
		parsed.platform = normPlatform
	}

	minSev := vulnexposure.SeverityHigh
	rawMinSev, toolErr := mcpStringArg(arguments, "min_severity")
	if toolErr != nil {
		return parsed, toolErr
	}
	if rawMinSev != "" {
		minSev = vulnexposure.ParseSeverity(rawMinSev)
		if minSev == vulnexposure.SeverityUnknown {
			return parsed, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("min_severity must be one of Critical, High, Medium, Low, Negligible (got %q)", rawMinSev),
				map[string]any{"argument": "min_severity", "supported_values": []string{"Critical", "High", "Medium", "Low", "Negligible"}})
		}
	}
	parsed.minSeverity = minSev

	onlyFixable, toolErr := mcpBoolArg(arguments, "only_fixable")
	if toolErr != nil {
		return parsed, toolErr
	}
	parsed.onlyFixable = onlyFixable

	async, toolErr := mcpBoolArg(arguments, "async")
	if toolErr != nil {
		return parsed, toolErr
	}
	parsed.async = async

	limit := maxFailedResources
	if requestedLimit, set, argErr := mcpIntArg(arguments, "limit"); argErr != nil {
		return parsed, argErr
	} else if set {
		if requestedLimit < 1 || requestedLimit > maxFailedResources {
			return parsed, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("limit must be between 1 and %d", maxFailedResources),
				map[string]any{"argument": "limit"})
		}
		limit = requestedLimit
	}
	parsed.limit = limit

	return parsed, nil
}

// validateRemoteImageReference rejects explicit local filesystem paths,
// non-registry archive/SBOM schemes, raw PURLs/CPEs, and malformed references
// while allowing valid registry references (including tags ending in ".tar").
func validateRemoteImageReference(image string) error {
	trimmed := strings.TrimSpace(image)
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return fmt.Errorf("image argument cannot be empty")
	}
	disallowedPrefixes := []string{
		"docker-archive:",
		"oci-archive:",
		"oci-dir:",
		"local-file:",
		"local-directory:",
		"singularity:",
		"dir:",
		"file:",
		"purl:",
		"sbom:",
		"cpe:",
	}
	for _, prefix := range disallowedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return fmt.Errorf("local or non-registry image reference %q is not permitted in MCP scan_image", image)
		}
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") {
		return fmt.Errorf("local filesystem path %q is not permitted in MCP scan_image", image)
	}
	if _, err := name.ParseReference(trimmed); err != nil {
		return fmt.Errorf("invalid registry image reference %q: %w", image, err)
	}
	return nil
}

func resolveEnvRegistryCredentials() imagescan.RegistryCredentials {
	creds := imagescan.RegistryCredentials{
		Authority: os.Getenv(shared.RegistryAuthorityEnvVar),
		Username:  os.Getenv(shared.RegistryUsernameEnvVar),
		Password:  os.Getenv(shared.RegistryPasswordEnvVar),
		Token:     os.Getenv(shared.RegistryTokenEnvVar),
	}.Trimmed()
	if creds.Authority == "" {
		if creds.Username != "" || creds.Password != "" || creds.Token != "" {
			logger.L().Warning("ignoring KUBESCAPE_REGISTRY_* environment credentials because KUBESCAPE_REGISTRY_AUTHORITY is not set")
		}
		return imagescan.RegistryCredentials{}
	}
	return creds
}

// acquireImageScanner lazily initializes the remote-only image scanner using a
// single server-owned goroutine so caller cancellation never abandons or
// duplicates an in-flight vulnerability database load. Release the scanner
// after reading the results, which can still consult the database.
func (ksServer *KubescapeMcpserver) acquireImageScanner(ctx context.Context) (imageScanner, func(), error) {
	ksServer.imageScanMu.Lock()
	// A retry may replace the database on disk. Wait for the previous
	// batch to finish using its fallback reader before starting that retry.
	for ksServer.imageScanInitState != nil && ksServer.imageScanInitState.retired != nil {
		retired := ksServer.imageScanInitState.retired
		ksServer.imageScanMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-retired:
		}
		ksServer.imageScanMu.Lock()
	}
	if ksServer.imageScanSvc != nil {
		svc := ksServer.imageScanSvc
		ksServer.imageScanMu.Unlock()
		return svc, func() {}, nil
	}
	state := ksServer.imageScanInitState
	if state == nil {
		state = &imageScanInitState{done: make(chan struct{})}
		ksServer.imageScanInitState = state
		initFn := ksServer.imageScanInit
		if initFn == nil {
			initFn = initRemoteImageScanner
		}
		ksServer.work.beginShared()
		go func(st *imageScanInitState) {
			defer ksServer.work.end()
			initTimeout := ksServer.imageScanInitTimeout
			if initTimeout <= 0 {
				initTimeout = defaultImageScanTimeout
			}
			initCtx, cancel := context.WithTimeout(ksServer.work.context(), initTimeout)
			defer cancel()
			svc, err := initFn(initCtx)
			ksServer.imageScanMu.Lock()
			st.svc = svc
			st.err = err
			if err == nil && svc != nil && svc.DBUpdateFailed() {
				st.retired = make(chan struct{})
			} else {
				if err == nil {
					ksServer.imageScanSvc = svc
				}
				ksServer.imageScanInitState = nil
			}
			close(st.done)
			ksServer.imageScanMu.Unlock()

			if st.retired != nil {
				st.users.Wait()
				svc.Close()
				ksServer.imageScanMu.Lock()
				ksServer.imageScanInitState = nil
				close(st.retired)
				ksServer.imageScanMu.Unlock()
			}
		}(state)
	}
	state.users.Add(1)
	ksServer.imageScanMu.Unlock()

	select {
	case <-ctx.Done():
		state.users.Done()
		return nil, nil, ctx.Err()
	case <-state.done:
		if state.err != nil {
			state.users.Done()
			return nil, nil, state.err
		}
		return state.svc, state.users.Done, nil
	}
}

func initRemoteImageScanner(ctx context.Context) (imageScanner, error) {
	return initRemoteImageScannerWithDBDir(ctx, "")
}

func initRemoteImageScannerWithDBDir(ctx context.Context, dbRootDir string) (imageScanner, error) {
	listingURL := strings.TrimSpace(os.Getenv("KS_GRYPE_LISTING_URL"))
	if listingURL == "" {
		listingURL = strings.TrimSpace(os.Getenv("GRYPE_DB_LISTING_URL"))
	}
	distCfg, installCfg, _, err := imagescan.NewDefaultDBConfig(listingURL, false, false)
	if err != nil {
		return nil, fmt.Errorf("invalid vulnerability database configuration: %w", err)
	}
	if dbRootDir != "" {
		installCfg.DBRootDir = dbRootDir
	}
	distCfg.CheckTimeout = 30 * time.Second
	distCfg.UpdateTimeout = defaultImageScanTimeout
	return imagescan.NewRemoteOnlyScanServiceWithContext(ctx, distCfg, installCfg)
}

// runImageScan waits for the image scanner before it takes a scan slot. The
// first initialization can wait on a slow vulnerability database mirror, and
// scans that do not need the database must not queue behind it.
func (ksServer *KubescapeMcpserver) runImageScan(ctx context.Context, args scanImageArgs) (*imageScanResponse, error) {
	scanner, release, err := ksServer.acquireImageScanner(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	sem := ksServer.getScanSem()
	if err := sem.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer sem.Release(1)

	creds := resolveEnvRegistryCredentials()
	data, err := scanner.ScanWithOptions(ctx, args.image, creds, nil, nil, imagescan.ScanOptions{
		Platform: args.platform,
	})
	if err != nil {
		return nil, err
	}

	resp := buildImageScanResponse(data, scanner.VulnDBStatus(), args)
	if scanner.DBUpdateFailed() {
		resp.Degraded = true
		resp.Warning = strings.TrimSpace(resp.Warning + " Database update failed. Using the cached vulnerability database.")
	}
	return resp, nil
}

func buildImageScanResponse(data *cautils.ImageScanData, dbStatus *vulnerability.ProviderStatus, args scanImageArgs) *imageScanResponse {
	resp := &imageScanResponse{
		Status:          "completed",
		Image:           args.image,
		Platform:        args.platform,
		Vulnerabilities: []imageVulnerabilityEntry{},
	}
	if data == nil {
		return resp
	}
	if data.Platform != "" {
		resp.Platform = data.Platform
	}
	resp.VulnDBBuilt = data.VulnDBBuilt

	_, maxDBAge := imagescan.ResolveDBAgeGate(false, false, 0, false)
	warn, stale := imagescan.CheckDBAge(dbStatus, maxDBAge)
	if warn != "" {
		resp.Warning = warn
	}
	if stale {
		resp.Degraded = true
	}

	type rankedVuln struct {
		entry imageVulnerabilityEntry
		rank  vulnexposure.Severity
		epss  float64
	}
	var filtered []rankedVuln

	// Always drain Matches.Enumerate() completely to avoid leaking its producer goroutine.
	for m := range data.Matches.Enumerate() {
		sev, unknown := imagescan.MatchSeverity(m, data.VulnerabilityProvider)
		var expSev vulnexposure.Severity
		if unknown {
			expSev = vulnexposure.SeverityUnknown
		} else {
			expSev = vulnexposure.ParseSeverity(sev.String())
		}

		switch expSev {
		case vulnexposure.SeverityCritical:
			resp.SeverityCounts.Critical++
		case vulnexposure.SeverityHigh:
			resp.SeverityCounts.High++
		case vulnexposure.SeverityMedium:
			resp.SeverityCounts.Medium++
		case vulnexposure.SeverityLow:
			resp.SeverityCounts.Low++
		case vulnexposure.SeverityNegligible:
			resp.SeverityCounts.Negligible++
		default:
			resp.SeverityCounts.Unknown++
		}

		isFixable := m.Vulnerability.Fix.State == vulnerability.FixStateFixed && len(m.Vulnerability.Fix.Versions) > 0
		if isFixable {
			resp.FixableCount++
		}

		meta := m.Vulnerability.Metadata
		if meta == nil && data.VulnerabilityProvider != nil {
			//nolint:staticcheck // fallback for matches without embedded metadata
			meta, _ = data.VulnerabilityProvider.VulnerabilityMetadata(m.Vulnerability.Reference)
		}
		isKEV := meta != nil && len(meta.KnownExploited) > 0
		if isKEV {
			resp.KEVCount++
		}

		if args.onlyFixable && !isFixable {
			continue
		}
		if expSev < args.minSeverity {
			continue
		}

		var epssVal float64
		var epssPtr *float64
		if meta != nil {
			if score, ok := imagescan.HighestEPSS(meta.EPSS); ok {
				epssVal = score
				epssPtr = &epssVal
			}
		}

		var vexStatus, vexJustification string
		if data.VexStatuses != nil {
			if vs, ok := data.VexStatuses[m.Vulnerability.ID]; ok {
				vexStatus = vs.Status
				vexJustification = vs.Justification
			}
		}

		entry := imageVulnerabilityEntry{
			CVEID:            m.Vulnerability.ID,
			Severity:         expSev.String(),
			Package:          m.Package.Name,
			Version:          m.Package.Version,
			FixedIn:          m.Vulnerability.Fix.Versions,
			IsKEV:            isKEV,
			EPSSScore:        epssPtr,
			VEXStatus:        vexStatus,
			VEXJustification: vexJustification,
		}
		filtered = append(filtered, rankedVuln{
			entry: entry,
			rank:  expSev,
			epss:  epssVal,
		})
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].rank != filtered[j].rank {
			return filtered[i].rank > filtered[j].rank
		}
		if filtered[i].entry.IsKEV != filtered[j].entry.IsKEV {
			return filtered[i].entry.IsKEV
		}
		if filtered[i].epss != filtered[j].epss {
			return filtered[i].epss > filtered[j].epss
		}
		if filtered[i].entry.CVEID != filtered[j].entry.CVEID {
			return filtered[i].entry.CVEID < filtered[j].entry.CVEID
		}
		return filtered[i].entry.Package < filtered[j].entry.Package
	})

	resp.TotalVulnerabilities = len(filtered)
	resp.Vulnerabilities = make([]imageVulnerabilityEntry, len(filtered))
	for i := range filtered {
		resp.Vulnerabilities[i] = filtered[i].entry
	}
	resp.ReturnedVulnerabilities = len(resp.Vulnerabilities)
	return resp
}

func applyImageScanPage(resp imageScanResponse, scanID string, expiresAt *time.Time, offset, limit int) imageScanResponse {
	resp.Status = "completed"
	total := len(resp.Vulnerabilities)
	if offset > total {
		offset = total
	}
	count := min(limit, total-offset)
	end := offset + count
	resp.Vulnerabilities = resp.Vulnerabilities[offset:end]
	resp.ReturnedVulnerabilities = count
	severity := resp.SeverityCounts
	resp.VulnerabilitySummary = &vulnerabilitySummary{
		WholeTotal:     severity.Critical + severity.High + severity.Medium + severity.Low + severity.Negligible + severity.Unknown,
		FilteredTotal:  resp.TotalVulnerabilities,
		Returned:       count,
		SeverityCounts: severity,
		FixableCount:   resp.FixableCount,
	}
	resp.Truncated = count < total || (resp.PaginationWarning != "" && resp.TotalVulnerabilities > 0)
	resp.NextOffset = nil
	resp.ScanID = ""
	resp.ExpiresAt = nil
	if scanID != "" && (offset > 0 || end < total) {
		resp.ScanID = scanID
		resp.ExpiresAt = expiresAt
	}
	if end < total && scanID != "" {
		resp.NextOffset = &end
	}
	return resp
}
