package diff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// ErrEncryptedReport is returned when attempting to diff an encrypted scan report.
// Encrypted reports use randomized ciphertexts and data keys on each run, which
// makes finding identities incomparable without decrypting them first.
var ErrEncryptedReport = errors.New("cannot diff encrypted report: decrypt first with 'kubescape decrypt'")

// encryptedValuePrefix starts every value kubescape scan --encrypt encrypts
// with the report's data key (reportcrypto's ciphertext envelope). kubescape
// decrypt deliberately keeps the wrapped data key in
// metadata.encryptionMetadata.encryptedDEK, so that one field is not a sign
// that a report is still encrypted: only a remaining ciphertext elsewhere is.
// Current releases wrap the key in ENC[ARGON2ID_AES256_GCM,...], but releases
// before the Argon2id key derivation wrapped it in this same envelope.
const encryptedValuePrefix = "ENC[AES256_GCM,"

// encryptedValue matches a whole ciphertext in that envelope, as reportcrypto
// writes it: the prefix, a base64 nonce, a comma, base64 ciphertext and "]".
// Plain text that only mentions the prefix, or another tool's value in the
// same notation such as a SOPS "ENC[AES256_GCM,data:...,iv:...]" in scanned
// content, doesn't match, so it doesn't make a report look encrypted.
var encryptedValue = regexp.MustCompile(`ENC\[AES256_GCM,[A-Za-z0-9+/]+={0,2},[A-Za-z0-9+/]+={0,2}\]`)

// containsCiphertext reports whether any JSON string in data, a key or a value,
// still holds an encryptedValue ciphertext, other than the wrapped data
// key at metadata.encryptionMetadata.encryptedDEK. A report holding neither the
// prefix nor a \u escape can't hold one, since no shorter JSON escape stands
// for any of its characters; any other report is decoded token by token, to
// compare strings as they decode ("\u0045NC[...") and to know where each
// string sits. A report that is not valid JSON is left to the parser to reject.
func containsCiphertext(data []byte) bool {
	if !bytes.Contains(data, []byte(encryptedValuePrefix)) && !bytes.Contains(data, []byte(`\u`)) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	// Keep numbers as text: converting one such as 1e1000 to float64 fails,
	// and that error would end the scan before a ciphertext further on.
	decoder.UseNumber()
	// path holds a frame for each open object or array; key is the name of the
	// object member being read, and expectKey whether the next token is a name.
	type frame struct {
		object    bool
		expectKey bool
		key       string
	}
	var path []frame
	valueDone := func() {
		if n := len(path); n > 0 && path[n-1].object {
			path[n-1].expectKey = true
		}
	}
	isWrappedDEK := func() bool {
		return len(path) == 3 &&
			path[0].object && path[0].key == "metadata" &&
			path[1].object && path[1].key == "encryptionMetadata" &&
			path[2].object && path[2].key == "encryptedDEK"
	}
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{':
				path = append(path, frame{object: true, expectKey: true})
			case '[':
				path = append(path, frame{})
			default:
				path = path[:len(path)-1]
				valueDone()
			}
		case string:
			if n := len(path); n > 0 && path[n-1].object && path[n-1].expectKey {
				if encryptedValue.MatchString(t) {
					return true
				}
				path[n-1].key, path[n-1].expectKey = t, false
				continue
			}
			if encryptedValue.MatchString(t) && !isWrappedDEK() {
				return true
			}
			valueDone()
		default:
			valueDone()
		}
	}
}

// These intentionally small report types parse only fields that affect diff
// identity, severity, scope, and evaluation completeness. Unknown fields from
// newer Kubescape versions remain forward compatible.
type scanReport struct {
	AzureAmbiguousRefManifestIDs []string          `json:"azureAmbiguousRefManifestIDs,omitempty"`
	AzureAmbiguousManifestIDs    []string          `json:"azureAmbiguousManifestIDs,omitempty"`
	AzureAmbiguousLegacyIDs      []string          `json:"azureAmbiguousLegacyIDs,omitempty"`
	AzureRefManifestIDs          map[string]string `json:"azureRefManifestIDs,omitempty"`
	AzureManifestIDs             map[string]string `json:"azureManifestIDs,omitempty"`
	LegacyAzureResourceIDs       map[string]string `json:"legacyAzureResourceIDs,omitempty"`
	Resources                    []resourceEntry   `json:"resources,omitempty"`
	Results                      []resultEntry     `json:"results"`
	SummaryDetails               summaryDetails    `json:"summaryDetails"`
	Metadata                     reportMetadata    `json:"metadata,omitempty"`
	ScanCoverage                 scanCoverage      `json:"scanCoverage,omitempty"`
}

type resourceEntry struct {
	ResourceID string              `json:"resourceID"`
	Source     *resourceSourceInfo `json:"source,omitempty"`
	Object     *relatedObjectsRef  `json:"object,omitempty"`
}

type resourceSourceInfo struct {
	Path                   string `json:"path,omitempty"`
	RelativePath           string `json:"relativePath,omitempty"`
	FileType               string `json:"fileType,omitempty"`
	KustomizeDirectoryName string `json:"kustomizeDirectoryName,omitempty"`
}

// relatedObjectsRef keeps what identifies a subject (an RBAC user, group or
// service account) and the objects related to it: its resource ID joins their
// IDs, so a local manifest's path hashes end up inside it. Local workloads
// also carry the anchored source path, including the document index.
type relatedObjectsRef struct {
	SourcePath     string
	Ref            objectRef
	RelatedObjects []objectRef
}

type objectRef struct {
	APIVersion, Namespace, Kind, Name string
}

func (r objectRef) String() string {
	return r.APIVersion + "/" + r.Namespace + "/" + r.Kind + "/" + r.Name
}

// MarshalJSON writes the fields in the report's own shape, so a written
// report reads back the same.
func (r relatedObjectsRef) MarshalJSON() ([]byte, error) {
	type metadata struct {
		Name      string `json:"name,omitempty"`
		Namespace string `json:"namespace,omitempty"`
	}
	type related struct {
		APIVersion string   `json:"apiVersion,omitempty"`
		Kind       string   `json:"kind,omitempty"`
		Metadata   metadata `json:"metadata"`
	}
	out := struct {
		SourcePath     string    `json:"sourcePath,omitempty"`
		APIVersion     string    `json:"apiVersion,omitempty"`
		Kind           string    `json:"kind,omitempty"`
		Name           string    `json:"name,omitempty"`
		Namespace      string    `json:"namespace,omitempty"`
		RelatedObjects []related `json:"relatedObjects,omitempty"`
	}{SourcePath: r.SourcePath, APIVersion: r.Ref.APIVersion, Kind: r.Ref.Kind, Name: r.Ref.Name, Namespace: r.Ref.Namespace}
	for _, object := range r.RelatedObjects {
		out.RelatedObjects = append(out.RelatedObjects, related{
			APIVersion: object.APIVersion, Kind: object.Kind,
			Metadata: metadata{Name: object.Name, Namespace: object.Namespace},
		})
	}
	return json.Marshal(out)
}

// UnmarshalJSON reads only these fields and never fails: an object it can't
// read is treated like one without related objects.
func (r *relatedObjectsRef) UnmarshalJSON(data []byte) error {
	type metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
	type object struct {
		SourcePath string   `json:"sourcePath"`
		APIVersion string   `json:"apiVersion"`
		APIGroup   string   `json:"apiGroup"`
		Kind       string   `json:"kind"`
		Name       string   `json:"name"`
		Namespace  string   `json:"namespace"`
		Metadata   metadata `json:"metadata"`
	}
	var raw struct {
		object
		RelatedObjects []object `json:"relatedObjects"`
	}
	*r = relatedObjectsRef{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	r.SourcePath = raw.SourcePath
	if len(raw.RelatedObjects) == 0 {
		return nil
	}
	// The subject's fields are top-level, as in opa-utils' RegoResponseVectorObject.
	apiVersion := raw.APIVersion
	if apiVersion == "" {
		apiVersion = raw.APIGroup
	}
	r.Ref = objectRef{APIVersion: apiVersion, Namespace: raw.Namespace, Kind: raw.Kind, Name: raw.Name}
	for _, related := range raw.RelatedObjects {
		// RBAC subjects inherit the binding's manifest source.
		if r.SourcePath == "" && strings.HasSuffix(related.Kind, "Binding") {
			r.SourcePath = related.SourcePath
		}
		r.RelatedObjects = append(r.RelatedObjects, objectRef{
			APIVersion: related.APIVersion, Namespace: related.Metadata.Namespace,
			Kind: related.Kind, Name: related.Metadata.Name,
		})
	}
	return nil
}

type resultEntry struct {
	ResourceID         string         `json:"resourceID"`
	AssociatedControls []controlEntry `json:"controls"`
}

type controlEntry struct {
	ControlID string      `json:"controlID"`
	Name      string      `json:"name"`
	Status    statusInfo  `json:"status"`
	Rules     []ruleEntry `json:"rules,omitempty"`
}

type statusInfo struct {
	InnerStatus string `json:"status"`
	SubStatus   string `json:"subStatus,omitempty"`
}

type ruleEntry struct {
	Exception             []armotypes.PostureExceptionPolicy `json:"exception,omitempty"`
	ControlConfigurations map[string][]string                `json:"controlConfigurations,omitempty"`
	Name                  string                             `json:"name"`
	Status                string                             `json:"status"`
	SubStatus             string                             `json:"subStatus,omitempty"`
	Paths                 []evidencePath                     `json:"paths,omitempty"`
	RelatedResourcesIDs   []string                           `json:"relatedResourcesIDs,omitempty"`
}

type evidencePath struct {
	ResourceID string  `json:"resourceID,omitempty"`
	FailedPath string  `json:"failedPath,omitempty"`
	ReviewPath string  `json:"reviewPath,omitempty"`
	DeletePath string  `json:"deletePath,omitempty"`
	FixPath    fixPath `json:"fixPath,omitempty"`
	FixCommand string  `json:"fixCommand,omitempty"`
}

type fixPath struct {
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

type frameworkSummary struct {
	Name     string                    `json:"name"`
	Controls map[string]controlSummary `json:"controls"`
}

type summaryDetails struct {
	Frameworks []frameworkSummary        `json:"frameworks,omitempty"`
	Controls   map[string]controlSummary `json:"controls"`
}

type controlSummary struct {
	ScoreFactor float32 `json:"scoreFactor"`
	Severity    string  `json:"severity"`
}

type reportMetadata struct {
	TargetMetadata contextMetadata `json:"targetMetadata,omitempty"`
	ScanMetadata   scanMetadata    `json:"scanMetadata,omitempty"`
}

type contextMetadata struct {
	Cluster *clusterContext `json:"clusterContextMetadata,omitempty"`
	Repo    *repoContext    `json:"gitRepoContextMetadata,omitempty"`
}

type clusterContext struct {
	ContextName string `json:"contextName,omitempty"`
}

type repoContext struct {
	Provider  string `json:"provider,omitempty"`
	Repo      string `json:"repo,omitempty"`
	Owner     string `json:"owner,omitempty"`
	RemoteURL string `json:"remoteURL,omitempty"`
	Branch    string `json:"branch,omitempty"`
}

type scanMetadata struct {
	TargetType         string   `json:"targetType,omitempty"`
	ScanningTarget     *uint16  `json:"scanningTarget,omitempty"`
	IncludeNamespaces  []string `json:"includeNamespaces,omitempty"`
	ExcludedNamespaces []string `json:"excludedNamespaces,omitempty"`
	TargetNames        []string `json:"targetNames,omitempty"`
}

type scanCoverage struct {
	MissingNamespaceControls []string              `json:"missingNamespaceControls,omitempty"`
	FailedGVRPulls           []failedGVRPull       `json:"failedGVRPulls,omitempty"`
	PartialGVRPulls          []json.RawMessage     `json:"partialGVRPulls,omitempty"`
	PolicyDegradations       []json.RawMessage     `json:"policyDegradations,omitempty"`
	SkippedManifests         []json.RawMessage     `json:"skippedManifests,omitempty"`
	NotEvaluatedControls     []notEvaluatedControl `json:"notEvaluatedControls,omitempty"`
	Degraded                 bool                  `json:"degraded,omitempty"`
}

type failedGVRPull struct {
	GVR      string   `json:"gvr"`
	Controls []string `json:"controls,omitempty"`
}

type notEvaluatedControl struct {
	ControlID string `json:"controlID"`
	Reason    string `json:"reason,omitempty"`
}

// MaxReportSize bounds how many bytes of a report are read.
const MaxReportSize = 64 << 20 // 64 MiB

const maxReportSize = MaxReportSize

var (
	errReportNotRegular = errors.New("report is not a regular file")
	errReportTooLarge   = errors.New("report is too large")
)

// openReport opens path for reading and rejects anything but a regular file.
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and the check is
// made on the opened descriptor so a path swapped afterwards cannot slip past.
func openReport(path string) (*os.File, error) {
	file, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%w: %q", errReportNotRegular, path)
	}
	return file, nil
}

// readReport returns the contents of the report at path, reading at most
// maxReportSize bytes so a file that grows while it is read stays bounded.
func readReport(path string) ([]byte, error) {
	file, err := openReport(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxReportSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportSize {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", errReportTooLarge, path, int64(maxReportSize))
	}
	return data, nil
}

func loadReport(path string) (*scanReport, error) {
	data, err := readReport(path)
	if err != nil {
		return nil, err
	}
	report, err := parseReport(data)
	if err != nil {
		if errors.Is(err, ErrEncryptedReport) {
			return nil, fmt.Errorf("cannot diff encrypted report %q: decrypt first with 'kubescape decrypt': %w", path, ErrEncryptedReport)
		}
		return nil, err
	}
	return report, nil
}

// parseReport validates and parses the JSON bytes of one scan report. It is
// the shared tail of loadReport and ComputeFromJSON, so a report held in memory
// is held to exactly the checks a report file is.
func parseReport(data []byte) (*scanReport, error) {
	data, err := textencoding.DecodeBOM(data)
	if err != nil {
		return nil, fmt.Errorf("invalid report: %w", err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("invalid report: expected a JSON object")
	}

	var topLevel map[string]json.RawMessage
	if err := json.Unmarshal(data, &topLevel); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if topLevel == nil {
		return nil, fmt.Errorf("invalid report: expected a JSON object")
	}

	// A report is encrypted while any of its values is still ciphertext. Its
	// encryptionMetadata alone does not say so: a report kubescape decrypt has
	// restored keeps the wrapped data key, and must still be comparable.
	if containsCiphertext(data) {
		return nil, ErrEncryptedReport
	}

	summaryJSON, hasSummary := topLevel["summaryDetails"]
	resultsJSON, exists := topLevel["results"]
	if !exists {
		if !hasSummary {
			return nil, fmt.Errorf("invalid report: missing required results field; provide JSON output from kubescape scan")
		}
		// A scan in which no control matched any resource has no results, and
		// its JSON output omits the key rather than writing an empty array.
		resultsJSON = json.RawMessage("[]")
	}
	if isJSONNull(resultsJSON) {
		return nil, fmt.Errorf("invalid report: results must be an array, not null")
	}
	if !hasSummary {
		return nil, fmt.Errorf("invalid report: missing required summaryDetails field; provide JSON output from kubescape scan")
	}
	if isJSONNull(summaryJSON) {
		return nil, fmt.Errorf("invalid report: summaryDetails must be an object, not null")
	}

	var report scanReport
	if err := json.Unmarshal(resultsJSON, &report.Results); err != nil {
		return nil, fmt.Errorf("invalid report results: %w", err)
	}
	if err := validateSummary(&report, summaryJSON); err != nil {
		return nil, err
	}
	if metadataJSON, exists := topLevel["metadata"]; exists && !isJSONNull(metadataJSON) {
		if err := json.Unmarshal(metadataJSON, &report.Metadata); err != nil {
			return nil, fmt.Errorf("invalid report metadata: %w", err)
		}
	}
	if ids, ok := topLevel["azureRefManifestIDs"]; ok {
		if err := json.Unmarshal(ids, &report.AzureRefManifestIDs); err != nil {
			return nil, fmt.Errorf("invalid azureRefManifestIDs: %w", err)
		}
	}
	if ids, ok := topLevel["azureManifestIDs"]; ok {
		if err := json.Unmarshal(ids, &report.AzureManifestIDs); err != nil {
			return nil, fmt.Errorf("invalid azureManifestIDs: %w", err)
		}
	}
	if ids, ok := topLevel["azureAmbiguousManifestIDs"]; ok {
		if err := json.Unmarshal(ids, &report.AzureAmbiguousManifestIDs); err != nil {
			return nil, fmt.Errorf("invalid azureAmbiguousManifestIDs: %w", err)
		}
	}
	if ids, ok := topLevel["azureAmbiguousRefManifestIDs"]; ok {
		if err := json.Unmarshal(ids, &report.AzureAmbiguousRefManifestIDs); err != nil {
			return nil, fmt.Errorf("invalid azureAmbiguousRefManifestIDs: %w", err)
		}
	}
	if ids, ok := topLevel["azureAmbiguousLegacyIDs"]; ok {
		if err := json.Unmarshal(ids, &report.AzureAmbiguousLegacyIDs); err != nil {
			return nil, fmt.Errorf("invalid azureAmbiguousLegacyIDs: %w", err)
		}
	}
	if aliasesJSON, ok := topLevel["legacyAzureResourceIDs"]; ok {
		if err := json.Unmarshal(aliasesJSON, &report.LegacyAzureResourceIDs); err != nil {
			return nil, fmt.Errorf("invalid legacyAzureResourceIDs: %w", err)
		}
	}
	if resourcesJSON, exists := topLevel["resources"]; exists && !isJSONNull(resourcesJSON) {
		if err := json.Unmarshal(resourcesJSON, &report.Resources); err != nil {
			return nil, fmt.Errorf("invalid report resources: %w", err)
		}
	}
	if coverageJSON, exists := topLevel["scanCoverage"]; exists && !isJSONNull(coverageJSON) {
		if err := json.Unmarshal(coverageJSON, &report.ScanCoverage); err != nil {
			return nil, fmt.Errorf("invalid report scanCoverage: %w", err)
		}
	}
	if err := validateReport(&report); err != nil {
		return nil, err
	}
	return &report, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func validateSummary(report *scanReport, summaryJSON json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(summaryJSON, &fields); err != nil {
		return fmt.Errorf("invalid report summaryDetails: %w", err)
	}
	if fields == nil {
		return fmt.Errorf("invalid report: summaryDetails must be an object")
	}
	controlsJSON, exists := fields["controls"]
	if !exists {
		return fmt.Errorf("invalid report: summaryDetails is missing required controls field")
	}
	if isJSONNull(controlsJSON) {
		return fmt.Errorf("invalid report: summaryDetails.controls must be an object, not null")
	}
	var controls map[string]controlSummary
	if err := json.Unmarshal(controlsJSON, &controls); err != nil {
		return fmt.Errorf("invalid report summaryDetails.controls: %w", err)
	}
	report.SummaryDetails.Controls = controls
	if frameworksJSON, exists := fields["frameworks"]; exists {
		if err := json.Unmarshal(frameworksJSON, &report.SummaryDetails.Frameworks); err != nil {
			return fmt.Errorf("invalid report summaryDetails.frameworks: %w", err)
		}
	}
	return nil
}

func validateReport(report *scanReport) error {
	seen := make(map[key]struct{})
	for resultIndex, result := range report.Results {
		if strings.TrimSpace(result.ResourceID) == "" {
			return fmt.Errorf("invalid report: results[%d].resourceID is empty", resultIndex)
		}
		if strings.Contains(result.ResourceID, "ENC[") {
			return ErrEncryptedReport
		}
		for controlIndex, control := range result.AssociatedControls {
			if strings.TrimSpace(control.ControlID) == "" {
				return fmt.Errorf("invalid report: results[%d].controls[%d].controlID is empty", resultIndex, controlIndex)
			}
			if strings.TrimSpace(control.Status.InnerStatus) == "" {
				return fmt.Errorf("invalid report: results[%d].controls[%d].status.status is empty", resultIndex, controlIndex)
			}
			controlKey := key{resourceID: result.ResourceID, controlID: control.ControlID}
			if _, exists := seen[controlKey]; exists {
				return fmt.Errorf("invalid report: duplicate resource and control pair %q / %q", result.ResourceID, control.ControlID)
			}
			seen[controlKey] = struct{}{}
			for ruleIndex, rule := range control.Rules {
				if strings.TrimSpace(rule.Name) == "" {
					return fmt.Errorf("invalid report: results[%d].controls[%d].rules[%d].name is empty", resultIndex, controlIndex, ruleIndex)
				}
				if strings.TrimSpace(rule.Status) == "" {
					return fmt.Errorf("invalid report: results[%d].controls[%d].rules[%d].status is empty", resultIndex, controlIndex, ruleIndex)
				}
			}
		}
	}
	return nil
}

func buildMap(report *scanReport) map[key]controlEntry {
	controls := make(map[key]controlEntry)
	for _, result := range report.Results {
		for _, control := range result.AssociatedControls {
			controls[key{resourceID: result.ResourceID, controlID: control.ControlID}] = effectiveControl(report, control)
		}
	}
	return controls
}

// effectiveControl derives a comparison view without rewriting the parsed report.
// Reports without rule details retain their cached status. Older reports that
// discarded a raw failure cannot reconstruct that failure from exception data.
func effectiveControl(report *scanReport, control controlEntry) controlEntry {
	hasExceptions := false
	for _, rule := range control.Rules {
		hasExceptions = hasExceptions || len(rule.Exception) > 0
	}
	// Cached evaluation-completeness markers cannot be reconstructed from rules.
	// Preserve legacy outcomes when no exception needs an effective view.
	if !hasExceptions || control.Status.SubStatus == string(apis.SubStatusNotEvaluated) {
		return control
	}
	if control.Status.InnerStatus != string(apis.StatusFailed) && control.Status.InnerStatus != string(apis.StatusPassed) {
		switch apis.ScanningSubStatus(control.Status.SubStatus) {
		case apis.SubStatusManualReview, apis.SubStatusRequiresReview, apis.SubStatusConfiguration:
		default:
			return control
		}
	}
	filters := &helpersv1.Filters{}
	for _, framework := range report.SummaryDetails.Frameworks {
		if _, exists := framework.Controls[control.ControlID]; exists && framework.Name != "" {
			filters.FrameworkNames = append(filters.FrameworkNames, framework.Name)
		}
	}
	evaluation := resourcesresults.ResourceAssociatedControl{
		ControlID: control.ControlID,
		Status:    apis.StatusInfo{InnerStatus: apis.ScanningStatus(control.Status.InnerStatus), SubStatus: apis.ScanningSubStatus(control.Status.SubStatus)},
	}
	control.Rules = append([]ruleEntry(nil), control.Rules...)
	for i, rule := range control.Rules {
		evaluatedRule := resourcesresults.ResourceAssociatedRule{
			Name: rule.Name, Status: apis.ScanningStatus(rule.Status), SubStatus: apis.ScanningSubStatus(rule.SubStatus),
			ControlConfigurations: rule.ControlConfigurations,
			Exception:             exceptions.FilterExceptionsByFrameworks(rule.Exception, filters.FrameworkNames, control.ControlID, rule.Name),
		}
		evaluation.ResourceAssociatedRules = append(evaluation.ResourceAssociatedRules, evaluatedRule)
		status := evaluatedRule.GetStatus(filters)
		control.Rules[i].Status = string(status.Status())
		control.Rules[i].SubStatus = string(status.GetSubStatus())
	}
	status := evaluation.GetStatus(filters)
	control.Status = statusInfo{InnerStatus: string(status.Status()), SubStatus: string(status.GetSubStatus())}
	return control
}

func buildSeverityMap(report *scanReport) map[string]string {
	severities := make(map[string]string, len(report.SummaryDetails.Controls))
	for controlID, summary := range report.SummaryDetails.Controls {
		severity := summary.Severity
		if severity == "" {
			severity = apis.ControlSeverityToString(summary.ScoreFactor)
		}
		severities[controlID] = severity
	}
	return severities
}

func incompatibleScopeReasons(base, head *scanReport) []string {
	reasons := make([]string, 0)
	baseScan, headScan := base.Metadata.ScanMetadata, head.Metadata.ScanMetadata
	if differentNonEmpty(baseScan.TargetType, headScan.TargetType) {
		reasons = append(reasons, fmt.Sprintf("scan target types differ: base=%q head=%q", baseScan.TargetType, headScan.TargetType))
	}
	if baseScan.ScanningTarget != nil && headScan.ScanningTarget != nil && *baseScan.ScanningTarget != *headScan.ScanningTarget {
		reasons = append(reasons, fmt.Sprintf("scanning targets differ: base=%d head=%d", *baseScan.ScanningTarget, *headScan.ScanningTarget))
	}
	compareStringSet(&reasons, "included namespaces", baseScan.IncludeNamespaces, headScan.IncludeNamespaces)
	compareStringSet(&reasons, "excluded namespaces", baseScan.ExcludedNamespaces, headScan.ExcludedNamespaces)
	compareStringSet(&reasons, "target names", baseScan.TargetNames, headScan.TargetNames)

	baseContext, headContext := base.Metadata.TargetMetadata, head.Metadata.TargetMetadata
	if baseContext.Cluster != nil && headContext.Cluster != nil && differentNonEmpty(baseContext.Cluster.ContextName, headContext.Cluster.ContextName) {
		reasons = append(reasons, fmt.Sprintf("cluster contexts differ: base=%q head=%q", baseContext.Cluster.ContextName, headContext.Cluster.ContextName))
	}
	if baseContext.Repo != nil && headContext.Repo != nil && !sameLocalPlaceholderKind(baseContext.Repo, headContext.Repo) {
		baseIdentity, headIdentity := repositoryIdentity(baseContext.Repo), repositoryIdentity(headContext.Repo)
		if differentNonEmpty(baseIdentity, headIdentity) {
			reasons = append(reasons, fmt.Sprintf("repository identities differ: base=%q head=%q", baseIdentity, headIdentity))
		}
	}
	return reasons
}

func differentNonEmpty(left, right string) bool {
	return strings.TrimSpace(left) != "" && strings.TrimSpace(right) != "" && strings.TrimSpace(left) != strings.TrimSpace(right)
}

func compareStringSet(reasons *[]string, label string, left, right []string) {
	if len(left) == 0 && len(right) == 0 {
		return
	}
	leftCanonical, rightCanonical := canonicalSet(left), canonicalSet(right)
	if strings.Join(leftCanonical, "\x00") != strings.Join(rightCanonical, "\x00") {
		*reasons = append(*reasons, fmt.Sprintf("%s differ: base=%v head=%v", label, leftCanonical, rightCanonical))
	}
}

func canonicalSet(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func repositoryIdentity(repo *repoContext) string {
	if repo == nil {
		return ""
	}
	if repo.Owner != "" || repo.Repo != "" {
		return strings.Trim(strings.ToLower(strings.TrimSpace(repo.Provider)+"/"+strings.TrimSpace(repo.Owner)+"/"+strings.TrimSpace(repo.Repo)), "/")
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(repo.RemoteURL)), ".git")
}

// localPlaceholderKind returns the kind of placeholder a scan outside a Git
// repository records as its repository: "path@" for a directory, "file@" for a
// single file, or "" when repo is not such a placeholder.
func localPlaceholderKind(repo *repoContext) string {
	if repo == nil || !strings.EqualFold(strings.TrimSpace(repo.Provider), "none") {
		return ""
	}
	name := strings.TrimSpace(repo.Repo)
	for _, kind := range []string{"path@", "file@"} {
		if strings.HasPrefix(name, kind) {
			return kind
		}
	}
	return ""
}

// sameLocalPlaceholderKind reports whether both repositories are local scan
// placeholders of the same kind. Their owner is the scanning host and their
// name an absolute path. Both are recorded for submission and say where the scan
// ran, not what it scanned, so they must not make two reports incomparable.
func sameLocalPlaceholderKind(base, head *repoContext) bool {
	kind := localPlaceholderKind(base)
	return kind != "" && kind == localPlaceholderKind(head)
}

func controlDefinitelyOutOfScope(report *scanReport, controlID string) bool {
	return len(report.SummaryDetails.Controls) > 0 && !summaryContainsControl(report, controlID)
}

// ReasonBaseCoverageDegraded and ReasonHeadCoverageDegraded are the reasons a
// failure is Incomparable when a gap in the base or the head report's scan
// coverage could account for it (coverageGapAffects): the head failure may not
// be new, or the base failure may not be resolved. Which gap it was, a policy
// fallback or a resource type that was not read in full, the report's
// scanCoverage says.
const (
	ReasonBaseCoverageDegraded = "base report has degraded scan coverage, so the head failure cannot be classified as new"
	ReasonHeadCoverageDegraded = "head report has degraded scan coverage, so an absent failure is not a conclusive resolution"
)

func absentNewFailureRisk(report *scanReport, controlID string) string {
	for _, control := range report.ScanCoverage.NotEvaluatedControls {
		if control.ControlID == controlID {
			return "control was not evaluated in the base report, so the head failure cannot be classified as new"
		}
	}
	if coverageGapAffects(report.ScanCoverage, controlID) {
		return ReasonBaseCoverageDegraded
	}
	return ""
}

// coverageGapAffects reports whether a gap in a report's scan coverage could
// hide a failure of controlID. A failed GVR pull only affects the controls it
// names; one that names none comes from an older report and may affect any
// control. Partial pulls, policy fallbacks and skipped manifests may affect
// any control, and so does a degraded bit with nothing recorded behind it.
// A control that was not evaluated is checked by the callers.
func coverageGapAffects(coverage scanCoverage, controlID string) bool {
	if len(coverage.PartialGVRPulls) > 0 || len(coverage.PolicyDegradations) > 0 || len(coverage.SkippedManifests) > 0 {
		return true
	}
	if slices.Contains(coverage.MissingNamespaceControls, controlID) {
		return true
	}
	for _, pull := range coverage.FailedGVRPulls {
		if len(pull.Controls) == 0 || slices.Contains(pull.Controls, controlID) {
			return true
		}
	}
	return coverage.Degraded && len(coverage.FailedGVRPulls) == 0 && len(coverage.NotEvaluatedControls) == 0 && len(coverage.MissingNamespaceControls) == 0
}

func summaryContainsControl(report *scanReport, controlID string) bool {
	_, exists := report.SummaryDetails.Controls[controlID]
	return exists
}

func absentResolutionRisk(report *scanReport, controlID string) string {
	if controlDefinitelyOutOfScope(report, controlID) {
		return "control is not present in the head report's declared control scope"
	}
	for _, control := range report.ScanCoverage.NotEvaluatedControls {
		if control.ControlID == controlID {
			return "control was not evaluated in the head report"
		}
	}
	if coverageGapAffects(report.ScanCoverage, controlID) {
		return ReasonHeadCoverageDegraded
	}
	return ""
}
