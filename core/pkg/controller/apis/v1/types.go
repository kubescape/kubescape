package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupVersion is the group version for the scan orchestration types. It
// only registers the types with a scheme: no API server serves them yet,
// and nothing reconciles them. The controller scaffold that acts on them
// is deliberately a later step (#2688 PR 2), so an orphan ScanRequest has
// no effect until a maintainer agrees the CRD shape below.
var GroupVersion = schema.GroupVersion{Group: "kubescape.io", Version: "v1"}

// SchemeBuilder registers the scan orchestration types with a scheme.
var SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

// AddToScheme adds the scan orchestration types to s.
var AddToScheme = SchemeBuilder.AddToScheme

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&ScanRequest{},
		&ScanRequestList{},
		&ScanResult{},
		&ScanResultList{},
		&ScanSchedule{},
		&ScanScheduleList{},
		&ScanPolicy{},
		&ScanPolicyList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}

// ScanPhase is the lifecycle phase of a scan request or result.
type ScanPhase string

const (
	// ScanPhasePending means the request was accepted but not yet picked up.
	ScanPhasePending ScanPhase = "Pending"
	// ScanPhaseRunning means a scan is in progress.
	ScanPhaseRunning ScanPhase = "Running"
	// ScanPhaseSucceeded means the scan finished and produced a result.
	ScanPhaseSucceeded ScanPhase = "Succeeded"
	// ScanPhaseFailed means the scan stopped with an error; the reason is
	// recorded in the status conditions.
	ScanPhaseFailed ScanPhase = "Failed"
)

// ScanRequest asks for a scan to run. It carries the scan's inputs only;
// where the report goes is the reconciler's business, not the requester's.
type ScanRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ScanRequestSpec   `json:"spec,omitempty"`
	Status ScanRequestStatus `json:"status,omitempty"`
}

// ScanRequestSpec is the requested scan.
type ScanRequestSpec struct {
	// Targets are the inputs to scan: a cluster context name, a file or
	// directory path, or a framework or control name, using the same
	// vocabulary as the CLI's scan arguments. At least one is required.
	Targets []string `json:"targets"`

	// Policies names the frameworks or controls to evaluate. Empty means
	// the default policy set, as with `kubescape scan` with no selector.
	Policies []string `json:"policies,omitempty"`

	// FailThresholds, when set, fail the request when a severity count
	// reaches its threshold. The reconciler maps them onto the scan's
	// score thresholds and reports the outcome in the status conditions.
	FailThresholds *FailThresholds `json:"failThresholds,omitempty"`
}

// FailThresholds mirrors the CLI's severity threshold flags.
type FailThresholds struct {
	Critical *int32 `json:"critical,omitempty"`
	High     *int32 `json:"high,omitempty"`
	Medium   *int32 `json:"medium,omitempty"`
	Low      *int32 `json:"low,omitempty"`
}

// ScanRequestStatus is the request's observed state.
type ScanRequestStatus struct {
	// Phase is the current lifecycle phase.
	Phase ScanPhase `json:"phase,omitempty"`
	// Conditions carry the standard-condition view of the run: accepted,
	// running, and completed (with the failure reason when it failed).
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// ResultRef names the ScanResult this request produced, once finished.
	ResultRef *ScanResultReference `json:"resultRef,omitempty"`
	// ObservedGeneration is the generation the status was computed from.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// ScanResultReference points at a ScanResult by name and namespace.
type ScanResultReference struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// ScanRequestList is a list of scan requests.
type ScanRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScanRequest `json:"items"`
}

// ScanResult records one finished scan's outcome. The full report JSON is
// too large for etcd on a busy cluster, so it is written to a ConfigMap
// and only its reference plus the summary live here.
type ScanResult struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ScanResultSpec   `json:"spec,omitempty"`
	Status ScanResultStatus `json:"status,omitempty"`
}

// ScanResultSpec is the recorded summary of one scan.
type ScanResultSpec struct {
	// RequestRef names the ScanRequest that produced this result.
	RequestRef *ScanResultReference `json:"requestRef,omitempty"`

	// Phase is the final phase of the scan that produced this result.
	Phase ScanPhase `json:"phase,omitempty"`

	// ReportConfigMapRef names the ConfigMap holding the full report JSON,
	// when the reconciler wrote one.
	ReportConfigMapRef *ScanResultReference `json:"reportConfigMapRef,omitempty"`

	// Summary carries the counts a reader needs without opening the report.
	Summary ScanResultSummary `json:"summary,omitempty"`
}

// ScanResultSummary is the headline counts of a finished scan.
type ScanResultSummary struct {
	FailedControls  int32   `json:"failedControls,omitempty"`
	PassedControls  int32   `json:"passedControls,omitempty"`
	SkippedControls int32   `json:"skippedControls,omitempty"`
	TotalControls   int32   `json:"totalControls,omitempty"`
	ComplianceScore float64 `json:"complianceScore,omitempty"`
	RiskScore       float64 `json:"riskScore,omitempty"`
	CoverageScore   float64 `json:"coverageScore,omitempty"`
}

// ScanResultStatus is the result's observed state.
type ScanResultStatus struct {
	// Conditions carry the availability and completeness view of the
	// result: a partial scan's result is still recorded, and its
	// conditions say so rather than reading as a clean pass.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// ObservedGeneration is the generation the status was computed from.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// ScanResultList is a list of scan results.
type ScanResultList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScanResult `json:"items"`
}

// ScanSchedule asks for scans to recur. The reconciler creates a
// ScanRequest per due occurrence; the schedule itself never scans.
type ScanSchedule struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ScanScheduleSpec   `json:"spec,omitempty"`
	Status ScanScheduleStatus `json:"status,omitempty"`
}

// ScanScheduleSpec is the requested recurrence.
type ScanScheduleSpec struct {
	// Cron is a standard five-field cron expression (with an optional
	// seconds field) in the schedule's time zone.
	Cron string `json:"cron"`

	// TimeZone is an IANA time zone name; empty means the reconciler's
	// local time.
	TimeZone string `json:"timeZone,omitempty"`

	// Template is the ScanRequestSpec each occurrence runs with.
	Template ScanRequestSpec `json:"template"`

	// HistoryLimit bounds how many past ScanRequests a schedule keeps;
	// the reconciler garbage-collects the rest. Nil means no limit.
	HistoryLimit *int32 `json:"historyLimit,omitempty"`

	// Suspend pauses the schedule without deleting it.
	Suspend bool `json:"suspend,omitempty"`
}

// ScanScheduleStatus is the schedule's observed state.
type ScanScheduleStatus struct {
	// LastScheduleTime is when the most recent occurrence was created.
	LastScheduleTime *metav1.Time `json:"lastScheduleTime,omitempty"`
	// Active lists the ScanRequests a schedule currently has running.
	Active []ScanResultReference `json:"active,omitempty"`
	// ObservedGeneration is the generation the status was computed from.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// ScanScheduleList is a list of scan schedules.
type ScanScheduleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScanSchedule `json:"items"`
}

// ScanPolicy is a saved scan configuration a request or schedule can name
// instead of repeating the spec inline.
type ScanPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the saved scan configuration.
	Spec ScanRequestSpec `json:"spec,omitempty"`
}

// ScanPolicyList is a list of scan policies.
type ScanPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScanPolicy `json:"items"`
}
