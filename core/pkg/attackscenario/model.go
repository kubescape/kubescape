// Package attackscenario evaluates declarative AttackScenario definitions.
// The package is intentionally data-source agnostic: callers
// provide immutable binding domains and fact results, and the evaluator does
// not perform Kubernetes API calls or other observation itself.
package attackscenario

const (
	APIVersion = "scenarios.kubescape.io/v1alpha1"
	Kind       = "AttackScenario"
	Format     = "kubescape.attackscenario-report.v1alpha1"
)

// Value is a Strong Kleene truth value. Unknown is the zero value so an
// incomplete provider cannot accidentally produce a positive result.
type Value uint8

const (
	Unknown Value = iota
	False
	True
)

func (v Value) String() string {
	switch v {
	case True:
		return "TRUE"
	case False:
		return "FALSE"
	default:
		return "UNKNOWN"
	}
}

const (
	StatusEvaluated    = "EVALUATED"
	StatusInputMissing = "INPUT_MISSING"
	StatusInputInvalid = "INPUT_INVALID"
)

type Binding struct {
	From string
	// Values must use JSON-shaped Go values: nil, bool, string, numbers,
	// []any, or map[string]any recursively. Typed maps and custom objects are
	// outside the provider contract.
	Values []any
}

type Step struct {
	ID      string
	Require map[string]any
}

type Definition struct {
	Name        string
	Description string
	Impact      string
	MaxBindings int
	Bind        map[string]Binding
	Steps       []Step
	Exclude     []map[string]any
	Ceiling     Value
	Reviewed    bool
	Source      string
	Annotations map[string]string
}

// FactResult is returned by a Provider. Reason should be a stable reason code;
// Details carries machine-readable context for that code.
type FactResult struct {
	Value    Value
	Status   string
	Reason   string
	Evidence []any
	Details  map[string]any

	// evidenceTotal is evaluator-owned metadata. It is intentionally not
	// exported so provider Details cannot be mistaken for evaluator counts.
	evidenceTotal int
}

type StepResult struct {
	ID       string         `json:"id"`
	Verdict  string         `json:"verdict"`
	Status   string         `json:"status"`
	Reason   string         `json:"reason"`
	Missing  []string       `json:"missing"`
	Evidence []any          `json:"evidence"`
	Details  map[string]any `json:"details"`
	Exclude  bool           `json:"exclude,omitempty"`
}

type Result struct {
	Scenario          string         `json:"scenario"`
	Verdict           string         `json:"verdict"`
	Status            string         `json:"status"`
	Reason            string         `json:"reason"`
	Ceiling           string         `json:"ceiling"`
	Impact            string         `json:"impact"`
	Bindings          map[string]any `json:"bindings"`
	Steps             []StepResult   `json:"steps"`
	Missing           []string       `json:"missing"`
	Truncated         bool           `json:"truncated"`
	Reviewed          bool           `json:"reviewed"`
	Source            string         `json:"source"`
	ExecutionVerified bool           `json:"executionVerified"`
}

type Summary struct {
	True      int `json:"true"`
	False     int `json:"false"`
	Unknown   int `json:"unknown"`
	Truncated int `json:"truncated"`
	Total     int `json:"total"`
}

type ScenarioSummary struct {
	Scenario  string `json:"scenario"`
	True      int    `json:"true"`
	False     int    `json:"false"`
	Unknown   int    `json:"unknown"`
	Truncated int    `json:"truncated"`
	Total     int    `json:"total"`
}

type CoverageGap struct {
	Scenario  string         `json:"scenario"`
	Reason    string         `json:"reason"`
	Missing   []string       `json:"missing"`
	Truncated bool           `json:"truncated"`
	Details   map[string]any `json:"details,omitempty"`
}

type Report struct {
	Format            string        `json:"format"`
	InputDigest       string        `json:"inputDigest,omitempty"`
	ContextDigest     string        `json:"contextDigest,omitempty"`
	ExecutionVerified bool          `json:"executionVerified"`
	Complete          bool          `json:"complete"`
	OmittedScenarios  []string      `json:"omittedScenarios,omitempty"`
	CoverageGaps      []CoverageGap `json:"coverageGaps,omitempty"`
	Results           []Result      `json:"results"`
	Summary           Summary       `json:"summary"`
}

// Provider evaluates a named fact against already-collected, immutable data.
// Implementations must not infer True from missing inputs.
type Provider interface {
	Evaluate(name string, args map[string]any) FactResult
}

type Domain struct {
	Values            []any
	Complete          bool
	Reason            string
	Truncated         bool
	Total             int
	SelectionStrategy string
}

// Binder returns at most limit finite JSON-shaped values for a binding source.
// For the same immutable snapshot, source, and limit, both the selected subset
// and its order must be independent of producer observation order. A Binder
// applies its canonical selection before truncating to limit.
type Binder interface {
	Domain(source string, limit int) Domain
}

type Options struct {
	MaxBindings int
	MaxResults  int
}
