package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	discoveryfake "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

// reportedControlInputs returns the control_inputs field of a tool result, or
// "" when there is none.
func reportedControlInputs(t *testing.T, text string) string {
	t.Helper()
	var response struct {
		ControlInputs json.RawMessage `json:"control_inputs"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &response), text)
	return string(response.ControlInputs)
}

func shortControlInputsTimeout(t *testing.T) {
	t.Helper()
	defaultTimeout := controlInputsTimeout
	controlInputsTimeout = 20 * time.Millisecond
	t.Cleanup(func() { controlInputsTimeout = defaultTimeout })
}

func failControlInputGet(err error) func(*k8sinterface.KubernetesApi) {
	return func(cluster *k8sinterface.KubernetesApi) {
		cluster.DynamicClient.(*dynamicfake.FakeDynamicClient).PrependReactor("get", "controlinputs", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, err
		})
	}
}

func blockControlInputGet(cluster *k8sinterface.KubernetesApi) {
	cluster.DynamicClient = blockedControlInputs{cluster.DynamicClient}
}

// C-0046 reads insecureCapabilities only, so a scan of it must not report the
// other inputs that the sources set.
func TestScanControls_ReportsTheUsedControlInputs(t *testing.T) {
	shortControlInputsTimeout(t)
	const secret = "token=s3cr3t"
	resource := func(controls map[string]any) runtime.Object {
		controls["sensitiveKeyNames"] = []any{"password"}
		return controlInput(controls)
	}

	tests := []struct {
		name     string
		resource runtime.Object
		breakIt  func(*k8sinterface.KubernetesApi)
		want     string
	}{
		{
			name:     "the resource",
			resource: resource(map[string]any{"insecureCapabilities": []any{"SETUID"}}),
			want:     `{"source":"control_input","values":{"insecureCapabilities":["SETUID"]}}`,
		},
		{
			name:     "the resource sets an empty list",
			resource: resource(map[string]any{"insecureCapabilities": []any{}}),
			want:     `{"source":"control_input","values":{"insecureCapabilities":[]}}`,
		},
		{
			name:     "the resource does not set the input",
			resource: resource(map[string]any{}),
			want:     `{"source":"control_input","values":{}}`,
		},
		{
			name: "no resource",
			want: `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"]}}`,
		},
		{
			name:    "timeout",
			breakIt: blockControlInputGet,
			want: `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"]},"fallbacks":[
				{"source":"control_input","reason":"timeout","message":"the ControlInput resource could not be read in time"}]}`,
		},
		{
			name:    "no permission",
			breakIt: failControlInputGet(apierrors.NewForbidden(schema.GroupResource{Group: "kubescape.io", Resource: "controlinputs"}, "default", errors.New(secret))),
			want: `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"]},"fallbacks":[
				{"source":"control_input","reason":"forbidden","message":"no permission to read the ControlInput resource"}]}`,
		},
		{
			name:    "another error",
			breakIt: failControlInputGet(errors.New(secret)),
			want: `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"]},"fallbacks":[
				{"source":"control_input","reason":"unreadable","message":"the ControlInput resource could not be read; the server log has the error"}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objects := []runtime.Object{deploymentWithCapability("setuid", "SETUID"), deploymentWithCapability("net-raw", "NET_RAW")}
			if tt.resource != nil {
				objects = append(objects, tt.resource)
			}
			cluster := newFakeLiveCluster(t, objects...)
			if tt.breakIt != nil {
				// The cluster has the CRD, so "forbidden" is not the answer for
				// a missing one.
				discovery := cluster.DiscoveryClient.(*discoveryfake.FakeDiscovery)
				discovery.Resources = append(discovery.Resources, &metav1.APIResourceList{
					GroupVersion: "kubescape.io/v1",
					APIResources: []metav1.APIResource{{Name: "controlinputs", Verbs: []string{"get", "list"}}},
				})
				tt.breakIt(cluster)
			}
			policy := newPolicySource("NET_RAW")
			policy.inputs["sensitiveKeyNames"] = []string{"password"}
			ksServer := &KubescapeMcpserver{policyGetter: policy, k8sClient: cluster}

			text, ok := callToolText(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
			require.True(t, ok, text)
			require.JSONEq(t, tt.want, reportedControlInputs(t, text))
			assert.NotContains(t, text, secret)
		})
	}
}

// Both sources can be unusable. The scan then used the bundled defaults, and
// says why for each source.
func TestScanControls_ReportsTheBundledDefaults(t *testing.T) {
	shortControlInputsTimeout(t)
	defaults, err := getter.DefaultControlInputs()
	require.NoError(t, err)
	values, err := json.Marshal(map[string][]string{"insecureCapabilities": defaults["insecureCapabilities"]})
	require.NoError(t, err)

	emptyPolicy := newPolicySource()
	emptyPolicy.inputs = nil
	workload := deploymentWithCapability("net-raw", "NET_RAW")
	blocked := newFakeLiveCluster(t, workload)
	blockControlInputGet(blocked)

	tests := []struct {
		name      string
		policy    policySource
		cluster   *k8sinterface.KubernetesApi
		fallbacks string
	}{
		{"the resource is empty", newPolicySource("NET_RAW"), newFakeLiveCluster(t, workload, controlInput(map[string]any{})),
			`{"source":"control_input","reason":"empty","message":"the ControlInput resource sets no control input"}`},
		{"no resource and no policy inputs", emptyPolicy, newFakeLiveCluster(t, workload),
			`{"source":"policy_source","reason":"unavailable","message":"the policy source has no usable control inputs; the server log has the error"}`},
		{"timeout and no policy inputs", emptyPolicy, blocked,
			`{"source":"control_input","reason":"timeout","message":"the ControlInput resource could not be read in time"},
			{"source":"policy_source","reason":"unavailable","message":"the policy source has no usable control inputs; the server log has the error"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ksServer := &KubescapeMcpserver{policyGetter: tt.policy, k8sClient: tt.cluster}
			text, ok := callToolText(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
			require.True(t, ok, text)
			require.JSONEq(t, `{"source":"bundled_defaults","values":`+string(values)+`,"fallbacks":[`+tt.fallbacks+`]}`, reportedControlInputs(t, text))
		})
	}
}

// idleRulePolicy is a policy source whose controls have a second rule. It reads
// sensitiveKeyNames, and matches ConfigMaps only.
type idleRulePolicy struct {
	policySource
}

func (p idleRulePolicy) GetControl(id string) (*reporthandling.Control, error) {
	control, err := p.policySource.GetControl(id)
	if err == nil {
		idle := control.Rules[0]
		idle.Name = "idle-rule"
		idle.Match = []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"ConfigMap"}}}
		idle.ControlConfigInputs = []reporthandling.ControlConfigInputs{{Path: "settings.postureControlInputs.sensitiveKeyNames"}}
		control.Rules = append(control.Rules, idle)
	}
	return control, err
}

// The values are those of the selected controls, not only of the rules that
// ran: here the second rule has nothing to check.
func TestScanControls_ReportsTheInputsOfARuleThatDidNotRun(t *testing.T) {
	policy := newPolicySource("NET_RAW")
	policy.inputs["sensitiveKeyNames"] = []string{"password"}
	ksServer := &KubescapeMcpserver{
		policyGetter: idleRulePolicy{policy},
		k8sClient:    newFakeLiveCluster(t, deploymentWithCapability("net-raw", "NET_RAW")),
	}
	text, ok := callToolText(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
	require.True(t, ok, text)
	require.JSONEq(t, `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"],"sensitiveKeyNames":["password"]}}`, reportedControlInputs(t, text))
}

const testRuleStartedBuiltin = "kubescape_test_mark_rule_started"

var (
	testRuleStartedOnce sync.Once
	onTestRuleStarted   atomic.Pointer[func()]
)

func registerTestRuleStartedBuiltin() {
	testRuleStartedOnce.Do(func() {
		rego.RegisterBuiltin1(
			&rego.Function{
				Name: testRuleStartedBuiltin,
				Decl: types.NewFunction(types.Args(types.B), types.B),
			},
			func(_ rego.BuiltinContext, a *ast.Term) (*ast.Term, error) {
				if fn := onTestRuleStarted.Load(); fn != nil {
					(*fn)()
				}
				return a, nil
			},
		)
	})
}

// endlessRulePolicy is an idleRulePolicy whose first rule notifies when
// evaluation starts and does not finish before cancellation, so that the
// second rule never runs.
type endlessRulePolicy struct {
	idleRulePolicy
}

func (p endlessRulePolicy) GetControl(id string) (*reporthandling.Control, error) {
	control, err := p.idleRulePolicy.GetControl(id)
	if err == nil {
		control.Rules[1].Match = control.Rules[0].Match
		control.Rules[0].Rule = fmt.Sprintf(`package armo_builtins

deny[msga] {
	%s(true)
	numbers.range(1, 100000)[a]
	numbers.range(1, 100000)[b]
	a + b < 0
	msga := {}
}`, testRuleStartedBuiltin)
	}
	return control, err
}

// deadlineOnSignalContext wraps parent with a context whose Done channel closes
// and whose Err() returns context.DeadlineExceeded once expire is called.
// Unlike context.WithCancelCause, Err() itself is context.DeadlineExceeded so
// callers observing ctx.Err() follow the real deadline-expiration path.
type deadlineOnSignalContext struct {
	context.Context
	done     chan struct{}
	deadline atomic.Pointer[time.Time]
	err      atomic.Pointer[error]
	once     sync.Once
}

func newDeadlineOnSignalContext(parent context.Context) (*deadlineOnSignalContext, func()) {
	c := &deadlineOnSignalContext{
		Context: parent,
		done:    make(chan struct{}),
	}
	stop := context.AfterFunc(parent, func() {
		c.finish(parent.Err())
	})
	expire := func() {
		stop()
		c.finish(context.DeadlineExceeded)
	}
	return c, expire
}

func (c *deadlineOnSignalContext) finish(err error) {
	c.once.Do(func() {
		if err == context.DeadlineExceeded {
			now := time.Now()
			c.deadline.Store(&now)
		}
		c.err.Store(&err)
		close(c.done)
	})
}

func (c *deadlineOnSignalContext) Deadline() (time.Time, bool) {
	if d := c.deadline.Load(); d != nil {
		return *d, true
	}
	return c.Context.Deadline()
}

func (c *deadlineOnSignalContext) Done() <-chan struct{} { return c.done }

func (c *deadlineOnSignalContext) Err() error {
	if e := c.err.Load(); e != nil {
		return *e
	}
	return nil
}

// The deadline expires only after the first rule enters evaluation, so slow
// policy/resource setup cannot consume it before evaluation starts.
// The input of the second rule is still listed, and the scan is marked as
// degraded.
func TestScanControls_ReportsTheInputsOfARuleAfterATimeout(t *testing.T) {
	registerTestRuleStartedBuiltin()

	safetyCtx, safetyCancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer safetyCancel()
	scanCtx, expireDeadline := newDeadlineOnSignalContext(safetyCtx)
	defer expireDeadline()

	var ruleStarted atomic.Bool
	var triggerOnce sync.Once
	callback := func() {
		triggerOnce.Do(func() {
			ruleStarted.Store(true)
			expireDeadline()
		})
	}
	onTestRuleStarted.Store(&callback)
	t.Cleanup(func() { onTestRuleStarted.Store(nil) })

	policy := newPolicySource("NET_RAW")
	policy.inputs["sensitiveKeyNames"] = []string{"password"}
	ksServer := &KubescapeMcpserver{
		policyGetter: endlessRulePolicy{idleRulePolicy{policy}},
		k8sClient:    newFakeLiveCluster(t, deploymentWithCapability("net-raw", "NET_RAW")),
	}

	// Without the tool handler, which gives up when this deadline passes. The
	// time limit of the scan itself leaves partial results in the same way.
	result, err := ksServer.ScanControls(scanCtx, "", []string{"C-0046"})
	require.NoError(t, err)
	require.True(t, ruleStarted.Load(), "the first rule must enter evaluation before deadline expiration")
	require.ErrorIs(t, scanCtx.Err(), context.DeadlineExceeded, "the first rule must run until the deadline")
	assert.Contains(t, string(result), `"degraded":true`)
	require.JSONEq(t, `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"],"sensitiveKeyNames":["password"]}}`, reportedControlInputs(t, string(result)))
}

// The listing reads the cluster again, so it can show other inputs than the
// ones a scan used. The scan result keeps its own, on every page.
func TestScanControls_KeepsItsInputsWhenTheListingChanges(t *testing.T) {
	shortControlInputsTimeout(t)
	resources := schema.GroupVersionResource{Group: "kubescape.io", Version: "v1", Resource: "controlinputs"}
	cluster := newFakeLiveCluster(t,
		deploymentWithCapability("setuid-1", "SETUID"), deploymentWithCapability("setuid-2", "SETUID"),
		controlInput(map[string]any{"insecureCapabilities": []any{"SETUID"}}))
	client := cluster.DynamicClient.(*dynamicfake.FakeDynamicClient)
	ksServer := &KubescapeMcpserver{policyGetter: newPolicySource("NET_RAW"), k8sClient: cluster}

	call := func(tool string, arguments map[string]any) string {
		request := mcp.CallToolRequest{}
		request.Params.Arguments = arguments
		result, err := ksServer.toolHandler(tool)(resultTestContext("alice"), request)
		require.NoError(t, err)
		text := result.Content[0].(mcp.TextContent).Text
		require.False(t, result.IsError, text)
		return text
	}

	first := call("scan_controls", map[string]any{"control_ids": "C-0046", "limit": 1})
	reads := 0
	for _, action := range client.Actions() {
		if action.Matches("get", "controlinputs") {
			reads++
		}
	}
	assert.Equal(t, 1, reads, "the scan reads the resource once")

	_, err := client.Resource(resources).Update(t.Context(), controlInput(map[string]any{"insecureCapabilities": []any{"SYS_TIME"}}), metav1.UpdateOptions{})
	require.NoError(t, err)
	assert.Equal(t, []string{"SYS_TIME"}, listedCapabilities(t, ksServer))

	var page struct {
		ScanID string `json:"scan_id"`
	}
	require.NoError(t, json.Unmarshal([]byte(first), &page))
	require.NotEmpty(t, page.ScanID)
	second := call("get_scan_results", map[string]any{"scan_id": page.ScanID, "offset": 1})
	for _, text := range []string{first, second} {
		require.JSONEq(t, `{"source":"control_input","values":{"insecureCapabilities":["SETUID"]}}`, reportedControlInputs(t, text))
	}

	// A scan that times out uses the policy source, although a later listing
	// can read the resource.
	blockControlInputGet(cluster)
	text, ok := callToolText(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046", "namespace": "default"})
	require.True(t, ok, text)
	cluster.DynamicClient = client
	assert.Equal(t, []string{"SYS_TIME"}, listedCapabilities(t, ksServer))
	require.JSONEq(t, `{"source":"policy_source","values":{"insecureCapabilities":["NET_RAW"]},"fallbacks":[
		{"source":"control_input","reason":"timeout","message":"the ControlInput resource could not be read in time"}]}`, reportedControlInputs(t, text))
}

func TestScanTools_ReportControlInputsForTheClusterOnly(t *testing.T) {
	manifest, err := json.Marshal(deploymentWithCapability("setuid", "SETUID").Object)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "setuid.json")
	require.NoError(t, os.WriteFile(path, manifest, 0o600))
	ksServer := &KubescapeMcpserver{
		policyGetter: newPolicySource("SETUID"),
		k8sClient:    newFakeLiveCluster(t, deploymentWithCapability("setuid", "SETUID")),
	}

	tests := []struct {
		tool      string
		arguments map[string]any
		values    string // "" for a scan of files
	}{
		{"scan_controls", map[string]any{"control_ids": "C-0046"}, `{"insecureCapabilities":["SETUID"]}`},
		{"run_framework_security_scan", map[string]any{"framework_name": "NSA"}, `{"insecureCapabilities":["SETUID"]}`},
		{"scan_workload", map[string]any{"workload": "Deployment/setuid", "framework": "NSA"}, `{"insecureCapabilities":["SETUID"]}`},
		{"run_network_security_scan", nil, `{}`},
		{webhookCoverageToolName, nil, `{}`},
		{"scan_local_iac_controls", map[string]any{"path": path, "control_ids": "C-0046"}, ""},
		{"scan_workload", map[string]any{"workload": "Deployment/setuid", "framework": "NSA", "path": path}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			text, ok := callToolText(t, ksServer, tt.tool, tt.arguments)
			require.True(t, ok, text)
			if tt.values == "" {
				assert.Empty(t, reportedControlInputs(t, text))
				return
			}
			require.JSONEq(t, `{"source":"policy_source","values":`+tt.values+`}`, reportedControlInputs(t, text))
		})
	}
}

// fixedInputPolicy is a policy source whose controls fix insecureCapabilities.
type fixedInputPolicy struct {
	policySource
}

func (p fixedInputPolicy) GetControl(id string) (*reporthandling.Control, error) {
	control, err := p.policySource.GetControl(id)
	if err == nil {
		control.FixedInput = map[string][]string{"insecureCapabilities": {"SETUID"}}
	}
	return control, err
}

// An input that the control fixes overrides the source, so the value of the
// source was not used.
func TestScanControls_LeavesOutInputsThatTheControlFixes(t *testing.T) {
	ksServer := &KubescapeMcpserver{
		policyGetter: fixedInputPolicy{newPolicySource("NET_RAW")},
		k8sClient:    newFakeLiveCluster(t, deploymentWithCapability("setuid", "SETUID"), deploymentWithCapability("net-raw", "NET_RAW")),
	}
	text, ok := callToolText(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
	require.True(t, ok, text)
	require.Contains(t, text, "Deployment/setuid")
	require.JSONEq(t, `{"source":"policy_source","values":{}}`, reportedControlInputs(t, text))
}

// signaturePolicy is a policy source whose controls also declare two of the
// signature settings, and can fix inputs.
type signaturePolicy struct {
	policySource
	fixed map[string][]string
}

func (p signaturePolicy) declare(control *reporthandling.Control) {
	control.FixedInput = p.fixed
	control.Rules[0].ControlConfigInputs = append(control.Rules[0].ControlConfigInputs,
		reporthandling.ControlConfigInputs{Path: "settings.postureControlInputs.trustedCosignIdentities"},
		reporthandling.ControlConfigInputs{Path: "settings.postureControlInputs.cosignRequireTransparencyLog"})
}

func (p signaturePolicy) GetControl(id string) (*reporthandling.Control, error) {
	control, err := p.policySource.GetControl(id)
	if err == nil {
		p.declare(control)
	}
	return control, err
}

func (p signaturePolicy) GetFrameworks() ([]reporthandling.Framework, error) {
	control, err := p.GetControl("C-0046")
	if err != nil {
		return nil, err
	}
	return []reporthandling.Framework{{Controls: []reporthandling.Control{*control}}}, nil
}

func setCosignPolicyFile(t *testing.T, contents string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signatures.json")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	t.Setenv("KUBESCAPE_COSIGN_POLICY_FILE", path)
}

// The operator's file replaces the signature settings of the source, so the
// source is not where these came from. That holds also for a setting that the
// file leaves out: the resource sets it, but the scan did not have it.
func TestScanControls_ReportsTheCosignPolicyFile(t *testing.T) {
	const file = `{"trustedCosignIdentities":["issuer signer"],"cosignRekorURL":["https://rekor.internal"]}`
	policy := newPolicySource("NET_RAW")

	tests := []struct {
		name   string
		policy getter.IPolicyGetter
		file   string
		want   string
	}{
		{"no file", signaturePolicy{policySource: policy}, "",
			`{"source":"control_input","values":{"insecureCapabilities":["SETUID"],"cosignRequireTransparencyLog":["false"]}}`},
		{"a file", signaturePolicy{policySource: policy}, file,
			`{"source":"control_input","cosign_policy_file":["cosignRequireTransparencyLog","trustedCosignIdentities"],
			"values":{"insecureCapabilities":["SETUID"],"trustedCosignIdentities":["issuer signer"]}}`},
		{"the control fixes a setting", signaturePolicy{policy, map[string][]string{"trustedCosignIdentities": {"fixed"}}}, file,
			`{"source":"control_input","cosign_policy_file":["cosignRequireTransparencyLog"],"values":{"insecureCapabilities":["SETUID"]}}`},
		{"the control declares no setting", policy, file,
			`{"source":"control_input","values":{"insecureCapabilities":["SETUID"]}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.file != "" {
				setCosignPolicyFile(t, tt.file)
			}
			ksServer := &KubescapeMcpserver{policyGetter: tt.policy, k8sClient: newFakeLiveCluster(t, deploymentWithCapability("setuid", "SETUID"),
				controlInput(map[string]any{"insecureCapabilities": []any{"SETUID"}, "cosignRequireTransparencyLog": []any{"false"}}))}
			text, ok := callToolText(t, ksServer, "scan_controls", map[string]any{"control_ids": "C-0046"})
			require.True(t, ok, text)
			require.JSONEq(t, tt.want, reportedControlInputs(t, text))
		})
	}
}

// For the signature settings, set_by_source is about the operator's file.
func TestListControlsConfig_TellsWhatTheCosignPolicyFileSets(t *testing.T) {
	setCosignPolicyFile(t, `{"trustedCosignIdentities":["issuer signer"]}`)
	ksServer := &KubescapeMcpserver{policyGetter: signaturePolicy{policySource: newPolicySource("NET_RAW")}, k8sClient: newFakeLiveCluster(t,
		controlInput(map[string]any{"insecureCapabilities": []any{"SETUID"}, "cosignRequireTransparencyLog": []any{"false"}}))}

	text, ok := callToolText(t, ksServer, "list_controls_config", nil)
	require.True(t, ok, text)
	var entries []struct {
		Name        string   `json:"name"`
		Values      []string `json:"values"`
		SetBySource bool     `json:"set_by_source"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &entries))
	listed := map[string]string{}
	for _, entry := range entries {
		listed[entry.Name] = fmt.Sprint(entry.Values, entry.SetBySource)
	}
	assert.Equal(t, map[string]string{
		"insecureCapabilities":         "[SETUID] true",
		"trustedCosignIdentities":      "[issuer signer] true",
		"cosignRequireTransparencyLog": "[] false",
	}, listed)
}

func TestListControlsConfig_TellsAbsentFromEmpty(t *testing.T) {
	defaults, err := getter.DefaultControlInputs()
	require.NoError(t, err)

	tests := []struct {
		name   string
		inputs map[string][]string
		values []string
		set    bool
	}{
		{"absent", map[string][]string{"sensitiveKeyNames": {"password"}}, []string{}, false},
		{"null", map[string][]string{"sensitiveKeyNames": {"password"}, "insecureCapabilities": nil}, []string{}, false},
		{"empty", map[string][]string{"insecureCapabilities": {}}, []string{}, true},
		{"set", map[string][]string{"insecureCapabilities": {"SETUID"}}, []string{"SETUID"}, true},
		// The values are the bundled defaults, not those of the source.
		{"the source sets no input", nil, defaults["insecureCapabilities"], false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newPolicySource()
			policy.inputs = tt.inputs
			ksServer := &KubescapeMcpserver{policyGetter: policy, k8sClient: newFakeLiveCluster(t)}

			text, ok := callToolText(t, ksServer, "list_controls_config", map[string]any{"control_id": "C-0046"})
			require.True(t, ok, text)
			var entries []struct {
				Name        string   `json:"name"`
				Values      []string `json:"values"`
				SetBySource *bool    `json:"set_by_source"`
			}
			require.NoError(t, json.Unmarshal([]byte(text), &entries))
			require.Len(t, entries, 1)
			assert.Equal(t, "insecureCapabilities", entries[0].Name)
			assert.Equal(t, tt.values, entries[0].Values)
			require.NotNil(t, entries[0].SetBySource, "set_by_source is always there")
			assert.Equal(t, tt.set, *entries[0].SetBySource)
		})
	}
}
