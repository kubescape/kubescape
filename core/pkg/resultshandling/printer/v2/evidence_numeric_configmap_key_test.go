package printer

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	pinnedRegoLibraryOnce sync.Once
	pinnedRegoLibraryDir  string
	pinnedRegoLibraryVer  string
	pinnedRegoLibraryErr  error
)

// TestNumericConfigMapKeyEvidenceResolves runs the real C-0012
// rule-credentials-configmap producer (whose published v2.0.39 bundle formats
// map keys with sprintf("data[%v]", [map_key])) on a ConfigMap key that is a
// 20-digit run overflowing int, through the OPA processor and its scrubbing,
// into the same evidence, location and kubectl helpers the printers use.
func TestNumericConfigMapKeyEvidenceResolves(t *testing.T) {
	const (
		numericKey   = "12345678901234567890"
		fixtureValue = "-----BEGIN RSA PRIVATE KEY-----MIItestkeymaterial" // #nosec G101 -- synthetic test fixture, not a real credential
		expectedPath = "data['" + numericKey + "']"
	)

	pinnedRegoLibraryOnce.Do(func() {
		out, err := exec.Command("go", "list", "-m", "-json", "github.com/kubescape/regolibrary/v2").Output()
		if err != nil {
			pinnedRegoLibraryErr = err
			return
		}
		var mod struct {
			Dir     string `json:"Dir"`
			Version string `json:"Version"`
		}
		if err := json.Unmarshal(out, &mod); err != nil {
			pinnedRegoLibraryErr = err
			return
		}
		if mod.Dir == "" || mod.Version == "" {
			pinnedRegoLibraryErr = os.ErrInvalid
			return
		}
		pinnedRegoLibraryDir, pinnedRegoLibraryVer = mod.Dir, mod.Version
	})
	require.NoError(t, pinnedRegoLibraryErr)

	ruleDir := filepath.Join(pinnedRegoLibraryDir, "rules", "rule-credentials-configmap")
	rawRego, err := os.ReadFile(filepath.Join(ruleDir, "raw.rego"))
	require.NoError(t, err)
	metaJSON, err := os.ReadFile(filepath.Join(ruleDir, "rule.metadata.json"))
	require.NoError(t, err)

	var rule reporthandling.PolicyRule
	require.NoError(t, json.Unmarshal(metaJSON, &rule))
	// Pin the unquoted producer shape shipped in published bundles (and cached
	// policy copies), even if a future module pin already quotes keys.
	rule.Rule = strings.ReplaceAll(string(rawRego), "data['%v']", "data[%v]")
	require.Contains(t, rule.Rule, `sprintf("data[%v]", [map_key])`, "regolibrary %s", pinnedRegoLibraryVer)

	cfgJSON, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "cautils", "getter", "resources", "default-config-inputs.json"))
	require.NoError(t, err)
	var cfg struct {
		Settings struct {
			PostureControlInputs map[string][]string `json:"postureControlInputs"`
		} `json:"settings"`
	}
	require.NoError(t, json.Unmarshal(cfgJSON, &cfg))
	require.NotEmpty(t, cfg.Settings.PostureControlInputs["sensitiveValues"])

	manifest := strings.Join([]string{
		"apiVersion: v1",
		"kind: ConfigMap",
		"metadata:",
		"  name: numeric-key-config",
		"  namespace: default",
		"data:",
		`  12345678901234567890: "` + fixtureValue + `"`,
		"  log_level: info",
		"",
	}, "\n")
	const wantLine = 7

	manifestPath := filepath.Join(t.TempDir(), "cm-overflow.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0o600))

	loaded, err := cautils.ReadFile([]byte(manifest), cautils.YAML_FILE_FORMAT)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	scanned := loaded[0]

	pristineLoaded, err := cautils.ReadFile([]byte(manifest), cautils.YAML_FILE_FORMAT)
	require.NoError(t, err)
	require.Len(t, pristineLoaded, 1)
	pristine := pristineLoaded[0]

	control := reporthandling.Control{
		ControlID: "C-0012",
		BaseScore: 8,
		Rules:     []reporthandling.PolicyRule{rule},
	}
	control.Name = "Applications credentials in configuration files"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "test-c0012"

	session := cautils.NewOPASessionObjMock()
	session.Policies = []reporthandling.Framework{framework}
	session.K8SResources = cautils.K8SResources{"/v1/configmaps": {scanned.GetID()}}
	session.AllResources[scanned.GetID()] = scanned
	session.RegoInputData.PostureControlInputs = cfg.Settings.PostureControlInputs
	session.ShowSecrets = true

	processor := opaprocessor.NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
	require.NoError(t, processor.ProcessRulesListener(context.Background(), nil))

	// 1. The OPA processor recorded the finding with a path ParsePath accepts.
	result, ok := session.ResourcesResult[pristine.GetID()]
	require.True(t, ok, "expected a resource result for the failing ConfigMap")
	var ctrl *resourcesresults.ResourceAssociatedControl
	for i := range result.AssociatedControls {
		if result.AssociatedControls[i].ControlID == "C-0012" {
			ctrl = &result.AssociatedControls[i]
		}
	}
	require.NotNil(t, ctrl, "C-0012 must fail on the sensitive numeric key")
	require.Equal(t, apis.StatusFailed, ctrl.Status.InnerStatus)

	var gotPaths []string
	for _, r := range ctrl.ResourceAssociatedRules {
		for _, p := range r.Paths {
			if p.DeletePath != "" {
				gotPaths = append(gotPaths, p.DeletePath)
			}
		}
	}
	require.Contains(t, gotPaths, expectedPath, "ingested DeletePath must name the numeric key")

	// 2. extractValue resolves both the pristine manifest and the scrubbed scan object.
	val, ok := extractValue("ConfigMap", pristine.GetObject(), expectedPath)
	assert.True(t, ok, "extractValue must resolve the quoted numeric key on the original object")
	assert.Equal(t, fixtureValue, val)

	scrubbedResource := session.AllResources[pristine.GetID()]
	require.NotNil(t, scrubbedResource)
	scrubbedVal, ok := extractValue("ConfigMap", scrubbedResource.GetObject(), expectedPath)
	assert.True(t, ok, "extractValue must resolve the key on the scrubbed object too")
	assert.Equal(t, redactedValue, scrubbedVal)

	// 3. Preserved values and terminal evidence never mark the key <unresolved>.
	preserved := session.PreservedEvidenceValues[pristine.GetID()]
	require.Equal(t, fixtureValue, preserved[expectedPath], "preserveEvidenceValues must capture the unscrubbed value under the reported path")

	evidence := evidencePathsWithCurrentValues(ctrl, scrubbedResource, false, preserved)
	assert.Contains(t, evidence, expectedPath+" (current: "+redactedValue+")")
	for _, line := range evidence {
		assert.NotContains(t, line, unresolvedValue)
	}

	// 4. Location resolution finds the key's line in the manifest.
	resolver, err := locationresolver.NewPathLocationResolver(manifestPath)
	require.NoError(t, err)
	docLoc, err := resolver.ResolveDocumentLocation(expectedPath, 0)
	require.NoError(t, err, "ResolveDocumentLocation must resolve the quoted numeric key")
	assert.Equal(t, wantLine, docLoc.Line)

	loc, err := resolver.ResolveLocation(expectedPath, 0)
	require.NoError(t, err, "ResolveLocation must resolve the quoted numeric key")
	assert.Equal(t, wantLine, loc.Line)

	// 5. The rendered resource-table cell carries (current: [redacted]) and (line N),
	// with a real location-resolver line lookup rather than a stub.
	summary := &reportsummary.SummaryDetails{
		Controls: reportsummary.ControlSummaries{
			ctrl.ControlID: {ControlID: ctrl.ControlID, Name: ctrl.Name, ScoreFactor: 8.0},
		},
	}
	lineFor := func(path string) (int, bool) {
		l, err := resolver.ResolveLocation(path, 0)
		if err != nil || l.Line == 0 {
			return 0, false
		}
		return l.Line, true
	}
	rows := generateResourceRowsWithPreserved([]resourcesresults.ResourceAssociatedControl{*ctrl}, summary,
		scrubbedResource, true, false, "cm-overflow.yaml", lineFor, preserved)
	require.Len(t, rows, 1)
	cell, ok := rows[0][resourceColumnPath].(string)
	require.True(t, ok)
	assert.Contains(t, cell, expectedPath+" (current: "+redactedValue+") (line 7)")
	assert.NotContains(t, cell, unresolvedValue)
	assert.NotContains(t, cell, fixtureValue)

	// 6. kubectl command points at the numeric map key.
	cmd, ok := kubectlGetCommand(scrubbedResource, kubectlCluster{}, expectedPath)
	require.True(t, ok, "kubectlGetCommand must accept the quoted numeric key path")
	assert.Equal(t, "kubectl get configmap numeric-key-config -n default -o jsonpath='{.data."+numericKey+"}'", cmd)
}
