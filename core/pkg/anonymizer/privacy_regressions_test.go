package anonymizer

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const testMasterKey = "01234567890123456789012345678901"

type noopPrivacyPrinter struct{}

func (noopPrivacyPrinter) PrintNextSteps() {}
func (noopPrivacyPrinter) ActionPrint(context.Context, *cautils.OPASessionObj, []cautils.ImageScanData) error {
	return nil
}
func (noopPrivacyPrinter) SetWriter(context.Context, string) error { return nil }
func (noopPrivacyPrinter) Score(float32)                           {}

func applyPrivacyMode(t *testing.T, handler *resultshandling.ResultsHandler, encrypt bool) {
	t.Helper()
	if !encrypt {
		require.NoError(t, Apply(handler))
		return
	}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, ApplyEncrypted(handler, dek, []byte(testMasterKey)))
}

func TestSeverityFilteringAfterAnonymizationPreservesZeroScoredControls(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		name := "hide"
		if encrypt {
			name = "encrypt"
		}
		t.Run(name, func(t *testing.T) {
			session, _ := customControlSession(t)
			hundred := float32(100)
			summary := &session.Report.SummaryDetails

			custom := summary.Controls[customPolicyControlID]
			custom.ComplianceScore = &hundred
			summary.Controls[customPolicyControlID] = custom

			high := reportsummary.ControlSummary{
				ControlID:       "C-0016",
				Name:            "built-in high control",
				ScoreFactor:     7,
				StatusInfo:      apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ComplianceScore: &hundred,
			}
			low := reportsummary.ControlSummary{
				ControlID:       "C-0001",
				Name:            "built-in low control",
				ScoreFactor:     2,
				StatusInfo:      apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ComplianceScore: &hundred,
			}
			summary.Controls[high.ControlID] = high
			summary.Controls[low.ControlID] = low
			summary.Frameworks[0].Controls = reportsummary.ControlSummaries{
				customPolicyControlID: custom,
				high.ControlID:        high,
				low.ControlID:         low,
			}
			session.ZeroScoredControls = map[string]struct{}{customPolicyControlID: {}}

			handler := &resultshandling.ResultsHandler{ScanData: session}
			applyPrivacyMode(t, handler, encrypt)

			require.Len(t, session.ZeroScoredControls, 1)
			var transformedCustomID string
			for id := range session.ZeroScoredControls {
				transformedCustomID = id
			}
			assert.NotEqual(t, customPolicyControlID, transformedCustomID)
			assert.Contains(t, session.Report.SummaryDetails.Controls, transformedCustomID)
			assert.NotContains(t, session.Report.SummaryDetails.Controls, customPolicyControlID)

			resultshandling.ApplySeverityFilters(session, "high", "")

			summary = &session.Report.SummaryDetails
			require.Len(t, summary.Controls, 2)
			assert.Equal(t, float32(50), summary.ComplianceScore)
			assert.Equal(t, float32(50), summary.Frameworks[0].ComplianceScore)
		})
	}
}

func TestAnonymizerTransformsControlIDEmbeddedInCoverageReason(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		name := "hide"
		if encrypt {
			name = "encrypt"
		}
		t.Run(name, func(t *testing.T) {
			session, _ := customControlSession(t)
			originalReason := fmt.Sprintf(
				"whole-cluster control %s skipped by execution policy (policy: skip)",
				customPolicyControlID,
			)
			session.ScanCoverage.NotEvaluatedControls[0].Reason = originalReason
			session.ScanCoverage.MissingNamespaceControls = []string{customPolicyControlID}

			handler := &resultshandling.ResultsHandler{ScanData: session}
			applyPrivacyMode(t, handler, encrypt)

			require.Len(t, session.ScanCoverage.NotEvaluatedControls, 1)
			notEvaluated := session.ScanCoverage.NotEvaluatedControls[0]
			assert.NotEqual(t, customPolicyControlID, notEvaluated.ControlID)
			assert.Equal(t, []string{notEvaluated.ControlID}, session.ScanCoverage.MissingNamespaceControls)
			assert.NotContains(t, notEvaluated.Reason, customPolicyControlID)
			assert.Contains(t, notEvaluated.Reason, "skipped by execution policy")
			assert.Contains(t, notEvaluated.Reason, "policy: skip")
			assert.Contains(t, notEvaluated.Reason, notEvaluated.ControlID)

			serialized, err := handler.ToJson()
			require.NoError(t, err)
			assert.NotContains(t, string(serialized), customPolicyControlID)

			if !encrypt {
				return
			}

			decrypted, err := reportcrypto.DecryptReport(serialized, []byte(testMasterKey))
			require.NoError(t, err)
			var output struct {
				ScanCoverage cautils.ScanCoverage `json:"scanCoverage"`
			}
			require.NoError(t, json.Unmarshal(decrypted, &output))
			require.Len(t, output.ScanCoverage.NotEvaluatedControls, 1)
			assert.Equal(t, originalReason, output.ScanCoverage.NotEvaluatedControls[0].Reason)
			assert.Equal(t, []string{customPolicyControlID}, output.ScanCoverage.MissingNamespaceControls)
		})
	}
}

func TestPrivacyModesPreserveVAPEnrichment(t *testing.T) {
	for _, encrypt := range []bool{false, true} {
		name := "hide"
		if encrypt {
			name = "encrypt"
		}
		t.Run(name, func(t *testing.T) {
			session, _ := customControlSession(t)
			policy := unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1",
				"kind":       "ValidatingAdmissionPolicy",
				"metadata": map[string]any{
					"name":   "custom-vap-policy",
					"labels": map[string]any{"controlId": customPolicyControlID},
				},
				"spec": map[string]any{"failurePolicy": "Fail"},
			}}
			binding := unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1",
				"kind":       "ValidatingAdmissionPolicyBinding",
				"metadata":   map[string]any{"name": "custom-binding"},
				"spec": map[string]any{
					"policyName":        "custom-vap-policy",
					"validationActions": []any{"Deny"},
				},
			}}
			session.VAPPolicies = []unstructured.Unstructured{policy}
			session.VAPBindings = []unstructured.Unstructured{binding}

			handler := &resultshandling.ResultsHandler{
				ScanData:  session,
				UiPrinter: &noopPrivacyPrinter{},
			}

			applyPrivacyMode(t, handler, encrypt)

			require.Len(t, session.Report.SummaryDetails.Controls, 1)
			var transformedID string
			for id := range session.Report.SummaryDetails.Controls {
				transformedID = id
			}
			assert.NotEqual(t, customPolicyControlID, transformedID)
			enforcement := session.Report.SummaryDetails.Controls[transformedID].VAPEnforcement
			require.NotNil(t, enforcement)
			assert.True(t, enforcement.Bound)
			require.NotEmpty(t, enforcement.PolicyName)
			assert.NotEqual(t, "custom-vap-policy", enforcement.PolicyName)
			assert.Equal(t, []string{"Deny"}, enforcement.Actions)

			require.NoError(t, handler.HandleResults(context.Background(), &cautils.ScanInfo{}))
			enforcement = session.Report.SummaryDetails.Controls[transformedID].VAPEnforcement
			require.NotNil(t, enforcement)
			assert.True(t, enforcement.Bound)
			require.NotEmpty(t, enforcement.PolicyName)
			assert.NotEqual(t, "custom-vap-policy", enforcement.PolicyName)
			assert.Equal(t, []string{"Deny"}, enforcement.Actions)

			serialized, err := handler.ToJson()
			require.NoError(t, err)
			assert.NotContains(t, string(serialized), customPolicyControlID)
			assert.NotContains(t, string(serialized), "custom-vap-policy")

			var output map[string]any
			require.NoError(t, json.Unmarshal(serialized, &output))
			summaryDetails := output["summaryDetails"].(map[string]any)
			controls := summaryDetails["controls"].(map[string]any)
			controlOutput, ok := controls[transformedID].(map[string]any)
			require.True(t, ok)
			vapOutput, ok := controlOutput["vapEnforcement"].(map[string]any)
			require.True(t, ok, "privacy report must retain vapEnforcement")
			assert.Equal(t, true, vapOutput["bound"])
			require.NotEmpty(t, vapOutput["policyName"])
			assert.NotEqual(t, "custom-vap-policy", vapOutput["policyName"])

			if !encrypt {
				return
			}
			decrypted, err := reportcrypto.DecryptReport(serialized, []byte(testMasterKey))
			require.NoError(t, err)
			var restored struct {
				SummaryDetails struct {
					Controls map[string]map[string]any `json:"controls"`
				} `json:"summaryDetails"`
			}
			require.NoError(t, json.Unmarshal(decrypted, &restored))
			restoredControl, ok := restored.SummaryDetails.Controls[customPolicyControlID]
			require.True(t, ok)
			vapEnforcement, ok := restoredControl["vapEnforcement"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, "custom-vap-policy", vapEnforcement["policyName"])
			assert.Equal(t, true, vapEnforcement["bound"])
			assert.Equal(t, []any{"Deny"}, vapEnforcement["actions"])
		})
	}
}

func TestNumericLabelDiagnostics(t *testing.T) {
	const diagnostic = "failed to get resource: pods, labelSelector: ready,size > 2,size<8, fieldSelector: , reason: retry > 3"
	for _, mode := range []string{"hide", "encrypt"} {
		t.Run(mode, func(t *testing.T) {
			session, _ := customControlSession(t)
			session.ScanCoverage.FailedGVRPulls = []cautils.FailedGVRPull{{Error: diagnostic}}
			session.ScanCoverage.PartialGVRPulls = []cautils.PartialGVRPull{{Error: diagnostic}}
			handler := &resultshandling.ResultsHandler{ScanData: session}
			applyPrivacyMode(t, handler, mode == "encrypt")

			data, err := handler.ToJson()
			require.NoError(t, err)
			var report struct {
				ScanCoverage cautils.ScanCoverage `json:"scanCoverage"`
			}
			require.NoError(t, json.Unmarshal(data, &report))
			coverage := report.ScanCoverage
			require.Len(t, coverage.FailedGVRPulls, 1)
			require.Len(t, coverage.PartialGVRPulls, 1)
			for _, got := range []string{coverage.FailedGVRPulls[0].Error, coverage.PartialGVRPulls[0].Error} {
				if mode == "hide" {
					mapping := NewMapping()
					want := "failed to get resource: pods, labelSelector: ready,size > " +
						mapping.GetOrCreate("lbl", "2") + ",size<" + mapping.GetOrCreate("lbl", "8") +
						", fieldSelector: , reason: retry > 3"
					require.Equal(t, want, got)
				} else {
					require.Contains(t, got, "ready,size > ENC[AES256_GCM,")
					require.Contains(t, got, ",size<ENC[AES256_GCM,")
				}
			}
			if mode == "encrypt" {
				restored, err := reportcrypto.DecryptReport(data, []byte(testMasterKey))
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(restored, &report))
				require.Equal(t, diagnostic, report.ScanCoverage.FailedGVRPulls[0].Error)
				require.Equal(t, diagnostic, report.ScanCoverage.PartialGVRPulls[0].Error)
			}
		})
	}
}

// A label operand can have the same spelling as a known resource. It should
// still use the label mapping rather than the generic identity fallback.
func TestNumericLabelMappingPrecedence(t *testing.T) {
	transformer := newRecordingTransformer(&recordingTransformerTestDelegate{})
	_, err := transformer.Transform("res", "2")
	require.NoError(t, err)
	coverage := &cautils.ScanCoverage{
		FailedGVRPulls: []cautils.FailedGVRPull{{
			Error: "labelSelector: size > 2, fieldSelector: , reason: retry",
		}},
	}
	require.NoError(t, transformScanCoverage(coverage, transformer))
	require.Equal(t, "labelSelector: size > masked-lbl, fieldSelector: , reason: retry",
		coverage.FailedGVRPulls[0].Error)
}

// A generated label pseudonym can itself be the name of a resource elsewhere
// in the report. The final identity pass must preserve the generated label
// pseudonym inside labelSelector while still masking real resource references
// with the same spelling in reason fields.
func TestNumericLabelPseudonymSurvivesFinalIdentityPass(t *testing.T) {
	transformer := newRecordingTransformer(NewMappingTransformer())

	labelPseudonym, err := transformer.Transform("lbl", "2")
	require.NoError(t, err)
	// The numeric operand is also a resource name: label precedence still wins.
	_, err = transformer.Transform("res", "2")
	require.NoError(t, err)
	// A resource named exactly like the generated label pseudonym must not
	// overwrite the labelSelector pseudonym, but its real occurrence in reason
	// text and other coverage reason fields must still be masked.
	resourcePseudonym, err := transformer.Transform("res", labelPseudonym)
	require.NoError(t, err)
	require.NotEqual(t, labelPseudonym, resourcePseudonym)

	diagnostic := `labelSelector: size > 2, fieldSelector: , reason: resource "` + labelPseudonym + `" forbidden`
	reason := `resource "` + labelPseudonym + `" forbidden`
	coverage := &cautils.ScanCoverage{
		FailedGVRPulls:       []cautils.FailedGVRPull{{Error: diagnostic}},
		PartialGVRPulls:      []cautils.PartialGVRPull{{Error: diagnostic}},
		NotEvaluatedControls: []cautils.NotEvaluatedControl{{Reason: reason}},
		PolicyDegradations:   []cautils.PolicyDegradation{{Reason: reason}},
		SkippedManifests:     []cautils.SkippedManifest{{Reason: reason}},
	}
	require.NoError(t, transformScanCoverage(coverage, transformer))

	wantDiag := `labelSelector: size > ` + labelPseudonym + `, fieldSelector: , reason: resource "` + resourcePseudonym + `" forbidden`
	wantReason := `resource "` + resourcePseudonym + `" forbidden`
	require.Equal(t, wantDiag, coverage.FailedGVRPulls[0].Error)
	require.Equal(t, wantDiag, coverage.PartialGVRPulls[0].Error)
	require.Equal(t, wantReason, coverage.NotEvaluatedControls[0].Reason)
	require.Equal(t, wantReason, coverage.PolicyDegradations[0].Reason)
	require.Equal(t, wantReason, coverage.SkippedManifests[0].Reason)
}

func TestLabelSelectorKeysStillMaskedWhileValuesPreserved(t *testing.T) {
	transformer := newRecordingTransformer(NewMappingTransformer())

	resPseudonym, err := transformer.Transform("res", "secret-app")
	require.NoError(t, err)
	nsPseudonym, err := transformer.Transform("ns", "secret-ns")
	require.NoError(t, err)
	valPseudonym, err := transformer.Transform("lbl", "2")
	require.NoError(t, err)
	// Resource named like the generated label value pseudonym must not overwrite the value.
	resClashPseudonym, err := transformer.Transform("res", valPseudonym)
	require.NoError(t, err)
	require.NotEqual(t, valPseudonym, resClashPseudonym)
	setValA, err := transformer.Transform("lbl", "alpha")
	require.NoError(t, err)
	setValB, err := transformer.Transform("lbl", "beta")
	require.NoError(t, err)
	eqVal, err := transformer.Transform("lbl", "prod")
	require.NoError(t, err)
	// Resource name containing "in" as substring must not split as set operator.
	domainPseudonym, err := transformer.Transform("res", "domain")
	require.NoError(t, err)

	diagnostic := "labelSelector: secret-app, !secret-ns, secret-app=prod, secret-ns in (alpha,beta), domain=prod, size > 2, fieldSelector: , reason: resource \"" + valPseudonym + "\" forbidden"
	coverage := &cautils.ScanCoverage{
		FailedGVRPulls:  []cautils.FailedGVRPull{{Error: diagnostic}},
		PartialGVRPulls: []cautils.PartialGVRPull{{Error: diagnostic}},
	}
	require.NoError(t, transformScanCoverage(coverage, transformer))

	want := "labelSelector: " + resPseudonym +
		", !" + nsPseudonym +
		", " + resPseudonym + "=" + eqVal +
		", " + nsPseudonym + " in (" + setValA + "," + setValB + ")" +
		", " + domainPseudonym + "=" + eqVal +
		", size > " + valPseudonym +
		", fieldSelector: , reason: resource \"" + resClashPseudonym + "\" forbidden"
	require.Equal(t, want, coverage.FailedGVRPulls[0].Error)
	require.Equal(t, want, coverage.PartialGVRPulls[0].Error)
}

func TestLabelSelectorSetOperatorKeysAndWhitespace(t *testing.T) {
	transformer := newRecordingTransformer(NewMappingTransformer())

	inPseudonym, err := transformer.Transform("res", "in")
	require.NoError(t, err)
	notinPseudonym, err := transformer.Transform("ns", "notin")
	require.NoError(t, err)
	appPseudonym, err := transformer.Transform("res", "secret-app")
	require.NoError(t, err)
	valPseudonym, err := transformer.Transform("lbl", "2")
	require.NoError(t, err)

	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "leading-space in key",
			in:   "labelSelector:  in in (2), fieldSelector: , reason: retry",
			want: "labelSelector:  " + inPseudonym + " in (" + valPseudonym + "), fieldSelector: , reason: retry",
		},
		{
			name: "leading-space notin key",
			in:   "labelSelector:  notin in (2), fieldSelector: , reason: retry",
			want: "labelSelector:  " + notinPseudonym + " in (" + valPseudonym + "), fieldSelector: , reason: retry",
		},
		{
			name: "LF before set operator",
			in:   "labelSelector: secret-app\nin (2), fieldSelector: , reason: retry",
			want: "labelSelector: " + appPseudonym + "\nin (" + valPseudonym + "), fieldSelector: , reason: retry",
		},
		{
			name: "CR before set operator",
			in:   "labelSelector: secret-app\rin (2), fieldSelector: , reason: retry",
			want: "labelSelector: " + appPseudonym + "\rin (" + valPseudonym + "), fieldSelector: , reason: retry",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coverage := &cautils.ScanCoverage{
				FailedGVRPulls:  []cautils.FailedGVRPull{{Error: tc.in}},
				PartialGVRPulls: []cautils.PartialGVRPull{{Error: tc.in}},
			}
			require.NoError(t, transformScanCoverage(coverage, transformer))
			require.Equal(t, tc.want, coverage.FailedGVRPulls[0].Error)
			require.Equal(t, tc.want, coverage.PartialGVRPulls[0].Error)
		})
	}
}

func TestLabelSelectorEncryptedEnvelopeNotSplitOnCommas(t *testing.T) {
	transformer := newRecordingTransformer(NewMappingTransformer())

	// Register a resource whose name appears inside the encrypted envelope's
	// comma-separated segments to prove the envelope is never split or rewritten.
	nonceClashPseudonym, err := transformer.Transform("res", "noncefrag")
	require.NoError(t, err)
	appPseudonym, err := transformer.Transform("res", "secret-app")
	require.NoError(t, err)

	envelope := "ENC[AES256_GCM,noncefrag,ciphertext==]"
	diagnostic := "labelSelector: secret-app=" + envelope + ", size > " + envelope + ", fieldSelector: , reason: noncefrag"
	got := transformer.replaceKnownIdentitiesWithProtectedSpans(diagnostic, nil)

	want := "labelSelector: " + appPseudonym + "=" + envelope + ", size > " + envelope + ", fieldSelector: , reason: " + nonceClashPseudonym
	require.Equal(t, want, got)
}

func TestLabelSelectorNonNumericComparisonOperandMasked(t *testing.T) {
	transformer := newRecordingTransformer(NewMappingTransformer())

	appPseudonym, err := transformer.Transform("res", "secret-app")
	require.NoError(t, err)
	nsPseudonym, err := transformer.Transform("ns", "secret-ns")
	require.NoError(t, err)
	numPseudonym, err := transformer.Transform("lbl", "2")
	require.NoError(t, err)
	// A resource matching the numeric label pseudonym must not overwrite the numeric operand.
	_, err = transformer.Transform("res", numPseudonym)
	require.NoError(t, err)

	diagnostic := "labelSelector: size > secret-app, tier < secret-ns, count > 2, fieldSelector: , reason: retry"
	coverage := &cautils.ScanCoverage{
		FailedGVRPulls:  []cautils.FailedGVRPull{{Error: diagnostic}},
		PartialGVRPulls: []cautils.PartialGVRPull{{Error: diagnostic}},
	}
	require.NoError(t, transformScanCoverage(coverage, transformer))

	want := "labelSelector: size > " + appPseudonym + ", tier < " + nsPseudonym + ", count > " + numPseudonym + ", fieldSelector: , reason: retry"
	require.Equal(t, want, coverage.FailedGVRPulls[0].Error)
	require.Equal(t, want, coverage.PartialGVRPulls[0].Error)
}

func TestLabelSelectorUntransformedPseudonymAndTrailingTextMasked(t *testing.T) {
	transformer := newRecordingTransformer(NewMappingTransformer())

	// Existing label pseudonym `p` for "2", plus a real resource whose name is literally `p`.
	labelPseudonym, err := transformer.Transform("lbl", "2")
	require.NoError(t, err)
	resForLabelPseudonym, err := transformer.Transform("res", labelPseudonym)
	require.NoError(t, err)
	require.NotEqual(t, labelPseudonym, resForLabelPseudonym)
	appPseudonym, err := transformer.Transform("res", "secret-app")
	require.NoError(t, err)

	// In `size > p`, `p` was never transformed as a numeric operand so it must
	// be masked as the real resource name. In `app in (2) secret-app`, only
	// the transformed `(2)` span is protected, so trailing `secret-app` must be masked.
	diagnostic := "labelSelector: size > " + labelPseudonym + ", app in (2) secret-app, fieldSelector: , reason: retry"
	coverage := &cautils.ScanCoverage{
		FailedGVRPulls:  []cautils.FailedGVRPull{{Error: diagnostic}},
		PartialGVRPulls: []cautils.PartialGVRPull{{Error: diagnostic}},
	}
	require.NoError(t, transformScanCoverage(coverage, transformer))

	want := "labelSelector: size > " + resForLabelPseudonym + ", app in (" + labelPseudonym + ") " + appPseudonym + ", fieldSelector: , reason: retry"
	require.Equal(t, want, coverage.FailedGVRPulls[0].Error)
	require.Equal(t, want, coverage.PartialGVRPulls[0].Error)
}
