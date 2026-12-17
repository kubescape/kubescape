package anonymizer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	customPolicyControlID      = "CUSTOM_POLICY_ID_privacy_audit"
	customPolicyControlName    = "CUSTOM_POLICY_NAME_internal_policy"
	customPolicyDescription    = "Applies to internal custom policies with sensitive criteria."
	customPolicyRemediation    = "Restrict custom policy metadata to trusted handling."
	customPolicyFrameworkName  = "custom-framework"
	customPolicyExceptionName  = "custom-policy-exception"
	customPolicyExceptionGUID  = "guid-custom-policy-exception"
	customPolicyExceptionCause = "accepted for internal custom policy"
)

func customControlSession(t *testing.T) (*cautils.OPASessionObj, string) {
	t.Helper()
	resource, err := workloadinterface.NewWorkload([]byte(`{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "payments-api", "namespace": "finance-prod"}
	}`))
	require.NoError(t, err)
	oldID := resource.GetID()

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Initialize(1)
	resourceIDs.Append(apis.StatusFailed, oldID)
	control := reportsummary.ControlSummary{
		ControlID:   customPolicyControlID,
		Name:        customPolicyControlName,
		Description: customPolicyDescription,
		Remediation: customPolicyRemediation,
		ScoreFactor: 8,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceIDs: resourceIDs,
	}

	reason := customPolicyExceptionCause
	exception := armotypes.PostureExceptionPolicy{
		PortalBase: armotypes.PortalBase{
			Name: customPolicyExceptionName,
			GUID: customPolicyExceptionGUID,
		},
		PolicyType: "postureExceptionPolicy",
		Actions:    []armotypes.PostureExceptionPolicyActions{armotypes.AlertOnly},
		PosturePolicies: []armotypes.PosturePolicy{{
			FrameworkName: customPolicyFrameworkName,
			ControlID:     customPolicyControlID,
			ControlName:   customPolicyControlName,
			RuleName:      "custom-policy-rule",
		}},
		Reason: &reason,
	}

	prioritized := prioritization.PrioritizedResource{
		ResourceID: oldID,
		PriorityVector: []prioritization.ControlsVector{{
			AttackTrackName: "custom-track",
			Type:            prioritization.ControlPriorityVectorType,
			Vector: []prioritization.PriorityVectorControl{{
				ControlID: customPolicyControlID,
				Category:  "custom-category",
			}},
			Score: 7, Severity: 8,
		}},
		Score: 7, Severity: 8,
	}

	resultPrioritized := prioritized
	results := map[string]resourcesresults.Result{
		oldID: {
			ResourceID:          oldID,
			PrioritizedResource: &resultPrioritized,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: customPolicyControlID,
				Name:      customPolicyControlName,
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:      "custom-policy-rule",
					Status:    apis.StatusFailed,
					Exception: []armotypes.PostureExceptionPolicy{exception},
				}},
			}},
		},
	}

	session := &cautils.OPASessionObj{
		AllResources:    map[string]workloadinterface.IMetadata{oldID: resource},
		ResourcesResult: results,
		ResourcesPrioritized: map[string]prioritization.PrioritizedResource{
			oldID: prioritized,
		},
		ResourceSource: map[string]reporthandling.Source{},
		Metadata:       &reporthandlingv2.Metadata{},
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{customPolicyControlID: control},
				Frameworks: []reportsummary.FrameworkSummary{{
					Name:     customPolicyFrameworkName,
					Controls: reportsummary.ControlSummaries{customPolicyControlID: control},
				}},
			},
		},
		ExceptionAudit: &cautils.ExceptionAudit{
			Summary:   cautils.ExceptionAuditSummary{Total: 1, Active: 1, Matched: 1},
			Generated: true,
			Items: []cautils.ExceptionAuditItem{{
				Name:            customPolicyExceptionName,
				Status:          "matched",
				MatchCount:      1,
				ControlIDs:      []string{customPolicyControlID},
				InvalidControls: []string{"C-9999"},
				MatchedResources: []cautils.ExceptionAuditMatch{{
					ResourceID: oldID,
					Kind:       "Deployment",
					Namespace:  "finance-prod",
					Name:       "payments-api",
					ControlID:  customPolicyControlID,
					RuleName:   "custom-policy-rule",
				}},
			}},
		},
		ScanCoverage: cautils.ScanCoverage{
			FailedGVRPulls: []cautils.FailedGVRPull{{
				GVR:      "apps/v1/deployments",
				Error:    "list forbidden",
				Controls: []string{customPolicyControlID, "C-0017"},
			}},
			NotEvaluatedControls: []cautils.NotEvaluatedControl{{
				ControlID:   customPolicyControlID,
				MissingGVRs: []string{"apps/v1/deployments"},
			}},
		},
	}
	session.SetCatalog(cautils.NewMapResourceCatalog(map[string]workloadinterface.IMetadata{oldID: resource}))
	return session, oldID
}

func assertCustomControlTransformed(t *testing.T, session *cautils.OPASessionObj, oldResourceID string, encrypted bool) (string, string) {
	t.Helper()
	controls := session.Report.SummaryDetails.Controls
	require.Len(t, controls, 1)
	var transformedID string
	var summary reportsummary.ControlSummary
	for key, control := range controls {
		transformedID = key
		summary = control
	}
	assert.NotEmpty(t, transformedID)
	assert.NotEqual(t, customPolicyControlID, transformedID)
	assert.Equal(t, transformedID, summary.ControlID)
	assert.NotEqual(t, customPolicyControlName, summary.Name)
	assert.NotEmpty(t, summary.Name)
	assert.Equal(t, customPolicyDescription, summary.Description)
	assert.Equal(t, customPolicyRemediation, summary.Remediation)
	if encrypted {
		assert.True(t, strings.HasPrefix(transformedID, "ENC[AES256_GCM,"), "control ID %q is not encrypted", transformedID)
		assert.True(t, strings.HasPrefix(summary.Name, "ENC[AES256_GCM,"), "control name %q is not encrypted", summary.Name)
	} else {
		assert.True(t, strings.HasPrefix(transformedID, "control-"), "control ID %q lacks hide prefix", transformedID)
		assert.True(t, strings.HasPrefix(summary.Name, "control-name-"), "control name %q lacks hide prefix", summary.Name)
	}
	require.Len(t, summary.ResourceIDs.All(), 1)
	for resourceID, status := range summary.ResourceIDs.All() {
		assert.Equal(t, apis.StatusFailed, status)
		assert.NotEqual(t, oldResourceID, resourceID)
		_, ok := session.GetCatalog().Get(resourceID)
		assert.True(t, ok, "transformed resource ID %q must resolve in the catalog", resourceID)
	}

	require.Len(t, session.Report.SummaryDetails.Frameworks, 1)
	frameworkControls := session.Report.SummaryDetails.Frameworks[0].Controls
	require.Len(t, frameworkControls, 1)
	frameworkControl, ok := frameworkControls[transformedID]
	require.True(t, ok, "framework controls must be keyed by the transformed control ID")
	assert.Equal(t, transformedID, frameworkControl.ControlID)
	assert.Equal(t, summary.Name, frameworkControl.Name)
	assert.Equal(t, summary.Description, frameworkControl.Description)
	assert.Equal(t, summary.Remediation, frameworkControl.Remediation)
	for resourceID := range frameworkControl.ResourceIDs.All() {
		assert.Contains(t, session.ResourcesResult, resourceID)
	}

	require.Len(t, session.ResourcesResult, 1)
	var result resourcesresults.Result
	for resourceID, current := range session.ResourcesResult {
		assert.NotEqual(t, oldResourceID, resourceID)
		_, ok := session.GetCatalog().Get(resourceID)
		assert.True(t, ok, "transformed resource ID %q must resolve in the catalog", resourceID)
		result = current
	}
	require.Len(t, result.AssociatedControls, 1)
	associated := result.AssociatedControls[0]
	assert.Equal(t, transformedID, associated.ControlID)
	assert.Equal(t, summary.Name, associated.Name)
	require.NotNil(t, result.PrioritizedResource)
	require.Len(t, result.PrioritizedResource.PriorityVector, 1)
	require.Len(t, result.PrioritizedResource.PriorityVector[0].Vector, 1)
	assert.Equal(t, transformedID, result.PrioritizedResource.PriorityVector[0].Vector[0].ControlID)

	require.Len(t, session.ResourcesPrioritized, 1)
	for resourceID, prioritized := range session.ResourcesPrioritized {
		assert.Equal(t, resourceID, prioritized.ResourceID)
		require.Len(t, prioritized.PriorityVector, 1)
		require.Len(t, prioritized.PriorityVector[0].Vector, 1)
		assert.Equal(t, transformedID, prioritized.PriorityVector[0].Vector[0].ControlID)
	}

	require.Len(t, associated.ResourceAssociatedRules, 1)
	rule := associated.ResourceAssociatedRules[0]
	require.Len(t, rule.Exception, 1)
	exception := rule.Exception[0]
	assert.NotEqual(t, customPolicyExceptionName, exception.Name)
	assert.NotEqual(t, customPolicyExceptionGUID, exception.GUID)
	require.NotNil(t, exception.Reason)
	assert.NotEqual(t, customPolicyExceptionCause, *exception.Reason)
	require.Len(t, exception.PosturePolicies, 1)
	assert.Equal(t, customPolicyFrameworkName, exception.PosturePolicies[0].FrameworkName)
	assert.Equal(t, transformedID, exception.PosturePolicies[0].ControlID)
	assert.Equal(t, summary.Name, exception.PosturePolicies[0].ControlName)

	require.NotNil(t, session.ExceptionAudit)
	require.Len(t, session.ExceptionAudit.Items, 1)
	item := session.ExceptionAudit.Items[0]
	assert.NotEqual(t, customPolicyExceptionName, item.Name)
	assert.Equal(t, []string{transformedID}, item.ControlIDs)
	require.Len(t, item.InvalidControls, 1)
	assert.NotEmpty(t, item.InvalidControls[0])
	assert.NotEqual(t, "C-9999", item.InvalidControls[0])
	require.Len(t, item.MatchedResources, 1)
	match := item.MatchedResources[0]
	assert.Equal(t, transformedID, match.ControlID)
	assert.NotEqual(t, "payments-api", match.Name)
	assert.NotEqual(t, "finance-prod", match.Namespace)
	assert.Contains(t, session.ResourcesResult, match.ResourceID)

	require.Len(t, session.ScanCoverage.FailedGVRPulls, 1)
	require.Len(t, session.ScanCoverage.FailedGVRPulls[0].Controls, 2)
	assert.Equal(t, transformedID, session.ScanCoverage.FailedGVRPulls[0].Controls[0])
	assert.NotEmpty(t, session.ScanCoverage.FailedGVRPulls[0].Controls[1])
	assert.NotEqual(t, "C-0017", session.ScanCoverage.FailedGVRPulls[0].Controls[1])
	require.Len(t, session.ScanCoverage.NotEvaluatedControls, 1)
	assert.Equal(t, transformedID, session.ScanCoverage.NotEvaluatedControls[0].ControlID)

	return transformedID, summary.Name
}

func TestApplyHidesCustomControlIdentities(t *testing.T) {
	session, oldID := customControlSession(t)
	handler := &resultshandling.ResultsHandler{ScanData: session}

	require.NoError(t, Apply(handler))

	assertCustomControlTransformed(t, session, oldID, false)

	serialized, err := handler.ToJson()
	require.NoError(t, err)
	for _, secret := range []string{
		customPolicyControlID,
		customPolicyControlName,
		"C-9999",
		"C-0017",
		"payments-api",
		"finance-prod",
	} {
		assert.NotContains(t, string(serialized), secret, "--hide report must not contain %q", secret)
	}
}

func TestApplyEncryptedCustomControlIdentitiesRoundTrip(t *testing.T) {
	const masterKey = "01234567890123456789012345678901"
	session, oldID := customControlSession(t)
	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	require.NoError(t, ApplyEncrypted(handler, dek, []byte(masterKey)))

	transformedID, transformedName := assertCustomControlTransformed(t, session, oldID, true)
	assert.Contains(t, transformedID, "ENC[AES256_GCM,")
	assert.Contains(t, transformedName, "ENC[AES256_GCM,")

	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)
	for _, secret := range []string{
		customPolicyControlID,
		customPolicyControlName,
		"C-9999",
		"C-0017",
		"payments-api",
		"finance-prod",
	} {
		assert.NotContains(t, string(encryptedJSON), secret, "--encrypt report must not contain %q", secret)
	}
	assert.Contains(t, string(encryptedJSON), "ENC[AES256_GCM,")

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(masterKey))
	require.NoError(t, err)
	assert.NotContains(t, string(decryptedJSON), "ENC[AES256_GCM,")

	var report map[string]any
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))

	summaryDetails := report["summaryDetails"].(map[string]any)
	summaryControls := summaryDetails["controls"].(map[string]any)
	require.Contains(t, summaryControls, customPolicyControlID)
	summaryControl := summaryControls[customPolicyControlID].(map[string]any)
	assert.Equal(t, customPolicyControlID, summaryControl["controlID"])
	assert.Equal(t, customPolicyControlName, summaryControl["name"])

	frameworks := summaryDetails["frameworks"].([]any)
	require.Len(t, frameworks, 1)
	frameworkControls := frameworks[0].(map[string]any)["controls"].(map[string]any)
	require.Contains(t, frameworkControls, customPolicyControlID)
	frameworkControl := frameworkControls[customPolicyControlID].(map[string]any)
	assert.Equal(t, customPolicyControlID, frameworkControl["controlID"])
	assert.Equal(t, customPolicyControlName, frameworkControl["name"])

	results := report["results"].([]any)
	require.Len(t, results, 1)
	result := results[0].(map[string]any)
	assert.Equal(t, oldID, result["resourceID"])
	resultControls := result["controls"].([]any)
	require.Len(t, resultControls, 1)
	resultControl := resultControls[0].(map[string]any)
	assert.Equal(t, customPolicyControlID, resultControl["controlID"])
	assert.Equal(t, customPolicyControlName, resultControl["name"])

	prioritized := result["prioritizedResource"].(map[string]any)
	priorityVectors := prioritized["priorityVector"].([]any)
	require.Len(t, priorityVectors, 1)
	vectorEntries := priorityVectors[0].(map[string]any)["vector"].([]any)
	require.Len(t, vectorEntries, 1)
	assert.Equal(t, customPolicyControlID, vectorEntries[0].(map[string]any)["controlID"])

	rules := resultControl["rules"].([]any)
	require.Len(t, rules, 1)
	exceptions := rules[0].(map[string]any)["exception"].([]any)
	require.Len(t, exceptions, 1)
	exception := exceptions[0].(map[string]any)
	assert.Equal(t, customPolicyExceptionName, exception["name"])
	assert.Equal(t, customPolicyExceptionGUID, exception["guid"])
	assert.Equal(t, customPolicyExceptionCause, exception["reason"])
	posturePolicies := exception["posturePolicies"].([]any)
	require.Len(t, posturePolicies, 1)
	policy := posturePolicies[0].(map[string]any)
	assert.Equal(t, customPolicyControlID, policy["controlID"])
	assert.Equal(t, customPolicyControlName, policy["controlName"])
	assert.Equal(t, customPolicyFrameworkName, policy["frameworkName"])

	audit := report["exceptionAudit"].(map[string]any)
	items := audit["items"].([]any)
	require.Len(t, items, 1)
	item := items[0].(map[string]any)
	assert.Equal(t, customPolicyExceptionName, item["name"])
	assert.Equal(t, []any{customPolicyControlID}, item["controlIDs"])
	assert.Equal(t, []any{"C-9999"}, item["invalidControls"])
	matches := item["matchedResources"].([]any)
	require.Len(t, matches, 1)
	match := matches[0].(map[string]any)
	assert.Equal(t, oldID, match["resourceID"])
	assert.Equal(t, "payments-api", match["name"])
	assert.Equal(t, "finance-prod", match["namespace"])
	assert.Equal(t, customPolicyControlID, match["controlID"])

	coverage := report["scanCoverage"].(map[string]any)
	failed := coverage["failedGVRPulls"].([]any)
	require.Len(t, failed, 1)
	assert.Equal(t, []any{customPolicyControlID, "C-0017"}, failed[0].(map[string]any)["controls"])
	notEvaluated := coverage["notEvaluatedControls"].([]any)
	require.Len(t, notEvaluated, 1)
	assert.Equal(t, customPolicyControlID, notEvaluated[0].(map[string]any)["controlID"])

	resources := report["resources"].([]any)
	require.Len(t, resources, 1)
	resource := resources[0].(map[string]any)
	assert.Equal(t, oldID, resource["resourceID"])
	objectMetadata := resource["object"].(map[string]any)["metadata"].(map[string]any)
	assert.Equal(t, "payments-api", objectMetadata["name"])
	assert.Equal(t, "finance-prod", objectMetadata["namespace"])
}

// controlScanMetadata is what `kubescape scan control <id>` with a scan contract
// records: the ID is in the targets and in the contract's effective policy.
func controlScanMetadata(controlID string) reporthandlingv2.ScanMetadata {
	return reporthandlingv2.ScanMetadata{
		TargetType:  string(apisv1.KindControl),
		TargetNames: []string{controlID},
		ScanContract: &reporthandlingv2.ScanContractMetadata{
			Effective: &reporthandlingv2.ScanContractEffectiveSettings{
				Policy: &reporthandlingv2.ScanContractPolicy{Controls: []string{controlID}},
				Scope:  &reporthandlingv2.ScanContractScope{IncludeNamespaces: []string{"finance-prod"}},
			},
		},
	}
}

func TestApplyTransformsControlIDsInScanMetadata(t *testing.T) {
	const masterKey = "01234567890123456789012345678901"

	encrypt := func(handler *resultshandling.ResultsHandler) error {
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		return ApplyEncrypted(handler, dek, []byte(masterKey))
	}
	for _, tc := range []struct {
		name, requested string
		apply           func(*resultshandling.ResultsHandler) error
		encrypted       bool
	}{
		{"hide", customPolicyControlID, Apply, false},
		{"hide, requested in another case", strings.ToLower(customPolicyControlID), Apply, false},
		{"encrypt", customPolicyControlID, encrypt, true},
		{"encrypt, requested in another case", strings.ToLower(customPolicyControlID), encrypt, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, _ := customControlSession(t)
			session.Metadata.ScanMetadata = controlScanMetadata(tc.requested)
			session.Report.Metadata.ScanMetadata = controlScanMetadata(tc.requested)
			handler := &resultshandling.ResultsHandler{ScanData: session}
			require.NoError(t, tc.apply(handler))

			require.Len(t, session.Report.SummaryDetails.Controls, 1)
			for transformedID := range session.Report.SummaryDetails.Controls {
				require.NotEqual(t, customPolicyControlID, transformedID)
				for _, scan := range []reporthandlingv2.ScanMetadata{session.Metadata.ScanMetadata, session.Report.Metadata.ScanMetadata} {
					assert.Equal(t, []string{transformedID}, scan.TargetNames)
					assert.Equal(t, []string{transformedID}, scan.ScanContract.Effective.Policy.Controls)
					assert.NotEqual(t, []string{"finance-prod"}, scan.ScanContract.Effective.Scope.IncludeNamespaces)
				}
			}

			serialized, err := handler.ToJson()
			require.NoError(t, err)
			assert.NotContains(t, strings.ToLower(string(serialized)), strings.ToLower(customPolicyControlID))

			if !tc.encrypted {
				return
			}
			decryptedJSON, err := reportcrypto.DecryptReport(serialized, []byte(masterKey))
			require.NoError(t, err)
			var report struct {
				Metadata reporthandlingv2.Metadata `json:"metadata"`
			}
			require.NoError(t, json.Unmarshal(decryptedJSON, &report))
			assert.Equal(t, controlScanMetadata(customPolicyControlID), report.Metadata.ScanMetadata)
		})
	}
}

// Framework names stay readable in the summary, so a framework scan's targets do too.
func TestApplyKeepsFrameworkNamesInScanMetadata(t *testing.T) {
	session, _ := customControlSession(t)
	session.Metadata.ScanMetadata = reporthandlingv2.ScanMetadata{
		TargetType:  string(apisv1.KindFramework),
		TargetNames: []string{customPolicyFrameworkName},
	}

	require.NoError(t, Apply(&resultshandling.ResultsHandler{ScanData: session}))

	assert.Equal(t, []string{customPolicyFrameworkName}, session.Metadata.ScanMetadata.TargetNames)
	require.Len(t, session.Report.SummaryDetails.Frameworks, 1)
	assert.Equal(t, customPolicyFrameworkName, session.Report.SummaryDetails.Frameworks[0].Name)
}
