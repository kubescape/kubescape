package reportcrypto_test

import (
	"encoding/json"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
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

func TestDecryptReportRestoresCustomControlIdentitiesAndKeepsUnknownFields(t *testing.T) {
	const (
		masterKey   = "01234567890123456789012345678901"
		controlID   = "CUSTOM_POLICY_ID_privacy_audit"
		controlName = "CUSTOM_POLICY_NAME_internal_policy"
	)

	workload, err := workloadinterface.NewWorkload([]byte(`{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "checkout", "namespace": "production"}
	}`))
	require.NoError(t, err)
	originalID := workload.GetID()

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Initialize(1)
	resourceIDs.Append(apis.StatusFailed, originalID)
	summaryControl := reportsummary.ControlSummary{
		ControlID:   controlID,
		Name:        controlName,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceIDs: resourceIDs,
	}
	reason := "accepted for internal policy"
	exception := armotypes.PostureExceptionPolicy{
		PortalBase: armotypes.PortalBase{Name: "custom-waiver", GUID: "custom-waiver-guid"},
		PosturePolicies: []armotypes.PosturePolicy{{
			FrameworkName: "custom-framework",
			ControlID:     controlID,
			ControlName:   controlName,
		}},
		Reason: &reason,
	}
	prioritized := prioritization.PrioritizedResource{
		ResourceID: originalID,
		PriorityVector: []prioritization.ControlsVector{{
			Type:   prioritization.ControlPriorityVectorType,
			Vector: []prioritization.PriorityVectorControl{{ControlID: controlID}},
		}},
	}
	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{originalID: workload},
		ResourcesResult: map[string]resourcesresults.Result{
			originalID: {
				ResourceID:          originalID,
				PrioritizedResource: &prioritized,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: controlID,
					Name:      controlName,
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
						Name:      "custom-rule",
						Exception: []armotypes.PostureExceptionPolicy{exception},
					}},
				}},
			},
		},
		ResourcesPrioritized: map[string]prioritization.PrioritizedResource{originalID: prioritized},
		ResourceSource:       map[string]reporthandling.Source{},
		Metadata:             &reporthandlingv2.Metadata{},
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{controlID: summaryControl},
				Frameworks: []reportsummary.FrameworkSummary{{
					Name:     "custom-framework",
					Controls: reportsummary.ControlSummaries{controlID: summaryControl},
				}},
			},
		},
		ExceptionAudit: &cautils.ExceptionAudit{
			Items: []cautils.ExceptionAuditItem{{
				Name:            "custom-waiver",
				ControlIDs:      []string{controlID},
				InvalidControls: []string{"C-9999"},
				MatchedResources: []cautils.ExceptionAuditMatch{{
					ResourceID: originalID,
					ControlID:  controlID,
				}},
			}},
		},
		ScanCoverage: cautils.ScanCoverage{
			FailedGVRPulls:       []cautils.FailedGVRPull{{Controls: []string{controlID, "C-0017"}}},
			NotEvaluatedControls: []cautils.NotEvaluatedControl{{ControlID: controlID}},
		},
	}
	session.SetCatalog(cautils.NewMapResourceCatalog(map[string]workloadinterface.IMetadata{originalID: workload}))

	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(masterKey)))
	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)

	var report map[string]any
	require.NoError(t, json.Unmarshal(encryptedJSON, &report))

	summary := report["summaryDetails"].(map[string]any)
	summaryControls := summary["controls"].(map[string]any)
	require.Len(t, summaryControls, 1)
	for key, raw := range summaryControls {
		require.NotEqual(t, controlID, key)
		raw.(map[string]any)["futureSummaryField"] = "summary"
	}
	frameworks := summary["frameworks"].([]any)
	fwControls := frameworks[0].(map[string]any)["controls"].(map[string]any)
	require.Len(t, fwControls, 1)
	for key, raw := range fwControls {
		require.NotEqual(t, controlID, key)
		raw.(map[string]any)["futureFrameworkField"] = "framework"
	}
	result := report["results"].([]any)[0].(map[string]any)
	resultControl := result["controls"].([]any)[0].(map[string]any)
	resultControl["futureResultField"] = "result"
	vectorEntry := result["prioritizedResource"].(map[string]any)["priorityVector"].([]any)[0].(map[string]any)["vector"].([]any)[0].(map[string]any)
	vectorEntry["futureVectorField"] = "vector"
	policy := resultControl["rules"].([]any)[0].(map[string]any)["exception"].([]any)[0].(map[string]any)["posturePolicies"].([]any)[0].(map[string]any)
	policy["futurePolicyField"] = "policy"
	auditItem := report["exceptionAudit"].(map[string]any)["items"].([]any)[0].(map[string]any)
	auditItem["futureAuditField"] = "audit"
	match := auditItem["matchedResources"].([]any)[0].(map[string]any)
	match["futureMatchField"] = "match"
	coverage := report["scanCoverage"].(map[string]any)
	failed := coverage["failedGVRPulls"].([]any)[0].(map[string]any)
	failed["futureFailedField"] = "failed"
	notEvaluated := coverage["notEvaluatedControls"].([]any)[0].(map[string]any)
	notEvaluated["futureNotEvaluatedField"] = "not-evaluated"

	mutated, err := json.Marshal(report)
	require.NoError(t, err)
	decrypted, err := reportcrypto.DecryptReport(mutated, []byte(masterKey))
	require.NoError(t, err)

	var restored map[string]any
	require.NoError(t, json.Unmarshal(decrypted, &restored))
	restoredSummary := restored["summaryDetails"].(map[string]any)
	restoredSummaryControl := restoredSummary["controls"].(map[string]any)[controlID].(map[string]any)
	assert.Equal(t, controlID, restoredSummaryControl["controlID"])
	assert.Equal(t, controlName, restoredSummaryControl["name"])
	assert.Equal(t, "summary", restoredSummaryControl["futureSummaryField"])

	restoredFrameworkControl := restoredSummary["frameworks"].([]any)[0].(map[string]any)["controls"].(map[string]any)[controlID].(map[string]any)
	assert.Equal(t, controlID, restoredFrameworkControl["controlID"])
	assert.Equal(t, controlName, restoredFrameworkControl["name"])
	assert.Equal(t, "framework", restoredFrameworkControl["futureFrameworkField"])

	restoredResult := restored["results"].([]any)[0].(map[string]any)
	restoredControl := restoredResult["controls"].([]any)[0].(map[string]any)
	assert.Equal(t, controlID, restoredControl["controlID"])
	assert.Equal(t, controlName, restoredControl["name"])
	assert.Equal(t, "result", restoredControl["futureResultField"])
	restoredVector := restoredResult["prioritizedResource"].(map[string]any)["priorityVector"].([]any)[0].(map[string]any)["vector"].([]any)[0].(map[string]any)
	assert.Equal(t, controlID, restoredVector["controlID"])
	assert.Equal(t, "vector", restoredVector["futureVectorField"])
	restoredPolicy := restoredControl["rules"].([]any)[0].(map[string]any)["exception"].([]any)[0].(map[string]any)["posturePolicies"].([]any)[0].(map[string]any)
	assert.Equal(t, controlID, restoredPolicy["controlID"])
	assert.Equal(t, controlName, restoredPolicy["controlName"])
	assert.Equal(t, "policy", restoredPolicy["futurePolicyField"])

	restoredAuditItem := restored["exceptionAudit"].(map[string]any)["items"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{controlID}, restoredAuditItem["controlIDs"])
	assert.Equal(t, []any{"C-9999"}, restoredAuditItem["invalidControls"])
	assert.Equal(t, "audit", restoredAuditItem["futureAuditField"])
	restoredMatch := restoredAuditItem["matchedResources"].([]any)[0].(map[string]any)
	assert.Equal(t, controlID, restoredMatch["controlID"])
	assert.Equal(t, "match", restoredMatch["futureMatchField"])

	restoredCoverage := restored["scanCoverage"].(map[string]any)
	restoredFailed := restoredCoverage["failedGVRPulls"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{controlID, "C-0017"}, restoredFailed["controls"])
	assert.Equal(t, "failed", restoredFailed["futureFailedField"])
	restoredNotEvaluated := restoredCoverage["notEvaluatedControls"].([]any)[0].(map[string]any)
	assert.Equal(t, controlID, restoredNotEvaluated["controlID"])
	assert.Equal(t, "not-evaluated", restoredNotEvaluated["futureNotEvaluatedField"])
}
