package storage

import (
	"context"
	"errors"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func TestSweepOrphanedPostureResults_DetailOnlyPartialWrite(t *testing.T) {
	ctx := context.Background()
	//nolint:staticcheck // The pinned storage client lacks the summary apply schema required by NewClientset.
	client := fake.NewSimpleClientset()
	saveErr := errors.New("summary storage unavailable")
	client.PrependReactor("create", "workloadconfigurationscansummaries", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, saveErr
	})
	store := &APIServerStore{StorageClient: client.SpdxV1beta1(), namespace: "kubescape", continuousPostureScan: true}
	controls := map[string]apis.ScanningStatus{"C-0264": apis.StatusFailed}
	require.ErrorIs(t, store.StorePostureReportResults(ctx,
		sweepReport(sweepEarlier, controls, sweepObject{kind: "Pod", namespace: "default", name: "gone"})), saveErr)
	require.Equal(t, []string{"default/pod-gone"}, scanNames(t, store))
	require.Empty(t, summaryNames(t, store))

	require.NoError(t, store.SweepOrphanedPostureResults(ctx, sweepReport(sweepLater, controls), listedInFull("/v1/pods")))
	require.Empty(t, scanNames(t, store), "eligible detail left behind by failed summary creation must be swept")
}

func TestSweepOrphanedPostureResults_DetailOnlySafeguards(t *testing.T) {
	ctx := context.Background()
	scan := &v1beta1.WorkloadConfigurationScan{
		ObjectMeta: metav1.ObjectMeta{
			Name: "pod-gone", Namespace: "default", UID: "pod-scan", ResourceVersion: "10",
			Labels: map[string]string{helpersv1.RelatedKindMetadataKey: "Pod", helpersv1.RelatedNamespaceMetadataKey: "default"},
		},
		Spec: v1beta1.WorkloadConfigurationScanSpec{
			Metadata: &v1beta1.WorkloadConfigurationScanMeta{Report: v1beta1.ReportMeta{CreatedAt: metav1.NewTime(sweepEarlier)}},
			Controls: map[string]v1beta1.ScannedControl{"C-0264": {ControlID: "C-0264"}},
		},
	}
	summary := &v1beta1.WorkloadConfigurationScanSummary{
		ObjectMeta: scan.ObjectMeta,
		Spec: v1beta1.WorkloadConfigurationScanSummarySpec{
			Controls: map[string]v1beta1.ScannedControlSummary{"C-0264": {ControlID: "C-0264"}},
		},
	}
	const details = "workloadconfigurationscans"
	resource := v1beta1.SchemeGroupVersion.WithResource(details)
	for _, tc := range []struct {
		name        string
		keepDetail  bool
		keepSummary bool
	}{
		{name: "legacy detail with report time in spec"},
		{name: "excluded namespace", keepDetail: true},
		{name: "only selected namespaces", keepDetail: true},
		{name: "kind listed only in part", keepDetail: true},
		{name: "legacy detail refreshed by this report", keepDetail: true},
		{name: "control not evaluated", keepDetail: true},
		{name: "no stored controls", keepDetail: true},
		{name: "summary-backed pair is swept"},
		{name: "summary-backed pair kept by summary controls", keepDetail: true, keepSummary: true},
		{name: "detail updated after list", keepDetail: true},
		{name: "detail updated after get", keepDetail: true},
		{name: "summary appears before delete", keepSummary: true},
		{name: "detail get returns not found"},
		{name: "detail delete returns not found"},
		{name: "paginated listing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr := sweepReport(sweepLater, map[string]apis.ScanningStatus{"C-0264": apis.StatusFailed})
			collection := listedInFull("/v1/pods")
			detail := scan.DeepCopy()
			pair := summary.DeepCopy()
			switch tc.name {
			case "excluded namespace":
				pr.Metadata.ScanMetadata.ExcludedNamespaces = []string{"default"}
			case "only selected namespaces":
				pr.Metadata.ScanMetadata.IncludeNamespaces = []string{"another"}
			case "kind listed only in part":
				collection.Incomplete = []string{"/v1/pods"}
			case "legacy detail refreshed by this report":
				detail.Spec.Metadata.Report.CreatedAt = metav1.NewTime(sweepLater)
			case "control not evaluated":
				detail.Spec.Controls["C-other"] = v1beta1.ScannedControl{ControlID: "C-other"}
			case "no stored controls":
				detail.Spec.Controls = nil
			case "summary-backed pair kept by summary controls":
				pair.Spec.Controls["C-other"] = v1beta1.ScannedControlSummary{ControlID: "C-other"}
			}
			//nolint:staticcheck // The pinned storage client lacks the summary apply schema required by NewClientset.
			client := fake.NewSimpleClientset(detail)
			if tc.name == "summary-backed pair is swept" || tc.name == "summary-backed pair kept by summary controls" {
				require.NoError(t, client.Tracker().Add(pair))
			}
			rewrite := func() {
				t.Helper()
				newer := detail.DeepCopy()
				newer.ResourceVersion = "11"
				if tc.name == "detail updated after get" {
					newer.Spec.Metadata.Report.CreatedAt = metav1.NewTime(sweepLater)
				}
				require.NoError(t, client.Tracker().Update(resource, newer, newer.Namespace))
			}
			remove := func() {
				t.Helper()
				require.NoError(t, client.Tracker().Delete(resource, detail.Namespace, detail.Name))
			}
			pages := 0
			if tc.name == "paginated listing" || tc.name == "detail updated after list" {
				client.PrependReactor("list", details, func(action k8stesting.Action) (bool, runtime.Object, error) {
					opts := action.(k8stesting.ListActionImpl).GetListOptions()
					if opts.Limit == 0 {
						return false, nil, nil // final assertion uses an unpaginated list
					}
					require.EqualValues(t, sweepListPageSize, opts.Limit)
					pages++
					if tc.name == "detail updated after list" {
						rewrite()
					} else if opts.Continue == "" {
						return true, &v1beta1.WorkloadConfigurationScanList{ListMeta: metav1.ListMeta{Continue: "next"}}, nil
					} else {
						require.Equal(t, "next", opts.Continue)
					}
					return true, &v1beta1.WorkloadConfigurationScanList{Items: []v1beta1.WorkloadConfigurationScan{*detail}}, nil
				})
			}
			if tc.name == "detail get returns not found" {
				client.PrependReactor("get", details, func(k8stesting.Action) (bool, runtime.Object, error) {
					remove()
					return true, nil, apierrors.NewNotFound(resource.GroupResource(), detail.Name)
				})
			}
			client.PrependReactor("delete", details, func(action k8stesting.Action) (bool, runtime.Object, error) {
				opts := action.(k8stesting.DeleteAction).GetDeleteOptions()
				require.Equal(t, &metav1.Preconditions{UID: &detail.UID, ResourceVersion: &detail.ResourceVersion}, opts.Preconditions)
				switch tc.name {
				case "detail updated after get":
					rewrite()
					return true, nil, apierrors.NewConflict(resource.GroupResource(), detail.Name, errors.New("resource version changed"))
				case "summary appears before delete":
					require.NoError(t, client.Tracker().Add(pair))
				case "detail delete returns not found":
					remove()
					return true, nil, apierrors.NewNotFound(resource.GroupResource(), detail.Name)
				}
				return false, nil, nil
			})

			store := &APIServerStore{StorageClient: client.SpdxV1beta1()}
			require.NoError(t, store.SweepOrphanedPostureResults(ctx, pr, collection))
			if tc.keepDetail {
				require.Equal(t, []string{"default/pod-gone"}, scanNames(t, store))
				if tc.name == "detail updated after list" || tc.name == "detail updated after get" {
					current, err := store.StorageClient.WorkloadConfigurationScans(detail.Namespace).Get(ctx, detail.Name, metav1.GetOptions{})
					require.NoError(t, err)
					require.Equal(t, "11", current.ResourceVersion)
				}
			} else {
				require.Empty(t, scanNames(t, store))
			}
			if tc.keepSummary {
				require.Equal(t, []string{"default/pod-gone"}, summaryNames(t, store))
			} else {
				require.Empty(t, summaryNames(t, store))
			}
			if tc.name == "paginated listing" {
				require.Equal(t, 2, pages, "an empty page with a continue token must not stop the sweep")
			}
		})
	}
}
