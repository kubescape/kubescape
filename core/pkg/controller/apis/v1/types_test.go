package v1

import (
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestAddToSchemeRegistersAllScanKinds(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatalf("AddToScheme: %v", err)
	}

	for _, obj := range []runtime.Object{
		&ScanRequest{}, &ScanRequestList{},
		&ScanResult{}, &ScanResultList{},
		&ScanSchedule{}, &ScanScheduleList{},
		&ScanPolicy{}, &ScanPolicyList{},
	} {
		gvks, _, err := scheme.ObjectKinds(obj)
		if err != nil {
			t.Errorf("%T not registered: %v", obj, err)
			continue
		}
		if len(gvks) != 1 || gvks[0] != GroupVersion.WithKind(reflect.TypeOf(obj).Elem().Name()) {
			t.Errorf("%T registered as %v, want [%s.%s]", obj, gvks, GroupVersion.Group, reflect.TypeOf(obj).Elem().Name())
		}
	}
}

func TestDeepCopyIsIndependent(t *testing.T) {
	threshold := int32(3)
	original := &ScanRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "kubescape"},
		Spec: ScanRequestSpec{
			Targets:        []string{"cluster"},
			Policies:       []string{"nsa"},
			FailThresholds: &FailThresholds{Critical: &threshold},
		},
		Status: ScanRequestStatus{
			Phase:     ScanPhaseRunning,
			ResultRef: &ScanResultReference{Name: "nightly-1", Namespace: "kubescape"},
		},
	}

	copied := original.DeepCopy()
	copied.Spec.Targets[0] = "mutated"
	copied.Spec.Policies[0] = "mutated"
	*copied.Spec.FailThresholds.Critical = 99
	copied.Status.ResultRef.Name = "mutated"
	copied.ObjectMeta.Name = "mutated"

	if original.Spec.Targets[0] != "cluster" {
		t.Errorf("targets aliased: %v", original.Spec.Targets)
	}
	if original.Spec.Policies[0] != "nsa" {
		t.Errorf("policies aliased: %v", original.Spec.Policies)
	}
	if *original.Spec.FailThresholds.Critical != 3 {
		t.Errorf("threshold aliased: %d", *original.Spec.FailThresholds.Critical)
	}
	if original.Status.ResultRef.Name != "nightly-1" {
		t.Errorf("result ref aliased: %v", original.Status.ResultRef)
	}
	if original.ObjectMeta.Name != "nightly" {
		t.Errorf("metadata aliased: %v", original.ObjectMeta.Name)
	}
	if copied.DeepCopyObject() == nil {
		t.Error("DeepCopyObject returned nil")
	}

	var nilRequest *ScanRequest
	if nilRequest.DeepCopy() != nil {
		t.Error("DeepCopy on nil receiver must return nil")
	}
}

func TestScanResultListDeepCopyIsIndependent(t *testing.T) {
	original := &ScanResultList{Items: []ScanResult{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "result-1", Namespace: "kubescape"},
			Spec: ScanResultSpec{
				RequestRef:         &ScanResultReference{Name: "req-1", Namespace: "kubescape"},
				ReportConfigMapRef: &ScanResultReference{Name: "report-1", Namespace: "kubescape"},
			},
		},
	}}

	copied := original.DeepCopy()
	if copied.Items[0].Spec.RequestRef == nil || copied.Items[0].Spec.RequestRef.Name != "req-1" {
		t.Fatalf("request ref mangled by copy: %+v", copied.Items[0].Spec.RequestRef)
	}
	copied.Items[0].ObjectMeta.Name = "mutated"
	copied.Items[0].Spec.RequestRef.Name = "mutated"
	copied.Items[0].Spec.ReportConfigMapRef.Name = "mutated"

	if original.Items[0].ObjectMeta.Name != "result-1" {
		t.Errorf("item metadata aliased: %v", original.Items[0].ObjectMeta.Name)
	}
	if original.Items[0].Spec.RequestRef.Name != "req-1" {
		t.Errorf("request ref aliased or cleared: %+v", original.Items[0].Spec.RequestRef)
	}
	if original.Items[0].Spec.ReportConfigMapRef.Name != "report-1" {
		t.Errorf("report ref aliased or cleared: %+v", original.Items[0].Spec.ReportConfigMapRef)
	}
}
