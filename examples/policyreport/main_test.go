package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func fixture() snapshot {
	r := report{APIVersion: "wgpolicyk8s.io/v1beta1", Kind: "PolicyReport", Results: []result{
		{"source": "kubescape", "policy": "C-0035", "result": "fail"},
	}}
	r.Metadata.Name = "kubescape-test-app"
	r.Metadata.Namespace = "app"
	r.Metadata.Labels = map[string]string{"app.kubernetes.io/managed-by": "kubescape", "kubescape.io/cluster": "test"}
	r.Metadata.UID = "original"
	r.Metadata.ResourceVersion = "7"
	return snapshot{
		Cluster: "test", CompleteClusterWide: true, Controls: []string{"C-0035"},
		OwnedUIDs: []string{"original"}, Live: []report{r}, Scan: []report{},
	}
}

func TestNamespaceRecreated(t *testing.T) {
	s := fixture()
	subject := s.Live[0]
	subject.Metadata.Name = "kubescape-test-ghost"
	subject.Metadata.Namespace = "ghost"
	subject.Metadata.UID = "new"
	s.Live = append(s.Live, subject)
	s.OwnedUIDs = append(s.OwnedUIDs, "new")
	subject.APIVersion = "wgpolicyk8s.io/v1alpha2"
	s.Scan = []report{subject}
	changes, err := plan(s)
	if err != nil || len(changes) != 1 || changes[0].UID != "original" || changes[0].ResourceVersion != "7" ||
		changes[0].Results == nil || len(changes[0].Results) != 0 || changes[0].Summary["fail"] != 0 {
		t.Fatalf("expected only the old report to be cleared, got %v, %v", changes, err)
	}
	s.Live[0].Results = changes[0].Results
	if again, err := plan(s); err != nil || len(again) != 0 {
		t.Fatalf("second pass: %v, %v", again, err)
	}
}

func TestBindingRemoved(t *testing.T) {
	s := fixture()
	keep := []result{
		{"source": "kubescape", "policy": "C-0209", "result": "warn", "properties": map[string]any{"extra": "preserve"}},
		{"source": "other", "policy": "C-0035", "result": "pass"},
	}
	s.Live[0].Results = append(s.Live[0].Results, keep...)
	changes, err := plan(s)
	want := map[string]int{"pass": 1, "warn": 1, "fail": 0, "skip": 0, "error": 0}
	if err != nil || len(changes) != 1 || !reflect.DeepEqual(changes[0].Results, keep) ||
		!reflect.DeepEqual(changes[0].Summary, want) {
		t.Fatalf("unrelated results or counts changed: %v, %v", changes, err)
	}
}

func TestRefuseAmbiguousSnapshots(t *testing.T) {
	for name, edit := range map[string]func(*snapshot){
		"terminating destination": func(s *snapshot) { s.Live[0].Metadata.DeletionTimestamp = new("2026-01-01T00:00:00Z") },
		"duplicate live UID": func(s *snapshot) {
			other := s.Live[0]
			other.Metadata.Name = "another"
			s.Live = append(s.Live, other)
		},
		"filtered or incomplete": func(s *snapshot) { s.CompleteClusterWide = false },
		"unknown controls":       func(s *snapshot) { s.Controls = nil },
		"missing scan":           func(s *snapshot) { s.Scan = nil },
		"recreated report":       func(s *snapshot) { s.Live[0].Metadata.UID = "replacement" },
		"wrong cluster":          func(s *snapshot) { s.Cluster = "other" },
		"image report":           func(s *snapshot) { s.Live[0].Metadata.Labels["kubescape.io/report-type"] = "image-vulnerabilities" },
		"undeclared control":     func(s *snapshot) { s.Scan = s.Live; s.Controls = []string{"C-0209"} },
		"duplicate destination":  func(s *snapshot) { s.Scan = []report{s.Live[0], s.Live[0]} },
		"missing replacement":    func(s *snapshot) { r := s.Live[0]; r.Metadata.Name = "other"; s.Scan = []report{r} },
	} {
		t.Run(name, func(t *testing.T) {
			s := fixture()
			edit(&s)
			if changes, err := plan(s); err == nil || changes != nil {
				t.Fatalf("unexpected plan %v, %v", changes, err)
			}
		})
	}
}

func TestClusterReportKeepsRemainingSubject(t *testing.T) {
	s := fixture()
	r := &s.Live[0]
	r.Kind = "ClusterPolicyReport"
	r.Metadata.Namespace = ""
	remaining := result{"source": "kubescape", "policy": "C-0035", "result": "pass", "message": "other"}
	r.Results = append(r.Results, remaining)
	scan := *r
	scan.Results = []result{remaining}
	s.Scan = []report{scan}
	changes, err := plan(s)
	if err != nil || len(changes) != 1 || !reflect.DeepEqual(changes[0].Results, scan.Results) {
		t.Fatalf("expected only the remaining subject, got %v, %v", changes, err)
	}
}

func TestUnchangedPartialScan(t *testing.T) {
	s := fixture()
	s.Scan = []report{s.Live[0]}
	s.Live[0].Results = append(s.Live[0].Results, result{"source": "kubescape", "policy": "C-0209", "result": "pass"})
	changes, err := plan(s)
	if err != nil || len(changes) != 0 {
		t.Fatalf("unchanged controls must not reorder unrelated rows: %v, %v", changes, err)
	}
}

func TestOmittedResults(t *testing.T) {
	s := fixture()
	s.Live[0].Results = nil
	if changes, err := plan(s); err != nil || len(changes) != 0 {
		t.Fatalf("empty live report: %v, %v", changes, err)
	}
	s.Scan = s.Live
	if changes, err := plan(s); err == nil || changes != nil {
		t.Fatalf("missing scan results must not authorize cleanup: %v, %v", changes, err)
	}
}

func TestInheritedSource(t *testing.T) {
	s := fixture()
	live := &s.Live[0]
	if err := json.Unmarshal([]byte(`{"source":"kubescape"}`), live); err != nil {
		t.Fatal(err)
	}
	delete(live.Results[0], "source")
	other := result{"source": "other", "policy": "C-0035", "result": "pass"}
	live.Results = append(live.Results, other)
	changes, err := plan(s)
	if err != nil || len(changes) != 1 || !reflect.DeepEqual(changes[0].Results, []result{other}) {
		t.Fatalf("expected only the explicit override to survive: %v, %v", changes, err)
	}
}

func TestScanSourceSurvivesReplacement(t *testing.T) {
	s := fixture()
	scan := s.Live[0]
	if err := json.Unmarshal([]byte(`{"source":"kubescape"}`), &scan); err != nil {
		t.Fatal(err)
	}
	scan.Results = []result{{"policy": "C-0035", "result": "pass"}}
	s.Scan = []report{scan}
	changes, err := plan(s)
	if err != nil || len(changes) != 1 || len(changes[0].Results) != 1 || changes[0].Results[0]["source"] != "kubescape" {
		t.Fatalf("replacement must carry its source: %v, %v", changes, err)
	}
	s.Live[0].Results = changes[0].Results
	if again, err := plan(s); err != nil || len(again) != 0 {
		t.Fatalf("second pass: %v, %v", again, err)
	}
}
