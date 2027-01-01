// Command policyreport previews changes to existing reports owned by a publisher.
// It reads one JSON snapshot from stdin and never contacts Kubernetes.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
)

type snapshot struct {
	Cluster             string   `json:"cluster"`
	OwnedUIDs           []string `json:"ownedUIDs"`
	CompleteClusterWide bool     `json:"completeClusterWide"`
	Controls            []string `json:"controls"`
	Live                []report `json:"live"`
	Scan                []report `json:"scan"`
}

// Preserve result fields the publisher does not interpret.
type result map[string]any

type report struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		DeletionTimestamp *string           `json:"deletionTimestamp"`
		Labels            map[string]string `json:"labels"`
	} `json:"metadata"`
	Source  string   `json:"source"`
	Results []result `json:"results"`
}

// A v1beta1 result inherits the report source unless it overrides it.
// Make it explicit when moving a result to a report with a different default.
func (r report) withSource(row result) result {
	if _, explicit := row["source"]; !explicit && row != nil && r.APIVersion == "wgpolicyk8s.io/v1beta1" && r.Source != "" {
		row = maps.Clone(row)
		row["source"] = r.Source
	}
	return row
}

type change struct {
	UID             string         `json:"uid"`
	ResourceVersion string         `json:"resourceVersion"`
	Results         []result       `json:"results"`
	Summary         map[string]int `json:"summary"`
}

type destination struct{ kind, namespace, name string }

func (r report) destination(cluster string) (destination, error) {
	m := r.Metadata
	d := destination{r.Kind, m.Namespace, m.Name}
	validScope := (r.Kind == "PolicyReport" && m.Namespace != "") ||
		(r.Kind == "ClusterPolicyReport" && m.Namespace == "")
	validVersion := r.APIVersion == "wgpolicyk8s.io/v1alpha2" || r.APIVersion == "wgpolicyk8s.io/v1beta1"
	if !validScope || !validVersion || m.Name == "" || m.DeletionTimestamp != nil ||
		m.Labels["kubescape.io/cluster"] != cluster ||
		m.Labels["app.kubernetes.io/managed-by"] != "kubescape" ||
		m.Labels["kubescape.io/report-type"] != "" {
		return d, fmt.Errorf("invalid or out-of-scope report %v", d)
	}
	return d, nil
}

func plan(s snapshot) ([]change, error) {
	if !s.CompleteClusterWide || len(s.Controls) == 0 || slices.Contains(s.Controls, "") {
		return nil, fmt.Errorf("need complete cluster-wide coverage for the declared controls")
	}
	if s.Cluster == "" || s.Scan == nil || s.Live == nil || s.OwnedUIDs == nil {
		return nil, fmt.Errorf("need cluster, ownedUIDs, live and scan")
	}
	covered := func(row result) bool {
		policy, _ := row["policy"].(string)
		return row["source"] == "kubescape" && slices.Contains(s.Controls, policy)
	}
	// The API server can serve a different version from the printer.
	// Both inputs must be in wgpolicyk8s.io. Match by kind, namespace and name.
	desired := make(map[destination][]result)
	for _, r := range s.Scan {
		d, err := r.destination(s.Cluster)
		if err != nil {
			return nil, err
		}
		if r.Results == nil {
			return nil, fmt.Errorf("missing scan results in %v", d)
		}
		if _, ok := desired[d]; ok {
			return nil, fmt.Errorf("duplicate scan destination %v", d)
		}
		rows := make([]result, len(r.Results))
		for i, row := range r.Results {
			row = r.withSource(row)
			if !covered(row) {
				return nil, fmt.Errorf("undeclared result in %v", d)
			}
			rows[i] = row
		}
		desired[d] = rows
	}

	owned := make(map[string]bool, len(s.OwnedUIDs))
	for _, uid := range s.OwnedUIDs {
		owned[uid] = true
	}
	changes := []change{}
	seen := make(map[destination]bool)
	for _, r := range s.Live {
		m := r.Metadata
		d, err := r.destination(s.Cluster)
		if err != nil {
			return nil, err
		}
		if seen[d] {
			return nil, fmt.Errorf("duplicate live destination %v", d)
		}
		seen[d] = true
		if m.UID == "" || m.ResourceVersion == "" || !owned[m.UID] {
			return nil, fmt.Errorf("missing ownership or revision for %v", d)
		}
		delete(owned, m.UID) // A UID may identify only one live report.
		// An omitted destination contributes zero rows for covered controls.
		// Preserve other publishers' sources and controls outside this scan.
		want := desired[d]
		delete(desired, d)
		var current []result
		next := make([]result, 0, len(r.Results))
		for _, row := range r.Results {
			if effective := r.withSource(row); covered(effective) {
				current = append(current, effective)
			} else {
				next = append(next, row)
			}
		}
		// Compare only the covered rows so an unchanged partial scan
		// cannot produce a write just by moving unrelated rows.
		if slices.EqualFunc(current, want, func(a, b result) bool { return reflect.DeepEqual(a, b) }) {
			continue
		}
		next = append(next, want...)
		counts := map[string]int{"pass": 0, "fail": 0, "warn": 0, "error": 0, "skip": 0}
		for _, row := range next {
			status, _ := row["result"].(string)
			if _, ok := counts[status]; !ok {
				return nil, fmt.Errorf("unknown result status in %v", d)
			}
			counts[status]++
		}
		changes = append(changes, change{m.UID, m.ResourceVersion, next, counts})
	}
	// Do not clear the old destination before its replacement exists.
	if len(desired) != 0 {
		return nil, fmt.Errorf("publish new destinations and refresh the live inventory first")
	}
	return changes, nil
}

func run(in io.Reader, out io.Writer) error {
	var s snapshot
	dec := json.NewDecoder(in)
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return fmt.Errorf("expected a single snapshot")
	}
	changes, err := plan(s)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(changes)
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
