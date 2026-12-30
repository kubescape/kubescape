package diff

import (
	"encoding/csv"
	"io"
	"strings"
)

// PrintCSV writes posture diff changes as CSV rows, neutralizing every cell
// against spreadsheet formula injection (CWE-1236). When threshold is non-empty,
// only changes at or above that severity are included.
func PrintCSV(w io.Writer, cs *ChangeSet, threshold string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"status",
		"severity",
		"controlID",
		"controlName",
		"resourceID",
		"sourcePath",
		"ruleName",
		"evidenceType",
		"path",
		"baseStatus",
		"headStatus",
		"reason",
	}); err != nil {
		return err
	}

	if cs != nil {
		buckets := []struct {
			status  string
			changes []ControlChange
		}{
			{status: "new", changes: FilterBySeverity(cs.New, threshold)},
			{status: "incomparable", changes: FilterBySeverity(cs.Incomparable, threshold)},
			{status: "resolved", changes: FilterBySeverity(cs.Resolved, threshold)},
			{status: "unchanged", changes: FilterBySeverity(cs.Unchanged, threshold)},
		}
		for _, bucket := range buckets {
			for _, c := range bucket.changes {
				row := csvSafeRow([]string{
					bucket.status,
					c.Severity,
					c.ControlID,
					c.ControlName,
					c.ResourceID,
					c.SourcePath,
					c.RuleName,
					c.EvidenceType,
					c.Path,
					c.BaseStatus,
					c.HeadStatus,
					c.Reason,
				})
				if err := cw.Write(row); err != nil {
					return err
				}
			}
		}
	}

	cw.Flush()
	return cw.Error()
}

// PrintVulnerabilityCSV writes image vulnerability diff changes as CSV rows,
// neutralizing every cell against spreadsheet formula injection (CWE-1236).
// When threshold is non-empty, only vulnerabilities at or above that severity
// are included.
func PrintVulnerabilityCSV(w io.Writer, cs *VulnerabilityChangeSet, threshold string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"status",
		"severity",
		"cveID",
		"package",
		"version",
		"type",
		"purl",
		"fixedIn",
	}); err != nil {
		return err
	}

	if cs != nil {
		buckets := []struct {
			status string
			vulns  []VulnerabilityChange
		}{
			{status: "new", vulns: FilterVulnerabilitiesBySeverity(cs.New, threshold)},
			{status: "resolved", vulns: FilterVulnerabilitiesBySeverity(cs.Resolved, threshold)},
			{status: "unchanged", vulns: FilterVulnerabilitiesBySeverity(cs.Unchanged, threshold)},
		}
		for _, bucket := range buckets {
			sortVulnerabilityChanges(bucket.vulns)
			for _, v := range bucket.vulns {
				row := csvSafeRow([]string{
					bucket.status,
					v.Severity,
					v.ID,
					v.Package,
					v.Version,
					v.Type,
					v.PURL,
					strings.Join(v.FixedIn, "; "),
				})
				if err := cw.Write(row); err != nil {
					return err
				}
			}
		}
	}

	cw.Flush()
	return cw.Error()
}
