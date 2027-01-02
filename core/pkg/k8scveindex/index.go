// Package k8scveindex builds a component applicability index from the
// official Kubernetes CVE feed. Vulnerability databases record Kubernetes
// CVEs against the k8s.io/kubernetes module, which does not say whether the
// API server, the kubelet or another component is affected; the feed does.
package k8scveindex

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

type Applicability int

const (
	// Unattributed means the feed has no entry for the CVE, or one that could
	// not be parsed, so the CVE cannot be tied to a component.
	Unattributed Applicability = iota
	Applicable
	NotApplicable
)

func (a Applicability) String() string {
	switch a {
	case Applicable:
		return "applicable"
	case NotApplicable:
		return "not-applicable"
	default:
		return "unattributed"
	}
}

type entry struct {
	affected    map[string][]versionRange
	fixed       map[string][]semver
	windowsOnly bool
}

type Index struct {
	// Updated is when the feed was last refreshed upstream.
	Updated time.Time
	entries map[string]*entry
}

type feed struct {
	Meta struct {
		UpdatedAt time.Time `json:"updated_at"`
	} `json:"_kubernetes_io"`
	Items []struct {
		ID          string `json:"id"`
		Summary     string `json:"summary"`
		ContentText string `json:"content_text"`
	} `json:"items"`
}

var windowsPlatform = regexp.MustCompile(`(?i)\bwindows\b`)

// Parse builds an index from the feed's JSON. Entries whose affected versions
// cannot be parsed are kept, so Lookup reports them as unattributed rather
// than as unknown.
func Parse(r io.Reader) (*Index, error) {
	var f feed
	if err := json.NewDecoder(r).Decode(&f); err != nil {
		return nil, fmt.Errorf("decode kubernetes cve feed: %w", err)
	}
	if f.Meta.UpdatedAt.IsZero() || len(f.Items) == 0 {
		return nil, fmt.Errorf("kubernetes cve feed is empty or has no update time")
	}

	ix := &Index{Updated: f.Meta.UpdatedAt, entries: make(map[string]*entry, len(f.Items))}
	for _, item := range f.Items {
		e := &entry{windowsOnly: windowsPlatform.MatchString(item.Summary)}
		if affectedSections := sectionsWithHeading(item.ContentText, affectedHeader); len(affectedSections) > 0 {
			var allLines []string
			valid := true
			for _, sec := range affectedSections {
				rest, hasInline := boldInlineRest(sec.heading, boldAffectedLabel)
				if len(sec.lines) == 0 && !hasInline {
					valid = false
					break
				}
				if hasInline {
					allLines = append(allLines, rest)
				}
				allLines = append(allLines, sec.lines...)
			}
			if valid {
				e.affected, _ = parseAffected(allLines)
			}
		}
		if fixedSections := sectionsWithHeading(item.ContentText, fixedHeader); len(fixedSections) > 0 {
			var soleComponent string
			if len(e.affected) == 1 {
				for c := range e.affected {
					soleComponent = c
				}
			}
			var allFixed []string
			valid := true
			for _, sec := range fixedSections {
				if rest, hasInline := boldInlineRest(sec.heading, boldFixedLabel); hasInline {
					// Require the entire inline value to parse into component-qualified
					// releases (allowing a bare full release only when the affected
					// sections name a single component); otherwise leave the entry
					// unattributed rather than dropping unconsumed release text.
					parts, ok := inlineFixedParts(rest, soleComponent)
					if !ok {
						valid = false
						break
					}
					allFixed = append(allFixed, parts...)
				}
				for _, line := range sec.lines {
					if bareFixedPrefix.MatchString(line) {
						trimmed := line
						if trimmed[0] == '-' || trimmed[0] == '*' {
							trimmed = strings.TrimSpace(trimmed[1:])
						}
						parts, ok := inlineFixedParts(trimmed, soleComponent)
						if !ok {
							valid = false
							break
						}
						allFixed = append(allFixed, parts...)
						continue
					}
					allFixed = append(allFixed, line)
				}
				if !valid {
					break
				}
			}
			if !valid {
				e.affected = nil
			} else {
				e.fixed = parseFixed(allFixed)
			}
		}
		ix.entries[strings.ToUpper(item.ID)] = e
	}
	return ix, nil
}

// Lookup reports whether cve affects component at version on a node running
// operatingSystem (as in Node status.nodeInfo.operatingSystem). A missing or
// unknown operating system is unattributed.
func (ix *Index) Lookup(cve, component, version, operatingSystem string) Applicability {
	e, ok := ix.entries[strings.ToUpper(cve)]
	if !ok || e.affected == nil {
		return Unattributed
	}
	v, full, err := parseVersion(version)
	if err != nil || !full {
		return Unattributed
	}
	switch strings.ToLower(operatingSystem) {
	case "windows":
	case "linux":
		if e.windowsOnly {
			return NotApplicable
		}
	default:
		return Unattributed
	}
	component = strings.ToLower(strings.TrimSpace(component))
	matched, openEnded := false, false
	for _, r := range e.affected[component] {
		if r.contains(v) {
			matched = true
			openEnded = openEnded || r.To == nil
		}
	}
	if !matched {
		return NotApplicable
	}
	return e.reconcileFixes(component, v, openEnded)
}

// reconcileFixes applies the advisory's fixed releases to an affected match.
// A fix covers later patches of its own minor series. An open-ended range
// matching a series newer than every listed fix cannot be resolved from the
// advisory, so it is left unattributed.
func (e *entry) reconcileFixes(component string, v semver, openEnded bool) Applicability {
	fixes := e.fixed[component]
	var newest semver
	for i, f := range fixes {
		if f.major == v.major && f.minor == v.minor && v.patch >= f.patch {
			return NotApplicable
		}
		if i == 0 || f.major > newest.major || (f.major == newest.major && f.minor > newest.minor) {
			newest = f
		}
	}
	if openEnded && len(fixes) > 0 && (v.major > newest.major || (v.major == newest.major && v.minor > newest.minor)) {
		return Unattributed
	}
	return Applicable
}

// Stale reports whether the index is older than maxAge or than the
// vulnerability DB it is used with. A zero maxAge or dbBuilt is ignored.
func (ix *Index) Stale(now time.Time, maxAge time.Duration, dbBuilt time.Time) bool {
	if maxAge > 0 && now.Sub(ix.Updated) > maxAge {
		return true
	}
	return !dbBuilt.IsZero() && ix.Updated.Before(dbBuilt)
}
