package policyhandler

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/kubescape/opa-utils/reporthandling"
)

func canonicalControlIDToken(id string) (string, bool) {
	if len(id) < 3 || id[0] != 'c' || id[1] != '-' {
		return "", false
	}
	n := id[2:]
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c < '0' || c > '9' {
			return "", false
		}
	}
	n = strings.TrimLeft(n, "0")
	if n == "" {
		n = "0"
	}
	return "c-" + n, true
}

var errAllControlsExcluded = errors.New("--exclude-controls left no controls to scan")

type controlExclusionResult struct {
	policies  []reporthandling.Framework
	excluded  int
	unmatched []string
}

func excludeControls(policies []reporthandling.Framework, exclusions []string) (controlExclusionResult, error) {
	order, display := normalizeExclusions(exclusions)
	if len(order) == 0 {
		return controlExclusionResult{policies: policies}, nil
	}

	knownIDs := make(map[string]struct{})
	canonicalIndex := make(map[string]map[string]struct{})
	for _, framework := range policies {
		for i := range framework.Controls {
			for _, identifier := range [2]string{framework.Controls[i].ControlID, framework.Controls[i].Control_ID} {
				token := strings.ToLower(strings.TrimSpace(identifier))
				if token == "" {
					continue
				}
				knownIDs[token] = struct{}{}
			}
			controlID := strings.ToLower(strings.TrimSpace(framework.Controls[i].ControlID))
			c, ok := canonicalControlIDToken(controlID)
			if !ok {
				continue
			}
			if canonicalIndex[c] == nil {
				canonicalIndex[c] = make(map[string]struct{})
			}
			canonicalIndex[c][controlID] = struct{}{}
		}
	}

	resolvedOrder := make([]string, 0, len(order))
	resolvedDisplay := make(map[string]string, len(order))
	wanted := make(map[string]struct{}, len(order))
	for _, token := range order {
		resolved := token
		if _, ok := knownIDs[token]; !ok {
			if c, ok := canonicalControlIDToken(token); ok {
				matches := canonicalIndex[c]
				if len(matches) > 1 {
					ids := make([]string, 0, len(matches))
					for id := range matches {
						ids = append(ids, id)
					}
					sort.Strings(ids)
					return controlExclusionResult{}, fmt.Errorf("control identifier %q is ambiguous (matches %s)", display[token], strings.Join(ids, ", "))
				}
				if len(matches) == 1 {
					for id := range matches {
						resolved = id
					}
				}
			}
		}
		if _, exists := resolvedDisplay[resolved]; !exists {
			resolvedDisplay[resolved] = display[token]
			resolvedOrder = append(resolvedOrder, resolved)
		}
		wanted[resolved] = struct{}{}
	}

	matched := make(map[string]struct{}, len(resolvedOrder))
	filtered := make([]reporthandling.Framework, 0, len(policies))
	excluded, remaining := 0, 0

	for _, framework := range policies {
		kept := make([]reporthandling.Control, 0, len(framework.Controls))
		for _, control := range framework.Controls {
			if markControlMatches(control, wanted, matched) {
				excluded++
				continue
			}
			kept = append(kept, control)
		}
		framework.Controls = kept
		remaining += len(kept)
		filtered = append(filtered, framework)
	}

	if remaining == 0 {
		return controlExclusionResult{}, errAllControlsExcluded
	}

	unmatched := make([]string, 0, len(resolvedOrder))
	for _, token := range resolvedOrder {
		if _, ok := matched[token]; !ok {
			unmatched = append(unmatched, resolvedDisplay[token])
		}
	}

	return controlExclusionResult{policies: filtered, excluded: excluded, unmatched: unmatched}, nil
}

func quoteIdentifiers(identifiers []string) string {
	quoted := make([]string, 0, len(identifiers))
	for _, identifier := range identifiers {
		quoted = append(quoted, strconv.Quote(identifier))
	}
	return strings.Join(quoted, ", ")
}

func normalizeExclusions(exclusions []string) ([]string, map[string]string) {
	order := make([]string, 0, len(exclusions))
	display := make(map[string]string, len(exclusions))

	for _, exclusion := range exclusions {
		trimmed := strings.TrimSpace(exclusion)
		if trimmed == "" {
			continue
		}
		token := strings.ToLower(trimmed)
		if _, ok := display[token]; ok {
			continue
		}
		display[token] = trimmed
		order = append(order, token)
	}

	return order, display
}

func markControlMatches(control reporthandling.Control, wanted, matched map[string]struct{}) bool {
	found := false
	for _, identifier := range [2]string{control.ControlID, control.Control_ID} {
		token := strings.ToLower(strings.TrimSpace(identifier))
		if token == "" {
			continue
		}
		if _, ok := wanted[token]; ok {
			matched[token] = struct{}{}
			found = true
		}
	}
	return found
}
