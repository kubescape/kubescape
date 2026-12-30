package cautils

import (
	"regexp"
	"strings"
)

const controlDocsBaseURL = "https://kubescape.io/docs/controls/"

// controlDocsIDPattern matches the Kubescape control IDs that kubescape.io
// documents under /docs/controls/, such as c-0001.
var controlDocsIDPattern = regexp.MustCompile(`^c-\d+$`)

// controlsWithoutKubescapeDocs lists the controls of the rule library that do
// not have a page under kubescape.io yet. Link them to the control library
// index until the pages are published.
var controlsWithoutKubescapeDocs = map[string]struct{}{
	"c-0323": {},
	"c-0326": {},
}

func GetControlLink(controlID string) string {
	// For CIS Controls, cis-1.1.3 is transformed to cis-1-1-3, matching how the
	// control ID appears in documentation links.
	docLinkID := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(controlID), ".", "-"))
	if !controlDocsIDPattern.MatchString(docLinkID) {
		return controlDocsBaseURL
	}
	if _, missing := controlsWithoutKubescapeDocs[docLinkID]; missing {
		return controlDocsBaseURL
	}
	return controlDocsBaseURL + docLinkID + "/"
}
