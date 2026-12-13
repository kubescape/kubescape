package cautils

import (
	"regexp"
	"strings"
)

const controlDocsBaseURL = "https://kubescape.io/docs/controls/"

// controlDocsIDPattern matches the Kubescape control IDs that kubescape.io
// documents under /docs/controls/, such as c-0001.
var controlDocsIDPattern = regexp.MustCompile(`^c-\d+$`)

// controlsWithoutKubescapeDocs lists the Kubescape controls that do not have a
// page under kubescape.io yet. Link them to the control library index until the
// pages are published: https://github.com/kubescape/kubescape.io/issues/199
var controlsWithoutKubescapeDocs = map[string]struct{}{
	"c-0285": {},
	"c-0286": {},
	"c-0287": {},
	"c-0288": {},
	"c-0289": {},
	"c-0290": {},
	"c-0291": {},
	"c-0292": {},
	"c-0293": {},
	"c-0294": {},
	"c-0295": {},
	"c-0296": {},
	"c-0298": {},
	"c-0299": {},
	"c-0300": {},
	"c-0301": {},
	"c-0302": {},
	"c-0303": {},
	"c-0304": {},
	"c-0305": {},
	"c-0306": {},
	"c-0307": {},
	"c-0308": {},
	"c-0315": {},
	"c-0316": {},
	"c-0317": {},
	"c-0318": {},
	"c-0319": {},
	"c-0320": {},
	"c-0321": {},
	"c-0322": {},
	"c-0327": {},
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
