package cautils

import (
	"net/url"
	"strings"

	giturl "github.com/kubescape/go-git-url"
)

// DisplayInput returns a scan input in the form to print, log or put in a
// report. A repository URL can carry credentials, as user info or in its query
// (GitHub adds ?token= to the raw links of private repositories). Neither is
// used for the clone, so both are left out. Of the query, only the parameters
// that select what is scanned are kept. Paths are returned unchanged.
func DisplayInput(input string) string {
	if !helmURLSchemePrefixPattern.MatchString(input) {
		return input
	}
	u, err := url.Parse(input)
	_, gitErr := giturl.NewGitURL(input)
	if err != nil || gitErr != nil {
		// Not a repository on a supported host. The host may even be the user
		// name, when the password has a raw '#', '?' or '/', so everything up to
		// the last '@' is dropped.
		display, _, _ := strings.Cut(sanitizeHelmValueSource(input), "?")
		display, _, _ = strings.Cut(display, "#")
		return display
	}

	if u.User != nil && strings.EqualFold(u.Scheme, "ssh") {
		u.User = url.User(u.User.Username()) // git@, part of the address
	} else {
		u.User = nil
	}
	var query []string
	for _, param := range strings.Split(u.RawQuery, "&") {
		// go-git-url reads the file or folder and the branch or tag of an Azure
		// DevOps link from these.
		if name, _, _ := strings.Cut(param, "="); name == "path" || name == "version" {
			query = append(query, param)
		}
	}
	u.RawQuery, u.ForceQuery = strings.Join(query, "&"), false
	u.Fragment, u.RawFragment = "", ""
	return u.String()
}
