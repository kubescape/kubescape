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
// that select what is scanned are kept. Where the end of the user info is not
// clear, "xxxxx@" takes the place of everything that may belong to it. Paths are
// returned unchanged.
func DisplayInput(input string) string {
	scheme := helmURLSchemePrefixPattern.FindString(input)
	if scheme == "" || isWindowsDriveScheme(strings.TrimSuffix(scheme, "://")) {
		return input
	}
	u, err := url.Parse(input)
	_, gitErr := giturl.NewGitURL(input)
	// A raw '#', '?' or '/' in a password ends the host early. The user name is
	// then taken for the host, and the password for its port and path. A
	// repository URL without a port can't be such a case: its '@' is in the path,
	// as in /tree/main/packages/@scope.
	if err != nil || (hasHiddenHelmUserinfo(input, u) && (gitErr != nil || strings.Contains(u.Host, ":"))) {
		rest := input[len(scheme):]
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			// The part that is left out may also be a host and a path.
			rest = "xxxxx" + rest[at:]
		}
		rest, _, _ = strings.Cut(rest, "?")
		rest, _, _ = strings.Cut(rest, "#")
		return scheme + rest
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
		name, _, _ := strings.Cut(param, "=")
		if name, err := url.QueryUnescape(name); err == nil && gitErr == nil && (name == "path" || name == "version") {
			query = append(query, param)
		}
	}
	u.RawQuery, u.ForceQuery = strings.Join(query, "&"), false
	u.Fragment, u.RawFragment = "", ""
	return u.String()
}
