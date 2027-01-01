package cautils

import (
	"net/url"
	"slices"
	"strings"

	giturl "github.com/kubescape/go-git-url"
)

// hiddenInput takes the place of what DisplayInput can't tell from credentials.
const hiddenInput = "xxxxx"

// DisplayInput returns a scan input in the form to print, log or put in a
// report. A repository URL can carry credentials, as user info or in its query
// (GitHub adds ?token= to the raw links of private repositories). Neither is
// used for the clone, so both are left out. Of the query, only the parameters
// that select what is scanned are kept. Where the end of the user info is not
// clear, "xxxxx@" takes the place of everything that may belong to it, or "xxxxx"
// of the whole address. Paths are returned unchanged.
func DisplayInput(input string) string {
	scheme := helmURLSchemePrefixPattern.FindString(input)
	if scheme == "" || isWindowsDriveScheme(strings.TrimSuffix(scheme, "://")) {
		return input
	}
	rest := input[len(scheme):]
	u, err := url.Parse(input)
	isRepo := isRepositoryURL(input)
	if err != nil || (hasHiddenHelmUserinfo(input, u) && (!isRepo || mayEndUserinfo(rest, u))) {
		at := strings.LastIndex(rest, "@")
		if at < 0 {
			return scheme + cutQuery(rest)
		}
		// What is left out may also be a host and a path. An '@' after a '?' or
		// '#' can be in the value of a parameter too, and what follows a part of
		// that value, even if it looks like a repository.
		if strings.ContainsAny(rest[:at], "?#") {
			return scheme + hiddenInput
		}
		return scheme + hiddenInput + "@" + cutQuery(rest[at+1:])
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
		if name, err := url.QueryUnescape(name); err == nil && isRepo && (name == "path" || name == "version") {
			query = append(query, param)
		}
	}
	u.RawQuery, u.ForceQuery = strings.Join(query, "&"), false
	u.Fragment, u.RawFragment = "", ""
	return u.String()
}

// isRepositoryURL reports whether go-git-url accepts a URL. Its GitLab parser
// panics on a path that ends in "/-", after it accepted the host.
func isRepositoryURL(input string) (accepted bool) {
	defer func() {
		if recover() != nil {
			accepted = true
		}
	}()
	_, err := giturl.NewGitURL(input)
	return err == nil
}

// mayEndUserinfo reports whether an '@' after the host of a repository URL may
// be the end of the user info. A raw '/', '?' or '#' in a password ends the host
// early: the user name is then taken for the host, and the password for its port
// and path. rest is the URL without its scheme.
func mayEndUserinfo(rest string, u *url.URL) bool {
	if !strings.Contains(u.Hostname(), ".") || strings.HasSuffix(u.Host, ":") {
		return true // a user name, such as gitlab-ci-token
	}
	hasPort := strings.Contains(u.Host, ":")
	for i := strings.IndexAny(rest, "/?#"); i >= 0 && i < len(rest); i++ {
		if rest[i] != '@' {
			continue
		}
		after := cutQuery(rest[i+1:])
		host, _, _ := strings.Cut(after, "/")
		// A folder can start with an '@', such as @scope. With user info before
		// the host, that host may be the one of an email address, and the path a
		// part of the password.
		isFolder := rest[i-1] == '/' && u.User == nil && isInRepository(rest[:i])
		if hasPort {
			// The port may be the start of a password.
			if !isFolder || strings.Contains(host, ".") {
				return true
			}
			continue
		}
		// Without a port, only a second repository is a sign of user info:
		// web@1.2.3 is a folder or a tag.
		if !isFolder && strings.Contains(host, ".") && isRepositoryURL("https://"+after) {
			return true
		}
	}
	return false
}

// isInRepository reports whether a URL without its scheme goes on after the name
// of the repository, to a branch or tag. The names before that, of a user, group
// or repository, can't start with an '@'.
func isInRepository(rest string) bool {
	if strings.ContainsAny(rest, "?#") {
		return false
	}
	names := strings.Split(rest, "/")
	return len(names) > 3 && slices.ContainsFunc(names[3:], func(name string) bool {
		return name == "tree" || name == "blob" || name == "raw"
	})
}

// cutQuery returns the part of a URL before its query and fragment. A '&'
// ends it as well, for a URL that starts in the middle of a query.
func cutQuery(rest string) string {
	if end := strings.IndexAny(rest, "?#&"); end >= 0 {
		return rest[:end]
	}
	return rest
}
