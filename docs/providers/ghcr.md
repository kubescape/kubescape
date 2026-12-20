# GitHub Container Registry (`ghcr.io`) Adaptor

Kubescape's `pkg/imagescan` package includes `GHCRAdaptor`, which enumerates container packages and tagged image versions in GitHub Container Registry (`ghcr.io`) using the GitHub Packages REST API.

## Authentication

- **Public packages**: Enumerating public packages through the GitHub Packages REST API still requires authentication (for example, a classic PAT with `read:packages` scope). This is separate from pulling public container images, which can be done anonymously.
- **Private packages**: Provide a GitHub Personal Access Token (PAT) or `GITHUB_TOKEN` with `read:packages` scope via `RegistryCredentials{Token: "..."}`.
- Credentials are never sent over plain HTTP unless `WithGHCRInsecureHTTPCredentials()` is explicitly enabled for local testing, and cross-origin HTTP redirects are rejected to prevent token leakage.

## Behavior

- Enumerates organization (`ListOrgPackages`) or user (`ListUserPackages`) container packages (`package_type=container`) with pagination (`per_page=100`).
- Enumerating private user packages requires authenticating as that user (using `/user/packages/container/{package}/versions`); if a private package cannot be read under another user's `/users/{user}/...` route, `ListImages` returns the access error rather than returning partial results.
- `ListImages` resolves tagged versions into sorted, deduplicated image references (`ghcr.io/<owner>/<package>:<tag>`), skipping untagged manifest versions and returning an empty slice for organizations with no packages.
- Pagination follows the `Link` header's `rel="next"` link, read per RFC 8288: only the first `rel` parameter of a link counts, quoted values are unescaped, and a link with a non-empty `anchor` describes another resource, so it is not used as the next page.
- Listings are capped as a safety ceiling: 10,000 packages per owner, and 10,000 pages (up to 1,000,000 versions) per package. Exceeding either fails the call. Because `ListImages` lists every matching package's versions, one package over the version ceiling fails the whole owner's enumeration and returns no images, so narrow the package filter if a package is that large.
