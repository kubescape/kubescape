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
- Listings are capped at 10,000 packages per owner and 10,000 pages (up to 1,000,000 versions) per package. Exceeding the package limit fails enumeration. If a selected package reaches the version page limit and more pages remain, `ListImages` and `ListImagesWithFilters` return the discovered tags from that package and continue listing the other selected packages. The returned `GHCRIncompleteListingError` names every incomplete package. `kubescape scan image --registry ghcr` warns about the incomplete listings, scans the discovered images, and exits with an error even if all image scans succeed. The results of such a run are shown on the terminal only: no report file or notification is written and no baseline comparison is made. With `--list-only`, the discovered images are listed and the command exits with the same error. Tags on pages beyond the limit may be missing from the results. A direct `ListPackageVersions` call still fails when the version page limit is exceeded.
