# Docker Hub (`docker.io`) Adaptor

Kubescape's `pkg/imagescan` package includes `DockerAdaptor`, which enumerates repositories and tagged image versions in Docker Hub (`docker.io`) using the Docker Hub v2 REST API.

## Authentication

- **Public repositories**: Anonymous enumeration is supported with empty `RegistryCredentials{}`.
- **Private repositories**: Provide a Docker Hub username and password/PAT (`RegistryCredentials{Username: "...", Password: "..."}`) to exchange for a Docker Hub JWT via `/v2/users/login`, or provide a Bearer token directly (`RegistryCredentials{Token: "..."}`).
- Credentials are never sent over plain HTTP unless `WithDockerInsecureHTTPCredentials()` is explicitly enabled for local testing, and cross-origin HTTP redirects are rejected to prevent token leakage.

## Behavior

- Enumerates namespace repositories (`ListRepositories`) and repository tags (`ListTags`) with pagination (`page_size=100`).
- `ListImages` resolves tagged images into sorted, deduplicated references (`docker.io/<namespace>/<repository>:<tag>`).
