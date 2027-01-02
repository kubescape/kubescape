# Troubleshooting Guide

This guide covers common issues you may encounter when using Kubescape and how to resolve them.

## Table of Contents

- [Installation Issues](#installation-issues)
- [Scanning Issues](#scanning-issues)
- [Image Scanning Issues](#image-scanning-issues)
- [Image Patching Issues](#image-patching-issues)
- [Operator Issues](#operator-issues)
- [MCP Server Issues](#mcp-server-issues)
- [Output and Reporting Issues](#output-and-reporting-issues)
- [Performance Issues](#performance-issues)
- [Getting Help](#getting-help)

---

## Installation Issues

### Command not found after installation

**Symptom:** After running the install script, `kubescape` command is not found.

**Solution:**

1. Check if the binary was installed:
   ```bash
   ls -la ~/.kubescape/kubescape
   ```

2. Add to your PATH:
   ```bash
   # For bash
   echo 'export PATH=$PATH:~/.kubescape' >> ~/.bashrc
   source ~/.bashrc

   # For zsh
   echo 'export PATH=$PATH:~/.kubescape' >> ~/.zshrc
   source ~/.zshrc
   ```

3. Alternatively, move the binary to a directory already in your PATH:
   ```bash
   sudo mv ~/.kubescape/kubescape /usr/local/bin/
   ```

### Permission denied during installation

**Symptom:** Installation fails with permission errors.

**Solution:**

```bash
# Create the directory with proper permissions
mkdir -p ~/.kubescape
chmod 755 ~/.kubescape

# Re-run the installation
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
```

### Installation fails on Windows

**Symptom:** PowerShell script fails to execute.

**Solution:**

1. Check PowerShell version (must be v5.0+):
   ```powershell
   $PSVersionTable.PSVersion
   ```

2. Set execution policy:
   ```powershell
   Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
   ```

3. Retry installation:
   ```powershell
   iwr -useb https://raw.githubusercontent.com/kubescape/kubescape/master/install.ps1 | iex
   ```

---

## Scanning Issues

### Cannot connect to cluster

**Symptom:** `kubescape scan` fails with connection errors.

**Solutions:**

1. Verify kubectl works:
   ```bash
   kubectl get nodes
   ```

2. Check your kubeconfig:
   ```bash
   kubectl config current-context
   kubectl config view
   ```

3. Use an explicit kubeconfig:
   ```bash
   kubescape scan --kubeconfig /path/to/kubeconfig
   ```

4. Use a specific context:
   ```bash
   kubescape scan --kube-context my-context
   ```

### Scan times out

**Symptom:** Scanning large clusters takes too long or times out.

**Solutions:**

1. Scan specific namespaces:
   ```bash
   kubescape scan --include-namespaces production,staging
   ```

2. Exclude non-essential namespaces:
   ```bash
   kubescape scan --exclude-namespaces kube-system,kube-public,monitoring
   ```

3. Scan a specific framework instead of all:
   ```bash
   kubescape scan framework nsa
   ```

### No results returned

**Symptom:** Scan completes but shows no results.

**Solutions:**

1. Check if the cluster has workloads:
   ```bash
   kubectl get pods --all-namespaces
   ```

2. Run with verbose output:
   ```bash
   kubescape scan -v
   ```

3. Check for namespace filtering issues:
   ```bash
   # Make sure you're not excluding all namespaces
   kubescape scan --include-namespaces default
   ```

### Framework or control not found

**Symptom:** Error about unknown framework or control.

**Solutions:**

1. List available frameworks:
   ```bash
   kubescape list frameworks
   ```

2. List available controls:
   ```bash
   kubescape list controls
   ```

3. Update Kubescape to get latest controls:
   ```bash
   # Re-run installation to get latest version
   script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
   ```

4. Download latest artifacts:
   ```bash
   kubescape download artifacts
   ```

### RBAC errors during scan

**Symptom:** Scan fails with permission denied errors.

**Solution:**

Ensure your kubeconfig user has sufficient permissions. At minimum, you need read access to:
- Deployments, DaemonSets, StatefulSets, Jobs, CronJobs
- Pods, Services, ConfigMaps, Secrets
- Roles, RoleBindings, ClusterRoles, ClusterRoleBindings
- NetworkPolicies
- ServiceAccounts

---

## Image Scanning Issues

### Findings belong to the wrong CPU architecture

**Symptom:** Package versions or CVEs do not match the image that runs in the target cluster, especially when Kubescape runs on an ARM laptop and the workload runs on amd64 Nodes, or the reverse.

**Solution:** Select the OCI platform explicitly for a direct image scan:

```bash
kubescape scan image registry.example.com/team/app:v2 --platform linux/amd64
```

For `--scan-images`, Kubescape uses collected Node labels and hard workload scheduling constraints when possible. Offline manifests often lack that context, so provide an override:

```bash
kubescape scan ./manifests --scan-images --image-platform linux/arm64
```

The selected platform is shown next to the image in scan summaries. See [multi-architecture image scanning](multi-architecture-image-scanning.md) for the full inference rules.

### Image not found

**Symptom:** `kubescape scan image` fails to find the image.

**Solutions:**

1. Use the full image reference:
   ```bash
   kubescape scan image docker.io/library/nginx:1.21
   ```

2. For private registries, provide credentials:
   ```bash
   kubescape scan image myregistry.io/myimage:tag \
     --username myuser \
     --password mypassword
   ```

3. Check if the image exists locally:
   ```bash
   docker images | grep myimage
   ```

### Authentication failed for private registry

**Symptom:** Scan fails with authentication errors.

**Solutions:**

1. Verify credentials work with docker. Kubescape uses your docker config and configured credential helpers by default:
   ```bash
   docker login myregistry.io
   docker pull myregistry.io/myimage:tag
   ```

2. Use environment variables for credentials when a docker config or credential helper is not available:
   ```bash
   export KUBESCAPE_REGISTRY_USERNAME=<registry-username>
   export KUBESCAPE_REGISTRY_PASSWORD=<registry-password>
   kubescape scan image myregistry.io/myimage:tag
   ```

   If your registry uses bearer tokens, set `KUBESCAPE_REGISTRY_TOKEN` instead of username/password.

   For `kubescape scan --scan-images`, also pass `--registry-authority myregistry.io` so the credentials are only used for that registry.

   When scanning a cluster, `--scan-images` also uses the workloads' image pull secrets. If an entry's `auth` holds a different login than its `username` and `password`, Kubescape tries `auth` first, as the kubelet does. The kubelet ignores the other login, but Kubescape tries it for the same registry after every other login has failed, including the ones you pass on the command line and your local Docker login. An image that scans this way may still fail to pull in the cluster, so make the fields agree.

   `kubescape patch` reads `KUBESCAPE_REGISTRY_USERNAME` / `KUBESCAPE_REGISTRY_PASSWORD` too (it has no token flag). Prefer them over `--password`, which is visible to other users on the host via `ps` and is written to your shell history:

   ```bash
   export KUBESCAPE_REGISTRY_USERNAME=<registry-username>
   export KUBESCAPE_REGISTRY_PASSWORD=<registry-password>
   kubescape patch --image myregistry.io/myimage:tag
   ```

### Vulnerability database outdated

**Symptom:** Known CVEs are not being detected.

**Solution:**

The vulnerability database is updated automatically. To force an update, delete the `grypedb` directory and run a new scan. By default it is here:

| OS | Directory |
|----|-----------|
| Linux | `~/.cache/grypedb` |
| macOS | `~/Library/Caches/grypedb` |
| Windows | `%LOCALAPPDATA%\cache\grypedb` |

If `XDG_CACHE_HOME` is set to an absolute path, delete `grypedb` inside that directory instead. A value that starts with `~/` (Linux and macOS) or `%USERPROFILE%` (Windows) is expanded to your home directory first.

On Windows, `%LOCALAPPDATA%` here means the Local AppData known folder. It differs from the environment variable only if one of them was changed.

```bash
kubescape scan image nginx:latest
```

---

## Image Patching Issues

### BuildKit not running

**Symptom:** `kubescape patch` fails with BuildKit connection errors.

**Solutions:**

1. Start BuildKit:
   ```bash
   sudo buildkitd &
   ```

2. Or run BuildKit in Docker:
   ```bash
   docker run --detach --rm --privileged \
     -p 127.0.0.1:8888:8888/tcp \
     --name buildkitd \
     --entrypoint buildkitd \
     moby/buildkit:latest \
     --addr tcp://0.0.0.0:8888

   kubescape patch -i nginx:1.22 -a tcp://0.0.0.0:8888
   ```

3. Check BuildKit socket:
   ```bash
   ls -la /run/buildkit/buildkitd.sock
   ```

### Patching fails with no fixes available

**Symptom:** Patch command reports no patches available.

**Explanation:** Image patching only fixes OS-level vulnerabilities that have available patches. Application-level vulnerabilities or vulnerabilities without fixes cannot be patched.

**Solution:**

1. Check the vulnerability report:
   ```bash
   kubescape scan image myimage:tag -v
   ```

2. Look for vulnerabilities marked as "wont-fix" or without fix versions.

3. Consider updating the base image to a newer version.

### Permission denied during patching

**Symptom:** Patch fails with permission errors.

**Solution:**

Run with sudo when using the default Unix socket:
```bash
sudo kubescape patch --image nginx:1.22
```

Or use the Docker-based BuildKit approach which doesn't require sudo.

---

## Operator Issues

### Operator not responding to CLI commands

**Symptom:** `kubescape operator scan` hangs or fails.

**Solutions:**

1. Verify the operator is installed:
   ```bash
   kubectl -n kubescape get pods
   ```

2. Check operator logs:
   ```bash
   kubectl -n kubescape logs -l app=kubescape-operator
   ```

3. Verify the operator service:
   ```bash
   kubectl -n kubescape get svc
   ```

### No vulnerability manifests in cluster

**Symptom:** No VulnerabilityManifest CRs found.

**Solutions:**

1. Check if vulnerability scanning is enabled:
   ```bash
   kubectl -n kubescape get configmap kubescape-config -o yaml
   ```

2. Verify kubevuln is running:
   ```bash
   kubectl -n kubescape get pods -l app=kubevuln
   ```

3. Check kubevuln logs:
   ```bash
   kubectl -n kubescape logs -l app=kubevuln
   ```

---

## MCP Server Issues

### MCP server fails to start

**Symptom:** `kubescape mcpserver` exits with errors.

**Solutions:**

1. Verify kubectl connectivity:
   ```bash
   kubectl get nodes
   ```

2. Check if the operator CRDs are installed:
   ```bash
   kubectl get crd vulnerabilitymanifests.spdx.softwarecomposition.kubescape.io
   kubectl get crd workloadconfigurationscans.spdx.softwarecomposition.kubescape.io
   ```

3. Install the Kubescape operator if not present:
   ```bash
   helm repo add kubescape https://kubescape.github.io/helm-charts/
   helm upgrade --install kubescape kubescape/kubescape-operator \
     --namespace kubescape --create-namespace
   ```

### AI assistant cannot connect to MCP server

**Symptom:** AI tool reports connection failures.

**Solutions:**

1. Verify the MCP server is running:
   ```bash
   kubescape mcpserver
   ```

2. Check your AI tool's MCP configuration:
   ```json
   {
     "mcpServers": {
       "kubescape": {
         "command": "kubescape",
         "args": ["mcpserver"]
       }
     }
   }
   ```

3. Ensure kubescape is in your PATH.

---

## Output and Reporting Issues

### JSON output is malformed

**Symptom:** JSON output cannot be parsed.

**Solution:**

Ensure you're redirecting to a file, not mixing with console output:
```bash
kubescape scan --format json --output results.json
```

### SARIF results point at files that don't exist

**Symptom:** A SARIF report from a cluster scan has locations such as `cluster/default/deployment/web.yaml` that don't match any file in your repository.

**Cause:** A resource read from a live cluster has no source file, so Kubescape gives it a virtual resource identifier, `cluster/<namespace>/<kind>/<name>.yaml`. Every result points at line 1 and carries no fixes.

**Solution:** Scan the manifests to get findings on real file locations, with suggested fixes:
```bash
# Real file locations and fixes
kubescape scan /path/to/manifests --format sarif --output results.sarif

# Virtual resource identifiers
kubescape scan --format sarif --output results.sarif  # cluster scan
```

GitLab SAST, GitLab Code Quality and GitHub Actions output are still only supported for file and repository scans.

### A diff finding links to a Kustomize directory

Older JSON reports from scans through a symlink can record the resolved checkout
root alongside the symlinked Kustomize directory. A directory fallback and a
real manifest can then have the same saved path. `kubescape diff` keeps that
path because clearing it could remove a valid file location.

To regenerate the reports, use the same Kubescape build for both scans and the
diff. The build needs the [Kustomize path fix](https://github.com/kubescape/kubescape/pull/6654).

1. Check out the original base revision and scan from the resolved checkout path.
   Use the original scan inputs and policy settings, and address local inputs
   through the resolved path. Use `--format json --output /path/to/reports/base.json`
   to save the report outside the checkout. Leave `--hide` off so the report keeps
   its source paths.
2. Check out the original head revision in the same location. Repeat the scan and
   use `--format json --output /path/to/reports/head.json`.
3. From the report directory, generate a fresh SARIF report:

   ```sh
   kubescape diff base.json head.json --format sarif --output diff.sarif
   ```

   The SARIF report lists only new and incomparable findings. To also see unchanged
   findings, with their `sourcePath` where one is known, write the JSON diff:

   ```sh
   kubescape diff base.json head.json --format json --output diff.json
   ```

Open `diff.sarif` in your SARIF viewer or use it in place of the old report in
your CI upload. A finding with a known manifest uses its path relative to the
repository. When Kustomize only identifies the directory, the SARIF location uses
the resource ID. If either revision is unavailable, the saved report alone
cannot reliably recover its file locations.

### HTML/PDF report generation fails

**Symptom:** Report generation fails or produces empty files.

**Solutions:**

1. Ensure you have write permissions to the output directory.

2. Check available disk space.

3. Try JSON first to verify scan works:
   ```bash
   kubescape scan --format json --output test.json
   ```

### Incomplete scan or low scan coverage score

**Symptom:** Scan reports degraded coverage or controls are listed as skipped or not evaluated.

**Causes and Solutions:**

1. **Missing RBAC permissions**: The scanning user or service account cannot read required Kubernetes API resources. Run with `--verbose` to see which Group/Version/Resources (GVRs) failed to pull:
   ```bash
   kubescape scan --verbose
   ```
   Ensure your kubeconfig or service account has `get` and `list` permissions for the required resources.

2. **Cluster resources / CRDs not installed**: Certain controls evaluate optional cluster components (e.g., Ingress controllers, NetworkPolicies, or specific CRDs). If your cluster does not use these resources, the corresponding controls will be skipped.

3. **Scanning static manifests**: When scanning local YAML files, controls that inspect live cluster configuration (e.g., API server flags or node settings) cannot be evaluated and are reported as skipped.

For full details on scan coverage behavior, degraded scan indicators, and format-by-format coverage reporting, see the [Scan Coverage documentation](scan-coverage.md).

---

## Performance Issues

### High memory usage during scan

**Solutions:**

1. Scan fewer namespaces:
   ```bash
   kubescape scan --include-namespaces production
   ```

2. Scan one framework at a time:
   ```bash
   kubescape scan framework nsa
   ```

3. Use the operator for large clusters instead of CLI scanning.

### Slow vulnerability database downloads

**Solutions:**

1. Use offline mode with pre-downloaded artifacts:
   ```bash
   # On a machine with good connectivity
   kubescape download artifacts --output /path/to/artifacts

   # On the target machine
   kubescape scan --use-artifacts-from /path/to/artifacts
   ```

2. Configure a proxy if needed:
   ```bash
   export HTTPS_PROXY=http://proxy:8080
   kubescape scan
   ```

---

## Getting Help

If you're still experiencing issues:

1. **Check the logs** with debug logging:
   ```bash
   kubescape scan -l debug
   ```

2. **Search existing issues:**
   https://github.com/kubescape/kubescape/issues

3. **Join the community Slack:**
   - [Users Channel](https://cloud-native.slack.com/archives/C04EY3ZF9GE)
   - [Developers Channel](https://cloud-native.slack.com/archives/C04GY6H082K)

4. **Open a new issue** with:
   - Kubescape version (`kubescape version`)
   - Kubernetes version (`kubectl version`)
   - Full error message
   - Steps to reproduce
   - Debug logs (`kubescape scan -l debug 2>&1 | tee debug.log`)
