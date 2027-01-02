# Integrating with GitLab CI/CD

Use GitLab CI to scan your Kubernetes manifests for misconfigurations with Kubescape. Scan results are published as part of your GitLab CI/CD pipeline.

## Prerequisites

- GitLab account with a repository
- GitLab Runner configured (Docker executor recommended)
- Network access to GitHub.com from the runner
  
## Basic Example

1. Create a .gitlab-ci.yml file in the root of your repository.
2. Add the following configuration:

```yaml
stages:
  - scan

scan_with_kubescape:
  stage: scan
  image: alpine:latest
  script:
    - apk add --no-cache bash curl gcompat
    - script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" || exit 1
    - export PATH=$PATH:$HOME/.kubescape/bin
    - kubescape scan . --format junit --output results.xml --exclude-namespaces kube-system,kube-public
  artifacts:
    reports:
      junit: results.xml
    paths:
      - results.xml
    expire_in: 30 days
  only:
    - merge_requests
    - main
```
3. Push the .gitlab-ci.yml file to your repository.
4. Create a merge request or push to the main branch.
5. Check the pipeline status in your GitLab project.
   
Using a Security Gate
To enforce a security gate, add the --compliance-threshold option
```yaml
stages:
  - scan

scan_with_kubescape:
  stage: scan
  image: alpine:latest
  script:
    - apk add --no-cache bash curl gcompat
    - script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" || exit 1
    - export PATH=$PATH:$HOME/.kubescape/bin
    - kubescape scan framework nsa . --format junit --output results.xml --compliance-threshold 80
  artifacts:
    reports:
      junit: results.xml
    paths:
      - results.xml
    expire_in: 30 days
  only:
    - merge_requests
    - main
```
The pipeline will fail if fewer than 80% of controls pass.

Scan a Specific Framework

To scan against a specific compliance framework:
```yaml
stages:
  - scan

scan_nsa_framework:
  stage: scan
  image: alpine:latest
  script:
    - apk add --no-cache bash curl gcompat
    - script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" || exit 1
    - export PATH=$PATH:$HOME/.kubescape/bin
    - kubescape scan framework nsa . --format junit --output results.xml
  artifacts:
    reports:
      junit: results.xml
```
Supported frameworks: nsa, mitre, cis-v1.23-t1.0.1. Run kubescape list frameworks for the full list.

Show Findings in Merge Requests with Code Quality

The `gitlab-codequality` format writes failed controls as a GitLab Code Quality report. GitLab compares it with the report from the target branch and lists the findings a merge request introduces or resolves in the merge request widget, which is available on every GitLab tier. Each finding points at the file and line of the failing field.

```yaml
stages:
  - scan

scan_code_quality:
  stage: scan
  image: alpine:latest
  script:
    - apk add --no-cache bash curl gcompat
    - script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" || exit 1
    - export PATH=$PATH:$HOME/.kubescape/bin
    - kubescape scan framework nsa . --format gitlab-codequality --output gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```

Kubescape severities map to Code Quality severities as Critical → `critical`, High → `major`, Medium → `minor`, and Low → `info`. Each finding carries a fingerprint built from the control, the resource's API group, kind, namespace and name, and the file, so GitLab tracks it across pipelines and only reports it as new when one of those changes. Moving a named resource within its file or scanning from another checkout directory does not change its fingerprint. Like `gitlab-sast`, the format only covers local file, directory and repository scans, and resources with no path inside the repository are left out with a warning. Image vulnerabilities have no file to anchor to, so `--scan-images` and `scan image` are rejected with this format.

For resources with only `metadata.generateName`, Kubescape uses the prefix and the resource's position among siblings with the same API group, kind, namespace and prefix in the same file. Passing siblings still count, so fixing one Job or moving an unrelated document does not renumber another Job's finding. Adding, removing or reordering otherwise indistinguishable siblings can change which finding GitLab tracks. Use distinct names or prefixes when stable identity across those edits matters.

Report Image Vulnerabilities with Container Scanning

The `gitlab-container-scanning` format writes image vulnerabilities as a GitLab Container Scanning report, so they appear in the merge request security widget and the vulnerability report next to GitLab's own container scanning results (GitLab Ultimate tier required; the security widget and vulnerability report are not available on Free or Premium tiers). Each finding names the image, its operating system and the vulnerable package, and carries the upgrade path when a fix is available.

The image being scanned (for example, `$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA`) must already exist in the registry, built and pushed by an earlier job in your pipeline.

```yaml
stages:
  - scan

scan_container:
  stage: scan
  image: alpine:latest
  variables:
    KUBESCAPE_REGISTRY_USERNAME: $CI_REGISTRY_USER
    KUBESCAPE_REGISTRY_PASSWORD: $CI_REGISTRY_PASSWORD
  script:
    - apk add --no-cache bash curl gcompat
    - script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" || exit 1
    - export PATH=$PATH:$HOME/.kubescape/bin
    - kubescape scan image "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" --format gitlab-container-scanning --output gl-container-scanning-report.json
  artifacts:
    when: always
    reports:
      container_scanning: gl-container-scanning-report.json
```

The `KUBESCAPE_REGISTRY_USERNAME` and `KUBESCAPE_REGISTRY_PASSWORD` variables let Kubescape pull the image from the project's private container registry without putting the job token on the command line. The format also works with `kubescape scan --scan-images`, in which case it reports only the image vulnerabilities; write posture findings with `gitlab-sast` or `gitlab-codequality` from a separate scan. Grype's Negligible severity is reported as `Info`, an image without a detectable operating system is reported as `Unknown`, and each vulnerability keeps a stable identifier so dismissals carry over between pipelines. Each finding also lists whether the vulnerability is on the CISA Known Exploited Vulnerabilities catalog and its EPSS exploit probability in the vulnerability details, as do image findings in `gitlab-sast` reports, so the most likely exploited issues can be triaged first.

When the same image is scanned for several platforms, each finding names its platform in the operating system field and in its description. GitLab's vulnerability report, though, tracks a container finding by the image name and the package, with the tag left out unless it is a version, and does not look at the operating system, so it merges the same vulnerability found in the `linux/amd64` and `linux/arm64` variants of one image into a single entry. Writing each platform to its own report keeps the per-platform results in the report files, but GitLab still shows them as one vulnerability.

### Protected Image Identifiers and Recovery

`--hide` and `--encrypt` are supported with `kubescape scan --scan-images --format gitlab-container-scanning`. `kubescape scan image` rejects both flags because a standalone image scan also carries packages and SBOM data that anonymization cannot rewrite.

With `--hide` the image reference becomes a deterministic `img-<32-hex>` pseudonym; with `--encrypt` it becomes an `ENC[AES256_GCM,<nonce>,<ciphertext>]` value bound to that report's data key. Kubescape appends `:latest` to any untagged reference before writing `location.image`, including these protected references, so the report contains `img-<32-hex>:latest` or `ENC[AES256_GCM,...]:latest`. GitLab's container scanning parser drops a trailing suffix that is not version-like when it derives the image name, and combines that name with the package to fingerprint the finding. Keeping `:latest` leaves the full protected identifier as the image name instead of an empty component, so two protected images sharing the same package and advisory remain separate in GitLab alongside the existing normalization for ordinary untagged images. Do not remove `:latest` or move the protected identifier into the tag. Because `--encrypt` produces a new ciphertext for the same image on each scan and GitLab uses that ciphertext as the image name in the finding identity, unchanged vulnerabilities can appear as new across scans and dismissals may not carry over.

- Under `--hide`, the pseudonym is deterministic (the same image gets the same `img-<32-hex>` in every report, and different images get different identifiers) and `kubescape decrypt` does not reverse it. However, `--hide` is not a confidentiality guarantee; use `--encrypt` if you require confidentiality. In protected scans (`--hide` or `--encrypt`), `location.operating_system` emits `Unknown` instead of the image's distribution string (while retaining platform when present); older releases emitted the raw distribution string (`VERSION_ID` or `VERSION_CODENAME`). Strip the trailing `:latest` from `location.image` and correlate findings with another report from the same scan, such as `summaryDetails.vulnerabilities.images` in the native JSON report, by matching the pseudonym.
- Under `--encrypt`, the GitLab Container Scanning artifact does not include the native report's `metadata.encryptionMetadata`, so `kubescape decrypt` cannot decrypt the GitLab file directly. Generate the native JSON report in the same scan and keep it with the GitLab report:

```bash
KUBESCAPE_MASTER_KEY="$(cat master-key.txt)" KUBESCAPE_MASTER_KEY_HEX= \
  kubescape scan --scan-images --encrypt \
    --format json,gitlab-container-scanning \
    --output reports/
# reports/report.json and reports/gl-container-scanning-report.json share
# one data key and binding.
unset KUBESCAPE_MASTER_KEY_HEX; export KUBESCAPE_MASTER_KEY="$(cat master-key.txt)"
private_dir="$(mktemp -d)"
(umask 077 && kubescape decrypt reports/report.json > "$private_dir/decrypted-report.json")
```

The encrypted native report lists the ciphertext identifiers in `summaryDetails.vulnerabilities.images`, and the decrypted report lists the original image names at the same positions. Strip the trailing `:latest` from a GitLab `location.image` to match its entry in the encrypted native report, then read the original image from the same index in `"$private_dir/decrypted-report.json"`. A separate encrypted scan uses a different data key and cannot recover identifiers from the GitLab report, so emit both formats in one scan. Keep the decrypted native report and master key private; do not upload them to GitLab artifacts.

### Using Differential Reports (`kubescape diff`) Safely

`kubescape diff` reports (such as `gitlab-sast` for posture diffs) include **only new and incomparable regressions** relative to the base scan—unchanged existing findings are omitted. `kubescape diff --format gitlab-sast` sets `location.file` to the manifest path, or to the resource ID when the file is not known, such as for a resource that can only be traced to its Kustomize directory.

GitLab's merge request security widget compares the MR pipeline's report against the target branch's report, and default-branch ingestion tracks findings across full scans. If you upload a differential report as a GitLab `artifacts:reports` security artifact:

- On **merge request pipelines**, omitted unchanged findings appear as fixed in the MR security comparison even though they are still present.
- On **default-branch pipelines** (`main`), omitted existing findings are marked as no longer detected until the next full scan.

To avoid inaccurate security widget diffs or prematurely cleared findings, publish **full** `kubescape scan` or `kubescape scan image` reports on both merge request and target-branch pipelines for GitLab's security ingestion, and keep `kubescape diff` separate for regression gating (for example, with `--fail-on-new`) or standalone job artifacts.

Troubleshooting

kubescape: command not found
This occurs when the install script runs in one shell step and kubescape is invoked in another. The solution is to export the PATH in the same script step:
script:
  - script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" || exit 1
  - export PATH=$PATH:$HOME/.kubescape/bin
  - kubescape scan . --format junit --output results.xml
    
Findings point at paths that do not exist in the repository
GitLab resolves the `location.file` of every SAST finding from the repository root. Kubescape anchors reported paths on the root of the repository the scanned path belongs to, so scanning a subdirectory keeps its prefix:

```bash
kubescape scan framework nsa workloads/ --format gitlab-sast --output gl-sast-report.json
# "file": "workloads/apps/base/app/cronjobs.yaml"
```

If findings are missing the prefix, the scanned path is not inside a git worktree the runner can see. Check that the job clones the repository rather than copying files into the container, and that `GIT_STRATEGY` is not set to `none`.

Findings reappear as new after upgrading
A finding's identity is derived in part from the file path it was reported at. Releases that correct those paths therefore change the identity of the affected findings, and GitLab reports them as new once. Previously dismissed findings from affected scans have to be dismissed again on that first pipeline run; identities are stable across subsequent scans.

For image scans, the `id` of a finding whose package name or version contains `/` or `%`, such as a Go module or a scoped npm package, changed once so that different findings no longer share an `id`. GitLab matches findings by their identifiers and location rather than by this field, so dismissals should carry over. Tools that read the report and key on `id` see those findings as new once.

Some resources are missing from the report
The GitLab SAST format can only anchor a finding to a file inside the repository, so resources with no file path, or with a path outside the repository root, are excluded. Kubescape logs a warning with the count when this happens. Cluster scans have no file paths at all, so Kubescape rejects this format for them. `--format sarif` and `--format json` both work for a cluster scan, but SARIF locations there are virtual resource identifiers, not repository files; scan the manifests to get findings on real file locations.

Further Reading
- Kubescape CLI Reference
- GitLab CI/CD Documentation
- Kubescape Getting Started Guide
