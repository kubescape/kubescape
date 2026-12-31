# Image Scanning

Kubescape provides a powerful command-line interface to scan container images for vulnerabilities. This guide explains how to use the `scan image` command effectively.

## Basic Usage

To scan a single container image, use the `scan image` command followed by the image name:

```bash
kubescape scan image "nginx"
```

You can also specify a specific tag:

```bash
kubescape scan image "nginx:1.27"
```

## Verify image VEX attestations

To trust vulnerability statements from a specific publisher, set
`KUBESCAPE_VEX_PUBLIC_KEY` to the contents of its PEM-encoded Cosign public key.
Obtain the key independently from the publisher. Scope it to the scan where
you trust that publisher to mark vulnerabilities as fixed or not affected.

```bash
KUBESCAPE_VEX_PUBLIC_KEY="$(cat publisher.pub)" kubescape scan image registry.example.com/team/app:v1 --format csv
```

Without a key, Kubescape makes no attestation requests. For registry images,
it checks Sigstore bundles and legacy Cosign attestations against the selected
platform manifest digest using the image pull credentials. This is public-key
verification only. It does not establish a keyless identity or require a
transparency log. Local files and daemon images do not trigger lookups.

See [image VEX output](image-vex-output.md) for supported documents and how
the results appear.

## Advanced Usage

### Scanning Multiple Images

You can scan multiple images in a single run. This is more efficient as it shares a single vulnerability database load across all images.

```bash
kubescape scan image "nginx:1.27" "redis:7" "postgres:16"
```

### Concurrency

By default, Kubescape scans images sequentially. You can speed up the process by using concurrent workers when scanning multiple images.

```bash
kubescape scan image "nginx:1.27" "redis:7" --image-scan-concurrency 4
```

### Verbose Output

To see the full vulnerability report, use the `-v` (verbose) flag:

```bash
kubescape scan image "nginx" -v
```

### CSV Export

`--format csv` writes one row per vulnerability, ready for a spreadsheet or a
ticketing import:

```bash
kubescape scan image nginx:1.27 redis:7 --format csv --output images.csv
```

The columns are `Image`, `Platform`, `Severity`, `Vulnerability`, `Package`,
`Version`, `Fix State`, `Fixed In`, `KEV`, `EPSS Score`, `EPSS Percentile`,
`VEX Status` and `VEX Justification`. Rows are grouped by image and ordered by
risk within each image. `KEV` is `true` or `false`, and blank when the database
has no metadata for the match; the EPSS columns are raw values from 0 to 1 and
blank when there is no score.

A posture scan with `--scan-images --format csv --output results.csv` keeps the
posture report in `results.csv` and writes the image vulnerabilities to
`results-vulnerabilities.csv` next to it. When the report goes to stdout or a
pipe, only the posture report is written and a warning is logged.

### GitHub Actions Annotations

`--format github-actions` writes Critical and High vulnerabilities as `::error`
workflow commands, so they show up as annotations on the workflow run and the
pull request checks:

```yaml
- name: Scan image
  run: kubescape scan image "ghcr.io/${{ github.repository }}:${{ github.sha }}" --format github-actions --severity-threshold high
```

Annotations do not fail the step on their own; `--severity-threshold`,
`--fail-on-kev` or `--epss-threshold` sets the exit code, as described in
[failing on exploitable vulnerabilities](#failing-on-exploitable-vulnerabilities).

GitHub shows at most 10 error annotations per step, so findings are ordered by
severity, then by CISA KEV listing, then by EPSS score, and the 10 most urgent
are annotated. When the job sets `GITHUB_STEP_SUMMARY`, which GitHub Actions
does by default, Kubescape also adds a per-image severity table and the full
Critical and High list to the job summary. Vulnerabilities that VEX marks as
`not_affected` or `fixed` are counted but not annotated. A posture scan with
`--scan-images` rejects this format; run `kubescape scan image` as its own step.

### Exploitability: KEV and EPSS

The vulnerability table in the pretty, HTML, Markdown and PDF outputs has two
columns that show how likely each vulnerability is to be exploited:

- `KEV` is `yes` when the vulnerability is on the CISA
  [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  catalog, meaning it has been exploited in the wild.
- `EPSS` is the [Exploit Prediction Scoring System](https://www.first.org/epss/)
  probability of exploitation in the next 30 days, followed by its percentile,
  for example `63.9% (99th)`. It is `N/A` when the vulnerability has no score.
  The PDF shows the probability only.

Rows are sorted with KEV entries first, then by severity, then by EPSS score.
The default (non-verbose) table, which otherwise lists only Critical and High
vulnerabilities, always includes KEV entries whatever their severity, and the
summary counts them.

Both values come from the Grype vulnerability database, including the offline
database image. EPSS scores change daily, so their accuracy depends on how
recently the database was built (see `--max-db-age`).

The machine-readable outputs carry the same data:

- **SARIF:** each image result has a `kev` property (`true` or `false`) and,
  when the vulnerability has a score, `epss` and `epssPercentile`, both from 0
  to 1.
- **JUnit:** each vulnerability's failure or skipped text has a `KEV: yes|no` line and an
  `EPSS:` line in the table's format.
- **Prometheus:** Image vulnerability gauges group findings by image and
  severity, with a `platform` label when available. `kubescape_image_count_cve`
  counts all findings in the report. `kubescape_image_count_cve_fixable` counts
  findings for which the scanner reports an available fix, and
  `kubescape_image_count_cve_kev` counts findings listed in CISA KEV. Both
  image-only and combined posture and image reports include findings with VEX
  status `not_affected` or `fixed` in these counts.

Where a vulnerability maps to several CVEs, as a GHSA can, the highest of their
EPSS scores is reported.

### Exceptions

If you want to ignore certain vulnerabilities based on an exceptions file, use the `--exceptions` flag:

```bash
kubescape scan image "nginx" --exceptions exceptions.json
```

The file is a JSON array of policies. Each policy waives the listed
vulnerability IDs, or every vulnerability of the listed severities, in the
images its targets match. A CVE also waives a finding reported under an advisory
ID, such as a GHSA. An advisory that covers several CVEs, as Oracle's ELSA and
Amazon's ALAS advisories can, is waived only when all of its CVEs, or the
advisory ID itself, are listed. Target attributes (`registry`, `organization`,
`imageName`, `imageTag`) are evaluated as **unanchored Go regular expressions**
by default, and an empty attribute matches anything.

Because unanchored regexes match substrings and `.` matches any single character,
literal-looking values like `"registry": "docker.io"` or `"imageName": "nginx"`
will also match lookalike images such as `evil-docker.io.attacker.com/library/my-nginx-backdoor`.
Anchor patterns with `^...$` and escape literal dots (`\.`) when you intend an
exact match; Kubescape logs a warning at scan time for any unanchored non-empty
target pattern.

```json
[
  {
    "metadata": { "name": "openssl-awaiting-upstream-fix" },
    "kind": "VulnerabilitiesIgnorePolicy",
    "targets": [
      {
        "designatorType": "Attributes",
        "attributes": { "registry": "^docker\\.io$", "imageName": "^nginx$" }
      }
    ],
    "vulnerabilities": ["CVE-2024-6119"],
    "severities": [],
    "expirationDate": "2026-12-31"
  }
]
```

`expirationDate` is optional. Use it when a vulnerability is accepted only
until a fix ships. It takes an RFC 3339 timestamp (`2026-12-31T18:00:00Z`) or a
date (`2026-12-31`). A date keeps the policy in force until the end of that day
in UTC. Once a policy expires, the scan warns and stops applying it, so its
vulnerabilities are reported and counted by the failure gates again. A policy
without `expirationDate` never expires.

### Failing on Exploitable Vulnerabilities

`--severity-threshold` fails a scan by severity alone. Two further gates fail
it on the [KEV and EPSS data](#exploitability-kev-and-epss), whatever the
severity:

- `--fail-on-kev` fails when any vulnerability is listed in the CISA KEV
  catalog.
- `--epss-threshold <0..1>` fails when any vulnerability's EPSS probability is
  at or above the value. `0`, the default, disables the gate.

```bash
# Fail on anything known to be exploited, or rated High and above
kubescape scan image "nginx:1.17.0" --fail-on-kev --severity-threshold high

# Fail when any vulnerability has at least a 10% chance of exploitation
kubescape scan image "nginx:1.17.0" --epss-threshold 0.1
```

The gates combine with `--severity-threshold`: the scan fails if any of them
is breached, and the error names each one. `--only-fixable` applies to all of
them. Vulnerabilities waived by `--exceptions`, including severity exceptions,
do not count toward either gate. A vulnerability with no EPSS score cannot
trip the EPSS gate. The same flags apply to posture scans with
`--scan-images` and to `scan workload`.

Because EPSS scores change daily, pair `--epss-threshold` with `--max-db-age`
and `--fail-on-stale-db`, especially with an offline database, so that a stale
database fails the scan instead of gating on old scores:

```bash
kubescape scan image "nginx:1.17.0" --epss-threshold 0.1 --max-db-age 48h --fail-on-stale-db
```

### Failing Only on New Vulnerabilities

`--baseline` compares the scan with an earlier image report and prints which
vulnerabilities are new, resolved or unchanged. Add `--baseline-fail-on-new` to
fail only when the image gained vulnerabilities, so known ones in a base image
do not block every build:

```bash
# On the main branch, save the report of the released image
kubescape scan image "registry.example.com/app:main" --format json --output app-main.json

# In a pull request, fail only on new High or Critical vulnerabilities
kubescape scan image "registry.example.com/app:pr-42" --baseline app-main.json \
  --baseline-fail-on-new --baseline-severity-threshold high
```

The baseline must be a report from `kubescape scan image --format json`, saved
without `--min-severity` or `--max-severity`: a filtered baseline leaves
vulnerabilities out, and they then show up as new. The
comparison is the one `kubescape diff` uses: a vulnerability is matched by its
ID, package and package type, so upgrading a package that keeps the same CVE
is not new. A new vulnerability whose severity is unknown counts toward
`--baseline-severity-threshold`, as it does for `--severity-threshold`. The
drift report goes to stderr, so it never mixes with `--format json` on stdout,
and it is written after the scan results, so a failed gate keeps the report.
`--baseline-granularity` applies to posture scans only.

### Multi-Architecture Images

When scanning multi-architecture images, you can specify the target platform (e.g., `linux/amd64`, `linux/arm64/v8`) using the `--platform` flag:

```bash
kubescape scan image "nginx" --platform linux/amd64
```

For more details on scanning images built for multiple architectures, please see the [Multi-Architecture Image Scanning guide](multi-architecture-image-scanning.md).

### Local OCI Classification Budget

When classifying whether an input (such as `image:<path>`) is a local OCI layout directory or tarball, Kubescape bounds total decompressed bytes (`max(4 GiB, 8 × compressed size)` by default), tar entry count (`1,000,000`), layer count (`512`), and wall-clock time (`30s`) to protect against decompression bombs. To raise or lower the decompressed byte budget for unusually large local OCI archives, set `KS_IMAGE_CLASSIFY_MAX_BYTES` to a positive integer number of bytes:

```bash
KS_IMAGE_CLASSIFY_MAX_BYTES=17179869184 kubescape scan image "image:./large-oci.tar"
```

## Further Reading

For a complete list of flags and options available for the `scan image` command, refer to the [CLI Reference](cli-reference.md).
