# Image VEX Output

Kubescape image scans can attach VEX status data to vulnerabilities. When a
scan result includes VEX data, human-readable image vulnerability tables include
two extra columns:

- `VEX Status`
- `VEX Justification`

Example:

| Severity | Vulnerability | KEV | EPSS | Component | Version | Fixed in | Image | VEX Status | VEX Justification |
|---|---|---|---|---|---|---|---|---|---|
| High | CVE-2026-0001 |  | 0.2% (41st) | openssl | 1.0.0 |  | nginx:latest | not_affected | component_not_present |

When no vulnerability has VEX data, the two VEX columns are omitted.

In JUnit reports, a vulnerability with the status `not_affected` or `fixed` is a
skipped test case with the status and justification as its message. Any other
status stays a failure. This does not change the exit code set by
`--severity-threshold`.

## Which statements apply

[Enable verification](image-scanning.md#verify-image-vex-attestations) with
the publisher's public key. Both the signed in-toto subject and a product in
the VEX document must identify the image by digest. A mutable tag alone cannot
identify the scanned contents.

- For OpenVEX (`https://openvex.dev/ns`), use a product ID such as
  `registry.example.com/team/app@sha256:<digest>`, an OCI or Docker package URL
  with the digest as its version, or a `sha-256` product hash. Statements
  limited to subcomponents cannot set an image-wide status.
- For CSAF 2.0 VEX (`https://docs.oasis-open.org/csaf/csaf/v2.0` or
  `https://docs.oasis-open.org/csaf/csaf/v2.0/csaf.json`), reference products
  in the product tree by ID and identify the image with a digest-qualified
  product ID or package URL. Only statuses for that product apply.

If no attestation verifies, the scanner reports a warning and continues with
the original findings. Unrelated predicate types are ignored. Conflicting
statuses for the same vulnerability discard the VEX result for that image.
