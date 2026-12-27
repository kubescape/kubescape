# Correlating configuration findings across source edits

[Issue #7278](https://github.com/kubescape/kubescape/issues/7278) asks how a
consumer can recognize a finding that moved while keeping distinct findings
separate. For plain YAML and JSON with a recorded scan snapshot, the scanner
already emits a second key. This proposal describes how to compare the two
keys without changing the SARIF format.

## What the scanner emits

I scanned the same Pod with control C-0016, added one comment above it, then
scanned it again. The table shows the first 12 characters of each value in
`partialFingerprints`. Compare full values in a consumer.

| Scanner | Line | `kubescapeFindingFingerprint` | `kubescapeLogicalFindingFingerprint` |
| --- | --- | --- | --- |
| Before snapshot support (`db49f2ec`) | 10 | `628bf557321b` | Absent |
| Before snapshot support (`db49f2ec`) | 11 | `34f21c8edc52` | Absent |
| With snapshot support (`14b9a4a8`) | 10 | `628bf557321b` | `9aba5cdf0551` |
| With snapshot support (`14b9a4a8`) | 11 | `34f21c8edc52` | `9aba5cdf0551` |

The location key includes the primary line and column. The logical key
omits both, while retaining the control, file, resource identity and rule
evidence. Different container review paths still distinguish findings in
one Deployment. When the writer cannot resolve a precise field in a
snapshot, it omits the location key. Other sources can still have only
the location key.

## Matching policy for consumers

1. Compare reports within the same project and scan scope. Match exact
   location keys that occur once on each side and remove those pairs.
2. For the remaining findings, compare logical keys only when present and
   unique on both sides. Check that the resource identities are comparable.
3. Keep ambiguous groups separate. Two identical occurrences at different
   positions can share a logical key. If one disappears and another appears,
   the key alone cannot prove continuity.

An older report cannot supply a logical key from its location digest. If
the original revision is available, rescan it with the same inputs to seed
a baseline. Otherwise, review unmatched findings during migration. See the
[CLI migration guidance](../cli-reference.md#sarif-finding-identity) for
Git checkouts, fallback locations and duplicate resource names.

A file rename, reordered evidence path or changed resource identity can still
break a match. [PR #7375](https://github.com/kubescape/kubescape/pull/7375)
addresses Terraform instance identity separately. These observations concern
the emitted values. Hosted services may use other signals to match alerts.
