# Correlating configuration findings across source edits

Proposal for [#7278](https://github.com/kubescape/kubescape/issues/7278).
The existing SARIF output stays unchanged. This proposal concerns consumers
that compare Kubescape configuration fingerprints directly. It makes no
assumption about how a particular code scanning service matches alerts.

## What changes when a line moves

The configuration writer includes the control, resource ID, normalized file
path, primary line and column, and failed rule evidence in
`kubescapeFindingFingerprint`. A comment above the manifest can change the
fingerprint without changing the failure. A more precise column can do the
same. Existing consumers may also rely on those coordinates to keep two
otherwise identical occurrences separate.

In a local experiment I calculated a second value with the same writer and
a zero line and column. The reported locations and original fingerprint
were left intact. The table shows the first 12 hex characters for one
C-0057 fixture in `deploy.yaml`.

| Evidence | Position | Existing fingerprint | Without coordinates |
| --- | --- | --- | --- |
| Container 0 | 12, 9 | `50b24f302fea` | `1ec55c1b5d07` |
| Same field after a line shift | 13, 9 | `1f06090ec762` | `1ec55c1b5d07` |
| Same field at a more precise column | 12, 12 | `6722c659c2b4` | `1ec55c1b5d07` |
| Container 1 in the same deployment | 12, 9 | `430e34f278ca` | `0e4aaf43c44a` |
| Second occurrence with identical evidence | 28, 9 | `ec30e3aca1bc` | `1ec55c1b5d07` |

For reproduction, use the inputs in `TestSARIFLegacyFingerprintCompatibility`
and compare the result with `sarifFindingFingerprint` called with the same
arguments and `locationresolver.Location{}`. The last row repeats the first
review path at line 28. The shorter strings here are for display only.

## Proposed matching policy

Keep emitting the original key byte for byte. If consumers need a secondary
key, publish it alongside the original under a separate name and describe it
as a candidate match. Compare full values within the same project and scan
scope.

1. Match unique exact fingerprints first. Remove matched pairs from both
   reports.
2. For the remaining findings, consider the second key only if both reports
   supply it. Accept a pair only when it is unique on both sides and the
   underlying resource identity is comparable.
3. If two findings have identical evidence and differ only by position,
   keep an ambiguous group separate for review. Never collapse the group
   into a single alert. If one occurrence disappears and another identical
   one appears, coordinates alone cannot establish continuity.

An old report has only the original key. Compare that key during rollout.
A moved finding can appear new on the first comparison. Consumers cannot
recover the second key from the old digest. A file rename, a changed
resource ID or a reordered list that changes an evidence path can still
break a match.

## Decision before changing the writer

[PR #7375](https://github.com/kubescape/kubescape/pull/7375) proposes
`kubescapeFindingFingerprint/v2` for Terraform instance identity. That
proposal retains source coordinates. Agree on instance identity and key
naming before introducing a position-independent key. Reusing that name
for different semantics would make reports difficult to compare.

The next step is to confirm that a consumer can use the one-to-one matching
policy and report ambiguous groups. A consumer that treats every equal key
as proof of identity could merge the last row with the first. Until that
decision, retain the current key and test its compatibility.
