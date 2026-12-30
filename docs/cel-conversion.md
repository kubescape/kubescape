# CEL conversion guide

This is the procedure for migrating one control from Rego to CEL, and the log
of what has actually been migrated. It is the companion to:

- [#2001](https://github.com/kubescape/kubescape/issues/2001) — the CEL engine
- [#2002](https://github.com/kubescape/kubescape/issues/2002) — this migration
- [`cel-engine.md`](cel-engine.md) — how the engine evaluates policies offline
- [`cel-admission-library`](https://github.com/kubescape/cel-admission-library) —
  where the ValidatingAdmissionPolicy bundle is authored

The engine-side facts below (gaps, bindings, result shape) are documented in
[`cel-engine.md`](cel-engine.md); this guide does not restate them. It covers
what a migration *does*, in order, and how a reviewer tells that it was done
honestly.

## What a migration is

A migration is **not** a rewrite of the Rego rule in CEL. A converted control
has two implementations, in two repositories:

| Side | Repository | What it holds |
|---|---|---|
| Rego | `kubescape/regolibrary` | the rule as shipped to scans today |
| CEL | `kubescape/cel-admission-library` | the ValidatingAdmissionPolicy the bundle vendors |

The kubescape-side work is the *parity proof*: evidence, produced by running
both implementations over the same objects, that they agree — or, where they
do not, a recorded reason. The Rego is not deleted by a conversion; it keeps
shipping until the release that flips controls to CEL wholesale. Writing the
CEL policy is cel-admission-library's job, and a divergence whose fix belongs
there is fixed there, not papered over here (see "Divergence or gap" below).

## Procedure

1. **Author the policy in cel-admission-library.** A `ValidatingAdmissionPolicy`
   plus its `ValidatingAdmissionPolicyBinding`, under the control's CEL ID,
   following that repository's conventions. This is a separate pull request in
   a separate repository; reference its number in the kubescape change.
2. **Vendor it.** A newly authored policy reaches kubescape only through a
   cel-admission-library *release*: `make sync-vap` downloads the pinned
   release's three assets and verifies them against the SHA256 digests pinned
   in the `Makefile` (`CEL_LIBRARY_VERSION`, `CEL_VAP_DIGESTS`), refusing a
   mismatch. So: land the policy upstream, wait for (or cut) a release
   containing it, bump `CEL_LIBRARY_VERSION`, refresh the digests with
   `make sync-vap-digests` after checking them against the release, and run
   `make sync-vap` — all in the same kubescape change. The parity harness
   reads the CEL side from that vendored bundle (`core/pkg/opaprocessor/cel/
   vapdata/`, see its README). If the bundle entry cannot be reached by
   `ruleLanguage: CEL` resolution yet, stop: the migration is not ready to
   prove.
3. **Add the control to the parity harness.** A `regoCELControl` entry in
   `regoCELParityControls`
   (`core/pkg/opaprocessor/processorhandler_regocelparity_test.go`) naming the
   control ID and its rule names **as regolibrary spells them** (from
   `rulesNames` in the control's JSON — `ControlID_RuleName.csv` covers only
   part of the library). Vendor the rule's fixtures under
   `testdata/regocelparity/rules/<rule-name>/` per the README there.
4. **Configure each side the way a scan does.** Do not hand both sides the
   same settings: the Rego side reads regolibrary's shipped posture inputs,
   the CEL side reads the parameters the bundle ships. Configuration that has
   drifted between the libraries is a real disagreement and must surface here,
   not be aligned away in the test. One exception to check by hand: the
   harness injects a synthetic provider binding, so it can give both sides
   `eks` even when a real EKS scan without a matching live binding gives Rego
   `eks` and CEL the bundle's empty provider. A harness "agrees" row does not
   prove that scan configuration; record it as a gap instead.
5. **Run the harness** (`go test ./core/pkg/opaprocessor/ -run
   TestRegoCELParity`).
6. **Classify every disagreement** (next section). An unexplained
   disagreement blocks the migration; a recorded one does not, but it must be
   recorded in the harness entry as well as in the log below.
7. **Update the log** below.

## What the harness proves, and what it does not

The harness runs both engines through `processRule` over the *same* objects —
the vendored rule-test manifests, not necessarily regolibrary's originals.
Some fixtures are adapted so the CEL policies match them; for example, 39
CronJob fixtures use `batch/v1` instead of `batch/v1beta1` (see
`core/pkg/opaprocessor/testdata/regocelparity/README.md`). It compares
per-resource verdicts and proves verdict parity only for cases that produced
verdicts on both sides without a recorded disagreement: a loaded case can
produce no verdict, and a green control-level check does not prove that every
case was evaluated, so contributors should confirm that intended cases
produced verdicts. Every case directory has to be loadable: the harness reads
a case's manifests from `input/` or a single `input.yaml`, and it fails on a
case directory it cannot read or a manifest kept beside them, rather than
skipping it, so a control cannot pass on its other cases while an intended
fixture never ran. A `divergence`/`expect` entry makes the harness *accept* a
known mismatch (for example C-0001's recorded `rego=passed cel=failed`), so a
green harness means "every disagreement is accounted for", not "the engines
agree everywhere". It deliberately does **not** compare:

- remediation paths (the two engines describe a failure differently on
  purpose),
- risk-score denominators,
- message text.

Parity on the fixtures is necessary, not sufficient: the fixtures are the
cases regolibrary happened to write. A control whose Rego has no rule tests
(C-0081 at the time of writing) cannot be proven this way and needs
hand-written fixtures as its own change, with the argument for them made
explicitly.

## Divergence or gap

Every disagreement is one of two things, and the harness encodes the
distinction:

- **Divergence** (`divergence:` in the harness entry) — a deliberate
  difference in what the two implementations check. The canonical example:
  the Pod Security Admission controls, whose Rego fails the *Namespace* on its
  `pod-security.kubernetes.io/enforce` label while the CEL policy checks the
  *workload*. Different subject, so the two sides report on different
  resources; that is a decision, recorded once and referenced by every
  affected control. A divergence entry must say *why* the difference is
  intended, in terms a reviewer can accept or reject.
- **Gap** (`gap: true`, plus the same `divergence` reason and sorted
  `expect` list a divergence carries) — a defect: the CEL side is meant to
  match the Rego and does not yet. `gap` only *classifies* the recorded
  divergence as a defect; it does not replace `divergence`/`expect`, and an
  entry with `gap: true` alone still fails the harness on every
  disagreement. A gap needs the exact `expect` list that the harness
  actually observes for a fixture; an unexercised mismatch (for example a
  provider binding the harness does not supply) cannot be entered as a gap
  until a fixture produces the expected disagreement line. Record that
  limitation in the notes instead, not as a harness gap. The fix belongs in
  cel-admission-library; the kubescape entry stands until a bundle bump
  brings the corrected policy in, at which point the harness starts failing
  for the opposite reason. When that happens, keep the control's harness
  entry (removing it would orphan its vendored rule and fail the reference
  test), drop the resolved `gap`/`divergence`/`expect`, and update any
  dedicated tests that encoded the old disagreement (for example C-0313's).
  Empty gaps is the goal for the library as a whole.

An unclassified disagreement is neither; it is a migration that is not done.

## Known engine limits a conversion must respect

From [`cel-engine.md`](cel-engine.md#known-gaps): offline, policies using
`authorizer` cannot be evaluated, `request.userInfo` binds an empty identity
(so a policy can still reach a deny verdict on that basis — it is not an
evaluation skip), `oldObject` binds null, `namespaceObject` binds only when
the Namespace was collected, and only CREATE is modelled. A control whose Rego depends on any of these cannot be
converted as-is; that is a finding to record in the log, not a parity failure
to hide.

## Migration log

Outcome counts are derived from `regoCELParityControls` in
`core/pkg/opaprocessor/processorhandler_regocelparity_test.go` at the
regolibrary tag pinned by `regoCELParityLibraryVersion`. Re-verify against
the harness before copying a row here — this log records a proof, not an
intention, and the harness entry is the authoritative text for any
individual control.

| Outcome | Count | Controls |
|---|---|---|
| converted, agrees | 40 | C-0004, C-0009, C-0016, C-0017, C-0018, C-0020, C-0026, C-0038, C-0041, C-0045, C-0046, C-0048, C-0050, C-0056, C-0057, C-0062, C-0073, C-0074, C-0076, C-0077, C-0207, C-0212, C-0231, C-0234, C-0262, C-0263, C-0268, C-0269, C-0270, C-0271, C-0275, C-0276, C-0292, C-0295, C-0296, C-0297, C-0309, C-0311, C-0312, C-0314 |
| converted, gap | 8 | C-0001, C-0012, C-0013, C-0055, C-0075, C-0078, C-0210, C-0313 |
| converted, divergence | 12 | C-0034, C-0042, C-0044, C-0193, C-0194, C-0195, C-0197, C-0202, C-0203, C-0204, C-0225, C-0280 |
| converted, not provable | 1 | C-0081 (no regolibrary rule tests; needs hand-written fixtures as its own change) |

Notes on the non-agreeing rows (full text is in the harness entries):

- **Provider binding caveat:** C-0020 is listed as "agrees" on the harness's
  synthetic provider binding, not on a real EKS scan without a matching live
  binding. Such a scan gives Rego `eks` and CEL the bundle's empty provider,
  so the row does not establish parity for that configuration until the
  harness or bundle handles it.
- **Gaps** are CEL-side/sync defects that stay until a bump fixes
  them: registry config drift (C-0001, C-0078), credentials-in-env/config
  (C-0012), non-root also requiring `allowPrivilegeEscalation=false` (C-0013),
  AppArmor counting as hardening where Rego requires seccomp (C-0055),
  floating-tag classification (C-0075: the CEL policy treats a tag made only
  of letters, such as `redis:alpine`, as latest while the Rego default
  `floatingImageTags` is empty, so `redis:alpine` with `IfNotPresent` passes
  Rego and fails CEL), seccomp Localhost vs RuntimeDefault
  (C-0210), and the agent runtime image registry allow-list (C-0313,
  `agentRegistryDrift`). cel-admission-library v0.17 resolved the CPU and
  memory resource-bound drift, so C-0004, C-0050, C-0268, C-0269, C-0270 and
  C-0271 now agree with the regolibrary defaults; the CPU bound cases stay in
  the harness as regression coverage.
- **Divergences** are deliberate differences: the Pod Security Admission
  family (C-0193, C-0194, C-0195, C-0197, C-0202, C-0203, C-0204) fails the
  Namespace in Rego and the workload in CEL (`psaNamespaceSubject`); C-0044
  is a Rego truthiness bug for `hostPort: 0`; C-0034 differs on ServiceAccount
  inheritance; C-0042 flags the Service rather than the workload; C-0225 is a
  default ServiceAccount RoleBinding carrying the `rbac-defaults` label: the
  Rego exempts it, while since cel-admission-library v0.17 the CEL policy also
  requires the authenticated API server identity before honouring the label,
  and an offline scan has no request identity, so the labelled binding passes
  Rego and fails CEL; C-0280 reports per subject path vs per Role. C-0313 is
  a gap above, not a divergence: the bundle ships a registry allow-list the
  Rego default does not (`agentRegistryDrift`), so it disagrees on 55 of 61
  cases.

Controls not listed have no recorded parity evidence in this log. That is
not the same as having no CEL policy: the vendored bundle already ships
policies for controls this harness does not cover (for example C-0061 and
C-0198–C-0201), which need a harness entry — not a new policy — to be
proven. Controls with neither a policy nor a log row are the remaining
backlog, and [#2002](https://github.com/kubescape/kubescape/issues/2002)
is where new conversions are proposed. When a control is migrated, update
this log in the same change that adds its harness entry, and point the
cel-admission-library PR at both.
