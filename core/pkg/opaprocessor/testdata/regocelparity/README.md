# Rego fixtures for the Rego-versus-CEL parity harness

`rules/` is a copy of the matching directories from
[kubescape/regolibrary](https://github.com/kubescape/regolibrary) at tag
**v2.0.39**, kept only for the rules behind the controls that also ship as a
ValidatingAdmissionPolicy in the vendored CEL bundle.

The harness that reads it is `processorhandler_regocelparity_test.go`. It runs
each control's Rego rules and its CEL policy over the same objects and compares
the per-resource verdicts, so it needs the Rego source and something to feed
both sides. regolibrary's own rule tests are that something: they are the cases
the rule authors picked as meaningful, which makes them harder to argue with
than fixtures written alongside the CEL policy.

## Layout

`default-config-inputs.json` is regolibrary's, copied unchanged. It is the
`postureControlInputs` a scan hands the Rego side when nothing has been
overridden. The CEL side is not configured from it: its policies take the params
the bundle ships, which is the same split a real scan has, so configuration that
has drifted between the two libraries shows up as a disagreement rather than
being papered over.

Then per rule, mirroring regolibrary so a refresh is close to a plain copy:

```text
rules/<rule-name>/rule.metadata.json    the rule minus its Rego source
rules/<rule-name>/raw.rego              becomes PolicyRule.Rule
rules/<rule-name>/filter.rego           becomes PolicyRule.ResourceEnumerator (only some rules have one)
rules/<rule-name>/test/<case>/input/*   manifests, one object per file
rules/<rule-name>/test/<case>/input.yaml  same thing for cases regolibrary wrote as a single file
```

## What is dropped, and why

- `test/<case>/expected.json` — the harness compares the two engines to each
  other, not to a stored expectation, so regolibrary's own expected output is
  not the reference here.
- `test/<case>/data.json` — per-case `postureControlInputs` overrides. The Rego
  side reads `default-config-inputs.json` for every case instead, because that is
  what a scan reads; a case regolibrary wrote against a narrowed input may
  therefore fail where regolibrary's own test expects a pass. Both engines still
  see the configuration they would see in a scan, which is the question the
  harness is asking.

## What is changed, and why

Six mechanical edits to the fixtures. All are worth raising in regolibrary so a
later refresh does not undo them. The original C-0055 AppArmor annotation is
corrected, and a separate fixture isolates AppArmor.

- **Removed API versions bumped to the served one.** Thirty-nine CronJob fixtures were
  on `batch/v1beta1` and one CSIStorageCapacity on `storage.k8s.io/v1beta1`. A
  VAP's `matchConstraints` name concrete versions where regolibrary's rule match
  uses `apiVersions: ["*"]`, so on the old version the fixture reached the Rego
  side and not the CEL side, and the case compared nothing at all. On `batch/v1`
  and `storage.k8s.io/v1` they compare, and they agree. The Agent Sandbox fixtures
  are on `agents.x-k8s.io/v1beta1` and `extensions.agents.x-k8s.io/v1beta1`, which
  are those CRDs' current versions and the ones the policies match, so they are left
  as they are.
- **One renamed Service.** In
  `ensure-https-loadbalancers-encrypted-with-tls-aws/test/failed_multiple_loadbalancers`
  both fixtures were `Service/api` with no namespace, so they shared a resource
  ID and the second overwrote the first, leaving a case named for multiple load
  balancers testing one. The second is now `api-tls`. The harness refuses a case
  whose fixtures share an ID, so this cannot come back quietly.
- **One tab replaced with spaces**, in `role-in-default-namespace/test/role`. The
  reader the harness uses (`sigs.k8s.io/yaml`, over `go.yaml.in/yaml/v2`) accepts
  a tab used as separation before a comment, so the fixture parsed and the case
  ran either way. Stricter readers reject it, which makes the fixture a hazard
  for anything else that picks it up, so it is spaces now.
- **Three manifests moved into `input/`.** The `workload_passed` case of
  `resources-memory-limit-and-request`, `resources-memory-limits` and
  `resources-memory-requests` keeps its manifest (`deployment1.yaml`) directly in
  the case directory. The harness reads a case from `input/` or from `input.yaml`,
  so it skipped these without saying so and they never ran. They are in `input/`
  now, and the harness fails on a case directory it cannot read or a manifest
  left beside `input/`, so this layout cannot come back quietly.
- **Three multi-document manifests split.** `linux-hardening/test/passed/input`
  held `cronjob.yaml` (five CronJobs), `deployment.yaml` (four Deployments) and
  `pod.yaml` (four Pods), every document in a file sharing one name. The harness
  reads one object per file and refuses a multi-document manifest, and objects
  that share a resource ID would overwrite each other. Each document is now its own
  file. The first keeps the original file and resource name, and the others take a
  suffix, in the file name and in `metadata.name`, that says what the variant adds
  (`-selinux`, `-apparmor`, `-seccomp`, `-container-seccomp`, `-drop-net-raw`).
- **C-0055 AppArmor fixtures corrected and isolated.** `pod-apparmor.yaml` now
  puts its originally misplaced annotation under top-level `metadata.annotations`;
  its RuntimeDefault seccomp profile and existing `passed` case remain intact. A
  separate `apparmor-only-no-seccomp` case isolates AppArmor and exposes a
  previously untested Rego/CEL disagreement: Rego fails the Pod for missing
  seccomp while CEL accepts AppArmor as hardening. The parity test records this
  disagreement; neither policy is changed here.
- **One rule directory renamed.** C-0057 lists its rule as
  `rule-privilege-escalation` in `rulesNames`, but regolibrary keeps it under
  `rules/rule-privileged-container`. The harness requires the directory name to
  equal the rule's name, so it is vendored as `rules/rule-privilege-escalation`.

Three cases are added rather than copied. A refresh does not remove them, because
`cp -r` only adds to the directory.

- `container-hostPort/test/hostport-zero`, a Pod whose port sets `hostPort: 0`.
  regolibrary's cases only use non-zero host ports, so the harness could not see how
  the two sides treat 0. The Rego rule tests `hostPort` for truthiness and 0 is truthy
  in Rego, so it reports the port; Kubernetes treats 0 as unset and the CEL policy does
  not. It is recorded as a divergence on C-0044.
- `container-image-repository/test/gcr-io-image`, a Pod using a `gcr.io` image. The
  Rego default leaves `imageRepositoryAllowList` empty and the CEL bundle allows
  `gcr.io`, but every vendored case uses another registry, which fails on both sides,
  so the harness could not see the difference. It is recorded as a gap on C-0078.
- `automount-service-account/test/deployment-inherit-sa-false`, a Deployment that omits
  `automountServiceAccountToken` next to a ServiceAccount that sets it to `false`.
  regolibrary's cases only pair explicit workload settings with the ServiceAccount, so
  the harness could not see how the two sides treat the inherited value. The Rego rule
  honors it and passes the Deployment, while the CEL policy requires an explicit
  `false` on the workload. It is recorded as a divergence on C-0034.

Six more cases are added the same way, two each for the CPU controls C-0050, C-0268
and C-0270: `pod-below-minimum` (a 50m request and a 400m limit) and
`pod-above-maximum` (a 6 CPU request and an 8 CPU limit). regolibrary's CPU cases only
use values inside the CEL bundle's old bounds (0.1 and 0.5 minimums, 5 maximum), so the
harness could not see that the Rego default config has no bounds. They were recorded as
gaps, as the memory controls were, until cel-admission-library v0.17 matched the Rego
defaults. Both sides now agree on them and they stay as regression cases.

## Refreshing

```sh
git -C <regolibrary> archive <tag> | tar -x -C /tmp/regolib
cp /tmp/regolib/default-config-inputs.json .
# for each rule directory named in regoCELParityControls:
cp -r /tmp/regolib/rules/<rule-name> rules/
find rules -name expected.json -delete
find rules -name data.json -delete
```

A refresh puts back whatever the edits above changed, so re-apply them; a `git diff`
against the previous copy shows each one. For the three `workload_passed` cases that
means moving `deployment1.yaml` into `input/` again and deleting the root-level copy
that `cp -r` re-creates, since a manifest left beside `input/` is stale and never read
(the harness names it if it is left there).
C-0057's rule is copied from `rules/rule-privileged-container` in regolibrary into
`rules/rule-privilege-escalation` here.

Then update the tag at the top of this file and `regoCELParityLibraryVersion` in
the test, and run the harness. A control whose verdicts stop agreeing after a
refresh is the point of the exercise: either the Rego moved and the CEL policy
has to follow, or the divergence is deliberate and belongs on the `divergence`
list with a reason.
