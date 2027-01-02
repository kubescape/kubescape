# CEL rule engine

Kubescape evaluates `ValidatingAdmissionPolicy` (VAP) expressions offline, alongside
the existing OPA/Rego engine, so that a policy behaves the same way in a scan as it
does at live admission.

This document describes the engine as built. It is the companion to the tracking
issue [#2001](https://github.com/kubescape/kubescape/issues/2001).

## Motivation

Kubescape could already *deploy* VAP resources to a cluster (`kubescape vap
deploy-library`), but it could not *evaluate* them. Scanning and admission were
separate code paths with no relationship between their verdicts, so nothing
guaranteed that a resource passing `kubescape scan` would be admitted by a cluster
enforcing the same policy.

Kubernetes evaluates VAP policies natively using CEL. If Kubescape evaluates the
same policy documents with the same CEL environment, the two verdicts can be made
to agree, and that agreement is the point of the engine.

## How it fits into a scan

`core/pkg/opaprocessor/processorhandler.go` already dispatched on
`rule.RuleLanguage`. CEL is a second branch alongside Rego:

```text
processControl(control)
  └─ processRule(rule, control.ControlID)
       └─ runOPAOnSingleRule(...)
            ├─ RegoLanguage → runRegoOnK8s(...)
            └─ CELLanguage  → runCELOnK8s(..., controlID, ...)
```

Everything downstream of the rule is unchanged. CEL violations are mapped to
`reporthandling.RuleResponse` values with the same shape Rego produces, so
reporting, scoring, exceptions and output formats need no CEL awareness.

## Marking a rule as CEL

A rule opts in through the existing language field:

```json
{
  "name": "rule-allow-privilege-escalation",
  "ruleLanguage": "CEL"
}
```

`reporthandling.CELLanguage` is defined in
[`opa-utils`](https://github.com/kubescape/opa-utils). A rule with any other
language continues through the Rego path untouched.

A CEL rule must not also declare a `ResourceEnumerator`. It scopes through the
policy's `matchConstraints` instead, and routing it through the enumerator would
run its validations *as* the enumerator, silently dropping every compliant
resource. `enumerateData` rejects the combination rather than trusting it not to
happen.

### Trying it before regolibrary marks anything CEL

No rule shipped in regolibrary carries `ruleLanguage: CEL` yet, so a plain
`kubescape scan control <ID>` takes the Rego path. Until
[#2002](https://github.com/kubescape/kubescape/issues/2002) lands, reaching the
engine means scanning from a control document you have marked yourself:

```sh
kubescape download control C-0016 --output C-0016.json
# edit that file: set "ruleLanguage": "CEL" on each of its rules
grep ruleLanguage C-0016.json         # confirm the edit took
kubescape scan control C-0016 --use-from C-0016.json
```

The downloaded rule still holds its Rego. A CEL rule whose `rule` text is Rego
(its first statement is a `package` clause) runs the bundled policy for its
control, the same as an empty `rule`. Any other non-empty text is read as an
inline `ValidatingAdmissionPolicy`, as `--custom-rules` does.

The `grep` is worth doing. A Rego run of the same control prints an identical
results table, so a scan that skipped the edit looks exactly like a scan that
used it.

### How the engine finds the policy

The rule carries no reference to a policy document. `PolicyRule` embeds
`PortalBase`, which has no control ID field, and adding one would mean changing a
shared type and populating it per rule in regolibrary.

Instead the control ID is threaded down the call path. `control.ControlID` is
already in scope in `processControl`, so it is passed through `processRule` and
`runOPAOnSingleRule` into `runCELOnK8s`, which hands it to the loader. All of
those functions are unexported and internal to Kubescape. Rego callers pass an
empty string.

The loader looks the control ID up against the `controlId` label on each policy in
the bundle:

```yaml
metadata:
  name: kubescape-c-0016-allow-privilege-escalation
  labels:
    controlId: "C-0016"
```

A policy with no `controlId` label stays out of the control index but remains
reachable by name, which is what the cluster-scoped helper policies need. If two
policies claim the same control ID, neither wins: the ID is dropped from the index
and reported as a duplicate, so one malformed policy cannot silently shadow
another.

## Where policies and params come from

The VAP documents and their configuration are vendored into the repository and
embedded into the binary with `//go:embed`, under
`core/pkg/opaprocessor/cel/vapdata/`:

| File | Purpose |
|---|---|
| `kubescape-validating-admission-policies.yaml` | the policies themselves |
| `basic-control-configuration.yaml` | values bound to `params` |
| `policy-configuration-definition.yaml` | the `ControlConfiguration` CRD, used by `deploy-library` |

The copy is refreshed from a pinned `cel-admission-library` release rather than
maintained by hand:

```sh
make sync-vap        # honours CEL_LIBRARY_VERSION in the Makefile
```

Pinning keeps the vendored bundle reproducible, and bumping the pin is a reviewable
change rather than a silent drift. `kubescape vap deploy-library` serves this same
embedded bundle by default, so what a scan evaluates and what a cluster gets
deployed come from one source.

### params

A policy declaring a `paramKind` has its `params` resolved from
`basic-control-configuration.yaml`, matching what a live binding's `paramRef`
would supply. A policy with no `paramKind` resolves to nil params, matching a
binding with no `paramRef`.

## The evaluation environment

The environment extends the apiserver's own base environment set
(`k8s.io/apiserver/pkg/cel/environment`) rather than assembling CEL libraries by
hand. The base set carries both the function library set and the version gating a
real cluster applies, so a function cannot be present in one place and absent in
the other. Policies are compiled in `StoredExpressions` mode, which is the mode
the apiserver uses for an already-authored policy.

Six variables are declared:

| Variable | Offline | At admission |
|---|---|---|
| `object` | the scanned resource | the resource being admitted |
| `params` | from `basic-control-configuration.yaml` | from the binding's `paramRef` |
| `oldObject` | `null` | previous state |
| `request` | stubbed, `operation=CREATE`, empty `userInfo` | the full admission request |
| `namespaceObject` | the resource's Namespace when collected; policies reading it skip a namespaced resource if that Namespace is missing | the resource's Namespace, `null` when cluster-scoped |
| `variables` | the policy's own `variables:` block | same |

`authorizer` is deliberately **not** declared. It cannot be resolved offline, so a
validation referencing it fails to compile, and every resource that validation was
evaluated against is reported as skipped rather than given a verdict the scan
cannot justify. The skip is per resource: the other validations in the same policy
still reach verdicts, and a violation confirmed by one of them stands.

### Why oldObject is null rather than absent

Kubescape scans files, so every resource is modelled as a fresh CREATE. A CREATE
at live admission has a null `oldObject`, so binding null is the parity-preserving
choice. It is bound explicitly rather than left out of the activation: the variable
is declared on the environment, and a declared variable missing from the activation
errors at evaluation time instead of evaluating as null.

The same reasoning applies to `request`. Every field a real `AdmissionRequest`
exposes is populated, with zero values where the scan has nothing real, because
`request` is a dynamic type and selecting an absent key is a runtime error rather
than null.

### Compiling and caching

Compiling an expression is the expensive step; running the compiled program is
cheap. A scan runs the same bundle expressions against every scanned object, so
compiled programs are memoized by expression text and reused for the whole scan.

Compile failures are cached alongside successes, because a broken expression stays
broken regardless of which object it runs against. Evaluation failures are never
cached, because they depend on the object: a field missing on one resource may be
present on the next.

## Which resources a policy is evaluated against

VAP validations commonly self-guard on kind:

```cel
object.kind != 'Pod' || object.spec.containers.all(c, ...)
```

Evaluating such an expression against a ConfigMap returns true. Recording that as a
pass would report a result the cluster never produced, because at admission the
policy would not have been handed the object at all.

So `spec.matchConstraints` is honoured before evaluation. An object outside the
policy's constraints is **excluded** from the results rather than marked skipped,
which mirrors admission never matching it, and avoids inflating skip counts
wherever a regolibrary rule's own match is broader than the policy's.

Matching covers everything on `matchConstraints` whose input the scanned object
itself carries:

- the resource rules: `apiGroups`, `apiVersions`, `resources`, honouring `*` and
  `excludeResourceRules`
- each rule's `operations`, against the modelled CREATE, so a rule scoped only to
  UPDATE or DELETE does not match
- each rule's `resourceNames`, against `metadata.name`
- `objectSelector`, against the object's own labels

`matchPolicy` needs no handling. `Equivalent` matching only widens a rule across
API conversions, and a scan never converts: the object is matched at the exact
group and version it was scanned at.

### Match conditions

`spec.matchConditions` is a second gate, applied after `matchConstraints`. At
admission a policy whose conditions do not all hold is skipped and none of its
validations run, so offline an object the gate turns away is excluded exactly as
an unmatched one is.

Three details of the gate follow the apiserver's matcher rather than the obvious
reading:

- **A false condition outranks one that errored**, whichever order they appear
  in. The apiserver evaluates every condition, collects the errors, and still
  returns not-matched the moment it sees a false. Returning on the first error
  instead would deny an object under `Fail` that admission simply skips.
- **The gate gets its own cost budget and its own activation.** The apiserver's
  matcher runs on a fresh matchConditions budget and discards the remainder, so
  charging the validations for the gate would exhaust a scan a cluster handles
  fine. Separate activations because `variables` memoize per activation, and
  sharing one would hand the validations work the gate already paid for.
- **`namespaceObject` is bound to null inside the gate**, even when the scan
  captured a real Namespace, because the apiserver's matcher passes a nil
  namespace while the validations that follow get the resolved one.

A gate that reaches no verdict follows `spec.failurePolicy` the way a validation
does: `Fail` denies, `Ignore` skips the policy. An offline-only failure, meaning a
condition that will not compile, an exhausted budget or a cancelled scan, stays an
unknown verdict either way.

## Policies the engine refuses

One construct causes a policy to be refused at load rather than evaluated. Refusal
surfaces as a skip, which is loud, instead of a verdict that might silently differ
from admission.

**`matchConstraints.namespaceSelector`** reads the *namespace's* labels. The scan
only has those when some control's match happened to collect Namespace objects.
Evaluating the selector against an absent namespace would either exempt objects
admission matches or match objects admission exempts, depending on which way the
selector points. Both are silent parity breaks. A selector that narrows nothing is
not a refusal: an absent one, and the empty one the apiserver defaults an omitted
selector to, both match every object.

The distinction that governs it: a `matchConstraints` knob whose input the scanned
object carries is evaluated; one whose input the scan cannot guarantee to have is
refused.

Refusal is not free. A load failure makes the whole control error, so the control
is reported as not evaluated, with the error as the reason, and the rest of the scan
carries on. So the refusal set is kept as small as correctness allows.

## The equivalence guarantee

> For a policy scoped to `object` and `params`, if `kubescape scan` passes a
> resource, live admission of that resource passes too.

Several pieces hold this up:

- the same CEL environment and compatibility version as the apiserver, so the same
  functions exist and behave the same way
- the whole policy document is evaluated, with its `variables:` and
  `messageExpression` intact, rather than an expression extracted from it
- `matchConstraints` scoping, so the engine only judges what admission would judge
- a shared cost budget per policy per object, mirroring the apiserver's
  `RuntimeCELCostBudget`. Without it a policy whose expressions individually fit
  under the per-call limit but together exceed the budget would be accepted offline
  and rejected on a cluster
- lazily evaluated `variables`, matching admission, so an unreferenced broken
  variable is ignored and a broken referenced one fails only the validations that
  reference it
- nulls in built-in kinds read the way the apiserver decodes them. An empty YAML
  block (`env:`, `annotations:`) is null in the file, but the apiserver decodes a
  built-in kind into its Go struct before any policy sees it. There such a field
  is simply unset, while a null entry inside a map or list keeps its key or index
  with a zero value (`data: {k: null}` reads as `{k: ""}`). The engine applies the
  same rules using the field types from the client-go scheme. Custom resources are
  left as written, since their schema may declare a field nullable, and so are
  fields the Go type does not declare
- empty and left-out fields of built-in kinds read the same way. The apiserver drops
  an optional field that is written out but empty (`limits: {}`, `labels: {}`,
  `hostNetwork: false`), so `has()` is false for it, and a direct read such as
  `object.spec.hostNetwork == false` is an error. A struct that is left out is there
  but empty: a container without `resources` has `resources: {}`. Values behind a
  pointer (`privileged: false`, `emptyDir: {}`) stay. Custom resources are left as
  written
- resource quantities in built-in kinds have the text the apiserver gives them. It
  rewrites `"1000m"` to `"1"`, `"1024Mi"` to `"1Gi"` and the number `0.5` to
  `"500m"` before a policy runs, so a direct comparison such as
  `limits.cpu == '1'` gives the same verdict offline. Custom resources keep the
  text in the manifest, as they do at admission. Very large quantities are an
  exception, see [Known gaps](#known-gaps)
- file scans read manifests like kubectl. The loader parses YAML 1.2 (yaml.v3),
  where a bare `yes`, `no`, `on` or `off` is a string, while kubectl reads YAML 1.1
  and takes them as booleans. A document that fails the scheme check is parsed a
  second time with `sigs.k8s.io/yaml` (kubectl's reading) and checked again. If
  that reading is valid, it is the one scanned, so `privileged: yes` is a
  privileged container. Documents that already pass the first time are never
  re-read, and one that is still invalid after the second reading is scanned as
  before and reported as a skipped manifest

An expression that errors, or returns a non-boolean, sets an error on the result
rather than passing. An unknown verdict is never reported as a pass.

What becomes of that error follows the policy's `spec.failurePolicy`, as it does
at admission. Under `Fail`, which is the default and what every policy in the
bundle uses, an errored expression denies the object, so the scan reports a
failure instead of downgrading it to a skip. Evaluation errors are logged as
warnings with the control ID, rule name, resource ID and error text. The warning
also appears when another validation confirms a violation on the same resource.
Under `Ignore`, validation expression errors are ignored and do not cause a
failure; a match-condition expression error excludes the object from that policy.
Compile failures, budget exhaustion and cancellation stay unknown verdicts either
way: a cluster never produces them, so there is no admission outcome to mirror.

### Verifying it against a cluster

The guarantee is checked by hand rather than in CI, since it needs a cluster:

1. create a cluster on a version where VAP is GA (1.30 or later)
2. apply one policy and a binding with `validationActions: [Deny]`
3. apply a fixture that should fail and one that should pass, confirming the
   cluster rejects the first and admits the second
4. scan those same two files through the engine, using the marked control
   document from "Trying it before regolibrary marks anything CEL" above. A
   plain `kubescape scan control <ID>` takes the Rego path and proves nothing
   here
5. confirm all four verdicts agree

## Known gaps

These are gaps in what a scan can know, not defects. In most of them the engine
reports a skip rather than a verdict.

**`authorizer`** is not available offline. A validation performing authorization
checks fails to compile, and each resource it was evaluated against is skipped.
The skip is per resource, not control-wide: only a policy that fails to load
skips a whole control.

**`request.userInfo`** is empty. The identity performing an operation does not
exist in a file scan.

**`namespaceObject` is conditional.** It binds to a real Namespace only when the
scan collected that object. Live scans request Namespaces for CEL rules; workload
label and kind filters do not suppress the supplemental Namespace lookup needed as
evaluation context. The lookup retains only Namespace objects for namespaces
represented by selected scan targets, even if a broader namespace scope is
allowed. Memory for this context therefore scales with selected workload
namespaces rather than every Namespace in the scope; a broad scan can still retain
many. These objects stay outside both scan targets and the report resource
catalog, so they do not change resource counts. If RBAC
prevents collection, or an offline input lacks the Namespace manifest,
validations that read `namespaceObject` stay unknown. The same applies when a
manifest for a known namespaced resource, such as a Deployment, omits
`metadata.namespace`: the scanner cannot tell which Namespace to use, even if
the input includes a Namespace manifest. Independent validations still run.
A known failure remains a failure; otherwise the resource is skipped. In both
cases the affected control does not count as fully evaluated for scan coverage.
Missing context does not trigger an admission denial under `failurePolicy: Fail`.
Cluster-scoped resources still receive the apiserver's normal null binding.

**Very large quantities keep their value.** The apiserver writes a quantity too
large for any suffix as a much smaller one when it is spelled out in digits:
`1000000000000000000000` becomes `"1"`. In exponent form, such as `1e+21`, it keeps
its value. The engine keeps the text in the manifest instead, so `quantity()` sees
the real size and a policy with an upper limit fails the resource. A cluster can
still admit it, depending on how it is sent:

| Written in the manifest | Policy sees with `kubectl apply` | Policy sees with a raw API request | Policy sees in a scan |
| --- | --- | --- | --- |
| the number `1000000000000000000000` | `1e+21` | `1` | `1000000000000000000000` |
| the string `"1000000000000000000000"` | `1` | `1` | `1000000000000000000000` |

`kubectl` rewrites the number to `1e+21` before sending it, which keeps the size.
It sends the string unchanged.

**Only CREATE is modelled.** A policy whose resource rules exclude CREATE is never
matched offline.

## Results and remediation

CEL violations become `RuleResponse` values with the same shape as Rego's, so
nothing downstream changes.

### Messages

A violation's message follows the same precedence the apiserver's validator uses:
the validation's `messageExpression` if it has one and it evaluates, then its
static `message`, then a `failed expression: <expr>` fallback.

A `messageExpression` that fails to evaluate falls back to the next option rather
than turning the result into an error. The verdict has already been reached at that
point, and failing to render an explanation is not grounds for discarding it. The
message expression draws from the same cost budget as the validations, as it does
at admission.

These messages are stored in the internal `RuleResponse.AlertMessage`, but scan
result conversion does not preserve that field. CEL evaluation-error warnings
make errors visible in the CLI at normal verbosity (on stderr with the default
logger); they are not included in JSON scan results or backend reports. Ordinary
violations do not emit evaluation-error warnings. Structured message support in
scan results requires a separate change to the shared result model and printers.

### Remediation paths

VAP validations carry no path information: a validation has an expression, a
message, a `messageExpression` and a reason, and nothing that says which field of
the object was at fault. Remediation paths are therefore derived by walking the
compiled CEL AST for selector chains rooted at `object`, then resolving list
indices against the object being reported on.

Because `kubescape fix` writes YAML from these paths, a wrong path is worse than no
path. Paths are only reported when the walk can justify them, and a path with no
justified value is reported for review rather than as a fix.

Errors are scoped as narrowly as the failure allows. An expression error under
`failurePolicy: Fail` marks that object failed. An offline evaluation error, such
as a compile failure, marks that object skipped unless another validation confirms
a violation. Neither erases confirmed violations for other objects in the batch.
A policy that fails to load is what marks the whole control skipped.

## Out of scope

- deprecating or replacing the Rego engine
- `MutatingAdmissionPolicy`
- reading VAP resources already deployed to a live cluster
- policies using `authorizer` or `request.userInfo`

## Converting a control

The migration of an individual regolibrary control to CEL is tracked by
[#2002](https://github.com/kubescape/kubescape/issues/2002); the procedure,
the parity criteria and the per-control log live in
[`cel-conversion.md`](cel-conversion.md).

## Related

- [#2001](https://github.com/kubescape/kubescape/issues/2001) tracks the engine
- [#2002](https://github.com/kubescape/kubescape/issues/2002) tracks migrating
  existing regolibrary controls to CEL
- [`cel-admission-library`](https://github.com/kubescape/cel-admission-library) is
  the source of the policy bundle
