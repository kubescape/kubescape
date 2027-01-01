# Captured attestation test reports

These are the JSON printer outputs of the Kubescape CLI at `3d693e2c`, not hand-written report structures. No live cluster, customer configuration, registry, or credentials were used.

## Posture: JSON v1 and v2

In a temporary directory, save this input as `pod.yaml`:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: attest-fixture
  namespace: fixtures
spec:
  containers:
    - name: fixture
      image: example.invalid/fixture:1
```

With an isolated home/cache, `KUBECONFIG=/dev/null`, and `REPO` pointing to the checkout, run:

```sh
for version in v1 v2; do
  kubescape --cache-dir ./cache scan framework NSA pod.yaml --keep-local \
    --use-from="$REPO/core/cautils/getter/testdata/NSA.json" \
    --controls-config="$REPO/core/cautils/getter/testdata/controls-inputs.json" \
    --exceptions="$REPO/core/core/testdata/empty_exceptions.json" \
    --format json --format-version "$version" --output "posture-$version.json"
done
```

The v2 capture replaces local path prefixes with `/fixtures` and `/repo` and normalizes the generated time and report ID. No scan results were changed.

## Vulnerabilities: empty single scan and multiple targets

With a previously cached Grype database available and updates disabled:

```sh
mkdir image-a image-b
printf 'fixture-a\n' > image-a/README
printf 'fixture-b\n' > image-b/README
kubescape --cache-dir ./cache scan image --skip-db-update --format json \
  --image-scan-concurrency 1 dir:image-a --output empty-image.json
kubescape --cache-dir ./cache scan image --skip-db-update --format json \
  --image-scan-concurrency 1 dir:image-a dir:image-b --output multi-image.json
```

The directory targets are intentionally package-free. The vulnerability JSON printer emits a single document for one target and an array for two. These captures verify report format compatibility, not vulnerability matching or database freshness.
