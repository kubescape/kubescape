#!/usr/bin/env bash
# Before/after evidence for the removal of the unused opaprocessor.VerifyCommand
# type. Run this script against a checkout of master and against a checkout of
# this PR's head. It exits 1 on master (the type is still there) and 0 on the
# head (the type is gone and the package still builds, vets and tests).
set -uo pipefail

checkout=${1:?usage: reproduce.sh CHECKOUT}
cd "$checkout" || exit 2
echo "checkout: $PWD"
echo "revision: $(git rev-parse --short HEAD) $(git log -1 --format=%s)"
echo

fail=0

echo "=== 1. VerifyCommand must not exist in core/pkg/opaprocessor ==="
echo "\$ git grep -n 'VerifyCommand' -- core/pkg/opaprocessor"
grep_out=$(git grep -n 'VerifyCommand' -- core/pkg/opaprocessor)
grep_rc=$?
[ -n "$grep_out" ] && echo "$grep_out"
echo "exit=$grep_rc"
if [ "$grep_rc" -eq 0 ]; then
	echo "RESULT: FAIL - VerifyCommand is still defined/referenced"
	fail=1
elif [ "$grep_rc" -eq 1 ]; then
	echo "RESULT: PASS - no definition or reference to VerifyCommand remains"
else
	echo "RESULT: FAIL - git grep failed with exit $grep_rc"
	fail=1
fi
echo

echo "=== 2. Package builds without it ==="
echo '$ go build ./core/pkg/opaprocessor/'
go build ./core/pkg/opaprocessor/
build_rc=$?
echo "exit=$build_rc"
[ "$build_rc" -ne 0 ] && fail=1
echo

echo "=== 3. Package vets without it ==="
echo '$ go vet ./core/pkg/opaprocessor/'
go vet ./core/pkg/opaprocessor/
vet_rc=$?
echo "exit=$vet_rc"
[ "$vet_rc" -ne 0 ] && fail=1
echo

echo "=== 4. Package tests pass without it ==="
# The cosign tests ask the local Docker credential helper for registry
# credentials. A machine with a desktop helper configured (credsStore) but not
# installed fails those tests on master and on the head alike. Pointing
# DOCKER_CONFIG at an empty directory drops the helper, so the tests exercise
# the package instead of the developer's Docker setup.
docker_config=$(mktemp -d) || {
	echo "RESULT: FAIL - could not create a temporary DOCKER_CONFIG directory" >&2
	exit 2
}
trap 'rm -rf -- "$docker_config"' EXIT
echo '$ DOCKER_CONFIG=<empty dir> go test ./core/pkg/opaprocessor/'
DOCKER_CONFIG="$docker_config" go test ./core/pkg/opaprocessor/
test_rc=$?
echo "exit=$test_rc"
[ "$test_rc" -ne 0 ] && fail=1
echo

echo "RESULT: exit=$fail (0 = passes, 1 = fails)"
exit "$fail"
