#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
mkdir -p "$test_dir/mock-bin" "$test_dir/home/.kubescape/bin"

cat > "$test_dir/mock-bin/uname" <<'EOF'
#!/usr/bin/env bash
case "$1" in
    -s) echo Linux ;;
    -m) echo x86_64 ;;
esac
EOF
cat > "$test_dir/mock-bin/id" <<'EOF'
#!/usr/bin/env bash
echo 1000
EOF
cat > "$test_dir/mock-bin/kubectl" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
checksum=$(printf 'new binary' | sha256sum | awk '{ print $1 }')
cat > "$test_dir/mock-bin/curl" <<EOF
#!/usr/bin/env bash
while [ "\$#" -gt 0 ]; do
    if [ "\$1" = -o ]; then
        shift
        printf 'new binary' > "\$1"
        exit 0
    fi
    shift
done
printf '%s\\n' '$checksum  kubescape_1.2.3_linux_amd64'
EOF
chmod +x "$test_dir/mock-bin/"*

target="$test_dir/home/.kubescape/bin/kubescape"
printf 'old binary' > "$target"
HOME="$test_dir/home" PATH="$test_dir/mock-bin:$PATH" bash "$repo_dir/install.sh" -v 1.2.3 > "$test_dir/success.log"
test "$(cat "$target")" = 'new binary'
grep -Fq "export PATH=\"$test_dir/home/.kubescape/bin:\$PATH\"" "$test_dir/success.log"

printf 'old binary' > "$target"
cat > "$test_dir/mock-bin/cp" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$test_dir/mock-bin/cp"
if HOME="$test_dir/home" PATH="$test_dir/mock-bin:$PATH" bash "$repo_dir/install.sh" -v 1.2.3 > "$test_dir/failure.log" 2>&1; then
    echo 'installer unexpectedly succeeded when staging failed' >&2
    exit 1
fi
test "$(cat "$target")" = 'old binary'
test -z "$(find "$(dirname "$target")" -name '.kubescape.*' -print)"
echo 'install upgrade checks passed'
