#!/usr/bin/env bash
# rust-advisory-gate-test.sh: R357 falsifier & mutation test suite for rust-advisory-gate.sh.
# Proves F1..F6 including fake advisory DB injection and mutant kill.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
GATE="$HERE/rust-advisory-gate.sh"
_TEST_TMP=""

cleanup() {
    case "${_TEST_TMP:-}" in
        /tmp/rust-adv-gate-test.*) rm -rf "${_TEST_TMP:?}" ;;
    esac
}
trap cleanup EXIT

[ -x "$GATE" ] || { printf 'FAIL: %s not executable\n' "$GATE" >&2; exit 1; }

# 1. Run built-in --self-test (F1..F5)
bash "$GATE" --self-test

# 2. Kill the documented # mutation: anchor (turning F3 green wrongly must fail --self-test)
_TEST_TMP=$(mktemp -d /tmp/rust-adv-gate-test.XXXXXX)
mut_script="$_TEST_TMP/rust-advisory-gate-mut.sh"
sed 's/pr_introduced=\$((pr_introduced + 1))/pr_introduced=$((pr_introduced + 0))/' "$GATE" > "$mut_script"
if cmp -s "$GATE" "$mut_script"; then
    printf 'FAIL: mutant did not apply\n' >&2
    exit 1
fi
chmod +x "$mut_script"
if bash "$mut_script" --self-test >/dev/null 2>&1; then
    printf 'FAIL: mutant SURVIVED --self-test\n' >&2
    exit 1
fi

printf 'rust-advisory-gate-test: PASS (self-test 5/5 + mutant killed)\n'
