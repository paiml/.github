#!/usr/bin/env bash
# rust-advisory-gate-test.sh: R357 falsifier & mutation test suite for rust-advisory-gate.sh
# and rust-advisory-andon.sh. Proves F1..F6 including fake advisory DB injection and mutant kill.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
GATE="$HERE/rust-advisory-gate.sh"
ANDON="$HERE/rust-advisory-andon.sh"
_TEST_TMP=""

cleanup() {
    case "${_TEST_TMP:-}" in
        /tmp/rust-adv-gate-test.*) rm -rf "${_TEST_TMP:?}" ;;
    esac
}
trap cleanup EXIT

[ -x "$GATE" ] || { printf 'FAIL: %s not executable\n' "$GATE" >&2; exit 1; }
[ -x "$ANDON" ] || { printf 'FAIL: %s not executable\n' "$ANDON" >&2; exit 1; }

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

# 3. F6: Rolling advisory-andon tracker (stub gh binary)
bash "$ANDON" --self-test

f6_state="$_TEST_TMP/f6-issues.json"
f6_calls="$_TEST_TMP/f6-gh.calls"
f6_keys="$_TEST_TMP/f6.keys"
f6_gh="$_TEST_TMP/gh"
printf '[]\n' > "$f6_state"
: > "$f6_calls"
printf 'RUSTSEC-9999-0001|demo-vuln@0.1.0\n' > "$f6_keys"

cat > "$f6_gh" <<'STUB_EOF'
#!/usr/bin/env bash
set -euo pipefail
state="${F6_GH_STATE:?}"
calls="${F6_GH_CALLS:?}"
printf '%s\n' "$*" >> "$calls"
cmd="${1:-} ${2:-}"
case "$cmd" in
    "label list")
        printf 'advisory-andon\n'
        exit 0
        ;;
    "label create")
        exit 0
        ;;
    "issue list")
        cat "$state"
        exit 0
        ;;
    "issue create")
        shift 2
        title=""
        body=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --title) title="$2"; shift 2 ;;
                --body) body="$2"; shift 2 ;;
                --label) shift 2 ;;
                *) shift ;;
            esac
        done
        next_num=$(jq 'length + 1' "$state")
        tmp="${state}.tmp"
        jq --argjson n "$next_num" --arg t "$title" --arg b "$body" \
            '. + [{number: $n, title: $t, body: $b, comments: []}]' "$state" > "$tmp"
        mv "$tmp" "$state"
        printf 'https://github.com/paiml/demo-repo/issues/%s\n' "$next_num"
        exit 0
        ;;
    "issue comment")
        num="$3"
        shift 3
        body=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --body) body="$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        tmp="${state}.tmp"
        jq --argjson n "$num" --arg b "$body" \
            'map(if .number == $n then .comments += [{body: $b}] else . end)' "$state" > "$tmp"
        mv "$tmp" "$state"
        exit 0
        ;;
    *)
        printf 'stub gh: unexpected command: %s\n' "$*" >&2
        exit 2
        ;;
esac
STUB_EOF
chmod +x "$f6_gh"

# F6 run 1: creates ONE rolling tracker issue referencing Part of #42 and cargo update -p demo-vuln
F6_GH_STATE="$f6_state" F6_GH_CALLS="$f6_calls" \
    bash "$ANDON" --repo demo-repo --master-issue "#42" --keys-file "$f6_keys" --gh "$f6_gh" >/dev/null

[ "$(jq 'length' "$f6_state")" -eq 1 ] || { printf 'FAIL F6: run 1 must create 1 tracker issue\n' >&2; exit 1; }
[ "$(jq -r '.[0].title' "$f6_state")" = "ADVISORY ANDON: demo-repo rustsec tracker" ] || { printf 'FAIL F6: unexpected tracker title\n' >&2; exit 1; }
jq -r '.[0].body' "$f6_state" | grep -qF "Part of #42" || { printf 'FAIL F6: tracker body missing Part of #42\n' >&2; exit 1; }
jq -r '.[0].body' "$f6_state" | grep -qF "cargo update -p demo-vuln" || { printf 'FAIL F6: tracker body missing cargo update -p demo-vuln\n' >&2; exit 1; }

# F6 run 2: same advisory -> ZERO new issues and ZERO duplicate comments
: > "$f6_calls"
F6_GH_STATE="$f6_state" F6_GH_CALLS="$f6_calls" \
    bash "$ANDON" --repo demo-repo --master-issue "#42" --keys-file "$f6_keys" --gh "$f6_gh" >/dev/null

[ "$(jq 'length' "$f6_state")" -eq 1 ] || { printf 'FAIL F6: run 2 created a new issue\n' >&2; exit 1; }
[ "$(jq '.[0].comments | length' "$f6_state")" -eq 0 ] || { printf 'FAIL F6: run 2 created a duplicate comment\n' >&2; exit 1; }
if grep -qE 'issue (create|comment)' "$f6_calls"; then
    printf 'FAIL F6: run 2 invoked gh issue create/comment unexpectedly\n' >&2
    exit 1
fi

printf 'rust-advisory-gate-test: PASS (F1..F6 + mutant killed)\n'
