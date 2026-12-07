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
    "api --paginate")
        if [ "${3:-}" = "--slurp" ]; then
            cat "$state"
            exit 0
        fi
        endpoint="${3:-}"
        num="${endpoint#*/issues/}"
        num="${num%/comments}"
        jq -r --argjson n "$num" 'map(select(.number == $n)) | .[0].comments[]?.body // empty' "$state"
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
jq -r '.[0].body' "$f6_state" | grep -qF "cargo update -p demo-vuln@0.1.0" || { printf 'FAIL F6: tracker body missing cargo update -p demo-vuln@0.1.0\n' >&2; exit 1; }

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

# 4. F7: Live cargo-deny stderr + ephemeral empty --config + missing base_sha fail-closed
f7_bin="$_TEST_TMP/f7-bin"
f7_repo="$_TEST_TMP/f7-repo"
mkdir -p "$f7_bin" "$f7_repo"

cat > "$f7_bin/cargo-deny" <<'CD_EOF'
#!/usr/bin/env bash
exit 0
CD_EOF
chmod +x "$f7_bin/cargo-deny"

cat > "$f7_bin/cargo" <<'CARGO_EOF'
#!/usr/bin/env bash
set -euo pipefail
seen_check=0
seen_all_features=0
cfg=""
while [ $# -gt 0 ]; do
    case "$1" in
        --all-features)
            if [ "$seen_check" -ne 0 ]; then
                printf 'stub cargo: --all-features must precede check subcommand\n' >&2
                exit 2
            fi
            seen_all_features=1; shift ;;
        check) seen_check=1; shift ;;
        --config)
            if [ "$seen_check" -ne 1 ]; then
                printf 'stub cargo: --config must follow check subcommand\n' >&2
                exit 2
            fi
            cfg="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [ "$seen_all_features" -ne 1 ]; then
    printf 'stub cargo: missing --all-features flag\n' >&2
    exit 2
fi
if [ "$seen_check" -ne 1 ]; then
    printf 'stub cargo: missing check subcommand\n' >&2
    exit 2
fi
if [ -z "$cfg" ] || [ ! -f "$cfg" ]; then
    printf 'stub cargo: missing --config file\n' >&2
    exit 2
fi
if ! grep -qF 'ignore = []' "$cfg"; then
    printf 'stub cargo: --config did not enforce ignore = []\n' >&2
    exit 2
fi
if [ -n "${STUB_CARGO_EXIT_CODE:-}" ]; then
    printf 'stub cargo: simulated tool error\n' >&2
    exit "$STUB_CARGO_EXIT_CODE"
fi
if [ -n "${STUB_CARGO_LOG_ERROR_ONLY:-}" ]; then
    # Valid JSON log error with 0 advisory diagnostics + exit 1 (must fail closed).
    printf '{"type":"log","fields":{"level":"ERROR","message":"failed to load advisory db"}}\n' >&2
    exit 1
fi
# Real cargo-deny --format json emits NDJSON diagnostics to stderr and exits 1.
printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0007","package":"stderr-vuln"},"graphs":[{"Krate":{"name":"stderr-vuln","version":"0.7.0"}}]}}\n' >&2
exit 1
CARGO_EOF
chmod +x "$f7_bin/cargo"

git -C "$f7_repo" init -q
git -C "$f7_repo" config user.email "test@example.com"
git -C "$f7_repo" config user.name "Test"
printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$f7_repo/Cargo.toml"
printf 'version = 3\n\n[[package]]\nname = "safe-dep"\nversion = "1.0.0"\n' > "$f7_repo/Cargo.lock"
git -C "$f7_repo" add Cargo.toml Cargo.lock
git -C "$f7_repo" commit -q -m "base"
f7_base=$(git -C "$f7_repo" rev-parse HEAD)

printf 'version = 3\n\n[[package]]\nname = "safe-dep"\nversion = "1.0.0"\n\n[[package]]\nname = "stderr-vuln"\nversion = "0.7.0"\n' > "$f7_repo/Cargo.lock"
git -C "$f7_repo" add Cargo.lock
git -C "$f7_repo" commit -q -m "add stderr-vuln"
f7_head=$(git -C "$f7_repo" rev-parse HEAD)

# F7a: PR mode with stderr diagnostic + Cargo.lock addition -> exit 1 (FAIL)
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event pull_request --base-sha "$f7_base" --head-sha "$f7_head" --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 1 ] || { printf 'FAIL F7a: expected exit 1 from stderr cargo-deny in PR mode, got %d\n' "$f7_rc" >&2; exit 1; }

# F7b: main mode with stderr diagnostic -> exit 0 (WARN) without polluting caller's GITHUB_STEP_SUMMARY
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event push --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 0 ] || { printf 'FAIL F7b: expected exit 0 from stderr cargo-deny in main mode, got %d\n' "$f7_rc" >&2; exit 1; }

# F7c: PR mode with non-existent base-sha -> exit 2 (fail-closed)
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event pull_request --base-sha 0000000000000000000000000000000000000000 --head-sha "$f7_head" --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7c: expected exit 2 on missing base-sha, got %d\n' "$f7_rc" >&2; exit 1; }

# F7d: andon live cargo-deny stderr path -> creates tracker issue with stderr-vuln@0.7.0
f7_state="$_TEST_TMP/f7-issues.json"
f7_calls="$_TEST_TMP/f7-gh.calls"
printf '[]\n' > "$f7_state"
: > "$f7_calls"
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" F6_GH_STATE="$f7_state" F6_GH_CALLS="$f7_calls" \
    bash "$ANDON" --repo demo-stderr --manifest Cargo.toml --master-issue "#99" --gh "$f6_gh" >/dev/null
[ "$(jq 'length' "$f7_state")" -eq 1 ] || { printf 'FAIL F7d: andon live stderr run did not create tracker issue\n' >&2; exit 1; }
jq -r '.[0].body' "$f7_state" | grep -qF '`RUSTSEC-9999-0007|stderr-vuln@0.7.0`' || { printf 'FAIL F7d: andon tracker missing stderr-vuln key\n' >&2; exit 1; }

# F7e: exit 1 with valid JSON log error and 0 advisories -> fail closed (exit 2 gate, exit 75 andon)
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" STUB_CARGO_LOG_ERROR_ONLY=1 bash "$GATE" --event push --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7e: gate must exit 2 on rc=1 with 0 advisories, got %d\n' "$f7_rc" >&2; exit 1; }

f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" STUB_CARGO_LOG_ERROR_ONLY=1 F6_GH_STATE="$f7_state" F6_GH_CALLS="$f7_calls" \
    bash "$ANDON" --repo demo-stderr --manifest Cargo.toml --gh "$f6_gh" >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 75 ] || { printf 'FAIL F7e: andon must exit 75 on rc=1 with 0 advisories, got %d\n' "$f7_rc" >&2; exit 1; }

# F7f: --self-test must not pollute GITHUB_STEP_SUMMARY
f7_summary="$_TEST_TMP/f7-summary.md"
: > "$f7_summary"
GITHUB_STEP_SUMMARY="$f7_summary" bash "$GATE" --self-test >/dev/null
[ ! -s "$f7_summary" ] || { printf 'FAIL F7f: --self-test wrote to GITHUB_STEP_SUMMARY\n' >&2; exit 1; }

# F7g: PR merge commit uses HEAD^1 (not stale PR base SHA) so main's lockfile change is not blamed on PR
f7_merge_repo="$_TEST_TMP/f7-merge-repo"
mkdir -p "$f7_merge_repo"
git -C "$f7_merge_repo" init -q
git -C "$f7_merge_repo" config core.hooksPath /dev/null
git -C "$f7_merge_repo" config user.email "test@example.com"
git -C "$f7_merge_repo" config user.name "Test"
printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$f7_merge_repo/Cargo.toml"
printf 'version = 3\n\n[[package]]\nname = "safe-dep"\nversion = "1.0.0"\n' > "$f7_merge_repo/Cargo.lock"
printf 'hello\n' > "$f7_merge_repo/README.md"
git -C "$f7_merge_repo" add Cargo.toml Cargo.lock README.md
git -C "$f7_merge_repo" commit -q -m "base0"
f7_m_base0=$(git -C "$f7_merge_repo" rev-parse HEAD)

# Branch PR from base0 touching only README.md
git -C "$f7_merge_repo" checkout -q -b pr-branch
printf 'hello pr\n' > "$f7_merge_repo/README.md"
git -C "$f7_merge_repo" add README.md
git -C "$f7_merge_repo" commit -q -m "pr doc tweak"

# Meanwhile main advances and adds stderr-vuln@0.7.0
git -C "$f7_merge_repo" checkout -q -
printf 'version = 3\n\n[[package]]\nname = "safe-dep"\nversion = "1.0.0"\n\n[[package]]\nname = "stderr-vuln"\nversion = "0.7.0"\n' > "$f7_merge_repo/Cargo.lock"
git -C "$f7_merge_repo" add Cargo.lock
git -C "$f7_merge_repo" commit -q -m "main adds stderr-vuln"

# GitHub PR merge commit: HEAD^1 = main (has stderr-vuln), HEAD^2 = pr-branch (no lock change)
git -C "$f7_merge_repo" merge -q --no-ff pr-branch -m "merge pr into main"
f7_rc=0
env -C "$f7_merge_repo" PATH="$f7_bin:$PATH" bash "$GATE" --event pull_request --base-sha "$f7_m_base0" --head-sha HEAD --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 0 ] || { printf 'FAIL F7g: PR merge commit with stale base0 should WARN (exit 0), got %d\n' "$f7_rc" >&2; exit 1; }

# F7h: Reusable workflow invariants (pinned gate_ref required, SHA-256 pins for all 3 scripts, exact cargo-deny 0.19.0, schedule-safe repo)
REPO_ROOT=$(cd "$HERE/.." && pwd)
GATE_WF="$REPO_ROOT/.github/workflows/rust-advisory-gate.yml"
ANDON_WF="$REPO_ROOT/.github/workflows/advisory-andon.yml"
gate_sha=$(sha256sum "$GATE" | awk '{print $1}')
andon_sha=$(sha256sum "$ANDON" | awk '{print $1}')
test_sha=$(sha256sum "$HERE/rust-advisory-gate-test.sh" | awk '{print $1}')
! grep -qE '^[[:space:]]*default:[[:space:]]*main[[:space:]]*$' "$GATE_WF" || { printf 'FAIL F7h: gate workflow must not default gate_ref to main\n' >&2; exit 1; }
! grep -qE '^[[:space:]]*default:[[:space:]]*main[[:space:]]*$' "$ANDON_WF" || { printf 'FAIL F7h: andon workflow must not default gate_ref to main\n' >&2; exit 1; }
grep -qF "EXPECTED_GATE_SHA256=\"$gate_sha\"" "$GATE_WF" || { printf 'FAIL F7h: gate workflow SHA-256 pin does not match scripts/rust-advisory-gate.sh (%s)\n' "$gate_sha" >&2; exit 1; }
grep -qF "EXPECTED_ANDON_SHA256=\"$andon_sha\"" "$GATE_WF" || { printf 'FAIL F7h: gate workflow SHA-256 pin does not match scripts/rust-advisory-andon.sh (%s)\n' "$andon_sha" >&2; exit 1; }
grep -qF "EXPECTED_TEST_SHA256=\"$test_sha\"" "$GATE_WF" || { printf 'FAIL F7h: gate workflow SHA-256 pin does not match scripts/rust-advisory-gate-test.sh (%s)\n' "$test_sha" >&2; exit 1; }
grep -qF "EXPECTED_ANDON_SHA256=\"$andon_sha\"" "$ANDON_WF" || { printf 'FAIL F7h: andon workflow SHA-256 pin does not match scripts/rust-advisory-andon.sh (%s)\n' "$andon_sha" >&2; exit 1; }
grep -qF '!= "cargo-deny 0.19.0"' "$GATE_WF" || { printf 'FAIL F7h: gate workflow must enforce exact cargo-deny 0.19.0\n' >&2; exit 1; }
grep -qF '!= "cargo-deny 0.19.0"' "$ANDON_WF" || { printf 'FAIL F7h: andon workflow must enforce exact cargo-deny 0.19.0\n' >&2; exit 1; }
! grep -qF 'github.event.repository.name' "$ANDON_WF" || { printf 'FAIL F7h: andon workflow must not use schedule-empty github.event.repository.name\n' >&2; exit 1; }

# F7i: cargo deny exit code != 0/1 (e.g. rc=2) fails closed (exit 2 gate, exit 75 andon)
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" STUB_CARGO_EXIT_CODE=2 bash "$GATE" --event push --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7i: gate must exit 2 on cargo deny rc=2, got %d\n' "$f7_rc" >&2; exit 1; }

f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" STUB_CARGO_EXIT_CODE=2 F6_GH_STATE="$f7_state" F6_GH_CALLS="$f7_calls" \
    bash "$ANDON" --repo demo-stderr --manifest Cargo.toml --gh "$f6_gh" >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 75 ] || { printf 'FAIL F7i: andon must exit 75 on cargo deny rc=2, got %d\n' "$f7_rc" >&2; exit 1; }

# F7j: --summary CLI flag + merge_group and workflow_dispatch events -> WARN (exit 0) and write table
f7_warn_sum="$_TEST_TMP/f7-warn-summary.md"
: > "$f7_warn_sum"
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event merge_group --manifest Cargo.toml --summary "$f7_warn_sum" >/dev/null
grep -qF '### Rust Advisory Gate (WARN — `merge_group`)' "$f7_warn_sum" || { printf 'FAIL F7j: merge_group --summary missing WARN heading\n' >&2; exit 1; }
grep -qF '| `RUSTSEC-9999-0007` | `stderr-vuln@0.7.0` |' "$f7_warn_sum" || { printf 'FAIL F7j: merge_group --summary missing advisory row\n' >&2; exit 1; }
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event workflow_dispatch --manifest Cargo.toml --summary "$f7_warn_sum" >/dev/null
grep -qF '### Rust Advisory Gate (WARN — `workflow_dispatch`)' "$f7_warn_sum" || { printf 'FAIL F7j: workflow_dispatch --summary missing WARN heading\n' >&2; exit 1; }

printf 'rust-advisory-gate-test: PASS (F1..F7j + 3-script SHA-256 pins + mutant killed)\n'
