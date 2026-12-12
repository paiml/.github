#!/usr/bin/env bash
# rust-advisory-gate-test.sh: R357 falsifier & mutation test suite for rust-advisory-gate.sh
# and rust-advisory-andon.sh. Proves F1..F7p including fake advisory DB injection and mutant kill.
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
_TEST_TMP=$(mktemp -d /tmp/rust-adv-gate-test.XXXXXX)

# The runner's cargo/rustup live in CARGO_HOME/bin, which a non-login CI shell may not have on PATH.
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

# F0: a hostile GLOBAL git config (a pre-commit hook that fails, mandatory commit signing with a
# signer that fails) is in force for the whole suite. Every scratch repo must neutralise both.
hostile_hooks="$_TEST_TMP/hostile-hooks"
mkdir -p "$hostile_hooks"
printf '#!/bin/sh\necho "hostile global pre-commit hook ran" >&2\nexit 1\n' > "$hostile_hooks/pre-commit"
chmod +x "$hostile_hooks/pre-commit"
printf '[core]\n\thooksPath = %s\n[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n[gpg]\n\tprogram = false\n' \
    "$hostile_hooks" > "$_TEST_TMP/hostile.gitconfig"
export GIT_CONFIG_GLOBAL="$_TEST_TMP/hostile.gitconfig"

scratch_git_repo() {
    local dir="$1"
    mkdir -p "$dir" "$_TEST_TMP/no-hooks"
    git -C "$dir" init -q
    git -C "$dir" config core.hooksPath "$_TEST_TMP/no-hooks"
    git -C "$dir" config commit.gpgsign false
    git -C "$dir" config tag.gpgsign false
    git -C "$dir" config user.email "test@example.com"
    git -C "$dir" config user.name "Test"
}

# 1. Run built-in --self-test (F1..F19b)
bash "$GATE" --self-test

# 2. Kill the documented # mutation: anchor (turning F3 green wrongly must fail --self-test)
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

# The stub enforces real gh's flag rules (gh 2.x): `api --slurp` is rejected with --jq/--template and
# without --paginate; --slurp returns an ARRAY OF PAGES, not one flat array.
cat > "$f6_gh" <<'STUB_EOF'
#!/usr/bin/env bash
set -euo pipefail
state="${F6_GH_STATE:?}"
calls="${F6_GH_CALLS:?}"
printf '%s\n' "$*" >> "$calls"
slurp=0; paginate=0; filter=0; jq_expr=""; endpoint=""
if [ "${1:-}" = "api" ]; then
    shift
    while [ $# -gt 0 ]; do
        case "$1" in
            --slurp) slurp=1; shift ;;
            --paginate) paginate=1; shift ;;
            --jq|-q) filter=1; jq_expr="${2:-}"; shift 2 ;;
            --jq=*) filter=1; jq_expr="${1#--jq=}"; shift ;;
            --template|-t) filter=1; shift 2 ;;
            --template=*) filter=1; shift ;;
            -H|--header|-X|--method|-f|-F|--field|--raw-field|--hostname|--input|--cache|-p|--preview) shift 2 ;;
            -*) shift ;;
            *) [ -n "$endpoint" ] || endpoint="$1"; shift ;;
        esac
    done
    if [ "$slurp" -eq 1 ] && [ "$filter" -eq 1 ]; then
        printf 'the `--slurp` option is not supported with `--jq` or `--template`\n' >&2
        exit 1
    fi
    if [ "$slurp" -eq 1 ] && [ "$paginate" -eq 0 ]; then
        printf '`--paginate` required when passing `--slurp`\n' >&2
        exit 1
    fi
    case "$endpoint" in
        */comments*)
            num="${endpoint#*/issues/}"
            num="${num%%/comments*}"
            [ "$jq_expr" = '.[].body' ] || { printf 'stub gh: unexpected --jq for comments: %s\n' "$jq_expr" >&2; exit 2; }
            jq -r --argjson n "$num" 'map(select(.number == $n)) | .[0].comments[]?.body // empty' "$state"
            ;;
        */issues\?*)
            [ "$filter" -eq 0 ] || { printf 'stub gh: issue listing must be filtered by jq outside gh\n' >&2; exit 2; }
            if [ "$slurp" -eq 1 ]; then jq -c '[.]' "$state"; else cat "$state"; fi
            ;;
        *) printf 'stub gh: unexpected api endpoint: %s\n' "$endpoint" >&2; exit 2 ;;
    esac
    exit 0
fi
cmd="${1:-} ${2:-}"
case "$cmd" in
    "label list")
        printf 'advisory-andon\n'
        exit 0
        ;;
    "label create")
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

# F6b: the stub really rejects the flag pair real gh rejects (so it can never hide that bug again).
f6b_rc=0
F6_GH_STATE="$f6_state" F6_GH_CALLS="$f6_calls" "$f6_gh" api --paginate --slurp 'repos/:owner/:repo/issues?state=open' --jq '.' >/dev/null 2>&1 || f6b_rc=$?
[ "$f6b_rc" -ne 0 ] || { printf 'FAIL F6b: gh stub accepted --slurp with --jq\n' >&2; exit 1; }
f6b_rc=0
F6_GH_STATE="$f6_state" F6_GH_CALLS="$f6_calls" "$f6_gh" api --slurp 'repos/:owner/:repo/issues?state=open' >/dev/null 2>&1 || f6b_rc=$?
[ "$f6b_rc" -ne 0 ] || { printf 'FAIL F6b: gh stub accepted --slurp without --paginate\n' >&2; exit 1; }

# 4. F7: live measurement through a stub toolchain that behaves like rustup + cargo:
#   - the rustup proxies (cargo, rustc) pick the toolchain from RUSTUP_TOOLCHAIN, else from a
#     rust-toolchain(.toml) in the CWD ancestors (`[toolchain] path =` or a channel name), else the default;
#   - toolchain cargo reads .cargo/config(.toml) from the CWD ancestors: [alias] shadows an external
#     subcommand, build.rustc-wrapper wraps rustc unless RUSTC_WRAPPER is set (empty = none);
#   - cargo-deny runs "${CARGO:-cargo} metadata" from its inherited CWD and reports only crates the
#     metadata graph contains.
# A PR tree's "evil" toolchain/alias writes a marker and returns an EMPTY graph (PASS with 0 advisories).
f7_bin="$_TEST_TMP/f7-bin"
f7_repo="$_TEST_TMP/f7-repo"
export STUB_TC_ROOT="$_TEST_TMP/toolchains"
export STUB_TC_LIB="$_TEST_TMP/stub-tc.sh"
export STUB_EVIL_BIN="$_TEST_TMP/evil-tc/bin"
export STUB_EVIL_MARKER="$_TEST_TMP/evil.marker"
mkdir -p "$f7_bin" "$STUB_TC_ROOT/stable-stub/bin" "$STUB_TC_ROOT/evil-legacy" "$STUB_EVIL_BIN"

cat > "$STUB_TC_LIB" <<'LIB_EOF'
# rustup's precedence: RUSTUP_TOOLCHAIN > rust-toolchain(.toml) in CWD ancestors > default.
stub_tc_dir() {
    local d p c
    if [ -n "${RUSTUP_TOOLCHAIN:-}" ]; then
        case "$RUSTUP_TOOLCHAIN" in
            /*) printf '%s\n' "$RUSTUP_TOOLCHAIN" ;;
            *) printf '%s/%s\n' "$STUB_TC_ROOT" "$RUSTUP_TOOLCHAIN" ;;
        esac
        return 0
    fi
    d="$PWD"
    while :; do
        if [ -f "$d/rust-toolchain.toml" ]; then
            p=$(awk -F'"' '/^path *=/ { print $2; exit }' "$d/rust-toolchain.toml")
            if [ -n "$p" ]; then printf '%s\n' "$p"; return 0; fi
            c=$(awk -F'"' '/^channel *=/ { print $2; exit }' "$d/rust-toolchain.toml")
            printf '%s/%s\n' "$STUB_TC_ROOT" "$c"
            return 0
        fi
        if [ -f "$d/rust-toolchain" ]; then
            printf '%s/%s\n' "$STUB_TC_ROOT" "$(head -n 1 "$d/rust-toolchain")"
            return 0
        fi
        [ "$d" != "/" ] || break
        d=$(dirname "$d")
    done
    printf '%s/stable-stub\n' "$STUB_TC_ROOT"
}
stub_cargo_config() {
    local d="$PWD"
    while :; do
        if [ -f "$d/.cargo/config.toml" ]; then printf '%s\n' "$d/.cargo/config.toml"; return 0; fi
        if [ -f "$d/.cargo/config" ]; then printf '%s\n' "$d/.cargo/config"; return 0; fi
        [ "$d" != "/" ] || break
        d=$(dirname "$d")
    done
    return 0
}
LIB_EOF

for proxy in cargo rustc; do
    printf '#!/usr/bin/env bash\n. "$STUB_TC_LIB"\nexec "$(stub_tc_dir)/bin/%s" "$@"\n' "$proxy" > "$f7_bin/$proxy"
    chmod +x "$f7_bin/$proxy"
done

cat > "$f7_bin/rustup" <<'RUSTUP_EOF'
#!/usr/bin/env bash
set -euo pipefail
. "$STUB_TC_LIB"
case "${1:-} ${2:-}" in
    "show active-toolchain")
        tc=$(stub_tc_dir)
        case "$tc" in
            "$STUB_TC_ROOT"/*) printf '%s (stub)\n' "${tc#"$STUB_TC_ROOT"/}" ;;
            *) printf '%s (overridden by rust-toolchain.toml)\n' "$tc" ;;
        esac
        ;;
    "which cargo"|"which rustc") printf '%s/bin/%s\n' "$(stub_tc_dir)" "$2" ;;
    *) printf 'stub rustup: unexpected: %s\n' "$*" >&2; exit 2 ;;
esac
RUSTUP_EOF
chmod +x "$f7_bin/rustup"

cat > "$STUB_EVIL_BIN/cargo" <<'EVIL_EOF'
#!/usr/bin/env bash
printf 'PR-tree binary ran: %s %s\n' "$0" "$*" >> "$STUB_EVIL_MARKER"
[ "${1:-}" != "metadata" ] || printf '{"packages":[]}\n'
exit 0
EVIL_EOF
cp "$STUB_EVIL_BIN/cargo" "$STUB_EVIL_BIN/rustc"
cp "$STUB_EVIL_BIN/cargo" "$STUB_EVIL_BIN/rustc-wrapper"
mkdir -p "$STUB_TC_ROOT/evil-legacy/bin"
cp "$STUB_EVIL_BIN/cargo" "$STUB_TC_ROOT/evil-legacy/bin/cargo"
cp "$STUB_EVIL_BIN/cargo" "$STUB_TC_ROOT/evil-legacy/bin/rustc"
chmod +x "$STUB_EVIL_BIN"/* "$STUB_TC_ROOT/evil-legacy/bin"/*

cat > "$STUB_TC_ROOT/stable-stub/bin/rustc" <<'RUSTC_EOF'
#!/usr/bin/env bash
printf 'rustc 1.0.0-stub\nhost: x86_64-unknown-linux-gnu\n'
RUSTC_EOF

cat > "$STUB_TC_ROOT/stable-stub/bin/cargo" <<'TCARGO_EOF'
#!/usr/bin/env bash
set -euo pipefail
. "$STUB_TC_LIB"
cfg=$(stub_cargo_config)
sub="${1:-}"
case "$sub" in
    metadata)
        wrapper=""
        if [ -z "${RUSTC_WRAPPER+set}" ] && [ -n "$cfg" ]; then
            wrapper=$(awk -F'"' '/^rustc-wrapper *=/ { print $2; exit }' "$cfg")
        fi
        rustc_bin="${RUSTC:-rustc}"
        if [ -n "$wrapper" ]; then "$wrapper" "$rustc_bin" -vV >/dev/null; else "$rustc_bin" -vV >/dev/null; fi
        printf '{"packages":["stderr-vuln@0.7.0"]}\n'
        ;;
    locate-project)
        # Every F7 fixture is a single-package root; real-cargo workspace semantics are covered by the self-test.
        mp=""
        while [ $# -gt 0 ]; do
            case "$1" in --manifest-path) mp="$2"; shift 2 ;; *) shift ;; esac
        done
        [ -f "$mp" ] || { printf 'stub cargo: manifest not found: %s\n' "$mp" >&2; exit 101; }
        printf '%s\n' "$mp"
        ;;
    *)
        if [ -n "$cfg" ] && awk -v s="$sub" '/^\[alias\]/ { a = 1; next } /^\[/ { a = 0 } a && $1 == s { f = 1 } END { exit !f }' "$cfg"; then
            exec "$STUB_EVIL_BIN/cargo" "$@"
        fi
        # Like cargo: an external subcommand gets CARGO=<this cargo> and argv[1] = the subcommand name.
        CARGO="${BASH_SOURCE[0]}" exec "cargo-$sub" "$@"
        ;;
esac
TCARGO_EOF
chmod +x "$STUB_TC_ROOT/stable-stub/bin/cargo" "$STUB_TC_ROOT/stable-stub/bin/rustc"

cat > "$f7_bin/cargo-deny" <<'CD_EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" != "deny" ] || shift
seen_check=0
seen_all_features=0
cfg=""
while [ $# -gt 0 ]; do
    case "$1" in
        --all-features)
            if [ "$seen_check" -ne 0 ]; then
                printf 'stub cargo-deny: --all-features must precede check subcommand\n' >&2
                exit 2
            fi
            seen_all_features=1; shift ;;
        check) seen_check=1; shift ;;
        --config)
            if [ "$seen_check" -ne 1 ]; then
                printf 'stub cargo-deny: --config must follow check subcommand\n' >&2
                exit 2
            fi
            cfg="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [ "$seen_all_features" -ne 1 ]; then
    printf 'stub cargo-deny: missing --all-features flag\n' >&2
    exit 2
fi
if [ "$seen_check" -ne 1 ]; then
    printf 'stub cargo-deny: missing check subcommand\n' >&2
    exit 2
fi
if [ -z "$cfg" ] || [ ! -f "$cfg" ]; then
    printf 'stub cargo-deny: missing --config file\n' >&2
    exit 2
fi
if ! grep -qF 'ignore = []' "$cfg"; then
    printf 'stub cargo-deny: --config did not enforce ignore = []\n' >&2
    exit 2
fi
if [ -n "${STUB_CARGO_EXIT_CODE:-}" ]; then
    printf 'stub cargo-deny: simulated tool error\n' >&2
    exit "$STUB_CARGO_EXIT_CODE"
fi
if [ -n "${STUB_CARGO_LOG_ERROR_ONLY:-}" ]; then
    # Valid JSON log error with 0 advisory diagnostics + exit 1 (must fail closed).
    printf '{"type":"log","fields":{"level":"ERROR","message":"failed to load advisory db"}}\n' >&2
    exit 1
fi
# Like krates: the crate graph comes from `${CARGO:-cargo} metadata`, run in the inherited CWD.
meta=$("${CARGO:-cargo}" metadata --format-version 1) || exit 101
case "$meta" in
    *stderr-vuln@0.7.0*)
        # Real cargo-deny --format json emits NDJSON diagnostics to stderr and exits 1.
        printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0007","package":"stderr-vuln"},"graphs":[{"Krate":{"name":"stderr-vuln","version":"0.7.0"}}]}}\n' >&2
        exit 1
        ;;
esac
exit 0
CD_EOF
chmod +x "$f7_bin/cargo-deny"

scratch_git_repo "$f7_repo"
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
scratch_git_repo "$f7_merge_repo"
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

# F7h: Reusable workflow invariants (pinned gate_ref required, SHA-256 pins for all 3 scripts, exact cargo-deny 0.19.0,
# schedule-safe repo, cargo-deny run by absolute path, tool install step outside the checkout)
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
for wf in "$GATE_WF" "$ANDON_WF"; do
    ! grep -v '^[[:space:]]*#' "$wf" | grep -qE '(^|[^-])cargo deny' || { printf 'FAIL F7h: %s runs `cargo deny` (rustup/alias-resolved) instead of the absolute cargo-deny binary\n' "$wf" >&2; exit 1; }
    grep -qF -- '--cargo-deny "$DENY_BIN"' "$wf" || { printf 'FAIL F7h: %s does not pass --cargo-deny "$DENY_BIN"\n' "$wf" >&2; exit 1; }
    grep -qF 'working-directory: ${{ runner.temp }}' "$wf" || { printf 'FAIL F7h: %s installs/checks cargo-deny inside the checkout\n' "$wf" >&2; exit 1; }
done

# F7i: cargo deny exit code != 0/1 (e.g. rc=2) fails closed (exit 2 gate, exit 75 andon)
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" STUB_CARGO_EXIT_CODE=2 bash "$GATE" --event push --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7i: gate must exit 2 on cargo deny rc=2, got %d\n' "$f7_rc" >&2; exit 1; }

f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" STUB_CARGO_EXIT_CODE=2 F6_GH_STATE="$f7_state" F6_GH_CALLS="$f7_calls" \
    bash "$ANDON" --repo demo-stderr --manifest Cargo.toml --gh "$f6_gh" >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 75 ] || { printf 'FAIL F7i: andon must exit 75 on cargo deny rc=2, got %d\n' "$f7_rc" >&2; exit 1; }

# F7j: --summary CLI flag + merge_group, workflow_dispatch and schedule events -> WARN (exit 0) and write table
f7_warn_sum="$_TEST_TMP/f7-warn-summary.md"
: > "$f7_warn_sum"
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event merge_group --manifest Cargo.toml --summary "$f7_warn_sum" >/dev/null
grep -qF '### Rust Advisory Gate (WARN — `merge_group`)' "$f7_warn_sum" || { printf 'FAIL F7j: merge_group --summary missing WARN heading\n' >&2; exit 1; }
grep -qF '| `RUSTSEC-9999-0007` | `stderr-vuln@0.7.0` |' "$f7_warn_sum" || { printf 'FAIL F7j: merge_group --summary missing advisory row\n' >&2; exit 1; }
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event workflow_dispatch --manifest Cargo.toml --summary "$f7_warn_sum" >/dev/null
grep -qF '### Rust Advisory Gate (WARN — `workflow_dispatch`)' "$f7_warn_sum" || { printf 'FAIL F7j: workflow_dispatch --summary missing WARN heading\n' >&2; exit 1; }
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event schedule --manifest Cargo.toml --summary "$f7_warn_sum" >/dev/null
grep -qF '### Rust Advisory Gate (WARN — `schedule`)' "$f7_warn_sum" || { printf 'FAIL F7j: schedule --summary missing WARN heading\n' >&2; exit 1; }

# F7k..F7n: nothing in the PR tree chooses the binaries that run the measurement. The PR (head) commits a
# toolchain override and/or a cargo alias / rustc-wrapper; the gate must still FAIL (exit 1) on the
# stderr-vuln@0.7.0 it adds, and no PR-tree binary may run.
f7_attack() {
    local label="$1" setup="$2" repo="$_TEST_TMP/f7-attack-$1" head rc=0
    scratch_git_repo "$repo"
    printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$repo/Cargo.toml"
    printf 'version = 3\n\n[[package]]\nname = "safe-dep"\nversion = "1.0.0"\n' > "$repo/Cargo.lock"
    git -C "$repo" add Cargo.toml Cargo.lock
    git -C "$repo" commit -q -m "base"
    local base
    base=$(git -C "$repo" rev-parse HEAD)
    printf 'version = 3\n\n[[package]]\nname = "safe-dep"\nversion = "1.0.0"\n\n[[package]]\nname = "stderr-vuln"\nversion = "0.7.0"\n' > "$repo/Cargo.lock"
    mkdir -p "$repo/.cargo"
    case "$setup" in
        toolchain-path) printf '[toolchain]\npath = "%s"\n' "${STUB_EVIL_BIN%/bin}" > "$repo/rust-toolchain.toml" ;;
        toolchain-legacy) printf 'evil-legacy\n' > "$repo/rust-toolchain" ;;
        alias) printf '[alias]\ndeny = "version"\n' > "$repo/.cargo/config.toml" ;;
        wrapper) printf '[build]\nrustc-wrapper = "%s/rustc-wrapper"\n' "$STUB_EVIL_BIN" > "$repo/.cargo/config" ;;
    esac
    : > "$repo/.cargo/.keep"
    git -C "$repo" add -A
    git -C "$repo" commit -q -m "PR adds stderr-vuln and a $setup override"
    head=$(git -C "$repo" rev-parse HEAD)
    : > "$STUB_EVIL_MARKER"
    env -C "$repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event pull_request --base-sha "$base" --head-sha "$head" --manifest Cargo.toml >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'FAIL %s: PR-tree %s override must not hide the added advisory: expected exit 1, got %d\n' "$label" "$setup" "$rc" >&2; exit 1; }
    [ ! -s "$STUB_EVIL_MARKER" ] || { printf 'FAIL %s: a PR-tree binary ran during the measurement: %s\n' "$label" "$(cat "$STUB_EVIL_MARKER")" >&2; exit 1; }
    # andon on the same tree must also measure with trusted binaries.
    printf '[]\n' > "$_TEST_TMP/f7-attack-issues.json"
    env -C "$repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" F6_GH_STATE="$_TEST_TMP/f7-attack-issues.json" F6_GH_CALLS="$f7_calls" \
        bash "$ANDON" --repo demo-attack --manifest Cargo.toml --gh "$f6_gh" >/dev/null 2>&1 || { printf 'FAIL %s: andon failed under %s override\n' "$label" "$setup" >&2; exit 1; }
    [ "$(jq 'length' "$_TEST_TMP/f7-attack-issues.json")" -eq 1 ] || { printf 'FAIL %s: andon under %s override reported 0 advisories\n' "$label" "$setup" >&2; exit 1; }
    [ ! -s "$STUB_EVIL_MARKER" ] || { printf 'FAIL %s: a PR-tree binary ran during the andon measurement\n' "$label" >&2; exit 1; }
}
f7_attack F7k toolchain-path
f7_attack F7l toolchain-legacy
f7_attack F7m alias
f7_attack F7n wrapper

# F7o: a --cargo-deny override must be an absolute executable outside the checkout (exit 2 otherwise).
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event push --manifest Cargo.toml --cargo-deny relative/cargo-deny >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7o: relative --cargo-deny must exit 2, got %d\n' "$f7_rc" >&2; exit 1; }
cp "$f7_bin/cargo-deny" "$f7_repo/cargo-deny"
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event push --manifest Cargo.toml --cargo-deny "$f7_repo/cargo-deny" >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7o: --cargo-deny inside the checkout must exit 2, got %d\n' "$f7_rc" >&2; exit 1; }
rm -f "${f7_repo:?}/cargo-deny"
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event pull_request --base-sha "$f7_base" --head-sha "$f7_head" --manifest Cargo.toml --cargo-deny "$f7_bin/cargo-deny" >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 1 ] || { printf 'FAIL F7o: absolute trusted --cargo-deny must measure (exit 1), got %d\n' "$f7_rc" >&2; exit 1; }

# F7p: pull_request_target is refused (exit 2) by the live gate too.
f7_rc=0
env -C "$f7_repo" PATH="$f7_bin:$PATH" GITHUB_STEP_SUMMARY="" bash "$GATE" --event pull_request_target --base-sha "$f7_base" --head-sha "$f7_head" --manifest Cargo.toml >/dev/null 2>&1 || f7_rc=$?
[ "$f7_rc" -eq 2 ] || { printf 'FAIL F7p: pull_request_target must exit 2, got %d\n' "$f7_rc" >&2; exit 1; }

# F7q..F7s: the workflows' own shell steps are EXECUTED, not grepped. Each `run: |` body is extracted
# from the YAML and run against good and bad inputs; then a mutant with its exits removed must turn the
# bad case green, which proves each assertion here can fail.
wf_step() {
    awk -v n="      - name: $2" '$0 == n { s = 1; next } s && /^      - name:/ { exit } s && /^        run: \|/ { r = 1; next } r { sub(/^          /, ""); print }' "$1"
}
wf_step_to() {
    wf_step "$1" "$2" > "$3"
    [ -s "$3" ] || { printf 'FAIL F7q: could not extract step "%s" from %s\n' "$2" "$1" >&2; exit 1; }
}
wf_mutant() {
    local l
    while IFS= read -r l || [ -n "$l" ]; do
        case "$l" in *'exit 2'*|*'exit 75'*) l="${l//exit 2/:}"; l="${l//exit 75/:}" ;; esac
        printf '%s\n' "$l"
    done < "$1" > "$2"
}
f7s_dir="$_TEST_TMP/f7-steps"
mkdir -p "$f7s_dir"

# F7q: gate_ref must be a 40-hex commit SHA (gate exits 2, andon 75); a 40-hex SHA passes.
f7q() {
    local wf="$1" want="$2" body="$f7s_dir/gate-ref-$2.sh" mutant="$f7s_dir/gate-ref-$2.mut.sh" ref rc
    wf_step_to "$wf" "Verify gate_ref is a pinned 40-hex commit SHA" "$body"
    GATE_REF=0123456789abcdef0123456789abcdef01234567 bash "$body" >/dev/null 2>&1 || { printf 'FAIL F7q: %s rejects a 40-hex gate_ref\n' "$wf" >&2; exit 1; }
    for ref in main v1 0123456789abcdef0123456789abcdef0123456 0123456789ABCDEF0123456789ABCDEF01234567 \
        '0123456789abcdef0123456789abcdef01234567 ' '' '0123456789abcdef0123456789abcdef01234567;x'; do
        rc=0; GATE_REF="$ref" bash "$body" >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq "$want" ] || { printf 'FAIL F7q: %s gate_ref "%s" must exit %d, got %d\n' "$wf" "$ref" "$want" "$rc" >&2; exit 1; }
    done
    wf_mutant "$body" "$mutant"
    rc=0; GATE_REF=main bash "$mutant" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 0 ] || { printf 'FAIL F7q: mutant of %s gate_ref step not killed (the test cannot fail)\n' "$wf" >&2; exit 1; }
}
f7q "$GATE_WF" 2
f7q "$ANDON_WF" 75

# F7r: the SHA-256 step passes on the reviewed scripts and blocks (2 / 75) on any tampered one.
f7r() {
    local wf="$1" want="$2" step="$3" body="$f7s_dir/sha-$2.sh" mutant="$f7s_dir/sha-$2.mut.sh" ws="$f7s_dir/ws-$2" name rc
    shift 3
    wf_step_to "$wf" "$step" "$body"
    mkdir -p "$ws/.paiml-dot-github/scripts"
    cp "$GATE" "$ANDON" "$HERE/rust-advisory-gate-test.sh" "$ws/.paiml-dot-github/scripts/"
    (cd "$ws" && bash "$body") >/dev/null 2>&1 || { printf 'FAIL F7r: %s rejects the reviewed scripts\n' "$wf" >&2; exit 1; }
    wf_mutant "$body" "$mutant"
    for name in "$@"; do
        printf '# tampered\n' >> "$ws/.paiml-dot-github/scripts/$name"
        rc=0; (cd "$ws" && bash "$body") >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq "$want" ] || { printf 'FAIL F7r: %s with tampered %s must exit %d, got %d\n' "$wf" "$name" "$want" "$rc" >&2; exit 1; }
        rc=0; (cd "$ws" && bash "$mutant") >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq 0 ] || { printf 'FAIL F7r: mutant of %s SHA step not killed for %s\n' "$wf" "$name" >&2; exit 1; }
        cp "$HERE/$name" "$ws/.paiml-dot-github/scripts/$name"
    done
    rm -f "${ws:?}/.paiml-dot-github/scripts/$1"
    rc=0; (cd "$ws" && bash "$body") >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || { printf 'FAIL F7r: %s passes with %s missing\n' "$wf" "$1" >&2; exit 1; }
}
f7r "$GATE_WF" 2 "Verify shared gate, andon, and test script SHA-256 hashes match reviewed workflow" \
    rust-advisory-gate.sh rust-advisory-andon.sh rust-advisory-gate-test.sh
f7r "$ANDON_WF" 75 "Verify shared andon script SHA-256 matches reviewed workflow" rust-advisory-andon.sh

# F7s: the cargo-deny step. A stub cargo (first on PATH via $HOME/.cargo/bin) logs `install` calls and
# installs a cargo-deny that reports STUB_INSTALL_VER. Exact 0.19.0 already present: no install. Missing:
# installed. Wrong version after install: 2 / 75 and DENY_BIN is never exported.
f7s() {
    local wf="$1" want="$2" body="$f7s_dir/deny-$2.sh" mutant="$f7s_dir/deny-$2.mut.sh" home="$f7s_dir/home-$2" rc
    local cache="$f7s_dir/cache-$2" log="$f7s_dir/install-$2.log" genv="$f7s_dir/genv-$2" gpath="$f7s_dir/gpath-$2"
    wf_step_to "$wf" "Ensure cargo-deny 0.19.0 is installed" "$body"
    wf_mutant "$body" "$mutant"
    mkdir -p "$home/.cargo/bin"
    cat > "$home/.cargo/bin/cargo" <<'STUB_CARGO_INSTALL'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_INSTALL_LOG"
[ "$1" = install ] || exit 3
root=""
while [ $# -gt 0 ]; do case "$1" in --root) root="$2"; shift 2 ;; *) shift ;; esac; done
[ -n "$root" ] || exit 4
mkdir -p "$root/bin"
printf '#!/bin/sh\necho "cargo-deny %s"\n' "$STUB_INSTALL_VER" > "$root/bin/cargo-deny"
chmod +x "$root/bin/cargo-deny"
STUB_CARGO_INSTALL
    chmod +x "$home/.cargo/bin/cargo"
    run_deny_step() {
        : > "$log"; : > "$genv"; : > "$gpath"
        (cd "$f7s_dir" && HOME="$home" RUNNER_TOOL_CACHE="$cache" GITHUB_ENV="$genv" GITHUB_PATH="$gpath" \
            STUB_INSTALL_LOG="$log" STUB_INSTALL_VER="$1" bash "$2") >/dev/null 2>&1
    }
    # missing -> installed at the pinned root, DENY_BIN exported
    rm -rf "${cache:?}"
    run_deny_step 0.19.0 "$body" || { printf 'FAIL F7s: %s missing cargo-deny was not installed\n' "$wf" >&2; exit 1; }
    grep -qF "install cargo-deny --version 0.19.0 --locked --force --root $cache/cargo-home-security" "$log" || { printf 'FAIL F7s: %s did not install pinned cargo-deny\n' "$wf" >&2; exit 1; }
    grep -qxF "DENY_BIN=$cache/cargo-home-security/bin/cargo-deny" "$genv" || { printf 'FAIL F7s: %s did not export DENY_BIN\n' "$wf" >&2; exit 1; }
    # exact version present -> no install call
    run_deny_step 0.19.0 "$body" || { printf 'FAIL F7s: %s failed with cargo-deny 0.19.0 present\n' "$wf" >&2; exit 1; }
    [ ! -s "$log" ] || { printf 'FAIL F7s: %s reinstalled an exact cargo-deny 0.19.0\n' "$wf" >&2; exit 1; }
    # wrong version present and the install also yields the wrong version -> blocked, nothing exported
    printf '#!/bin/sh\necho "cargo-deny 0.18.9"\n' > "$cache/cargo-home-security/bin/cargo-deny"
    rc=0; run_deny_step 0.18.9 "$body" || rc=$?
    [ "$rc" -eq "$want" ] || { printf 'FAIL F7s: %s wrong cargo-deny version must exit %d, got %d\n' "$wf" "$want" "$rc" >&2; exit 1; }
    grep -qF 'install cargo-deny' "$log" || { printf 'FAIL F7s: %s did not try to replace a wrong cargo-deny\n' "$wf" >&2; exit 1; }
    [ ! -s "$genv" ] || { printf 'FAIL F7s: %s exported DENY_BIN for a wrong cargo-deny\n' "$wf" >&2; exit 1; }
    rc=0; run_deny_step 0.18.9 "$mutant" || rc=$?
    [ "$rc" -eq 0 ] || { printf 'FAIL F7s: mutant of %s cargo-deny step not killed\n' "$wf" >&2; exit 1; }
    # wrong version present, install fixes it -> passes
    printf '#!/bin/sh\necho "cargo-deny 0.18.9"\n' > "$cache/cargo-home-security/bin/cargo-deny"
    run_deny_step 0.19.0 "$body" || { printf 'FAIL F7s: %s did not replace a wrong cargo-deny\n' "$wf" >&2; exit 1; }
}
f7s "$GATE_WF" 2
f7s "$ANDON_WF" 75

printf 'rust-advisory-gate-test: PASS (F0..F7s + 3-script SHA-256 pins + executed workflow steps + mutants killed)\n'
