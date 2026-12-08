#!/usr/bin/env bash
# rust-advisory-gate.sh: R357 / FS-1736 shared Rust advisory gate.
#
# Policy (R357):
#   - Runs `cargo deny --manifest-path <manifest> --locked --format json check advisories`
#     with ZERO advisory-id ignores, ZERO --skip, and ZERO `|| true`.
#   - On every event except pull_request (push, merge_group, workflow_dispatch, schedule,
#     release, ...): WARN on advisories (exit 0).
#   - On pull_request: FAIL (exit 1) ONLY when the PR's own Cargo.lock diff adds or
#     bumps into an affected (crate, version). Otherwise WARN (exit 0). The Cargo.lock is the
#     one of the workspace root that `cargo locate-project --workspace` reports.
#   - pull_request_target is refused (exit 2): its checkout is the base tree, not the PR.
#   - Fails closed (exit 2) on missing tools, invalid JSON, or unreadable Cargo.lock.
#   - cargo, rustc and cargo-deny are resolved outside the checkout and run from a neutral CWD,
#     so the PR's rust-toolchain(.toml) and .cargo/config cannot replace them.
#
# Usage:
#   rust-advisory-gate.sh --event <pull_request|push|merge_group|workflow_dispatch|schedule|...> \
#     [--manifest Cargo.toml] [--base-sha SHA] [--head-sha SHA] \
#     [--advisory-json FILE] [--summary FILE] [--cargo-deny ABS_BIN]
#   rust-advisory-gate.sh --self-test
#
# mutation: s/pr_introduced=$((pr_introduced + 1))/pr_introduced=$((pr_introduced + 0))/ -> lets PR adding vulnerable crate pass
set -euo pipefail

EVENT=""
MANIFEST="Cargo.toml"
BASE_SHA=""
HEAD_SHA="HEAD"
ADVISORY_JSON=""
SUMMARY_FILE="${GITHUB_STEP_SUMMARY:-}"
CARGO_DENY_BIN=""
SELF_TEST=0
_TMP_DIR=""
_SELFTEST_DIR=""

usage() {
    printf 'usage: %s --event <pull_request|push|merge_group|workflow_dispatch|schedule|...> [--manifest Cargo.toml] [--base-sha SHA] [--head-sha SHA] [--advisory-json FILE] [--summary FILE] [--cargo-deny ABS_BIN]\n' "$0" >&2
    exit 2
}

cleanup_dir() {
    case "${1:-}" in
        /tmp/rust-adv-gate.*) rm -rf "${1:?}" ;;
    esac
}

cleanup() {
    cleanup_dir "${_TMP_DIR:-}"
    case "${_SELFTEST_DIR:-}" in
        /tmp/rust-adv-gate.selftest.*) rm -rf "${_SELFTEST_DIR:?}" ;;
    esac
}
trap cleanup EXIT

# Scratch git repo for tests: no hook (global or template) and no commit signing may run inside it.
scratch_git_repo() {
    local dir="$1" hooks="$2"
    mkdir -p "$dir" "$hooks"
    git -C "$dir" init -q
    git -C "$dir" config core.hooksPath "$hooks"
    git -C "$dir" config commit.gpgsign false
    git -C "$dir" config tag.gpgsign false
    git -C "$dir" config user.email "test@paiml.com"
    git -C "$dir" config user.name "Test"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --self-test) SELF_TEST=1; shift ;;
        --event)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            EVENT="$2"; shift 2 ;;
        --manifest)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            MANIFEST="$2"; shift 2 ;;
        --base-sha)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            BASE_SHA="$2"; shift 2 ;;
        --head-sha)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            HEAD_SHA="$2"; shift 2 ;;
        --advisory-json)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            ADVISORY_JSON="$2"; shift 2 ;;
        --summary)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            SUMMARY_FILE="$2"; shift 2 ;;
        --cargo-deny)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            CARGO_DENY_BIN="$2"; shift 2 ;;
        *) usage ;;
    esac
done

# --- trusted measurement tools (identical in rust-advisory-andon.sh) --------------------------
# Nothing from the checkout may choose which binaries run the measurement: a PR's
# rust-toolchain(.toml) (channel or `[toolchain] path =`) and its .cargo/config ([alias],
# build.rustc-wrapper) are discovered from the CWD, and cargo-deny runs "$CARGO metadata", which
# runs rustc. So every binary is resolved from a neutral CWD, checked to be an absolute
# executable outside the checkout, and run from that neutral CWD with CARGO/RUSTC pinned.
T_TOOLCHAIN=""
T_CARGO=""
T_RUSTC=""
T_DENY=""

trusted_bin() {
    local name="$1" path="$2" repo_abs="$3" real
    case "$path" in
        /*) ;;
        *) printf 'COULD-NOT-CHECK: trusted %s is not an absolute path: %s\n' "$name" "${path:-<none>}" >&2; return 1 ;;
    esac
    if [ ! -f "$path" ] || [ ! -x "$path" ]; then
        printf 'COULD-NOT-CHECK: trusted %s is not an executable file: %s\n' "$name" "$path" >&2
        return 1
    fi
    real=$(readlink -f -- "$path") || { printf 'COULD-NOT-CHECK: cannot resolve %s\n' "$path" >&2; return 1; }
    case "$real/" in
        "$repo_abs"/*)
            printf 'COULD-NOT-CHECK: %s resolves inside the checkout (%s); refusing a PR-controlled binary\n' "$name" "$real" >&2
            return 1
            ;;
    esac
}

# resolve_trusted_tools NEUTRAL_DIR REPO_ABS DENY_OVERRIDE NEED_DENY(1|0)
resolve_trusted_tools() {
    local neutral="$1" repo_abs="$2" deny_override="$3" need_deny="${4:-1}"
    T_TOOLCHAIN=""
    if (cd "$neutral" && command -v rustup) >/dev/null 2>&1; then
        T_TOOLCHAIN=$(cd "$neutral" && rustup show active-toolchain 2>/dev/null | awk 'NR == 1 { print $1 }') || T_TOOLCHAIN=""
        [ -n "$T_TOOLCHAIN" ] || { printf 'COULD-NOT-CHECK: rustup has no active toolchain outside the checkout\n' >&2; return 1; }
        T_CARGO=$(cd "$neutral" && RUSTUP_TOOLCHAIN="$T_TOOLCHAIN" rustup which cargo 2>/dev/null) || T_CARGO=""
        T_RUSTC=$(cd "$neutral" && RUSTUP_TOOLCHAIN="$T_TOOLCHAIN" rustup which rustc 2>/dev/null) || T_RUSTC=""
    else
        T_CARGO=$(cd "$neutral" && command -v cargo) || T_CARGO=""
        T_RUSTC=$(cd "$neutral" && command -v rustc) || T_RUSTC=""
    fi
    trusted_bin cargo "$T_CARGO" "$repo_abs" || return 1
    trusted_bin rustc "$T_RUSTC" "$repo_abs" || return 1
    [ "$need_deny" = "1" ] || return 0
    if [ -n "$deny_override" ]; then
        T_DENY="$deny_override"
    else
        T_DENY=$(cd "$neutral" && command -v cargo-deny) || T_DENY=""
    fi
    trusted_bin cargo-deny "$T_DENY" "$repo_abs" || return 1
}

# lock_blob_mode REPO REV PATH: git mode of PATH in REV's tree (empty when absent, also when a
# directory on the way is a symlink, since git does not follow links inside a tree).
lock_blob_mode() {
    git -C "$1" ls-tree --full-tree "$2" -- "$3" 2>/dev/null | awk -v p="$3" -F'\t' '$2 == p { split($1, m, " "); print m[1]; exit }'
}

# --manifest must be a plain repo-relative path: no absolute path, no `..` segment, and only
# characters that are safe in a command line and in Markdown (it is echoed into summaries/issues).
validate_manifest() {
    local m="$1"
    case "$m" in
        ''|/*|..|../*|*/..|*/../*|*[!A-Za-z0-9._/-]*)
            printf 'FAIL: --manifest must be a repo-relative path of [A-Za-z0-9._/-] without .., got: %s\n' "$m" >&2
            return 1
            ;;
    esac
}

# run_trusted NEUTRAL_DIR BIN ARGS...: run BIN from the neutral CWD with the trusted toolchain pinned.
run_trusted() {
    local neutral="$1"
    shift
    (
        cd "$neutral" || exit 2
        if [ -n "$T_TOOLCHAIN" ]; then export RUSTUP_TOOLCHAIN="$T_TOOLCHAIN"; fi
        export CARGO="$T_CARGO" RUSTC="$T_RUSTC" RUSTC_WRAPPER="" RUSTC_WORKSPACE_WRAPPER=""
        exec "$@"
    )
}

# Extract (crate_name, version) pairs from a Cargo.lock stream on stdin.
parse_lock_pairs() {
    awk '
        /^\[\[package\]\]/ {
            if (name != "" && ver != "") {
                print name "@" ver
            }
            name = ""; ver = ""; in_pkg = 1; next
        }
        in_pkg && /^name = "/ {
            s = $0; sub(/^name = "/, "", s); sub(/".*$/, "", s); name = s; next
        }
        in_pkg && /^version = "/ {
            s = $0; sub(/^version = "/, "", s); sub(/".*$/, "", s); ver = s; next
        }
        in_pkg && /^\[/ {
            if (name != "" && ver != "") {
                print name "@" ver
            }
            name = ""; ver = ""; in_pkg = 0
        }
        END {
            if (name != "" && ver != "") {
                print name "@" ver
            }
        }
    ' | LC_ALL=C sort -u
}

# Parse cargo-deny NDJSON advisory stream (or synthetic advisory JSON) into "RUSTSEC-ID|crate@version" lines.
# Fails closed (returns 2) if any non-empty line is not valid JSON.
extract_advisories() {
    local json_file="$1"
    local out_file="$2"
    if [ ! -f "$json_file" ]; then
        printf 'FAIL: advisory JSON file not found: %s\n' "$json_file" >&2
        return 2
    fi
    if ! jq -s 'type == "array"' "$json_file" >/dev/null 2>&1; then
        printf 'FAIL: malformed advisory JSON in %s\n' "$json_file" >&2
        return 2
    fi
    # Fail closed if any advisory diagnostic lacks an advisory.id or a non-empty graphs array with Krate name & version.
    local bad_diag
    bad_diag=$(jq -rs '
        map(
          select(.type == "diagnostic" and .fields.advisory != null)
          | select(
              ((.fields.advisory.id // "") == "")
              or ((.fields.graphs | type) != "array")
              or ((.fields.graphs | length) == 0)
              or any(.fields.graphs[]; ((.Krate.name // "") == "") or ((.Krate.version // "") == ""))
            )
        ) | length
    ' "$json_file")
    if [ "$bad_diag" -gt 0 ]; then
        printf 'FAIL: %d advisory diagnostic(s) missing advisory.id or graphs/Krate version in %s\n' "$bad_diag" "$json_file" >&2
        return 2
    fi
    jq -rs '
        .[]
        | select(.type == "diagnostic" and .fields.advisory != null)
        | .fields as $f
        | ($f.advisory.id // "") as $id
        | $f.graphs[]
        | "\($id)|\(.Krate.name)@\(.Krate.version)"
    ' "$json_file" | LC_ALL=C sort -u > "$out_file"
}

run_gate() {
    local ev="$1"
    local manifest="$2"
    local base_sha="$3"
    local head_sha="$4"
    local adv_json="$5"
    local repo_dir="${6:-.}"
    local raw_json raw_err adv_keys total_adv line rc=0
    local lock_file base_pairs head_pairs added_pairs
    local pr_introduced=0 pre_existing=0 id="" pkgver=""

    # Only pull_request may FAIL on the diff. pull_request_target is refused: its checkout is the BASE
    # tree, so the PR's own Cargo.lock diff is never what gets measured (the gate could never fail),
    # and it runs with secrets. Every other well-formed event (push, merge_group, workflow_dispatch,
    # schedule, release, workflow_run, ...) WARNs.
    case "$ev" in
        pull_request) ;;
        pull_request_target)
            printf 'FAIL: --event pull_request_target is refused: its checkout is the base tree, so the PR diff cannot be measured; run the gate on pull_request\n' >&2
            return 2
            ;;
        ''|*[!a-z_]*) printf 'FAIL: invalid --event %s\n' "$ev" >&2; return 2 ;;
        *) ;;
    esac
    validate_manifest "$manifest" || return 2

    _TMP_DIR=$(mktemp -d /tmp/rust-adv-gate.XXXXXX)
    local _this_tmp="$_TMP_DIR"
    local raw_out="$_this_tmp/deny.out"
    local empty_cfg="$_this_tmp/deny-empty.toml"
    local neutral="$_this_tmp/neutral" repo_abs need_deny=1
    raw_json="$_this_tmp/deny.jsonl"
    raw_err="$_this_tmp/deny.err"
    adv_keys="$_this_tmp/advisories.keys"
    mkdir -p "$neutral"

    command -v jq >/dev/null 2>&1 || { printf 'FAIL: jq not found on PATH\n' >&2; cleanup_dir "$_this_tmp"; return 2; }
    [ -f "$repo_dir/$manifest" ] || { printf 'FAIL: manifest not found: %s\n' "$repo_dir/$manifest" >&2; cleanup_dir "$_this_tmp"; return 2; }
    repo_abs=$(cd "$repo_dir" && pwd -P) || { printf 'FAIL: cannot resolve %s\n' "$repo_dir" >&2; cleanup_dir "$_this_tmp"; return 2; }
    [ -z "$adv_json" ] || need_deny=0
    # cargo is needed for the measurement, and in PR mode for the workspace root even with --advisory-json.
    if [ "$need_deny" -eq 1 ] || [ "$ev" = "pull_request" ]; then
        if ! resolve_trusted_tools "$neutral" "$repo_abs" "$CARGO_DENY_BIN" "$need_deny"; then
            cleanup_dir "$_this_tmp"
            return 2
        fi
    fi

    if [ -n "$adv_json" ]; then
        if [ ! -f "$adv_json" ] || [ ! -r "$adv_json" ]; then
            printf 'FAIL: advisory JSON file not found or unreadable: %s\n' "$adv_json" >&2
            cleanup_dir "$_this_tmp"
            return 2
        fi
        cat < "$adv_json" > "$raw_json"
    else
        # Ephemeral empty-ignore config ensures no repo deny.toml can allowlist/hide an advisory ID (R357 §4).
        printf '[advisories]\nignore = []\n' > "$empty_cfg"
        # Nothing from the checkout chooses the binaries: cargo-deny runs by absolute path from a neutral
        # CWD (no rust-toolchain file, no .cargo/config alias or rustc-wrapper is discovered there) with
        # CARGO/RUSTC pinned to the trusted toolchain and the rustc wrappers cleared.
        # cargo-deny --format json writes NDJSON diagnostics to stderr; --all-features covers optional deps; --config belongs to `check`.
        if run_trusted "$neutral" "$T_DENY" --manifest-path "$repo_abs/$manifest" --locked --all-features --format json check --config "$empty_cfg" advisories >"$raw_out" 2>"$raw_json"; then
            rc=0
        else
            rc=$?
        fi
        # cargo-deny exits 0 (clean) or 1 (advisories found). Any other rc or empty non-JSON output is a tool failure.
        case "$rc" in
            0|1) ;;
            *)
                printf 'FAIL: cargo deny exited %d (tool/config error)\n' "$rc" >&2
                cat "$raw_json" "$raw_out" >&2
                cleanup_dir "$_this_tmp"
                return 2
                ;;
        esac
        if [ "$rc" -eq 1 ] && [ ! -s "$raw_json" ]; then
            printf 'FAIL: cargo deny exited 1 with empty JSON output on stderr\n' >&2
            cat "$raw_out" >&2
            cleanup_dir "$_this_tmp"
            return 2
        fi
    fi

    if ! extract_advisories "$raw_json" "$adv_keys"; then
        cleanup_dir "$_this_tmp"
        return 2
    fi

    total_adv=$(wc -l < "$adv_keys" | tr -d ' ')
    if [ "$rc" -eq 1 ] && [ "$total_adv" -eq 0 ]; then
        printf 'FAIL: cargo deny exited 1 with 0 extracted advisory diagnostics (tool/db/locked error)\n' >&2
        cat "$raw_json" "$raw_out" >&2
        cleanup_dir "$_this_tmp"
        return 2
    fi
    if [ "$total_adv" -eq 0 ]; then
        printf 'rust-advisory-gate: PASS (0 advisories, event=%s, manifest=%s)\n' "$ev" "$manifest"
        cleanup_dir "$_this_tmp"
        return 0
    fi

    # On non-PR events (push to main, merge_group, workflow_dispatch): WARN only (R357 §1).
    if [ "$ev" != "pull_request" ]; then
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            printf '::warning::Pre-existing RustSec advisory on %s: %s (does not block main per R357)\n' "$ev" "$line"
        done < "$adv_keys"
        if [ -n "$SUMMARY_FILE" ]; then
            {
                printf '### Rust Advisory Gate (WARN — `%s`)\n\n' "$ev"
                printf '| Advisory | Crate@Version | Disposition |\n|---|---|---|\n'
                awk -F'|' '{ printf "| `%s` | `%s` | WARN (pre-existing on `%s`) |\n", $1, $2, ev }' ev="$ev" "$adv_keys"
            } >> "$SUMMARY_FILE"
        fi
        printf 'rust-advisory-gate: WARN (%s pre-existing advisories on %s; exit 0 per R357)\n' "$total_adv" "$ev"
        cleanup_dir "$_this_tmp"
        return 0
    fi

    # pull_request: FAIL ONLY if this PR's own Cargo.lock diff adds or bumps into an affected crate@version.
    [ -n "$base_sha" ] || { printf 'FAIL: --base-sha is required for --event pull_request\n' >&2; cleanup_dir "$_this_tmp"; return 2; }
    if ! git -C "$repo_dir" rev-parse --verify "${base_sha}^{commit}" >/dev/null 2>&1; then
        printf 'FAIL: --base-sha %s is not a valid local commit (ensure fetch-depth: 0)\n' "$base_sha" >&2
        cleanup_dir "$_this_tmp"
        return 2
    fi
    local effective_base="$base_sha"
    # Use HEAD^1 ONLY for GitHub's synthetic PR merge commit (2 parents where base_sha is an ancestor of HEAD^1).
    # For a PR's own "merge main into branch" commit (where HEAD^1 is the PR branch) or non-merge heads, use git merge-base.
    if git -C "$repo_dir" rev-parse --verify "${head_sha}^2" >/dev/null 2>&1 \
        && git -C "$repo_dir" merge-base --is-ancestor "$base_sha" "${head_sha}^1" 2>/dev/null; then
        effective_base=$(git -C "$repo_dir" rev-parse "${head_sha}^1")
    else
        if ! effective_base=$(git -C "$repo_dir" merge-base "$base_sha" "$head_sha" 2>/dev/null); then
            printf 'FAIL: no common merge-base between %s and %s\n' "$base_sha" "$head_sha" >&2
            cleanup_dir "$_this_tmp"
            return 2
        fi
    fi
    # Ask cargo (the trusted one, from the neutral CWD) which workspace root it uses for this manifest;
    # its Cargo.lock is the one cargo-deny measured. No re-implementation of cargo's root walk
    # ([workspace] exclude, nested workspaces, package.workspace all follow cargo itself).
    local ws_manifest ws_dir
    if ! ws_manifest=$(run_trusted "$neutral" "$T_CARGO" locate-project --workspace --message-format plain --manifest-path "$repo_abs/$manifest"); then
        printf 'FAIL: cargo locate-project --workspace failed for %s\n' "$manifest" >&2
        cleanup_dir "$_this_tmp"
        return 2
    fi
    ws_dir=$(dirname "$ws_manifest")
    case "$ws_dir" in
        "$repo_abs") lock_file="Cargo.lock" ;;
        "$repo_abs"/*) lock_file="${ws_dir#"$repo_abs"/}/Cargo.lock" ;;
        *)
            printf 'FAIL: cargo workspace root %s is outside the checkout %s\n' "$ws_dir" "$repo_abs" >&2
            cleanup_dir "$_this_tmp"
            return 2
            ;;
    esac
    # The diff must read exactly the bytes cargo measured: the head lockfile must be a REGULAR blob
    # in the head commit, reached without any symlink (file or directory), and identical to the
    # working-tree file cargo-deny read. A symlinked lock would make `git show` return the link
    # target's path, so the diff would see no added crate while cargo measured the vulnerable one.
    local head_mode base_mode real_lock
    head_mode=$(lock_blob_mode "$repo_dir" "$head_sha" "$lock_file")
    if [ "$head_mode" != "100644" ] && [ "$head_mode" != "100755" ]; then
        printf 'FAIL: workspace Cargo.lock %s for manifest %s is not a regular file in %s (git mode %s); cannot diff what cargo measured\n' \
            "$lock_file" "$manifest" "$head_sha" "${head_mode:-absent}" >&2
        cleanup_dir "$_this_tmp"
        return 2
    fi
    real_lock=$(readlink -f -- "$repo_abs/$lock_file") || real_lock=""
    if [ "$real_lock" != "$repo_abs/$lock_file" ]; then
        printf 'FAIL: workspace Cargo.lock %s is reached through a symlink (%s); cannot diff what cargo measured\n' "$lock_file" "${real_lock:-unresolvable}" >&2
        cleanup_dir "$_this_tmp"
        return 2
    fi
    if [ "$(git -C "$repo_dir" hash-object -- "$lock_file" 2>/dev/null)" != "$(git -C "$repo_dir" rev-parse "${head_sha}:${lock_file}")" ]; then
        printf 'FAIL: working-tree %s (measured by cargo) differs from %s:%s; check out the head commit\n' "$lock_file" "$head_sha" "$lock_file" >&2
        cleanup_dir "$_this_tmp"
        return 2
    fi
    base_mode=$(lock_blob_mode "$repo_dir" "$effective_base" "$lock_file")
    # An absent base lock means "every head pair is added", so absent must really be absent: a base
    # path hidden behind a symlinked directory is unmeasured, not empty (it would blame base advisories on the PR).
    if [ -z "$base_mode" ]; then
        local prefix="" part rest="$lock_file"
        while [ "${rest#*/}" != "$rest" ]; do
            part="${rest%%/*}"; rest="${rest#*/}"
            prefix="${prefix:+$prefix/}$part"
            if [ "$(lock_blob_mode "$repo_dir" "$effective_base" "$prefix")" = "120000" ]; then
                base_mode="120000"
                break
            fi
        done
    fi
    case "$base_mode" in
        ''|100644|100755) ;;
        *)
            printf 'FAIL: base %s:%s is not a regular file (git mode %s); cannot diff\n' "$effective_base" "$lock_file" "$base_mode" >&2
            cleanup_dir "$_this_tmp"
            return 2
            ;;
    esac

    base_pairs="$_this_tmp/base.pairs"
    head_pairs="$_this_tmp/head.pairs"
    added_pairs="$_this_tmp/added.pairs"

    if [ -n "$base_mode" ]; then
        git -C "$repo_dir" show "${effective_base}:${lock_file}" | parse_lock_pairs > "$base_pairs"
    else
        # No lockfile at that path on the base: everything in the head lock is added by the PR.
        : > "$base_pairs"
    fi
    git -C "$repo_dir" show "${head_sha}:${lock_file}" | parse_lock_pairs > "$head_pairs"
    # Pairs present in HEAD Cargo.lock that were NOT present in BASE Cargo.lock.
    LC_ALL=C comm -13 "$base_pairs" "$head_pairs" > "$added_pairs"

    while IFS='|' read -r id pkgver; do
        [ -n "$id" ] || continue
        if grep -qxF -- "$pkgver" "$added_pairs"; then
            printf '::error::PR Cargo.lock diff introduces affected dependency: %s (%s)\n' "$id" "$pkgver"
            pr_introduced=$((pr_introduced + 1))
        else
            printf '::warning::Pre-existing advisory (unchanged in PR Cargo.lock): %s (%s)\n' "$id" "$pkgver"
            pre_existing=$((pre_existing + 1))
        fi
    done < "$adv_keys"

    if [ "$pr_introduced" -gt 0 ]; then
        printf 'rust-advisory-gate: FAIL (%d advisory-affected crate(s) introduced by PR Cargo.lock diff; %d pre-existing warned)\n' \
            "$pr_introduced" "$pre_existing" >&2
        cleanup_dir "$_this_tmp"
        return 1
    fi

    printf 'rust-advisory-gate: WARN (0 introduced by PR Cargo.lock diff; %d pre-existing warned; exit 0 per R357)\n' "$pre_existing"
    cleanup_dir "$_this_tmp"
    return 0
}

run_self_test() {
    local saved_summary="$SUMMARY_FILE"
    SUMMARY_FILE=""
    local st_dir
    st_dir=$(mktemp -d /tmp/rust-adv-gate.selftest.XXXXXX)
    _SELFTEST_DIR="$st_dir"

    # Build a synthetic git repo with Cargo.lock history:
    #   base commit: foo@1.0.0
    #   vuln commit (PR adds demo-vuln@0.1.0): foo@1.0.0 + demo-vuln@0.1.0
    #   fixed commit (PR bumps demo-vuln@0.1.1): foo@1.0.0 + demo-vuln@0.1.1
    local repo="$st_dir/repo"
    scratch_git_repo "$repo" "$st_dir/no-hooks"

    # Every package fixture has a target (src/lib.rs): the gate asks real cargo for the workspace root.
    printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$repo/Cargo.toml"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/Cargo.lock"
    mkdir -p "$repo/src"
    : > "$repo/src/lib.rs"
    git -C "$repo" add Cargo.toml Cargo.lock src/lib.rs
    git -C "$repo" commit -q -m "base"
    local base_sha
    base_sha=$(git -C "$repo" rev-parse HEAD)

    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-vuln"\nversion = "0.1.0"\n' > "$repo/Cargo.lock"
    git -C "$repo" add Cargo.lock
    git -C "$repo" commit -q -m "add demo-vuln 0.1.0"
    local vuln_sha
    vuln_sha=$(git -C "$repo" rev-parse HEAD)

    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-vuln"\nversion = "0.1.1"\n' > "$repo/Cargo.lock"
    git -C "$repo" add Cargo.lock
    git -C "$repo" commit -q -m "bump demo-vuln 0.1.1"
    local fixed_sha
    fixed_sha=$(git -C "$repo" rev-parse HEAD)

    # st_pr MANIFEST BASE HEAD ADV: a pull_request run as in CI, where the working tree IS the head commit
    # (cargo measures the working tree; the gate diffs the head commit and checks they are the same bytes).
    st_pr() {
        git -C "$repo" checkout -q -f --detach "$3"
        run_gate "pull_request" "$1" "$2" "$3" "$4" "$repo"
    }

    # Synthetic advisory DB diagnostic for RUSTSEC-9999-0001 on demo-vuln@0.1.0
    local adv="$st_dir/adv.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0001","package":"demo-vuln"},"graphs":[{"Krate":{"name":"demo-vuln","version":"0.1.0"}}]}}\n' > "$adv"

    # F1: push (main) with active advisory -> WARN (rc=0)
    run_gate "push" "Cargo.toml" "" "$vuln_sha" "$adv" "$repo" >/dev/null || { printf 'self-test FAIL: F1 push must exit 0\n' >&2; exit 1; }

    # F2: PR with untouched Cargo.lock -> WARN (rc=0)
    st_pr "Cargo.toml" "$vuln_sha" "$vuln_sha" "$adv" >/dev/null || { printf 'self-test FAIL: F2 unchanged PR must exit 0\n' >&2; exit 1; }

    # F3: PR adding demo-vuln@0.1.0 -> FAIL (rc=1)
    local rc=0
    st_pr "Cargo.toml" "$base_sha" "$vuln_sha" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F3 PR adding vuln must exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F4: PR bumping demo-vuln@0.1.0 -> 0.1.1 -> PASS/WARN (rc=0)
    st_pr "Cargo.toml" "$vuln_sha" "$fixed_sha" "$adv" >/dev/null || { printf 'self-test FAIL: F4 PR fixing vuln must exit 0\n' >&2; exit 1; }

    # F5: Malformed JSON -> fail closed (rc=2)
    local bad="$st_dir/bad.jsonl"
    printf '{not-json\n' > "$bad"
    rc=0
    run_gate "push" "Cargo.toml" "" "$vuln_sha" "$bad" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F5 bad JSON must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F6: Invalid/unavailable base_sha -> fail closed (rc=2), never empty base set
    rc=0
    st_pr "Cargo.toml" "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" "$vuln_sha" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F6 invalid base_sha must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F7: Advisory diagnostic without graphs/Krate version -> fail closed (rc=2), never crate@unknown
    local nographs="$st_dir/nographs.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0008","package":"demo-vuln"}}}\n' > "$nographs"
    rc=0
    st_pr "Cargo.toml" "$base_sha" "$vuln_sha" "$nographs" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F7 missing graphs must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F8: Missing --advisory-json file -> fail closed (rc=2), never rc=1
    rc=0
    st_pr "Cargo.toml" "$base_sha" "$vuln_sha" "$st_dir/does-not-exist.jsonl" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F8 missing advisory-json must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F9: Workspace member manifest (crates/sub/Cargo.toml, listed in root [workspace] members) resolves root Cargo.lock
    git -C "$repo" checkout -q -f -b ws-member "$base_sha"
    mkdir -p "$repo/crates/sub/src"
    printf '[package]\nname = "sub"\nversion = "0.1.0"\n' > "$repo/crates/sub/Cargo.toml"
    : > "$repo/crates/sub/src/lib.rs"
    printf '[workspace]\nmembers = ["crates/sub"]\n\n[package]\nname = "demo"\nversion = "0.1.0"\n' > "$repo/Cargo.toml"
    git -C "$repo" add Cargo.toml crates/sub
    git -C "$repo" commit -q -m "workspace member base"
    local wsm_base wsm_head
    wsm_base=$(git -C "$repo" rev-parse HEAD)
    git -C "$repo" show "$vuln_sha:Cargo.lock" > "$repo/Cargo.lock"
    git -C "$repo" commit -q -am "workspace member: root lock adds vuln"
    wsm_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "crates/sub/Cargo.toml" "$wsm_base" "$wsm_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F9 workspace member manifest must resolve root Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F9b: a package that is in no workspace and has no Cargo.lock of its own fails closed (rc=2);
    # the gate never diffs some other ancestor's lock that Cargo does not use.
    git -C "$repo" checkout -q -f -b standalone "$base_sha"
    mkdir -p "$repo/crates/sub/src"
    printf '[package]\nname = "sub"\nversion = "0.1.0"\n' > "$repo/crates/sub/Cargo.toml"
    : > "$repo/crates/sub/src/lib.rs"
    git -C "$repo" add crates/sub
    git -C "$repo" commit -q -m "standalone package base"
    local sa_base sa_head
    sa_base=$(git -C "$repo" rev-parse HEAD)
    git -C "$repo" show "$vuln_sha:Cargo.lock" > "$repo/Cargo.lock"
    git -C "$repo" commit -q -am "standalone: root lock adds vuln"
    sa_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "crates/sub/Cargo.toml" "$sa_base" "$sa_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F9b standalone package without its own Cargo.lock must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F10: Absolute --manifest path fails closed (rc=2) without looping
    rc=0
    st_pr "/nonexistent/Cargo.toml" "$base_sha" "$vuln_sha" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F10 absolute manifest must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F11: Non-PR WARN writes advisory table to SUMMARY_FILE when explicitly configured
    local warn_sum="$st_dir/warn-summary.md"
    : > "$warn_sum"
    SUMMARY_FILE="$warn_sum"
    run_gate "push" "Cargo.toml" "" "$vuln_sha" "$adv" "$repo" >/dev/null || { printf 'self-test FAIL: F11 push WARN must exit 0\n' >&2; exit 1; }
    SUMMARY_FILE=""
    grep -qF '### Rust Advisory Gate (WARN' "$warn_sum" || { printf 'self-test FAIL: F11 summary missing WARN heading\n' >&2; exit 1; }
    grep -qF '| `RUSTSEC-9999-0001` | `demo-vuln@0.1.0` |' "$warn_sum" || { printf 'self-test FAIL: F11 summary missing advisory row\n' >&2; exit 1; }

    # F12: Non-merge PR branch with advanced base (main fixed demo-vuln@0.1.0 -> 0.1.1 after branch point) uses merge-base -> WARN (rc=0)
    git -C "$repo" checkout -q -b pr-from-vuln "$vuln_sha"
    printf 'pr doc change\n' > "$repo/README.md"
    git -C "$repo" add README.md
    git -C "$repo" commit -q -m "pr doc tweak without touching Cargo.lock"
    local pr_from_vuln_sha
    pr_from_vuln_sha=$(git -C "$repo" rev-parse HEAD)
    st_pr "Cargo.toml" "$fixed_sha" "$pr_from_vuln_sha" "$adv" >/dev/null || { printf 'self-test FAIL: F12 non-merge PR with advanced base must use merge-base and exit 0\n' >&2; exit 1; }

    # F13: Workspace member with stale local Cargo.lock resolves workspace-root Cargo.lock (exits 1 when root adds vuln)
    git -C "$repo" checkout -q -f -b ws-stale "$base_sha"
    printf '[workspace]\nmembers = ["crates/sub"]\n' > "$repo/Cargo.toml"
    mkdir -p "$repo/crates/sub/src"
    printf '[package]\nname = "sub"\nversion = "0.1.0"\n' > "$repo/crates/sub/Cargo.toml"
    : > "$repo/crates/sub/src/lib.rs"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/crates/sub/Cargo.lock"
    git -C "$repo" add Cargo.toml crates/sub
    git -C "$repo" commit -q -m "workspace with stale member lock"
    local stale_base stale_head
    stale_base=$(git -C "$repo" rev-parse HEAD)
    git -C "$repo" show "$vuln_sha:Cargo.lock" > "$repo/Cargo.lock"
    git -C "$repo" commit -q -am "stale-lock workspace: root lock adds vuln"
    stale_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "crates/sub/Cargo.toml" "$stale_base" "$stale_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F13 workspace member with stale local Cargo.lock must diff workspace-root Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F14: Advisory diagnostic with empty advisory.id fails closed (rc=2)
    local noid="$st_dir/noid.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"","package":"demo-vuln"},"graphs":[{"Krate":{"name":"demo-vuln","version":"0.1.0"}}]}}\n' > "$noid"
    rc=0
    st_pr "Cargo.toml" "$base_sha" "$vuln_sha" "$noid" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F14 empty advisory.id must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F15: PR branch that adds demo-vuln@0.1.0 then merges main into PR branch (real 2-parent merge commit) STILL exits 1
    git -C "$repo" checkout -q -b main-adv "$base_sha"
    printf 'main doc\n' > "$repo/MAIN.md"
    git -C "$repo" add MAIN.md
    git -C "$repo" commit -q -m "main advances"
    local main_adv_sha
    main_adv_sha=$(git -C "$repo" rev-parse HEAD)
    git -C "$repo" checkout -q -b pr-merge-main "$vuln_sha"
    git -C "$repo" merge -q --no-ff "$main_adv_sha" -m "merge main into pr"
    local pr_merged_sha
    pr_merged_sha=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "Cargo.toml" "$main_adv_sha" "$pr_merged_sha" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F15 PR merging main after adding vuln must exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F16: Nested standalone workspace (arbiter/Cargo.toml with [workspace]) resolves arbiter/Cargo.lock, not outer root Cargo.lock
    git -C "$repo" checkout -q -b nested-ws "$base_sha"
    printf '[workspace]\nmembers = []\n' > "$repo/Cargo.toml"
    mkdir -p "$repo/arbiter/src"
    printf '[workspace]\nmembers = ["."]\n[package]\nname = "arbiter"\nversion = "0.1.0"\n' > "$repo/arbiter/Cargo.toml"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/arbiter/Cargo.lock"
    : > "$repo/arbiter/src/lib.rs"
    git -C "$repo" add Cargo.toml arbiter/Cargo.toml arbiter/Cargo.lock arbiter/src/lib.rs
    git -C "$repo" commit -q -m "nested workspace base"
    local nested_base
    nested_base=$(git -C "$repo" rev-parse HEAD)
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-vuln"\nversion = "0.1.0"\n' > "$repo/arbiter/Cargo.lock"
    git -C "$repo" add arbiter/Cargo.lock
    git -C "$repo" commit -q -m "nested workspace adds vuln"
    local nested_head
    nested_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "arbiter/Cargo.toml" "$nested_base" "$nested_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F16 nested standalone workspace must diff arbiter/Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F17: every non-PR trigger WARNs (rc=0) with an active advisory, not only push/merge_group/workflow_dispatch.
    local ev_np
    for ev_np in schedule release workflow_run check_suite repository_dispatch; do
        rc=0
        run_gate "$ev_np" "Cargo.toml" "" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq 0 ] || { printf 'self-test FAIL: F17 non-PR event %s must WARN (exit 0), got %d\n' "$ev_np" "$rc" >&2; exit 1; }
    done

    # F18: pull_request_target is refused (rc=2) whatever the advisories: under it the checkout is the BASE
    # tree, so the PR's own Cargo.lock diff is never measured and a silent WARN would never fail.
    rc=0
    run_gate "pull_request_target" "Cargo.toml" "$base_sha" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F18 pull_request_target must exit 2, got %d\n' "$rc" >&2; exit 1; }
    local empty_adv="$st_dir/empty.jsonl"
    : > "$empty_adv"
    rc=0
    run_gate "pull_request_target" "Cargo.toml" "$base_sha" "$vuln_sha" "$empty_adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F18 pull_request_target with 0 advisories must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F19: root [workspace] exclude = ["tools/x"]: tools/x is its own workspace root (Cargo says so), so the
    # gate diffs tools/x/Cargo.lock. A PR adding the affected version there FAILs (rc=1) ...
    git -C "$repo" checkout -q -f -b ws-exclude "$base_sha"
    printf '[workspace]\nmembers = []\nexclude = ["tools/x"]\n' > "$repo/Cargo.toml"
    mkdir -p "$repo/tools/x/src"
    printf '[package]\nname = "x"\nversion = "0.1.0"\n' > "$repo/tools/x/Cargo.toml"
    : > "$repo/tools/x/src/lib.rs"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/tools/x/Cargo.lock"
    git -C "$repo" add Cargo.toml tools/x
    git -C "$repo" commit -q -m "excluded package base"
    local excl_base
    excl_base=$(git -C "$repo" rev-parse HEAD)
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-vuln"\nversion = "0.1.0"\n' > "$repo/tools/x/Cargo.lock"
    git -C "$repo" add tools/x/Cargo.lock
    git -C "$repo" commit -q -m "excluded package adds vuln"
    local excl_head
    excl_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "tools/x/Cargo.toml" "$excl_base" "$excl_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F19 excluded package must diff tools/x/Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F19b: ... and a PR that adds the affected version only to the ROOT lock (not used for tools/x) WARNs (rc=0).
    git -C "$repo" checkout -q -b ws-exclude-root "$excl_base"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-vuln"\nversion = "0.1.0"\n' > "$repo/Cargo.lock"
    git -C "$repo" add Cargo.lock
    git -C "$repo" commit -q -m "root lock adds vuln"
    local excl_root_head
    excl_root_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "tools/x/Cargo.toml" "$excl_base" "$excl_root_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 0 ] || { printf 'self-test FAIL: F19b excluded package must ignore the root Cargo.lock diff and exit 0, got %d\n' "$rc" >&2; exit 1; }

    # F20: a PR that commits Cargo.lock as a SYMLINK to an in-repo file holding the affected version.
    # cargo follows the link and measures demo-vuln@0.1.0, but `git show HEAD:Cargo.lock` is only the
    # link path, so a blob diff would see nothing added. The gate cannot diff what cargo measured: rc=2.
    git -C "$repo" checkout -q -f -b lock-symlink "$base_sha"
    git -C "$repo" show "$vuln_sha:Cargo.lock" > "$repo/vendored.lock"
    rm -f "${repo:?}/Cargo.lock"
    ln -s vendored.lock "$repo/Cargo.lock"
    git -C "$repo" add -A
    git -C "$repo" commit -q -m "lockfile becomes a symlink"
    local symlink_head
    symlink_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "Cargo.toml" "$base_sha" "$symlink_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F20 symlinked head Cargo.lock must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F20b: the workspace root (and so its Cargo.lock) reached through a symlinked DIRECTORY: rc=2.
    git -C "$repo" checkout -q -f -b dir-symlink "$base_sha"
    mkdir -p "$repo/real/y/src"
    printf '[package]\nname = "y"\nversion = "0.1.0"\n\n[workspace]\n' > "$repo/real/y/Cargo.toml"
    : > "$repo/real/y/src/lib.rs"
    git -C "$repo" show "$vuln_sha:Cargo.lock" > "$repo/real/y/Cargo.lock"
    ln -s real "$repo/link"
    git -C "$repo" add -A
    git -C "$repo" commit -q -m "workspace reached through a symlinked directory"
    local dirlink_head
    dirlink_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "link/y/Cargo.toml" "$base_sha" "$dirlink_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F20b Cargo.lock reached through a symlinked directory must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F20c: the working tree cargo measured is not the --head-sha the gate diffs: rc=2, never a diff of
    # some other commit's lock.
    git -C "$repo" checkout -q -f --detach "$base_sha"
    rc=0
    run_gate "pull_request" "Cargo.toml" "$base_sha" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F20c working tree != head commit must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F20d: the base reached the same lock path through a symlinked directory (base: link -> real; the PR
    # makes link/ a real directory with the same lock). The base lock is unmeasured, not absent: rc=2,
    # never FAIL (1) blaming the pre-existing demo-vuln on the PR.
    git -C "$repo" checkout -q -f -b base-dir-symlink "$base_sha"
    mkdir -p "$repo/real/y/src"
    printf '[package]\nname = "y"\nversion = "0.1.0"\n\n[workspace]\n' > "$repo/real/y/Cargo.toml"
    : > "$repo/real/y/src/lib.rs"
    git -C "$repo" show "$vuln_sha:Cargo.lock" > "$repo/real/y/Cargo.lock"
    ln -s real "$repo/link"
    git -C "$repo" add -A
    git -C "$repo" commit -q -m "base: workspace reached through a symlinked directory"
    local bds_base bds_head
    bds_base=$(git -C "$repo" rev-parse HEAD)
    rm -f "${repo:?}/link"
    mkdir -p "$repo/link"
    cp -R "$repo/real/y" "$repo/link/y"
    git -C "$repo" add -A
    git -C "$repo" commit -q -m "PR: link becomes a real directory, same lock"
    bds_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    st_pr "link/y/Cargo.toml" "$bds_base" "$bds_head" "$adv" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F20d base lock behind a symlinked directory must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F21: --manifest is a plain repo-relative path ([A-Za-z0-9._/-], no ..), on every event.
    local bad_manifest
    for bad_manifest in "../Cargo.toml" "crates/../../Cargo.toml" 'Cargo.toml`x`' "a b/Cargo.toml"; do
        rc=0
        run_gate "push" "$bad_manifest" "" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F21 --manifest %s must exit 2, got %d\n' "$bad_manifest" "$rc" >&2; exit 1; }
    done

    SUMMARY_FILE="$saved_summary"
    printf 'rust-advisory-gate.sh --self-test: 26/26 PASS\n'
}

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit 0
fi

[ -n "$EVENT" ] || usage
run_gate "$EVENT" "$MANIFEST" "$BASE_SHA" "$HEAD_SHA" "$ADVISORY_JSON"
