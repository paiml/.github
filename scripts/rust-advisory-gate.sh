#!/usr/bin/env bash
# rust-advisory-gate.sh: R357 / FS-1736 shared Rust advisory gate.
#
# Policy (R357):
#   - Runs `cargo deny --manifest-path <manifest> --locked --format json check advisories`
#     with ZERO advisory-id ignores, ZERO --skip, and ZERO `|| true`.
#   - On push (main), merge_group, or workflow_dispatch: WARN on advisories (exit 0).
#   - On pull_request: FAIL (exit 1) ONLY when the PR's own Cargo.lock diff adds or
#     bumps into an affected (crate, version). Otherwise WARN (exit 0).
#   - Fails closed (exit 2) on missing tools, invalid JSON, or unreadable Cargo.lock.
#
# Usage:
#   rust-advisory-gate.sh --event <push|merge_group|pull_request|workflow_dispatch> \
#     [--manifest Cargo.toml] [--base-sha SHA] [--head-sha SHA] \
#     [--advisory-json FILE] [--summary FILE]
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
SELF_TEST=0
_TMP_DIR=""
_SELFTEST_DIR=""

usage() {
    printf 'usage: %s --event <push|merge_group|pull_request|workflow_dispatch> [--manifest Cargo.toml] [--base-sha SHA] [--head-sha SHA] [--advisory-json FILE]\n' "$0" >&2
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
        *) usage ;;
    esac
done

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
    local lock_dir lock_file base_pairs head_pairs added_pairs
    local pr_introduced=0 pre_existing=0 id="" pkgver=""

    case "$ev" in
        push|merge_group|pull_request|workflow_dispatch) ;;
        *) printf 'FAIL: unsupported --event %s\n' "$ev" >&2; return 2 ;;
    esac

    _TMP_DIR=$(mktemp -d /tmp/rust-adv-gate.XXXXXX)
    local _this_tmp="$_TMP_DIR"
    local raw_out="$_this_tmp/deny.out"
    local empty_cfg="$_this_tmp/deny-empty.toml"
    raw_json="$_this_tmp/deny.jsonl"
    raw_err="$_this_tmp/deny.err"
    adv_keys="$_this_tmp/advisories.keys"

    if [ -n "$adv_json" ]; then
        if [ ! -f "$adv_json" ] || [ ! -r "$adv_json" ]; then
            printf 'FAIL: advisory JSON file not found or unreadable: %s\n' "$adv_json" >&2
            cleanup_dir "$_this_tmp"
            return 2
        fi
        cat < "$adv_json" > "$raw_json"
    else
        command -v cargo >/dev/null 2>&1 || { printf 'FAIL: cargo not found on PATH\n' >&2; cleanup_dir "$_this_tmp"; return 2; }
        command -v cargo-deny >/dev/null 2>&1 || { printf 'FAIL: cargo-deny not found on PATH\n' >&2; cleanup_dir "$_this_tmp"; return 2; }
        command -v jq >/dev/null 2>&1 || { printf 'FAIL: jq not found on PATH\n' >&2; cleanup_dir "$_this_tmp"; return 2; }
        [ -f "$repo_dir/$manifest" ] || { printf 'FAIL: manifest not found: %s\n' "$repo_dir/$manifest" >&2; cleanup_dir "$_this_tmp"; return 2; }
        # Ephemeral empty-ignore config ensures no repo deny.toml can allowlist/hide an advisory ID (R357 §4).
        printf '[advisories]\nignore = []\n' > "$empty_cfg"
        # cargo-deny --format json writes NDJSON diagnostics to stderr; --all-features covers optional deps; --config belongs to `check`.
        if cargo deny --manifest-path "$repo_dir/$manifest" --locked --all-features --format json check --config "$empty_cfg" advisories >"$raw_out" 2>"$raw_json"; then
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
    case "$manifest" in
        /*)
            printf 'FAIL: --manifest must be a repo-relative path, got: %s\n' "$manifest" >&2
            cleanup_dir "$_this_tmp"
            return 2
            ;;
    esac
    # Resolve Cargo's workspace-root Cargo.lock (nearest ancestor with [workspace] in Cargo.toml, matching Cargo),
    # falling back to the nearest Cargo.lock if no ancestor declares [workspace].
    lock_dir=$(dirname "$manifest")
    local ws_dir="" nearest_lock="" cur_dir="$lock_dir" next_dir=""
    while true; do
        local candidate_toml candidate_lock
        if [ "$cur_dir" = "." ] || [ "$cur_dir" = "/" ] || [ -z "$cur_dir" ]; then
            candidate_toml="Cargo.toml"
            candidate_lock="Cargo.lock"
        else
            candidate_toml="$cur_dir/Cargo.toml"
            candidate_lock="$cur_dir/Cargo.lock"
        fi
        if [ -z "$ws_dir" ] && [ -f "$repo_dir/$candidate_toml" ] && grep -qE '^[[:space:]]*\[workspace\]' "$repo_dir/$candidate_toml"; then
            ws_dir="$cur_dir"
        fi
        if [ -z "$nearest_lock" ] && [ -f "$repo_dir/$candidate_lock" ]; then
            nearest_lock="$candidate_lock"
        fi
        if [ "$cur_dir" = "." ] || [ "$cur_dir" = "/" ] || [ -z "$cur_dir" ]; then
            break
        fi
        next_dir=$(dirname "$cur_dir")
        [ "$next_dir" != "$cur_dir" ] || break
        cur_dir="$next_dir"
    done
    lock_file=""
    if [ -n "$ws_dir" ]; then
        if [ "$ws_dir" = "." ] || [ "$ws_dir" = "/" ]; then
            [ -f "$repo_dir/Cargo.lock" ] && lock_file="Cargo.lock"
        else
            [ -f "$repo_dir/$ws_dir/Cargo.lock" ] && lock_file="$ws_dir/Cargo.lock"
        fi
    fi
    if [ -z "$lock_file" ]; then
        lock_file="$nearest_lock"
    fi
    [ -n "$lock_file" ] || { printf 'FAIL: Cargo.lock not found for manifest %s in %s\n' "$manifest" "$repo_dir" >&2; cleanup_dir "$_this_tmp"; return 2; }

    base_pairs="$_this_tmp/base.pairs"
    head_pairs="$_this_tmp/head.pairs"
    added_pairs="$_this_tmp/added.pairs"

    if git -C "$repo_dir" cat-file -e "${effective_base}:${lock_file}" 2>/dev/null; then
        git -C "$repo_dir" show "${effective_base}:${lock_file}" | parse_lock_pairs > "$base_pairs"
    else
        : > "$base_pairs"
    fi
    if git -C "$repo_dir" cat-file -e "${head_sha}:${lock_file}" 2>/dev/null; then
        git -C "$repo_dir" show "${head_sha}:${lock_file}" | parse_lock_pairs > "$head_pairs"
    else
        parse_lock_pairs < "$repo_dir/$lock_file" > "$head_pairs"
    fi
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
    mkdir -p "$repo"
    git -C "$repo" init -q
    git -C "$repo" config core.hooksPath /dev/null
    git -C "$repo" config user.email "test@paiml.com"
    git -C "$repo" config user.name "Test"

    printf '[package]\nname = "demo"\nversion = "0.1.0"\n' > "$repo/Cargo.toml"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/Cargo.lock"
    git -C "$repo" add Cargo.toml Cargo.lock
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

    # Synthetic advisory DB diagnostic for RUSTSEC-9999-0001 on demo-vuln@0.1.0
    local adv="$st_dir/adv.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0001","package":"demo-vuln"},"graphs":[{"Krate":{"name":"demo-vuln","version":"0.1.0"}}]}}\n' > "$adv"

    # F1: push (main) with active advisory -> WARN (rc=0)
    run_gate "push" "Cargo.toml" "" "$vuln_sha" "$adv" "$repo" >/dev/null || { printf 'self-test FAIL: F1 push must exit 0\n' >&2; exit 1; }

    # F2: PR with untouched Cargo.lock -> WARN (rc=0)
    run_gate "pull_request" "Cargo.toml" "$vuln_sha" "$vuln_sha" "$adv" "$repo" >/dev/null || { printf 'self-test FAIL: F2 unchanged PR must exit 0\n' >&2; exit 1; }

    # F3: PR adding demo-vuln@0.1.0 -> FAIL (rc=1)
    local rc=0
    run_gate "pull_request" "Cargo.toml" "$base_sha" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F3 PR adding vuln must exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F4: PR bumping demo-vuln@0.1.0 -> 0.1.1 -> PASS/WARN (rc=0)
    run_gate "pull_request" "Cargo.toml" "$vuln_sha" "$fixed_sha" "$adv" "$repo" >/dev/null || { printf 'self-test FAIL: F4 PR fixing vuln must exit 0\n' >&2; exit 1; }

    # F5: Malformed JSON -> fail closed (rc=2)
    local bad="$st_dir/bad.jsonl"
    printf '{not-json\n' > "$bad"
    rc=0
    run_gate "push" "Cargo.toml" "" "$vuln_sha" "$bad" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F5 bad JSON must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F6: Invalid/unavailable base_sha -> fail closed (rc=2), never empty base set
    rc=0
    run_gate "pull_request" "Cargo.toml" "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F6 invalid base_sha must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F7: Advisory diagnostic without graphs/Krate version -> fail closed (rc=2), never crate@unknown
    local nographs="$st_dir/nographs.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0008","package":"demo-vuln"}}}\n' > "$nographs"
    rc=0
    run_gate "pull_request" "Cargo.toml" "$base_sha" "$vuln_sha" "$nographs" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F7 missing graphs must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F8: Missing --advisory-json file -> fail closed (rc=2), never rc=1
    rc=0
    run_gate "pull_request" "Cargo.toml" "$base_sha" "$vuln_sha" "$st_dir/does-not-exist.jsonl" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || { printf 'self-test FAIL: F8 missing advisory-json must exit 2, got %d\n' "$rc" >&2; exit 1; }

    # F9: Workspace member manifest (crates/sub/Cargo.toml) resolves root Cargo.lock
    mkdir -p "$repo/crates/sub"
    printf '[package]\nname = "sub"\nversion = "0.1.0"\n' > "$repo/crates/sub/Cargo.toml"
    rc=0
    run_gate "pull_request" "crates/sub/Cargo.toml" "$base_sha" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F9 workspace member manifest must resolve root Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F10: Absolute --manifest path fails closed (rc=2) without looping
    rc=0
    run_gate "pull_request" "/nonexistent/Cargo.toml" "$base_sha" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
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
    run_gate "pull_request" "Cargo.toml" "$fixed_sha" "$pr_from_vuln_sha" "$adv" "$repo" >/dev/null || { printf 'self-test FAIL: F12 non-merge PR with advanced base must use merge-base and exit 0\n' >&2; exit 1; }

    # F13: Workspace member with stale local Cargo.lock resolves workspace-root Cargo.lock (exits 1 when root adds vuln)
    git -C "$repo" checkout -q "$vuln_sha"
    printf '[workspace]\nmembers = ["crates/sub"]\n' > "$repo/Cargo.toml"
    mkdir -p "$repo/crates/sub"
    printf '[package]\nname = "sub"\nversion = "0.1.0"\n' > "$repo/crates/sub/Cargo.toml"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/crates/sub/Cargo.lock"
    rc=0
    run_gate "pull_request" "crates/sub/Cargo.toml" "$base_sha" "$vuln_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F13 workspace member with stale local Cargo.lock must diff workspace-root Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F14: Advisory diagnostic with empty advisory.id fails closed (rc=2)
    local noid="$st_dir/noid.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"","package":"demo-vuln"},"graphs":[{"Krate":{"name":"demo-vuln","version":"0.1.0"}}]}}\n' > "$noid"
    rc=0
    run_gate "pull_request" "Cargo.toml" "$base_sha" "$vuln_sha" "$noid" "$repo" >/dev/null 2>&1 || rc=$?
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
    run_gate "pull_request" "Cargo.toml" "$main_adv_sha" "$pr_merged_sha" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F15 PR merging main after adding vuln must exit 1, got %d\n' "$rc" >&2; exit 1; }

    # F16: Nested standalone workspace (arbiter/Cargo.toml with [workspace]) resolves arbiter/Cargo.lock, not outer root Cargo.lock
    git -C "$repo" checkout -q -b nested-ws "$base_sha"
    printf '[workspace]\nmembers = []\n' > "$repo/Cargo.toml"
    mkdir -p "$repo/arbiter"
    printf '[workspace]\nmembers = ["."]\n[package]\nname = "arbiter"\nversion = "0.1.0"\n' > "$repo/arbiter/Cargo.toml"
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n' > "$repo/arbiter/Cargo.lock"
    git -C "$repo" add Cargo.toml arbiter/Cargo.toml arbiter/Cargo.lock
    git -C "$repo" commit -q -m "nested workspace base"
    local nested_base
    nested_base=$(git -C "$repo" rev-parse HEAD)
    printf '[[package]]\nname = "foo"\nversion = "1.0.0"\n\n[[package]]\nname = "demo-vuln"\nversion = "0.1.0"\n' > "$repo/arbiter/Cargo.lock"
    git -C "$repo" add arbiter/Cargo.lock
    git -C "$repo" commit -q -m "nested workspace adds vuln"
    local nested_head
    nested_head=$(git -C "$repo" rev-parse HEAD)
    rc=0
    run_gate "pull_request" "arbiter/Cargo.toml" "$nested_base" "$nested_head" "$adv" "$repo" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 1 ] || { printf 'self-test FAIL: F16 nested standalone workspace must diff arbiter/Cargo.lock and exit 1, got %d\n' "$rc" >&2; exit 1; }

    SUMMARY_FILE="$saved_summary"
    printf 'rust-advisory-gate.sh --self-test: 16/16 PASS\n'
}

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit 0
fi

[ -n "$EVENT" ] || usage
run_gate "$EVENT" "$MANIFEST" "$BASE_SHA" "$HEAD_SHA" "$ADVISORY_JSON"
