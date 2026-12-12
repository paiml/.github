#!/usr/bin/env bash
# rust-advisory-andon.sh: R357 §2 / FS-1736 rolling RustSec advisory tracker.
#
# Policy (R357 §2):
#   - Scans the default branch with `cargo deny --manifest-path <manifest> --locked --format json check advisories`
#     with ZERO advisory-id ignores, ZERO --skip, and ZERO `|| true`.
#   - Opens ONE rolling tracker issue per repo titled:
#       ADVISORY ANDON: <repo> rustsec tracker
#     labelled `advisory-andon` and linking `Part of #<master>` when --master-issue is set.
#     ZERO bare per-advisory tickets are ever created.
#   - When new (RUSTSEC-id|crate@version) keys appear that are not yet recorded in the open
#     tracker issue body or comments, posts ONE deduplicated comment listing the new advisories
#     and exact `cargo update -p <crate>` remediation commands.
#   - Fails closed (exit 75) on missing tools, malformed JSON, or GitHub API failures.
#
# Usage:
#   rust-advisory-andon.sh --repo <repo> [--manifest Cargo.toml] [--master-issue <#N|N>] \
#     [--advisory-json FILE] [--keys-file FILE] [--gh BIN] [--cargo-deny ABS_BIN]
#   rust-advisory-andon.sh --self-test
#   cargo-deny runs by absolute path (--cargo-deny, else cargo-deny on PATH) from a neutral CWD, so
#   the checkout's rust-toolchain file and .cargo/config cannot replace cargo, rustc or cargo-deny.
set -euo pipefail

CANT=75
REPO_NAME="${GITHUB_REPOSITORY:-}"
MANIFEST="Cargo.toml"
MASTER_ISSUE=""
ADVISORY_JSON=""
KEYS_FILE=""
GH_BIN="${GH:-gh}"
CARGO_DENY_BIN=""
SELF_TEST=0
_TMP_DIR=""
_SELFTEST_DIR=""

usage() {
    printf 'usage: %s --repo <repo> [--manifest Cargo.toml] [--master-issue <#N|N>] [--advisory-json FILE] [--keys-file FILE] [--gh BIN] [--cargo-deny ABS_BIN]\n' "$0" >&2
    exit "$CANT"
}

cleanup_dir() {
    case "${1:-}" in
        /tmp/rust-adv-andon.*) rm -rf "${1:?}" ;;
    esac
}

cleanup() {
    cleanup_dir "${_TMP_DIR:-}"
    case "${_SELFTEST_DIR:-}" in
        /tmp/rust-adv-andon.selftest.*) rm -rf "${_SELFTEST_DIR:?}" ;;
    esac
}
trap cleanup EXIT

while [ $# -gt 0 ]; do
    case "$1" in
        --self-test) SELF_TEST=1; shift ;;
        --repo)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            REPO_NAME="$2"; shift 2 ;;
        --manifest)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            MANIFEST="$2"; shift 2 ;;
        --master-issue)
            [ $# -ge 2 ] || usage
            MASTER_ISSUE="$2"; shift 2 ;;
        --advisory-json)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            ADVISORY_JSON="$2"; shift 2 ;;
        --keys-file)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            KEYS_FILE="$2"; shift 2 ;;
        --gh)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            GH_BIN="$2"; shift 2 ;;
        --cargo-deny)
            [ $# -ge 2 ] && [ -n "${2:-}" ] || usage
            CARGO_DENY_BIN="$2"; shift 2 ;;
        *) usage ;;
    esac
done

# --- trusted measurement tools (identical in rust-advisory-gate.sh) ---------------------------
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

# Normalize master_issue to "#<N>" or "<owner>/<repo>#<N>". Empty string stays empty.
normalize_master_issue() {
    local raw="$1"
    if [ -z "$raw" ]; then
        printf ''
        return 0
    fi
    if [[ "$raw" =~ ^[0-9]+$ ]]; then
        printf '#%s' "$raw"
        return 0
    fi
    if [[ "$raw" =~ ^#[0-9]+$ ]]; then
        printf '%s' "$raw"
        return 0
    fi
    if [[ "$raw" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[0-9]+$ ]]; then
        printf '%s' "$raw"
        return 0
    fi
    printf 'COULD-NOT-CHECK: invalid --master-issue value: %s\n' "$raw" >&2
    return "$CANT"
}

# Parse cargo-deny NDJSON advisory stream into sorted unique "RUSTSEC-ID|crate@version" lines.
extract_advisories() {
    local json_file="$1"
    local out_file="$2"
    if [ ! -f "$json_file" ]; then
        printf 'COULD-NOT-CHECK: advisory JSON file not found: %s\n' "$json_file" >&2
        return "$CANT"
    fi
    if ! jq -s 'type == "array"' "$json_file" >/dev/null 2>&1; then
        printf 'COULD-NOT-CHECK: malformed advisory JSON in %s\n' "$json_file" >&2
        return "$CANT"
    fi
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
        printf 'COULD-NOT-CHECK: %d advisory diagnostic(s) missing advisory.id or graphs/Krate version in %s\n' "$bad_diag" "$json_file" >&2
        return "$CANT"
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

# Format advisory list and exact cargo update remediation commands from a keys file.
format_advisory_section() {
    local keys_path="$1"
    local manifest_path="${2:-Cargo.toml}"
    local specs manifest_flag=""
    if [ -n "$manifest_path" ] && [ "$manifest_path" != "Cargo.toml" ]; then
        manifest_flag="--manifest-path ${manifest_path} "
    fi
    printf '### Advisories\n\n'
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        printf -- '- `%s`\n' "$key"
    done < "$keys_path"
    printf '\n### Remediation commands\n\n```bash\n'
    specs=$(awk -F'|' 'NF >= 2 && $2 != "" { print $2 }' "$keys_path" | LC_ALL=C sort -u)
    while IFS= read -r pkg_spec; do
        [ -n "$pkg_spec" ] || continue
        printf 'cargo update %s-p %s\n' "$manifest_flag" "$pkg_spec"
    done <<< "$specs"
    printf '```\n'
}

ensure_andon_label() {
    local gh_cmd="$1"
    local labels=""
    if labels=$("$gh_cmd" label list --search advisory-andon --json name --jq '.[].name' 2>/dev/null); then
        if grep -qxF -- "advisory-andon" <<< "$labels"; then
            return 0
        fi
    fi
    if ! "$gh_cmd" label create advisory-andon --color B60205 --description "R357 RustSec advisory tracker" >/dev/null 2>&1; then
        # Label may already exist (race) or stub gh; issue list below enforces auth/connectivity.
        return 0
    fi
}

run_andon() {
    local repo="$1"
    local manifest="$2"
    local master_raw="$3"
    local adv_json="$4"
    local keys_in="$5"
    local gh_cmd="$6"
    local deny_override="${7:-}"
    local master_ref="" tracker_title raw_json raw_err adv_keys new_keys
    local total_adv new_count rc=0 issues_json existing_num existing_text
    local body comment_body section key

    if [ -z "$repo" ]; then
        printf 'COULD-NOT-CHECK: --repo is required (or set GITHUB_REPOSITORY)\n' >&2
        return "$CANT"
    fi
    # The manifest is measured by cargo-deny AND written into the tracker issue: a plain repo-relative
    # path only, so neither the scan nor the issue text can reach outside the checkout.
    case "$manifest" in
        ''|/*|..|../*|*/..|*/../*|*[!A-Za-z0-9._/-]*)
            printf 'COULD-NOT-CHECK: --manifest must be a repo-relative path of [A-Za-z0-9._/-] without .., got: %s\n' "$manifest" >&2
            return "$CANT" ;;
    esac
    command -v jq >/dev/null 2>&1 || { printf 'COULD-NOT-CHECK: jq not found on PATH\n' >&2; return "$CANT"; }
    master_ref=$(normalize_master_issue "$master_raw") || return "$CANT"

    _TMP_DIR=$(mktemp -d /tmp/rust-adv-andon.XXXXXX)
    local _this_tmp="$_TMP_DIR"
    local raw_out="$_this_tmp/deny.out"
    local empty_cfg="$_this_tmp/deny-empty.toml"
    raw_json="$_this_tmp/deny.jsonl"
    raw_err="$_this_tmp/deny.err"
    adv_keys="$_this_tmp/advisories.keys"
    new_keys="$_this_tmp/new.keys"

    if [ -n "$keys_in" ]; then
        [ -f "$keys_in" ] || { printf 'COULD-NOT-CHECK: keys file not found: %s\n' "$keys_in" >&2; cleanup_dir "$_this_tmp"; return "$CANT"; }
        awk 'NF > 0 { print }' "$keys_in" | LC_ALL=C sort -u > "$adv_keys"
    elif [ -n "$adv_json" ]; then
        if [ ! -f "$adv_json" ] || [ ! -r "$adv_json" ]; then
            printf 'COULD-NOT-CHECK: advisory JSON file not found or unreadable: %s\n' "$adv_json" >&2
            cleanup_dir "$_this_tmp"
            return "$CANT"
        fi
        cat < "$adv_json" > "$raw_json"
        if ! extract_advisories "$raw_json" "$adv_keys"; then
            cleanup_dir "$_this_tmp"
            return "$CANT"
        fi
    else
        [ -f "$manifest" ] || { printf 'COULD-NOT-CHECK: manifest not found: %s\n' "$manifest" >&2; cleanup_dir "$_this_tmp"; return "$CANT"; }
        local repo_abs manifest_abs neutral="$_this_tmp/neutral"
        mkdir -p "$neutral"
        repo_abs=$(pwd -P)
        manifest_abs="$repo_abs/$manifest"
        if ! resolve_trusted_tools "$neutral" "$repo_abs" "$deny_override" 1; then
            cleanup_dir "$_this_tmp"
            return "$CANT"
        fi
        printf '[advisories]\nignore = []\n' > "$empty_cfg"
        # Nothing from the checkout chooses the binaries: cargo-deny runs by absolute path from a neutral
        # CWD (no rust-toolchain file, no .cargo/config alias or rustc-wrapper is discovered there) with
        # CARGO/RUSTC pinned to the trusted toolchain and the rustc wrappers cleared.
        # cargo-deny --format json writes NDJSON diagnostics to stderr; --all-features covers optional deps; --config belongs to `check`.
        if run_trusted "$neutral" "$T_DENY" --manifest-path "$manifest_abs" --locked --all-features --format json check --config "$empty_cfg" advisories >"$raw_out" 2>"$raw_json"; then
            rc=0
        else
            rc=$?
        fi
        case "$rc" in
            0|1) ;;
            *)
                printf 'COULD-NOT-CHECK: cargo deny exited %d\n' "$rc" >&2
                cat "$raw_json" "$raw_out" >&2
                cleanup_dir "$_this_tmp"
                return "$CANT"
                ;;
        esac
        if [ "$rc" -eq 1 ] && [ ! -s "$raw_json" ]; then
            printf 'COULD-NOT-CHECK: cargo deny exited 1 with empty JSON output on stderr\n' >&2
            cat "$raw_out" >&2
            cleanup_dir "$_this_tmp"
            return "$CANT"
        fi
        if ! extract_advisories "$raw_json" "$adv_keys"; then
            cleanup_dir "$_this_tmp"
            return "$CANT"
        fi
    fi

    total_adv=$(wc -l < "$adv_keys" | tr -d ' ')
    if [ "$rc" -eq 1 ] && [ "$total_adv" -eq 0 ]; then
        printf 'COULD-NOT-CHECK: cargo deny exited 1 with 0 extracted advisory diagnostics (tool/db/locked error)\n' >&2
        cat "$raw_json" "$raw_out" >&2
        cleanup_dir "$_this_tmp"
        return "$CANT"
    fi
    printf 'findings on the default branch (%s): %s\n' "$repo" "$total_adv"
    if [ "$total_adv" -eq 0 ]; then
        cleanup_dir "$_this_tmp"
        return 0
    fi

    tracker_title="ADVISORY ANDON: ${repo} rustsec tracker"
    ensure_andon_label "$gh_cmd"

    # Use paginated REST API directly (no search-index lag, no 500-issue cap). gh rejects --slurp
    # together with --jq, so the page array is flattened by jq outside gh.
    local pages_json
    if ! pages_json=$("$gh_cmd" api --paginate --slurp "repos/:owner/:repo/issues?labels=advisory-andon&state=open&per_page=100"); then
        printf 'COULD-NOT-CHECK: gh api issue list failed\n' >&2
        cleanup_dir "$_this_tmp"
        return "$CANT"
    fi
    if ! issues_json=$(jq -c 'if type == "array" and all(.[]; type == "array") then add // [] | map(select(.pull_request == null) | {number, title, body}) else error("not an array of pages") end' <<< "$pages_json"); then
        printf 'COULD-NOT-CHECK: gh api issue list returned JSON that is not an array of pages\n' >&2
        cleanup_dir "$_this_tmp"
        return "$CANT"
    fi
    if ! jq -e 'type == "array"' <<< "$issues_json" >/dev/null 2>&1; then
        printf 'COULD-NOT-CHECK: gh issue list returned non-array JSON\n' >&2
        cleanup_dir "$_this_tmp"
        return "$CANT"
    fi

    existing_num=$(jq -r --arg t "$tracker_title" 'map(select(.title == $t)) | .[0].number // empty' <<< "$issues_json")

    if [ -z "$existing_num" ]; then
        section=$(format_advisory_section "$adv_keys" "$manifest")
        body="Rolling RustSec advisory tracker for \`${repo}\` (R357 / FS-1736). It blocks no PR or main build: remediate by bumping affected dependencies in a normal PR."
        if [ -n "$master_ref" ]; then
            body="${body}"$'\n\n'"Part of ${master_ref}"
        fi
        body="${body}"$'\n\n'"${section}"
        if ! "$gh_cmd" issue create --label advisory-andon --title "$tracker_title" --body "$body" >/dev/null; then
            printf 'COULD-NOT-CHECK: gh issue create failed for %s\n' "$tracker_title" >&2
            cleanup_dir "$_this_tmp"
            return "$CANT"
        fi
        printf 'andon tracker opened: %s (%s advisories)\n' "$tracker_title" "$total_adv"
        cleanup_dir "$_this_tmp"
        return 0
    fi

    local existing_body comments_text
    existing_body=$(jq -r --arg t "$tracker_title" '
        map(select(.title == $t)) | .[0].body // ""
    ' <<< "$issues_json")
    if ! comments_text=$("$gh_cmd" api --paginate "repos/:owner/:repo/issues/${existing_num}/comments" --jq '.[].body'); then
        printf 'COULD-NOT-CHECK: gh api --paginate failed for issue #%s comments\n' "$existing_num" >&2
        cleanup_dir "$_this_tmp"
        return "$CANT"
    fi
    existing_text="${existing_body}"$'\n'"${comments_text}"

    : > "$new_keys"
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        # Match backtick-delimited key so foo@1.0.1 never falsely matches foo@1.0.10.
        if ! grep -qF -- "\`${key}\`" <<< "$existing_text"; then
            printf '%s\n' "$key" >> "$new_keys"
        fi
    done < "$adv_keys"

    new_count=$(wc -l < "$new_keys" | tr -d ' ')
    if [ "$new_count" -eq 0 ]; then
        printf 'andon tracker #%s already up to date (0 new advisories)\n' "$existing_num"
        cleanup_dir "$_this_tmp"
        return 0
    fi

    section=$(format_advisory_section "$new_keys" "$manifest")
    comment_body="New RustSec advisory finding(s) detected on \`${repo}\` default branch:"
    if [ -n "$master_ref" ]; then
        comment_body="${comment_body}"$'\n\n'"Part of ${master_ref}"
    fi
    comment_body="${comment_body}"$'\n\n'"${section}"

    if ! "$gh_cmd" issue comment "$existing_num" --body "$comment_body" >/dev/null; then
        printf 'COULD-NOT-CHECK: gh issue comment failed for #%s\n' "$existing_num" >&2
        cleanup_dir "$_this_tmp"
        return "$CANT"
    fi
    printf 'andon tracker #%s updated (%s new advisories)\n' "$existing_num" "$new_count"
    cleanup_dir "$_this_tmp"
    return 0
}

run_self_test() {
    local st_dir state_file calls_file stub_gh adv1 adv2 rc=0
    st_dir=$(mktemp -d /tmp/rust-adv-andon.selftest.XXXXXX)
    _SELFTEST_DIR="$st_dir"
    state_file="$st_dir/issues.json"
    calls_file="$st_dir/gh.calls"
    stub_gh="$st_dir/gh"
    printf '[]\n' > "$state_file"
    : > "$calls_file"

    cat > "$stub_gh" <<'STUB_EOF'
#!/usr/bin/env bash
set -euo pipefail
state="${STUB_GH_STATE:?}"
calls="${STUB_GH_CALLS:?}"
printf '%s\n' "$*" >> "$calls"
# Real gh (2.x) flag rules: `api --slurp` is rejected with --jq/--template and without --paginate;
# --slurp prints an ARRAY OF PAGES. Without --paginate only the first page (100 items) comes back.
if [ "${1:-}" = "api" ]; then
    shift
    slurp=0; paginate=0; filter=0; jq_expr=""; endpoint=""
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
            if [ "$paginate" -eq 1 ]; then
                jq -r --argjson n "$num" 'map(select(.number == $n)) | .[0].comments[]?.body // empty' "$state"
            else
                jq -r --argjson n "$num" 'map(select(.number == $n)) | .[0].comments[:100][]?.body // empty' "$state"
            fi
            ;;
        */issues\?*)
            if [ -n "${STUB_GH_FAIL_LIST:-}" ]; then
                exit 1
            fi
            [ "$filter" -eq 0 ] || { printf 'stub gh: issue listing must be filtered by jq outside gh\n' >&2; exit 2; }
            if [ -n "${STUB_GH_BAD_PAGES:-}" ]; then
                printf '%s\n' "$STUB_GH_BAD_PAGES"
            elif [ "$slurp" -eq 1 ]; then
                # STUB_GH_PAGE_SIZE splits the open issues into pages, as GitHub does at per_page.
                jq -c --argjson n "${STUB_GH_PAGE_SIZE:-100}" \
                    '. as $a | [range(0; ([1, (($a | length) / $n | ceil)] | max)) as $i | $a[($i * $n):(($i + 1) * $n)]]' "$state"
            else
                cat "$state"
            fi
            ;;
        *) printf 'stub gh: unexpected api endpoint: %s\n' "$endpoint" >&2; exit 2 ;;
    esac
    exit 0
fi
cmd="${1:-} ${2:-}"
case "$cmd" in
    "label list")
        if [ -n "${STUB_GH_NO_LABEL:-}" ]; then
            printf ''
        else
            printf 'advisory-andon\n'
        fi
        exit 0
        ;;
    "label create")
        exit 0
        ;;
    "issue list")
        if [ -n "${STUB_GH_FAIL_LIST:-}" ]; then
            exit 1
        fi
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
        printf 'https://github.com/paiml/demo/issues/%s\n' "$next_num"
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
    chmod +x "$stub_gh"

    adv1="$st_dir/adv1.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0001","package":"demo-vuln"},"graphs":[{"Krate":{"name":"demo-vuln","version":"0.1.0"}}]}}\n' > "$adv1"

    adv2="$st_dir/adv2.jsonl"
    cat "$adv1" > "$adv2"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0002","package":"other-vuln"},"graphs":[{"Krate":{"name":"other-vuln","version":"0.2.0"}}]}}\n' >> "$adv2"

    # Run 1: creates ONE rolling tracker issue referencing Part of #42 and cargo update -p demo-vuln
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv1" "" "$stub_gh" >/dev/null
    [ "$(jq 'length' "$state_file")" -eq 1 ] || { printf 'self-test FAIL: expected 1 issue after run 1\n' >&2; exit 1; }
    [ "$(jq -r '.[0].title' "$state_file")" = "ADVISORY ANDON: demo-repo rustsec tracker" ] || { printf 'self-test FAIL: wrong tracker title\n' >&2; exit 1; }
    jq -r '.[0].body' "$state_file" | grep -qF "Part of #42" || { printf 'self-test FAIL: missing Part of #42\n' >&2; exit 1; }
    jq -r '.[0].body' "$state_file" | grep -qF "cargo update -p demo-vuln@0.1.0" || { printf 'self-test FAIL: missing cargo update -p demo-vuln@0.1.0\n' >&2; exit 1; }

    # Run 2: same advisory -> ZERO new issues, ZERO duplicate comments
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv1" "" "$stub_gh" >/dev/null
    [ "$(jq 'length' "$state_file")" -eq 1 ] || { printf 'self-test FAIL: run 2 created duplicate issue\n' >&2; exit 1; }
    [ "$(jq '.[0].comments | length' "$state_file")" -eq 0 ] || { printf 'self-test FAIL: run 2 posted duplicate comment\n' >&2; exit 1; }

    # Run 3: new advisory appears -> ZERO new issues, ONE deduplicated comment naming ONLY the new advisory
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv2" "" "$stub_gh" >/dev/null
    [ "$(jq 'length' "$state_file")" -eq 1 ] || { printf 'self-test FAIL: run 3 created new issue instead of commenting\n' >&2; exit 1; }
    [ "$(jq '.[0].comments | length' "$state_file")" -eq 1 ] || { printf 'self-test FAIL: run 3 did not post 1 comment\n' >&2; exit 1; }
    jq -r '.[0].comments[0].body' "$state_file" | grep -qF "RUSTSEC-9999-0002|other-vuln@0.2.0" || { printf 'self-test FAIL: comment missing new advisory\n' >&2; exit 1; }
    jq -r '.[0].comments[0].body' "$state_file" | grep -qF "cargo update -p other-vuln@0.2.0" || { printf 'self-test FAIL: comment missing cargo update -p other-vuln@0.2.0\n' >&2; exit 1; }
    if jq -r '.[0].comments[0].body' "$state_file" | grep -qF "RUSTSEC-9999-0001"; then
        printf 'self-test FAIL: comment duplicated already-tracked advisory\n' >&2
        exit 1
    fi

    # Run 4: prefix version dedup (1.0.10 recorded must NOT mask 1.0.1)
    local adv_prefix1 adv_prefix2
    adv_prefix1="$st_dir/adv_prefix1.jsonl"
    adv_prefix2="$st_dir/adv_prefix2.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0003","package":"prefix-vuln"},"graphs":[{"Krate":{"name":"prefix-vuln","version":"1.0.10"}}]}}\n' > "$adv_prefix1"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0003","package":"prefix-vuln"},"graphs":[{"Krate":{"name":"prefix-vuln","version":"1.0.1"}}]}}\n' > "$adv_prefix2"
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv_prefix1" "" "$stub_gh" >/dev/null
    [ "$(jq '.[0].comments | length' "$state_file")" -eq 2 ] || { printf 'self-test FAIL: run 4a did not record 1.0.10\n' >&2; exit 1; }
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv_prefix2" "" "$stub_gh" >/dev/null
    [ "$(jq '.[0].comments | length' "$state_file")" -eq 3 ] || { printf 'self-test FAIL: run 4b masked 1.0.1 behind 1.0.10\n' >&2; exit 1; }
    jq -r '.[0].comments[2].body' "$state_file" | grep -qF '`RUSTSEC-9999-0003|prefix-vuln@1.0.1`' || { printf 'self-test FAIL: run 4b missing 1.0.1 key\n' >&2; exit 1; }

    # Run 5: gh issue list failure -> fail closed (exit 75), no issue created
    if STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" STUB_GH_FAIL_LIST=1 \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv1" "" "$stub_gh" >/dev/null 2>&1; then
        rc=0
    else
        rc=$?
    fi
    [ "$rc" -eq "$CANT" ] || { printf 'self-test FAIL: expected exit %d on gh failure, got %d\n' "$CANT" "$rc" >&2; exit 1; }

    # Run 6: normalize_master_issue accepts owner/repo#N and rejects invalid values (exit 75)
    local norm_ok
    norm_ok=$(normalize_master_issue "paiml/infra#123")
    [ "$norm_ok" = "paiml/infra#123" ] || { printf 'self-test FAIL: owner/repo#N normalization failed: %s\n' "$norm_ok" >&2; exit 1; }
    rc=0
    normalize_master_issue "not-a-ticket" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq "$CANT" ] || { printf 'self-test FAIL: invalid --master-issue must exit %d, got %d\n' "$CANT" "$rc" >&2; exit 1; }

    # Run 7: missing graphs in diagnostic -> fail closed (exit 75)
    local adv_nographs="$st_dir/nographs.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0008","package":"demo-vuln"}}}\n' > "$adv_nographs"
    rc=0
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv_nographs" "" "$stub_gh" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq "$CANT" ] || { printf 'self-test FAIL: missing graphs must exit %d, got %d\n' "$CANT" "$rc" >&2; exit 1; }

    # Run 8: missing --advisory-json -> fail closed (exit 75), never exit 1
    rc=0
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$st_dir/missing.jsonl" "" "$stub_gh" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq "$CANT" ] || { printf 'self-test FAIL: missing advisory-json must exit %d, got %d\n' "$CANT" "$rc" >&2; exit 1; }

    # Run 9: >100 paginated comments deduplication (key present in comment #105 is NOT re-posted; verify --paginate was used)
    : > "$calls_file"
    local tmp_big="${state_file}.big"
    jq '.[0].comments = ([range(1; 105) | {body: "filler comment"}] + [{body: "- `RUSTSEC-9999-0105|deep-vuln@1.0.5`"}])' "$state_file" > "$tmp_big"
    mv "$tmp_big" "$state_file"
    local adv_deep="$st_dir/adv_deep.jsonl"
    printf '{"type":"diagnostic","fields":{"advisory":{"id":"RUSTSEC-9999-0105","package":"deep-vuln"},"graphs":[{"Krate":{"name":"deep-vuln","version":"1.0.5"}}]}}\n' > "$adv_deep"
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv_deep" "" "$stub_gh" >/dev/null
    [ "$(jq '.[0].comments | length' "$state_file")" -eq 105 ] || { printf 'self-test FAIL: run 9 duplicated key present in comment #105\n' >&2; exit 1; }
    grep -qF 'api --paginate' "$calls_file" || { printf 'self-test FAIL: run 9 did not call gh api --paginate\n' >&2; exit 1; }

    # Run 10: non-root manifest emits --manifest-path and exact crate@version remediation command
    local sub_keys="$st_dir/sub.keys"
    printf 'RUSTSEC-9999-0010|multi-ver@0.1.0\nRUSTSEC-9999-0010|multi-ver@0.2.0\n' > "$sub_keys"
    local sub_sec
    sub_sec=$(format_advisory_section "$sub_keys" "arbiter/Cargo.toml")
    grep -qF 'cargo update --manifest-path arbiter/Cargo.toml -p multi-ver@0.1.0' <<< "$sub_sec" || { printf 'self-test FAIL: run 10 missing manifest-path + version 0.1.0\n' >&2; exit 1; }
    grep -qF 'cargo update --manifest-path arbiter/Cargo.toml -p multi-ver@0.2.0' <<< "$sub_sec" || { printf 'self-test FAIL: run 10 missing manifest-path + version 0.2.0\n' >&2; exit 1; }

    # Run 11: missing advisory-andon label triggers gh label create
    : > "$calls_file"
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" STUB_GH_NO_LABEL=1 \
        ensure_andon_label "$stub_gh"
    grep -qF 'label create advisory-andon' "$calls_file" || { printf 'self-test FAIL: run 11 did not create missing advisory-andon label\n' >&2; exit 1; }

    # Run 12: the stub rejects what real gh rejects, so it can never again hide an invalid flag pair.
    rc=0
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        "$stub_gh" api --paginate --slurp 'repos/:owner/:repo/issues?state=open' --jq '.' >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || { printf 'self-test FAIL: run 12 stub gh accepted --slurp with --jq\n' >&2; exit 1; }
    rc=0
    STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
        "$stub_gh" api --slurp 'repos/:owner/:repo/issues?state=open' >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || { printf 'self-test FAIL: run 12 stub gh accepted --slurp without --paginate\n' >&2; exit 1; }

    # Run 13: the tracker sits on page 2 of the open advisory-andon issues (gh --paginate --slurp
    # returns several pages). Every page is read: no duplicate tracker, no duplicate comment.
    local paged_state="$st_dir/paged-state.json" before_issues before_comments
    printf '[]\n' > "$paged_state"
    STUB_GH_STATE="$paged_state" STUB_GH_CALLS="$calls_file" \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv2" "" "$stub_gh" >/dev/null
    jq '[{number: 900, title: "unrelated a", body: "", comments: []},
         {number: 901, title: "unrelated b", body: "", comments: []}] + .' "$paged_state" > "$paged_state.tmp"
    mv "$paged_state.tmp" "$paged_state"
    before_issues=$(jq 'length' "$paged_state")
    before_comments=$(jq '[.[].comments | length] | add' "$paged_state")
    STUB_GH_STATE="$paged_state" STUB_GH_CALLS="$calls_file" STUB_GH_PAGE_SIZE=2 \
        "$stub_gh" api --paginate --slurp 'repos/:owner/:repo/issues?state=open' | jq -e 'length >= 2' >/dev/null \
        || { printf 'self-test FAIL: run 13 stub did not split the issues into pages\n' >&2; exit 1; }
    STUB_GH_STATE="$paged_state" STUB_GH_CALLS="$calls_file" STUB_GH_PAGE_SIZE=2 \
        run_andon "demo-repo" "Cargo.toml" "#42" "$adv2" "" "$stub_gh" >/dev/null
    [ "$(jq 'length' "$paged_state")" -eq "$before_issues" ] || { printf 'self-test FAIL: run 13 tracker on page 2 was not found; a duplicate tracker was opened\n' >&2; exit 1; }
    [ "$(jq '[.[].comments | length] | add' "$paged_state")" -eq "$before_comments" ] || { printf 'self-test FAIL: run 13 tracker on page 2 got a duplicate comment\n' >&2; exit 1; }

    # Run 14: a listing that is not an array of pages (an error object, or a bare issue array) is
    # COULD-NOT-CHECK (75); nothing is created from a listing that was not measured.
    local bad_pages
    for bad_pages in '{"message":"Bad credentials"}' '[{"number":1,"title":"x"}]' 'null' '[{}]'; do
        before_issues=$(jq 'length' "$state_file")
        rc=0
        STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" STUB_GH_BAD_PAGES="$bad_pages" \
            run_andon "demo-repo" "Cargo.toml" "#42" "$adv2" "" "$stub_gh" >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq "$CANT" ] || { printf 'self-test FAIL: run 14 listing %s must exit %d, got %d\n' "$bad_pages" "$CANT" "$rc" >&2; exit 1; }
        [ "$(jq 'length' "$state_file")" -eq "$before_issues" ] || { printf 'self-test FAIL: run 14 created an issue from an unmeasured listing\n' >&2; exit 1; }
    done

    # Run 15: --manifest is a plain repo-relative path (it is scanned and echoed into the issue).
    local bad_manifest
    for bad_manifest in "/etc/Cargo.toml" "../Cargo.toml" "a/../../Cargo.toml" 'Cargo.toml`x`' "a b/Cargo.toml"; do
        rc=0
        STUB_GH_STATE="$state_file" STUB_GH_CALLS="$calls_file" \
            run_andon "demo-repo" "$bad_manifest" "#42" "$adv2" "" "$stub_gh" >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq "$CANT" ] || { printf 'self-test FAIL: run 15 --manifest %s must exit %d, got %d\n' "$bad_manifest" "$CANT" "$rc" >&2; exit 1; }
    done

    printf 'rust-advisory-andon.sh --self-test: 15/15 PASS\n'
}

if [ "$SELF_TEST" -eq 1 ]; then
    run_self_test
    exit 0
fi

run_andon "$REPO_NAME" "$MANIFEST" "$MASTER_ISSUE" "$ADVISORY_JSON" "$KEYS_FILE" "$GH_BIN" "$CARGO_DENY_BIN"
