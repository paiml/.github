#!/usr/bin/env bash
# Falsifier for the ADV-001 advisory gate in sovereign-ci.yml (paiml/infra#3648).
# Usage: test-advisory-gate.sh            case table + end-to-end + mutants, stub scanner (CI)
#        ADV_REAL_DB=<advisory-db checkout> test-advisory-gate.sh
#                                         the same end-to-end legs with the REAL cargo-audit
#                                         and a real advisory-db (local evidence; no network)
#
# Extracts the "Advisory gate (diff-only, pinned advisory-db)" step body from the workflow
# and drives it two ways: sourced (SOV_ADV_LIB=1) for its functions, and executed whole
# against throwaway git repos for the PR / merge_group / push paths. Green requires:
#   - a PR whose lock ADDS a vulnerable crate is RED; an unchanged vulnerable lock is GREEN
#   - every cannot-check shape exits 75 (fail closed), never 0
#   - the positive control fails when the scanner is blind
#   - MUTANT: with the verdict's diff line replaced by `new=""` the case table goes RED
#     (proves this test, and the gate, can fail)
#   - the workflow defaults to diff-only, pins the DB, and checks out with fetch-depth: 0
# shellcheck disable=SC2034 # variables set in subshells are read by the sourced step
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
WF=${ADV_GATE_WF:-.github/workflows/sovereign-ci.yml}
T=$(mktemp -d) || exit 2
trap 'rm -rf "${T:?}"' EXIT
fails=0 oks=0
ok() { oks=$((oks + 1)); echo "ok   $1"; }
bad() { fails=$((fails + 1)); echo "FAIL $1"; }

awk '/- name: Advisory gate \(diff-only, pinned advisory-db\)/{s=1;next} s&&/^      - name:/{exit} s&&/^        run: \|/{r=1;next} r{sub(/^          /,"");print}' "$WF" >"$T/step.sh"
[ -s "$T/step.sh" ] || { echo "FAIL: could not extract the advisory gate step"; exit 2; }
grep -q '# adv-verdict-diff' "$T/step.sh" || { echo "FAIL: mutant marker '# adv-verdict-diff' missing"; exit 2; }

# ---- static: the workflow is wired the way ADV-001 says --------------------------------
inp() { awk -v k="      $1:" '$0==k{s=1;next} s&&/^      [a-z_]+:$/{exit} s&&/^        default:/{sub(/^        default: */,"");print;exit}' "$WF"; }
[ "$(inp advisories_diff_only)" = true ] && ok "advisories_diff_only defaults to true" || bad "advisories_diff_only default is '$(inp advisories_diff_only)', want true"
[[ "$(inp advisory_db_rev | tr -d "'")" =~ ^[0-9a-f]{40}$ ]] && ok "advisory_db_rev default is a 40-hex pin" || bad "advisory_db_rev default is not a 40-hex pin"
sec=$(awk '/^  security:$/{s=1} s&&/^  [a-z_-]+:$/&&!/^  security:$/{exit} s' "$WF")
grep -A8 'uses: actions/checkout@' <<<"$sec" | grep -q 'fetch-depth: 0' && ok "security checkout has fetch-depth: 0" || bad "security checkout lacks fetch-depth: 0"
grep -q -- '--no-fetch' "$T/step.sh" && ok "gate scans with --no-fetch" || bad "gate scan does not pass --no-fetch"
grep -A2 'name: Advisory gate (diff-only' <<<"$sec" | grep -q 'if: \${{ inputs.advisories_diff_only }}' && ok "gate step runs when diff-only" || bad "gate step if: is not inputs.advisories_diff_only"

# ---- stub cargo-audit: answers from a fixed table, like the real one -------------------
mkdir -p "$T/bin"
cat >"$T/bin/cargo" <<'STUB'
#!/usr/bin/env bash
# stub: cargo audit --db D --no-fetch --stale --json --file LOCK [--ignore ID]...
[ "${1:-}" = audit ] || { echo "stub cargo: only 'audit' ($*)" >&2; exit 2; }
shift
[ "${1:-}" = --version ] && { echo "cargo-audit-audit 0.0.0-stub"; exit 0; }
lock="" ign="" db=""
while [ $# -gt 0 ]; do
  case "$1" in --file) lock=$2; shift ;; --ignore) ign="$ign $2"; shift ;; --db) db=$2; shift ;; esac
  shift
done
[ -d "$db/crates" ] || { echo "error: error loading advisory database: $db" >&2; exit 1; }
[ -f "$lock" ] || { echo "error: not found: Couldn't load $lock" >&2; exit 2; }
[ -n "${STUB_BLIND:-}" ] && { printf '{"vulnerabilities":{"found":false,"count":0,"list":[]}}\n'; exit 0; }
list=$(awk '/^name = /{n=$3} /^version = /{gsub(/"/,"",n); v=$3; gsub(/"/,"",v); print n" "v}' "$lock" | while read -r n v; do
  case "$n@$v" in
    smallvec@0.6.9) id=RUSTSEC-2019-0009 ;;
    libsqlite3-sys@0.30.1) id=RUSTSEC-2026-0459 ;;
    *) continue ;;
  esac
  case " $ign " in *" $id "*) continue ;; esac
  jq -cn --arg i "$id" --arg n "$n" --arg v "$v" '{advisory:{id:$i},package:{name:$n,version:$v}}'
done | jq -s -c .)
jq -cn --argjson l "$list" '{vulnerabilities:{found:($l|length>0),count:($l|length),list:$l}}'
[ "$list" = "[]" ] && exit 0 || exit 1
STUB
cp "$T/bin/cargo" "$T/bin/cargo-audit"
chmod +x "$T/bin/cargo" "$T/bin/cargo-audit"
STUBPATH="$T/bin:$PATH"

# ---- case table over adv_verdict (sourced) ----------------------------------------------
F="$T/fx"; mkdir -p "$F"
row() { jq -cn --arg i "$1" --arg n "$2" --arg v "$3" '{advisory:{id:$i},package:{name:$n,version:$v}}'; }
rep() { local l; l=$(jq -s -c . <<<"$*"); jq -cn --argjson l "$l" '{vulnerabilities:{found:($l|length>0),count:($l|length),list:$l}}'; }
rep "$(row RUSTSEC-2026-0459 libsqlite3-sys 0.30.1)" >"$F/a.json"
rep "$(row RUSTSEC-2026-0459 libsqlite3-sys 0.30.1)" "$(row RUSTSEC-2019-0009 smallvec 0.6.9)" >"$F/a2.json"
rep "$(row RUSTSEC-2026-0459 libsqlite3-sys 0.30.1)" "$(row RUSTSEC-2026-0459 libsqlite3-sys 0.31.0)" >"$F/a3.json"
rep >"$F/empty.json"
printf 'garbage\n' >"$F/bad.json"
printf '{"vulnerabilities":{"found":true,"count":2,"list":[{"advisory":{"id":"X"},"package":{"name":"c","version":"1"}}]}}\n' >"$F/count.json"
printf '{"database":{}}\n' >"$F/nofound.json"

table() { # STEPFILE -> number of wrong rows
  local step=$1 wrong=0
  # shellcheck disable=SC1090
  ( SOV_ADV_LIB=1; . "$step"
    t() { local rc=0; adv_verdict "$F/$3" "$4" "$F/$5" "$6" >/dev/null 2>&1 || rc=$?
          [ "$rc" = "$2" ] || { echo "  row '$1' want $2 got $rc"; return 1; }; }
    n=0
    t 'same advisory on both sides: pass'               0  a.json 1 a.json 1 || n=$((n+1))
    t 'both clean: pass'                                0  empty.json 0 empty.json 0 || n=$((n+1))
    t 'PR adds a new id: block'                         1  a2.json 1 a.json 1 || n=$((n+1))
    t 'PR adds a crate version under a known id: block' 1  a3.json 1 a.json 1 || n=$((n+1))
    t 'PR adds a vulnerable crate to a clean base: block' 1 a.json 1 empty.json 0 || n=$((n+1))
    t 'base has it, PR fixed it: pass'                  0  empty.json 0 a.json 1 || n=$((n+1))
    t 'rc 0 but findings parsed: cannot check'          75 a.json 0 empty.json 0 || n=$((n+1))
    t 'rc 1 but nothing found: cannot check'            75 empty.json 1 empty.json 0 || n=$((n+1))
    t 'tool error rc 2: cannot check'                   75 empty.json 2 empty.json 0 || n=$((n+1))
    t 'garbage JSON: cannot check'                      75 bad.json 1 empty.json 0 || n=$((n+1))
    t 'not a cargo-audit report: cannot check'          75 nofound.json 0 empty.json 0 || n=$((n+1))
    t 'count != list length: cannot check'              75 count.json 1 empty.json 0 || n=$((n+1))
    t 'base side missing: cannot check'                 75 a.json 1 nope.json 1 || n=$((n+1))
    exit "$n" ) || wrong=$?
  return "$wrong"
}
if table "$T/step.sh"; then ok "verdict case table (13 rows)"; else bad "verdict case table"; fi

# MUTANT 1: the verdict never sees what the PR adds
sed 's/^\(.*\)new=\$(.*# adv-verdict-diff$/\1new=""/' "$T/step.sh" >"$T/mut1.sh"
cmp -s "$T/step.sh" "$T/mut1.sh" && { echo "FAIL: mutant 1 did not apply"; exit 2; }
w=0; table "$T/mut1.sh" >/dev/null || w=$?
[ "$w" -ge 3 ] && ok "MUTANT verdict-blind is caught ($w rows red)" || bad "MUTANT verdict-blind survived ($w rows red) -- the table cannot fail"

# ---- pinned advisory-db (adv_db) against a local origin -------------------------------
g() { git -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c init.defaultBranch=main -c init.templateDir= -c core.hooksPath=/dev/null "$@"; }
if [ -n "${ADV_REAL_DB:-}" ]; then
  DBO="$ADV_REAL_DB"; REV=$(git -C "$DBO" rev-parse HEAD)
else
  DBO="$T/advisory-db"; g init -q "$DBO"; mkdir -p "$DBO/crates/smallvec"; echo x >"$DBO/crates/smallvec/RUSTSEC-2019-0009.md"
  g -C "$DBO" add -A; g -C "$DBO" commit -q -m db; REV=$(git -C "$DBO" rev-parse HEAD)
fi
git -C "$DBO" config uploadpack.allowAnySHA1InWant true 2>/dev/null || true
dbrun() { ( SOV_ADV_LIB=1 SOV_ADV_CACHE="$T/cache" SOV_ADV_MIRROR="$T/no-mirror" SOV_ADV_DB_URL="file://$DBO"; . "$T/step.sh"; adv_db "$1" ) 2>/dev/null; }
rc=0; p=$(dbrun "$REV") || rc=$?
[ "$rc" = 0 ] && [ "$(git -C "$p" rev-parse HEAD)" = "$REV" ] && ok "adv_db materialises exactly the pinned commit" || bad "adv_db at the pin rc=$rc"
rc=0; dbrun "${REV:0:12}" >/dev/null || rc=$?; [ "$rc" = 75 ] && ok "short pin -> 75" || bad "short pin rc=$rc"
rc=0; dbrun "$(printf 'f%.0s' {1..40})" >/dev/null || rc=$?; [ "$rc" = 75 ] && ok "unreachable pin -> 75" || bad "unreachable pin rc=$rc"
rc=0; ( SOV_ADV_LIB=1 SOV_ADV_CACHE="$T/cache" SOV_ADV_MIRROR="$T/no-mirror" SOV_ADV_DB_URL="file://$T/gone"; . "$T/step.sh"; adv_db "$REV" ) >/dev/null 2>&1 || rc=$?
[ "$rc" = 0 ] && ok "cached pin is reused with the origin gone (no fetch at gate time)" || bad "cached pin re-fetched (rc=$rc)"

# ---- positive control -------------------------------------------------------------------
if [ -n "${ADV_REAL_DB:-}" ]; then SCANPATH="$PATH"; else SCANPATH="$STUBPATH"; fi
pc() { ( PATH="$SCANPATH" SOV_ADV_LIB=1; . "$T/step.sh"; adv_positive_control "$p" ) >/dev/null 2>&1; }
pc && ok "positive control passes with a seeing scanner" || bad "positive control failed with a seeing scanner"
rc=0; ( PATH="$STUBPATH" SOV_ADV_LIB=1; export STUB_BLIND=1; . "$T/step.sh"; adv_positive_control "$p" ) >/dev/null 2>&1 || rc=$?
[ "$rc" != 0 ] && ok "MUTANT blind scanner: positive control goes RED" || bad "MUTANT blind scanner: positive control stayed green"

# ---- end to end: the whole step against a repo ----------------------------------------
LOCK_HDR='version = 3

[[package]]
name = "app"
version = "0.1.0"
'
VULN='
[[package]]
name = "libsqlite3-sys"
version = "0.30.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
'
SMALL='
[[package]]
name = "smallvec"
version = "0.6.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
'
mkrepo() { # NAME BASE_LOCK HEAD_LOCK -> prints "dir base"
  local d="$T/repos/$1"; mkdir -p "$d"; g init -q "$d"
  printf '[package]\nname = "app"\nversion = "0.1.0"\n' >"$d/Cargo.toml"; printf '%s' "$2" >"$d/Cargo.lock"
  g -C "$d" add -A; g -C "$d" commit -q -m base; local b; b=$(git -C "$d" rev-parse HEAD)
  printf '%s' "$3" >"$d/Cargo.lock"; echo "// change" >>"$d/Cargo.toml"; g -C "$d" add -A; g -C "$d" commit -q -m pr
  echo "$d $b"
}
e2e() { # EVENT DIR BASE [REF] -> rc of the step
  local rc=0
  ( cd "$2" && PATH="$SCANPATH" GITHUB_WORKSPACE="$2" GITHUB_TOKEN=x RUNNER_TOOL_CACHE="$T/rtc" SOV_ADV_CACHE="$T/cache" \
      SOV_ADV_MIRROR="$T/no-mirror" SOV_ADV_DB_URL="file://$DBO" SOV_ADV_EVENT="$1" SOV_ADV_REF="${4:-refs/heads/main}" SOV_ADV_PR_BASE="$3" SOV_ADV_MG_BASE="$3" \
      SOV_ADV_DB_REV_INPUT="$REV" bash "$T/step.sh" ) >"$T/e2e.out" 2>&1 || rc=$?
  echo "$rc"
}
if [ -n "${ADV_REAL_DB:-}" ]; then V="$VULN"; else V="$VULN"; fi
read -r d b < <(mkrepo unchanged "$LOCK_HDR$V" "$LOCK_HDR$V")
r=$(e2e pull_request "$d" "$b"); [ "$r" = 0 ] && ok "e2e PR, lock unchanged, vulnerable crate already on base -> GREEN" || { bad "e2e unchanged-vulnerable rc=$r"; tail -5 "$T/e2e.out"; }
grep -q 'ADVISORY ANDON (already on the base' "$T/e2e.out" && ok "e2e pre-existing advisory is reported as an andon warning" || bad "e2e pre-existing advisory not reported"
r=$(e2e merge_group "$d" "$b"); [ "$r" = 0 ] && ok "e2e merge_group, lock unchanged -> GREEN" || bad "e2e merge_group unchanged rc=$r"
read -r d b < <(mkrepo adds "$LOCK_HDR" "$LOCK_HDR$V")
r=$(e2e pull_request "$d" "$b"); [ "$r" = 1 ] && ok "e2e PR adds a vulnerable crate -> RED" || { bad "e2e adds-vulnerable rc=$r"; tail -5 "$T/e2e.out"; }
grep -q 'RUSTSEC-2026-0459|libsqlite3-sys@0.30.1' "$T/e2e.out" && ok "e2e RED names RUSTSEC-2026-0459|libsqlite3-sys@0.30.1" || bad "e2e RED does not name the finding"
r=$(e2e push "$d" "$b"); [ "$r" = 0 ] && grep -q '::warning::ADVISORY ANDON (on this commit' "$T/e2e.out" && ok "e2e push with an advisory -> warning, not red" || bad "e2e push rc=$r"
r=$(e2e schedule "$d" "$b"); [ "$r" = 0 ] && grep -q '::warning::ADVISORY ANDON (on this commit' "$T/e2e.out" && ok "e2e schedule with an advisory -> warning, not red" || bad "e2e schedule rc=$r"
# release paths are a GATE (GATE/LAB rule 6): a finding at the pin is RED, never a warning
r=$(e2e push "$d" "$b" refs/tags/v1.2.3); [ "$r" = 1 ] && grep -q '::error::advisory on a release path' "$T/e2e.out" && ok "e2e tag push (refs/tags/v1.2.3) with an advisory -> RED" || { bad "e2e tag push with an advisory rc=$r (release path must be RED)"; tail -3 "$T/e2e.out"; }
r=$(e2e workflow_dispatch "$d" "$b"); [ "$r" = 1 ] && grep -q '::error::advisory on a release path' "$T/e2e.out" && ok "e2e workflow_dispatch with an advisory -> RED" || { bad "e2e workflow_dispatch with an advisory rc=$r (release path must be RED)"; tail -3 "$T/e2e.out"; }
read -r d2 b2 < <(mkrepo clean "$LOCK_HDR" "$LOCK_HDR")
r=$(e2e push "$d2" "$b2" refs/tags/v1.2.3); [ "$r" = 0 ] && ok "e2e tag push with no advisory -> GREEN" || bad "e2e clean tag push rc=$r"
r=$(e2e pull_request "$d" "deadbeef"); [ "$r" = 75 ] && ok "e2e malformed base sha -> 75" || bad "e2e malformed base rc=$r"
r=$(e2e pull_request "$d" "$(printf 'a%.0s' {1..40})"); [ "$r" = 75 ] && ok "e2e base not in checkout -> 75" || bad "e2e absent base rc=$r"
# a PR may not waive what it introduces: ignore added only on the PR side
read -r d b < <(mkrepo waive "$LOCK_HDR" "$LOCK_HDR$SMALL")
mkdir -p "$d/.cargo"; printf 'ignore = ["RUSTSEC-2019-0009"]\n' >"$d/.cargo/audit.toml"; g -C "$d" add -A; g -C "$d" commit -q -m waive
r=$(e2e pull_request "$d" "$b"); [ "$r" = 1 ] && ok "e2e PR adding the vulnerable crate AND its ignore -> still RED (base ignores rule)" || bad "e2e self-waiver rc=$r"
# no scanner installed
rc=0; ( cd "$d" && PATH="/usr/bin:/bin" GITHUB_WORKSPACE="$d" GITHUB_TOKEN=x SOV_ADV_EVENT=pull_request SOV_ADV_PR_BASE="$b" SOV_ADV_DB_REV_INPUT="$REV" bash "$T/step.sh" ) >/dev/null 2>&1 || rc=$?
[ "$rc" = 75 ] && ok "e2e no cargo-audit on PATH -> 75" || bad "e2e no scanner rc=$rc"

# ---- advisory-andon.yml: one ticket per finding, never a duplicate ---------------------
AWF=.github/workflows/advisory-andon.yml
awk '/- name: Scan the default branch against the latest advisory-db/{s=1;next} s&&/^      - name:/{exit} s&&/^        run: \|/{r=1;next} r{sub(/^          /,"");print}' "$AWF" >"$T/andon.sh"
[ -s "$T/andon.sh" ] || { echo "FAIL: could not extract the andon step"; exit 2; }
grep -Eq '^  (pull_request|merge_group)' "$AWF" && bad "advisory-andon.yml has a PR/merge_group trigger" || ok "advisory-andon.yml is off the PR / merge_group path"
printf '#!/usr/bin/env bash\necho "$*" >>"%s/gh.calls"\n[ -n "${STUB_GH_FAIL:-}" ] && [ "$1 $2" = "issue list" ] && exit 1\n[ "$1 $2" = "issue list" ] && printf "%%s\\n" "${STUB_OPEN:-}"\nexit 0\n' "$T" >"$T/bin/gh"
chmod +x "$T/bin/gh"
printf 'RUSTSEC-2026-0459|libsqlite3-sys@0.30.1\nRUSTSEC-2019-0009|smallvec@0.6.9\n' >"$T/keys"
an() { : >"$T/gh.calls"; local rc=0; ( SOV_ADV_LIB=1 GH="$T/bin/gh"; export STUB_OPEN="$1" STUB_GH_FAIL="${2:-}"; . "$T/andon.sh"; andon_emit "$T/keys" ) >/dev/null 2>&1 || rc=$?; echo "$rc"; }
r=$(an ""); [ "$r" = 0 ] && [ "$(grep -c 'issue create' "$T/gh.calls")" = 2 ] && ok "andon: two new findings -> two issues" || bad "andon new findings rc=$r"
r=$(an "ADVISORY ANDON: RUSTSEC-2026-0459|libsqlite3-sys@0.30.1"); [ "$r" = 0 ] && [ "$(grep -c 'issue create' "$T/gh.calls")" = 1 ] && ok "andon: an open issue is not duplicated" || bad "andon dedupe rc=$r"
r=$(an "" 1); [ "$r" = 75 ] && ! grep -q 'issue create' "$T/gh.calls" && ok "andon: issue list failure -> 75, nothing created" || bad "andon list failure rc=$r"

# ---- every workflow names an exact Rust release, and no job changes a shared toolchain ----
# floating FILE... -> the lines that name no exact release; comments do not count
floating() {
  awk '
    { line = $0; sub(/^[ \t]*#.*/, "", line); sub(/[ \t]#.*/, "", line) }
    { exact = line ~ /[0-9]+\.[0-9]+\.[0-9]+|nightly-[0-9]+-[0-9]+-[0-9]+|[$]/; gsub(/nightly-[0-9]+-[0-9]+-[0-9]+/, "", line) }
    (line ~ /rustup|toolchain|RUST[A-Z_]*[=:]|(cargo|rustc) [+]/ && line ~ /(^|[^A-Za-z_])(stable|beta|nightly)([^A-Za-z_]|$)/) ||
    line ~ /uses:.*(rust-toolchain|actions-rs|rustup)/ ||
    line ~ /rustup +(update|default|self|override)/ ||
    (line ~ /rustup +(toolchain +)?install/ && !exact) { print FILENAME ":" FNR ": " $0 }
  ' "$@"
}
hits=$(floating .github/workflows/*.yml)
[ -z "$hits" ] && ok "every workflow names an exact Rust release" || { bad "a workflow names no exact Rust release"; printf '%s\n' "$hits"; }
tc() { printf '%s\n' "$2" >"$T/tc.yml"; local h; h=$(floating "$T/tc.yml"); if [ "$1" = red ]; then [ -n "$h" ]; else [ -z "$h" ]; fi && ok "toolchain line -> $1: $2" || bad "toolchain line is not $1: $2"; }
tc red   '      - uses: dtolnay/rust-toolchain@631a55b12751854ce901bb631d5902ceb48146f7 # stable'
tc red   '      - uses: dtolnay/rust-toolchain@stable'
tc red   '          rustup toolchain install stable --profile minimal'
tc red   '          rustup toolchain install beta'
tc red   '          rustup toolchain install nightly'
tc red   '          rustup toolchain install --profile minimal'
tc red   '          rustup install 1.95'
tc red   '          rustup update'
tc red   '          rustup default 1.95.0'
tc red   '          rustup run nightly rustfmt --version'
tc red   '          cargo +nightly fmt --all -- --check'
tc red   '          cargo +stable build'
tc red   '      RUSTUP_TOOLCHAIN: stable'
tc red   '          rel=1; echo "RUSTUP_TOOLCHAIN=beta" >> "$GITHUB_ENV"'
tc red   '          toolchain: stable'
tc red   '          RUST_FMT_RELEASE=nightly'
tc green '          rustup toolchain install 1.95.0'
tc green '          cargo +nightly-2025-11-21 fmt'
tc green '      image: localhost:5000/sovereign-ci:stable@sha256:66f3'
tc green '          # rustup update stable'
# ---- the two steps that pick a release: install only what is missing, one install at a time ----
step() { awk -v n="$2" 'index($0,n){s=1;next} s&&/^      - name:/{exit} s&&/^      #/{exit} s&&/^        run: \|/{r=1;next} r{sub(/^          /,"");print}' "$1"; }
step "$WF" '- name: Rust release for this job' >"$T/rel.sh"
step .github/workflows/unified-gate.yml '- name: "L1: cargo fmt --check"' >"$T/fmt.sh"
[ -s "$T/rel.sh" ] && [ -s "$T/fmt.sh" ] || { echo "FAIL: could not extract the release steps"; exit 2; }
mkdir -p "$T/rbin" "$T/rhome" "$T/plain" "$T/pinned"
printf '[toolchain]\nchannel = "1.94.1"\n' >"$T/pinned/rust-toolchain.toml"
cat >"$T/rbin/rustup" <<'STUB'
#!/usr/bin/env bash
S=${STUB_DIR:?}
case "$1 $2" in
  "toolchain list") cat "$S/has" ;;
  "toolchain install") echo "$*" >>"$S/installs"; sleep 1; [ -z "${STUB_FAIL:-}" ] || exit 1; echo "$3-x86_64-unknown-linux-gnu" >>"$S/has" ;;
  "show home") echo "$S/rhome" ;;
  "run "*) grep -q "^$2-" "$S/has" ;;
  *) echo "$*" >>"$S/other" ;;
esac
STUB
printf '#!/usr/bin/env bash\necho "$*" >>"$STUB_DIR/cargo.calls"\n' >"$T/rbin/cargo"
chmod +x "$T/rbin/rustup" "$T/rbin/cargo"
printf 'imports_granularity = "Crate"\n' >"$T/plain/rustfmt.toml"
reset() { : >"$T/genv"; : >"$T/installs"; : >"$T/other"; : >"$T/cargo.calls"; printf '%s\n' "$1" >"$T/has"; }
run() { ( cd "$T/$1" && PATH="$T/rbin:$PATH" STUB_DIR="$T" GITHUB_ENV="$T/genv" GITHUB_PATH="$T/gpath" NEEDS_NIGHTLY=true STUB_FAIL="${3:-}" bash -e "$T/$2" ) >"${4:-$T/rel.out}" 2>&1; }
twice() { local p1 p2 r1=0 r2=0; run plain "$1" "" "$T/a.out" & p1=$!; run plain "$1" "" "$T/b.out" & p2=$!; wait "$p1" || r1=$?; wait "$p2" || r2=$?; [ "$r1$r2" = 00 ] && [ "$(grep -c . "$T/installs")" = 1 ]; }
S=stable-x86_64-unknown-linux-gnu
reset 1.95.0-x86_64-unknown-linux-gnu
run plain rel.sh && [ ! -s "$T/installs" ] && [ ! -s "$T/other" ] && grep -q 'already on this runner' "$T/rel.out" && grep -qx RUSTUP_TOOLCHAIN=1.95.0 "$T/genv" && ok "release there -> no install call, it is used" || bad "release there"
reset 1.95.0-x86_64-unknown-linux-gnu
run pinned rel.sh && ! grep -q RUSTUP_TOOLCHAIN "$T/genv" && ok "own rust-toolchain.toml -> kept" || bad "own toolchain file is not kept"
reset "$S"
run plain rel.sh && [ "$(cat "$T/installs")" = 'toolchain install 1.95.0 --profile minimal --no-self-update' ] && [ ! -s "$T/other" ] && ok "release missing -> exactly one install call, exact name" || bad "release missing"
reset "$S"
twice rel.sh && ok "two jobs at once -> one install" || bad "two at once: installs=$(grep -c . "$T/installs")"
reset "$S"
! run plain rel.sh fail && [ "$(grep -c '::error::' "$T/rel.out")" = 1 ] && [ ! -s "$T/genv" ] && ok "install fails -> red, one line" || bad "failed install"
reset nightly-2025-11-21-x86_64-unknown-linux-gnu
run plain fmt.sh && [ ! -s "$T/installs" ] && [ "$(cat "$T/cargo.calls")" = '+nightly-2025-11-21 fmt --all -- --check' ] && ok "fmt: nightly there -> no install call" || bad "fmt: nightly there"
reset "$S"
run plain fmt.sh && [ "$(cat "$T/installs")" = 'toolchain install nightly-2025-11-21 --profile minimal -c rustfmt --no-self-update' ] && [ ! -s "$T/other" ] && ok "fmt: nightly missing -> exactly one install call" || bad "fmt: nightly missing"
reset "$S"
twice fmt.sh && ok "fmt: two at once -> one install" || bad "fmt two at once: installs=$(grep -c . "$T/installs")"
reset "$S"
! run plain fmt.sh fail && [ ! -s "$T/cargo.calls" ] && grep -q '::error::rustfmt' "$T/rel.out" && ok "fmt: install fails -> red, no format with another release" || bad "fmt: failed install"

echo "advisory gate falsifier: $oks ok, $fails failed$([ -n "${ADV_REAL_DB:-}" ] && echo " (REAL cargo-audit, advisory-db $REV)")"
[ "$fails" = 0 ]
