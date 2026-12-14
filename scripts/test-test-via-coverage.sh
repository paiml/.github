#!/usr/bin/env bash
# test-test-via-coverage.sh — test_via_coverage: coverage re-runs the suite, so `test` is skipped when coverage is owed and
# `gate` takes coverage=success as the test verdict. Runs the REAL gate "Check results" script from sovereign-ci.yml.
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}; f=$root/.github/workflows/sovereign-ci.yml; fail=0
ok(){ echo "ok   $1"; }; bad(){ echo "FAIL $1"; fail=1; }
t=$(mktemp -d); trap 'rm -rf "${t:?}"' EXIT
awk '/^      - name: Check results$/{g=1} g&&/^        run: \|$/{r=1;next} r{sub(/^          /,"");print}' "$f" |
  sed -e 's/\${{ needs\.test\.result }}/${R_TEST}/g; s/\${{ needs\.lint\.result }}/${R_LINT}/g; s/\${{ needs\.coverage\.result }}/${R_COV}/g; s/\${{ needs\.security\.result }}/${R_SEC}/g' > "$t/gate.sh"
[ -s "$t/gate.sh" ] && ! grep -q '\${{' "$t/gate.sh" && ok "gate script extracted, no unresolved expressions" || { bad "extraction failed"; exit 1; }
# g tvc skip_cov coverage_on event test cov   (lint and security always success; heavy_on=always)
g(){ TEST_VIA_COVERAGE=$1 SKIP_COVERAGE=$2 COVERAGE_ON=$3 HEAVY_ON=always EVENT_NAME=$4 HEAD_REF=feat/x FULL_CI=false GIT_REF=${GIT_REF:-refs/heads/x} \
  R_TEST=$5 R_LINT=success R_COV=$6 R_SEC=success bash "${GATE:-$t/gate.sh}" >"$t/out" 2>&1; }
row(){ local want=$1 name=$2; shift 2; g "$@"; local rc=$?
  if { [ "$want" = green ] && [ $rc -eq 0 ]; } || { [ "$want" = red ] && [ $rc -ne 0 ]; }; then ok "$name -> $want"; else bad "$name: want $want rc=$rc: $(tail -1 "$t/out")"; fi; }
row green "via=true: test skipped, coverage success"              true  false always pull_request skipped success
grep -q 'test verdict = coverage' "$t/out" && ok "prints 'test verdict = coverage'" || bad "verdict line missing"
row red   "via=true: test skipped, coverage FAILED"               true  false always pull_request skipped failure
row red   "via=true: test skipped, coverage cancelled"            true  false always pull_request skipped cancelled
row red   "via=true: test skipped, coverage skipped"              true  false always pull_request skipped skipped
row red   "via=true: test FAILED (ran) is still RED"              true  false always pull_request failure success
row green "via=true: test ran and succeeded (also fine)"          true  false always pull_request success success
row red   "via=false: test skipped is RED (old behaviour)"        false false always pull_request skipped success
row green "via=false: all success (old behaviour)"                false false always pull_request success success
row red   "via=false: coverage failed is RED (old behaviour)"     false false always pull_request success failure
# coverage not owed -> test runs, so test skipped has no verdict
row red   "via=true skip_coverage: test skipped is RED"           true  true  always pull_request skipped skipped
GIT_REF=refs/heads/main row green "via=true coverage_on=tag, push to branch: test ran, coverage NOT MEASURED" true false tag push success skipped
GIT_REF=refs/heads/main row red "via=true coverage_on=tag, push to branch: test skipped is RED (coverage not owed)" true false tag push skipped skipped
GIT_REF=refs/tags/v1.0.0 row green "via=true coverage_on=tag, v* tag: coverage owed, verdict = coverage"    true false tag push skipped success
GIT_REF=refs/tags/v1.0.0 row red   "via=true coverage_on=tag, v* tag: coverage failed"                       true false tag push skipped failure
row green "via=true coverage_on=tag, dispatch: verdict = coverage" true false tag workflow_dispatch skipped success
# static: input exists, default false; test job's if carries the predicate; coverage's does not
awk '/^      test_via_coverage:$/{g=1} g&&/default:/{print $2; exit}' "$f" | grep -qx false && ok "input test_via_coverage defaults to false" || bad "input missing or default not false"
jobif(){ awk -v j="  $1:" '$0==j{g=1;next} g&&/^  [A-Za-z0-9_-]+:$/{g=0} g&&/^    if:/{f=1} g&&f{print} g&&f&&/}}/{exit}' "$f"; }
jobif test | grep -qF 'inputs.test_via_coverage' && ok "test job if: carries test_via_coverage" || bad "test job if: lacks the predicate"
jobif coverage | grep -qF 'inputs.test_via_coverage' && bad "coverage must never be skipped by test_via_coverage" || ok "coverage job is not gated by test_via_coverage"
# mutants on the gate script
mut(){ local name=$1 expr=$2; shift 2; sed "$expr" "$t/gate.sh" > "$t/m.sh"; cmp -s "$t/m.sh" "$t/gate.sh" && { bad "mutant $name did not apply"; return; }
  GATE=$t/m.sh g "$@" && ok "mutant $name detected" || bad "mutant $name survived"; }
# mutants: each removes one clause of the verdict rule; the wrongly-accepted verdict line must then appear (it never does in the real gate)
mutv(){ local name=$1 expr=$2; shift 2; sed "$expr" "$t/gate.sh" > "$t/m.sh"; cmp -s "$t/m.sh" "$t/gate.sh" && { bad "mutant $name did not apply"; return; }
  GATE=$t/m.sh g "$@"; if grep -q 'test verdict = coverage (' "$t/out"; then ok "mutant $name detected"; else bad "mutant $name survived"; fi
  g "$@"; grep -q 'test verdict = coverage (' "$t/out" && bad "real gate wrongly accepts the $name case" || ok "real gate rejects the $name case"; }
mutv M_ACCEPT_ANY_COV 's/\[ "\${R_COV}" = success \]/[ -n "${R_COV}" ]/' true false always pull_request skipped failure
mutv M_IGNORE_SKIPCOV 's/ \&\& \[ "\${SKIP_COVERAGE:-false}" != true \]//' true true always pull_request skipped success
GIT_REF=refs/heads/main mutv M_IGNORE_OWED 's/ \&\& \[ "\$coverage_owed" = 1 \]\; then$/; then/' true false tag push skipped success
mutv M_IGNORE_INPUT 's/\[ "\${TEST_VIA_COVERAGE:-false}" = true \]/true/' false false always pull_request skipped success
# Run coverage step (paiml/bashrs#651): a failing workspace lib test must fail closed (no narrower retry).
awk '/^      - name: Run coverage$/{g=1;next} g&&/^        run: \|$/{r=1;next} r&&/^      - /{exit} r{sub(/^          /,"");print}' "$f" > "$t/cov.sh"
[ -s "$t/cov.sh" ] && ! grep -q '\${{' "$t/cov.sh" && ok "coverage script extracted, no unresolved expressions" || { bad "coverage extraction failed"; exit 1; }
mkdir -p "$t/bin"
printf '#!/usr/bin/env bash\nexit 0\n' > "$t/bin/git"
cat > "$t/bin/cargo" <<'CARGO_STUB'
#!/usr/bin/env bash
# `cargo metadata` answers the scope step (one lib member, root = cwd); it is not a test call, so it is not logged.
if [[ "${1:-}" == metadata ]]; then
  printf '{"packages":[{"id":"bashrs 0.1.0","name":"bashrs","manifest_path":"%s/Cargo.toml","targets":[{"kind":["lib"]}]}],"workspace_members":["bashrs 0.1.0"]}\n' "$(pwd -P)"
  exit 0
fi
printf '%s\n' "$*" >> "$STUB_LOG"
case "${STUB_MODE:-}" in
  member_fail)
    if [[ " $* " == *" --workspace "* ]]; then echo "running 1 test"; echo "test result: FAILED. 1 failed (bashrs-oracle)"; exit 101; fi
    echo "test result: ok. 10 passed (bashrs)"; exit 0 ;;
  anchored_decoy)
    if [[ " $* " == *" --workspace "* ]]; then
      echo "running 1 test"
      echo "error: no library targets found"
      echo "test result: FAILED. 1 failed"
      exit 101
    fi
    echo "test result: ok."; exit 0 ;;
  midline_decoy)
    if [[ " $* " == *" --workspace "* ]]; then
      echo "warning: error: no library targets found"
      exit 101
    fi
    echo "test result: ok."; exit 0 ;;
  raw_exit_75)
    echo "cargo exited 75 without no-lib error"; exit 75 ;;
  bin_only)
    if [[ "${CARGO_TERM_COLOR:-}" != "never" ]]; then echo "expected CARGO_TERM_COLOR=never"; exit 2; fi
    if [[ " $* " == *" --lib "* ]]; then echo "error: no library targets found in package cohete"; exit 101; fi
    echo "test result: ok. (bin-only)"; exit 0 ;;
  bin_only_pkg_mismatch)
    if [[ " $* " == *" -p "* ]]; then echo "error: package ID specification 'repo' did not match any packages"; exit 101; fi
    if [[ " $* " == *" --lib "* ]]; then echo "error: no library targets found in workspace"; exit 101; fi
    echo "test result: ok. (bin-only after -p mismatch)"; exit 0 ;;
  compile_err)
    if [[ " $* " == *" --workspace "* ]]; then echo "error: failed to read /missing/Cargo.toml"; exit 101; fi
    echo "test result: ok. (should not reach -p)"; exit 0 ;;
  virtual_ws)
    if [[ " $* " == *" --workspace "* ]]; then echo "error: no library targets found in workspace"; exit 101; fi
    echo "test result: ok. (-p fallback)"; exit 0 ;;
  pass)
    echo "test result: ok."; exit 0 ;;
  *) echo "unknown STUB_MODE=${STUB_MODE:-}" >&2; exit 2 ;;
esac
CARGO_STUB
chmod +x "$t/bin/git" "$t/bin/cargo"
cov_case() {
  local want_rc=$1 want_calls=$2 mode=$3 targs=$4 name=$5 rc=0 calls=0
  : > "$t/clog"
  # Container jobs run `shell: sh -e {0}` (dash on Debian), so execute with `sh -e` verbatim.
  PATH="$t/bin:$PATH" CARGO_TERM_COLOR=always GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs TEST_ARGS="$targs" \
    STUB_MODE="$mode" STUB_LOG="$t/clog" sh -e "$t/cov.sh" >"$t/cout" 2>&1 || rc=$?
  calls=$(wc -l < "$t/clog" | tr -d ' ')
  if { [ "$want_rc" = ok ] && [ "$rc" -eq 0 ]; } || { [ "$want_rc" = fail ] && [ "$rc" -ne 0 ]; }; then
    [ "$calls" -eq "$want_calls" ] && ok "$name (rc=$rc calls=$calls)" || bad "$name: calls=$calls want=$want_calls"
  else
    bad "$name: rc=$rc want=$want_rc calls=$calls: $(tail -1 "$t/cout")"
  fi
}
cov_case fail 1 member_fail           ""                  "coverage: failing workspace member test fails closed (no -p retry)"
cov_case fail 1 anchored_decoy        ""                  "coverage: failing test printing anchored ^error: no library targets found fails closed"
cov_case fail 1 midline_decoy         ""                  "coverage: mid-line 'error: no library targets found' without test lines fails closed (^ anchor)"
cov_case fail 1 compile_err           ""                  "coverage: workspace compile/path-dep error fails closed (no -p retry)"
cov_case fail 1 raw_exit_75           ""                  "coverage: raw exit 75 without scope error fails closed (no retry)"
cov_case ok   3 bin_only              "--exclude ignored" "coverage: bin-only fallback works under CARGO_TERM_COLOR=always and omits TEST_ARGS on retries"
grep -qF -- '--exclude ignored' <(head -1 "$t/clog") && ! grep -qF -- '--exclude ignored' <(tail -n +2 "$t/clog") \
  && ok "coverage: TEST_ARGS passed on primary call only (not -p or bin-only retries)" || bad "coverage: TEST_ARGS leaked to fallback"
cov_case ok   3 bin_only_pkg_mismatch ""                  "coverage: -p 'did not match' advances to bin-only fallback (no regression)"
cov_case ok   2 virtual_ws            ""                  "coverage: -p fallback runs when cargo prints ^error: no library targets found with 0 tests"
cov_case ok   1 pass                  "-- --nocapture"    "coverage: clean workspace run passes in 1 call"
# Fail-closed checks for tee failure (drains stdin so cargo exits 0 without SIGPIPE) and mktemp failures (1st & 2nd).
REAL_MKTEMP="$(command -v mktemp)"
mkdir -p "$t/bin-tee-fail" "$t/bin-mktemp-fail" "$t/bin-mktemp2-fail"
printf '#!/usr/bin/env sh\ncat >/dev/null\nexit 1\n' > "$t/bin-tee-fail/tee"
printf '#!/usr/bin/env sh\nexit 1\n' > "$t/bin-mktemp-fail/mktemp"
cat > "$t/bin-mktemp2-fail/mktemp" <<'MK2'
#!/usr/bin/env sh
n=$(cat "$MK_CNT" 2>/dev/null || echo 0); n=$((n + 1)); printf '%s\n' "$n" > "$MK_CNT"
if [ "$n" -eq 1 ]; then
  p="$("$REAL_MKTEMP" "$@")" || exit 1
  printf '%s\n' "$p" > "$MK_LOG1"
  printf '%s\n' "$p"
else
  exit 1
fi
MK2
chmod +x "$t/bin-tee-fail/tee" "$t/bin-mktemp-fail/mktemp" "$t/bin-mktemp2-fail/mktemp"
: > "$t/clog"; rc=0
PATH="$t/bin-tee-fail:$t/bin:$PATH" GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
  STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov.sh" >"$t/cout" 2>&1 || rc=$?
[ "$rc" -ne 0 ] && [ "$(wc -l < "$t/clog" | tr -d ' ')" -eq 1 ] \
  && ok "coverage: tee failure while cargo exits 0 (drained stdin, no SIGPIPE) fails closed (rc=$rc calls=1)" \
  || bad "coverage: tee failure did not fail closed (rc=$rc)"
: > "$t/clog"; rc=0
PATH="$t/bin-mktemp-fail:$t/bin:$PATH" GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
  STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov.sh" >"$t/cout" 2>&1 || rc=$?
[ "$rc" -ne 0 ] && [ "$(wc -l < "$t/clog" | tr -d ' ')" -eq 0 ] \
  && ok "coverage: mktemp failure (1st) fails closed before running cargo (rc=$rc calls=0)" \
  || bad "coverage: mktemp failure (1st) did not fail closed (rc=$rc)"
: > "$t/clog"; : > "$t/mkcnt"; : > "$t/mklog1"; rc=0
PATH="$t/bin-mktemp2-fail:$t/bin:$PATH" REAL_MKTEMP="$REAL_MKTEMP" MK_CNT="$t/mkcnt" MK_LOG1="$t/mklog1" \
  GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
  STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov.sh" >"$t/cout" 2>&1 || rc=$?
mk1="$(cat "$t/mklog1")"
[ "$rc" -ne 0 ] && [ "$(wc -l < "$t/clog" | tr -d ' ')" -eq 0 ] && [ "$(cat "$t/mkcnt")" -eq 2 ] && [ -n "$mk1" ] && [ ! -e "$mk1" ] \
  && ok "coverage: mktemp failure (2nd) reached call 2, cleaned up 1st temp file, and failed closed (rc=$rc calls=0)" \
  || bad "coverage: mktemp failure (2nd) check failed (rc=$rc mkcnt=$(cat "$t/mkcnt") mk1=$mk1)"
# Fail-closed checks for non-numeric and failed/empty _rcf (cat wrapper intercepts ONLY $MK_RCF).
REAL_CAT="$(command -v cat)"
mkdir -p "$t/bin-rcf-bad" "$t/bin-rcf-fail"
cat > "$t/bin-rcf-bad/mktemp" <<'MKR'
#!/usr/bin/env sh
n=$(cat "$MK_CNT" 2>/dev/null || echo 0); n=$((n + 1)); printf '%s\n' "$n" > "$MK_CNT"
p="$("$REAL_MKTEMP" "$@")" || exit 1
[ "$n" -eq 2 ] && printf '%s\n' "$p" > "$MK_RCF"
printf '%s\n' "$p"
MKR
cp "$t/bin-rcf-bad/mktemp" "$t/bin-rcf-fail/mktemp"
cat > "$t/bin-rcf-bad/cat" <<'CATB'
#!/usr/bin/env sh
if [ "${1:-}" = "$( "$REAL_CAT" "$MK_RCF" 2>/dev/null )" ]; then printf 'not-a-number\n'; exit 0; fi
exec "$REAL_CAT" "$@"
CATB
cat > "$t/bin-rcf-fail/cat" <<'CATF'
#!/usr/bin/env sh
if [ "${1:-}" = "$( "$REAL_CAT" "$MK_RCF" 2>/dev/null )" ]; then exit 1; fi
exec "$REAL_CAT" "$@"
CATF
chmod +x "$t/bin-rcf-bad/mktemp" "$t/bin-rcf-fail/mktemp" "$t/bin-rcf-bad/cat" "$t/bin-rcf-fail/cat"
: > "$t/clog"; : > "$t/mkcnt"; : > "$t/mkrcf"; rc=0
PATH="$t/bin-rcf-bad:$t/bin:$PATH" REAL_MKTEMP="$REAL_MKTEMP" REAL_CAT="$REAL_CAT" MK_CNT="$t/mkcnt" MK_RCF="$t/mkrcf" \
  GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
  STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov.sh" >"$t/cout" 2>&1 || rc=$?
[ "$rc" -ne 0 ] && [ "$(wc -l < "$t/clog" | tr -d ' ')" -eq 1 ] \
  && grep -qF '::error::Coverage failed (exit 1)' "$t/cout" && ! grep -qF 'Illegal number' "$t/cout" \
  && ok "coverage: non-numeric _rcf hits case guard cleanly (rc=$rc calls=1)" \
  || bad "coverage: non-numeric _rcf did not hit case guard cleanly (rc=$rc: $(tail -2 "$t/cout"))"
: > "$t/clog"; : > "$t/mkcnt"; : > "$t/mkrcf"; rc=0
PATH="$t/bin-rcf-fail:$t/bin:$PATH" REAL_MKTEMP="$REAL_MKTEMP" REAL_CAT="$REAL_CAT" MK_CNT="$t/mkcnt" MK_RCF="$t/mkrcf" \
  GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
  STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov.sh" >"$t/cout" 2>&1 || rc=$?
[ "$rc" -ne 0 ] && [ "$(wc -l < "$t/clog" | tr -d ' ')" -eq 1 ] \
  && grep -qF '::error::Coverage failed (exit 1)' "$t/cout" && ! grep -qF 'Illegal number' "$t/cout" \
  && ok "coverage: failed/empty cat _rcf hits case guard cleanly (rc=$rc calls=1)" \
  || bad "coverage: failed/empty cat _rcf did not hit case guard cleanly (rc=$rc: $(tail -2 "$t/cout"))"
# Mutants on cov.sh: prove removing _tee_rc guard or case _rc guard breaks the corresponding check.
sed 's/if \[ "\$_rc" -eq 0 \] && \[ "\$_tee_rc" -ne 0 \]; then/if false; then/' "$t/cov.sh" > "$t/cov_m_tee.sh"
cmp -s "$t/cov_m_tee.sh" "$t/cov.sh" && bad "mutant M_COV_TEE did not apply" || {
  : > "$t/clog"; rc=0
  PATH="$t/bin-tee-fail:$t/bin:$PATH" GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
    STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov_m_tee.sh" >"$t/cout" 2>&1 || rc=$?
  [ "$rc" -eq 0 ] && ok "mutant M_COV_TEE detected (removing _tee_rc guard flips tee_fail green)" \
    || bad "mutant M_COV_TEE survived (rc=$rc)"
}
sed 's/'"''"'|\*\[!0-9\]\*) _rc=1 ;;/__disabled__) _rc=1 ;;/' "$t/cov.sh" > "$t/cov_m_case.sh"
cmp -s "$t/cov_m_case.sh" "$t/cov.sh" && bad "mutant M_COV_CASE did not apply" || {
  : > "$t/clog"; : > "$t/mkcnt"; : > "$t/mkrcf"; rc=0
  PATH="$t/bin-rcf-bad:$t/bin:$PATH" REAL_MKTEMP="$REAL_MKTEMP" REAL_CAT="$REAL_CAT" MK_CNT="$t/mkcnt" MK_RCF="$t/mkrcf" \
    GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=bashrs \
    STUB_MODE=pass STUB_LOG="$t/clog" sh -e "$t/cov_m_case.sh" >"$t/cout" 2>&1 || rc=$?
  ! grep -qF '::error::Coverage failed (exit 1)' "$t/cout" \
    && ok "mutant M_COV_CASE detected (removing case guard loses Coverage failed (exit 1))" \
    || bad "mutant M_COV_CASE survived"
}
exit $fail
