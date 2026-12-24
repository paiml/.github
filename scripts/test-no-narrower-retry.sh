#!/usr/bin/env bash
# test-no-narrower-retry.sh — a red test stays red: sovereign-ci.yml tries a narrower target set only when cargo could not
# select a target and no test ran. Runs the REAL step scripts against a stub cargo.
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}; f=$root/.github/workflows/sovereign-ci.yml; fail=0
ok(){ echo "ok   $1"; }; bad(){ echo "FAIL $1"; fail=1; }
t=$(mktemp -d); trap 'rm -rf "${t:?}"' EXIT
awk '/^      - name: Run tests$/{g=1;next} g&&/^        run: \|$/{r=1;next} r&&/^      (- |#)/{exit} r{sub(/^          /,"");print}' "$f" > "$t/test.sh"
[ -s "$t/test.sh" ] && ! grep -q '\${{' "$t/test.sh" && ok "test script extracted" || { bad "test extraction failed"; exit 1; }
mkdir -p "$t/tb"; printf '#!/usr/bin/env bash\nexit 0\n' > "$t/tb/git"
cat > "$t/tb/cargo" <<'STUB'
#!/usr/bin/env bash
if [ "$*" = "nextest --version" ]; then [ "${NEXTEST:-yes}" = yes ]; exit; fi
printf '%s\n' "$*" >> "$STUB_LOG"
E="error: no library targets found in package x"
# only the first, widest run is red: a narrower retry would go green
wide(){ case " $STUB_ARGS " in *" --workspace "*) return 0 ;; esac; echo "test result: ok."; exit 0; }
STUB_ARGS="$*"
case "$STUB_MODE" in
  red) wide; echo "running 1 test"; echo "test result: FAILED. 1 failed"; exit 101 ;;
  red_prints) wide; echo "running 1 test"; echo "$E"; echo "test result: FAILED. 1 failed"; exit 101 ;;
  red_prints_spec) wide; echo "running 1 test"; echo "error: package ID specification 'x' did not match any packages"; exit 101 ;;
  red_nextest) wide; echo "    Starting 2 tests across 1 binary"; echo "$E"; echo "     Summary [   0.1s] 2 tests run: 1 passed, 1 failed"; exit 100 ;;
  red_nextest_nostart) wide; echo "$E"; echo "     Summary [   0.1s] 1 test run: 0 passed, 1 failed"; exit 100 ;;
  green_prints) echo "running 1 test"; echo "$E"; echo "test result: ok." ;;
  split) wide; echo "error: no library"; echo "targets found"; exit 101 ;;
  quoted) wide; echo "error[E0001]: bad"; echo "1 | const S: &str = \"$E\";"; echo "  $E"; exit 101 ;;
  compile_error) wide; echo "$E"; echo "error: could not compile \`x\` (lib) due to 1 previous error"; exit 101 ;;
  midline) wide; echo "warning: $E"; exit 101 ;;
  raw75) exit 75 ;;
  bin_only) [ "${CARGO_TERM_COLOR:-}" = never ] || exit 2
    case " $* " in *" --lib "*) echo "$E"; exit 101 ;; esac; echo "test result: ok." ;;
  pkg) case " $* " in
    *" -p "*) echo "error: package ID specification 'x' did not match any packages"; exit 101 ;;
    *" --lib "*) echo "$E"; exit 101 ;; esac; echo "test result: ok." ;;
  no_unit) case " $* " in *" --lib "*) echo "error: no tests to run"; exit 4 ;; esac; echo "     Summary [   0.1s] 3 tests run: 3 passed" ;;
  no_tests) echo "error: no tests to run"; exit 4 ;;
  pass) echo "test result: ok." ;;
esac
STUB
chmod +x "$t/tb/git" "$t/tb/cargo"
# run_row <ok|fail> <calls> <mode> <use_nextest> <nextest installed> <script>
run_row(){ local rc=0 calls; : > "$t/tlog"
  PATH="$t/tb:$PATH" CARGO_TERM_COLOR=always GITHUB_WORKSPACE="$t" TEST_SCOPE="--workspace --lib" REPO_NAME=x TEST_ARGS="" USE_NEXTEST=$4 NEXTEST=$5 \
    STUB_MODE=$3 STUB_LOG="$t/tlog" sh -e "$6" >"$t/tout" 2>&1 || rc=$?
  calls=$(wc -l < "$t/tlog" | tr -d ' ')
  [ "$1" = ok ] && [ "$rc" -eq 0 ] && [ "$calls" -eq "$2" ] && return 0
  [ "$1" = fail ] && [ "$rc" -ne 0 ] && [ "$calls" -eq "$2" ]; }
row(){ run_row "$1" "$2" "$3" "$4" "$5" "$t/test.sh" && ok "$6" || bad "$6: log=$(tr '\n' ';' < "$t/tlog") $(tail -1 "$t/tout")"; }
row fail 1 red false yes                 "test: a red test stays red and is run once"
row fail 1 red true yes                  "test: a red test under nextest is run once, no cargo test after it"
row fail 1 red_prints false yes          "test: a red test that prints 'no library targets found' stays red, no retry"
row fail 1 red_prints_spec false yes     "test: a red test that prints the package-spec error stays red"
row fail 1 red_nextest true yes          "test: a red nextest run that prints the sentence stays red"
row fail 1 red_nextest_nostart true yes  "test: a nextest summary alone counts as tests run"
row ok 1 green_prints false yes          "test: a passing test printing the sentence is one green call"
row fail 1 split false yes               "test: the sentence split over two lines is no reason"
row fail 1 quoted false yes              "test: a build error quoting it in a code line is no reason"
row fail 1 compile_error false yes       "test: a compile error that says it is no reason"
row fail 1 midline false yes             "test: mid-line text is no reason"
row fail 1 raw75 false yes               "test: a raw exit 75 is no reason"
row ok 3 bin_only false yes              "test: 'no library targets' still falls back (bin only)"
row ok 3 bin_only true yes               "test: 'no library targets' still falls back under nextest"
row ok 3 pkg false yes                   "test: the package-spec error still falls back"
row ok 1 pass true no                    "test: nextest missing -> cargo test, once"
row ok 1 pass false yes                  "test: a green run is one call"
row ok 2 no_unit true yes                "test: nextest finds no test with --lib -> the run without --lib decides"
row fail 2 no_tests true yes             "test: no test at all stays red (exit 4 is never green)"
# mutant <name> <sed> <mode>: without this guard the red run must be accepted or retried
mutant(){ sed "$2" "$t/test.sh" > "$t/test_m.sh"
  cmp -s "$t/test_m.sh" "$t/test.sh" && { bad "mutant $1 did not apply"; return; }
  run_row fail 1 "$3" false yes "$t/test_m.sh" && bad "mutant $1 survived" || ok "mutant $1 seen"; }
mutant retry-on-any-failure 's/"\$rc" -eq 75/"$rc" -ne 0/' red
mutant no-tests-ran-guard-dropped 's/&& ! grep -Eq .*; then$/; then/' red_prints
mutant anchor-dropped "s/'\^error: (no lib/'error: (no lib/" midline
# Run coverage step (paiml/bashrs#651): a failing workspace lib test must fail closed (no narrower retry).
awk '/^      - name: Run coverage$/{g=1;next} g&&/^        run: \|$/{r=1;next} r&&/^      - /{exit} r{sub(/^          /,"");print}' "$f" > "$t/cov.sh"
[ -s "$t/cov.sh" ] && ! grep -q '\${{' "$t/cov.sh" && ok "coverage script extracted, no unresolved expressions" || { bad "coverage extraction failed"; exit 1; }
mkdir -p "$t/bin"
printf '#!/usr/bin/env bash\nexit 0\n' > "$t/bin/git"
cat > "$t/bin/cargo" <<'CARGO_STUB'
#!/usr/bin/env bash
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
