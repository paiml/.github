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
exit $fail
