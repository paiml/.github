#!/usr/bin/env bash
# runner-smells.yml reads its scanner from a fixed commit: the commit of the workflow file itself
# (job.workflow_sha), which is the one the caller pinned with uses:@. A moving ref must fail here.
#   test-runner-smells-pin.sh              check .github/workflows/runner-smells.yml
#   test-runner-smells-pin.sh --self-test  planted defects must each go RED
set -uo pipefail
WF="${WF:-.github/workflows/runner-smells.yml}"

check() { # $1 workflow file
  awk '
    function fail(why) { print "FAIL " why; bad = 1 }
    function close_step() {
      if (scanner) { checkouts++; if (ref != "${{ job.workflow_sha }}") fail("scanner checkout ref is \"" ref "\", not ${{ job.workflow_sha }}") }
      if (guard_env && guard_test && guard_exit) guard_at = checkouts + 1
      scanner = 0; ref = ""; guard_env = 0; guard_test = 0; guard_exit = 0
    }
    /^[[:space:]]*#/ { next }
    /^      - / { close_step() }
    /^[[:space:]]+repository:[[:space:]]*paiml\/\.github[[:space:]]*$/ { scanner = 1 }
    /^[[:space:]]+ref:/ { ref = $0; sub(/^[[:space:]]+ref:[[:space:]]*/, "", ref) }
    /SCANNER_SHA:[[:space:]]*\$\{\{ job\.workflow_sha \}\}/ { guard_env = 1 }
    index($0, "=~ ^[0-9a-f]+$") && index($0, "${#SCANNER_SHA} -eq 40") { guard_test = 1 }
    /exit 1/ { guard_exit = 1 }
    END {
      close_step()
      if (checkouts != 1) fail("expected 1 scanner checkout, saw " checkouts + 0)
      if (guard_at != 1) fail("no step before the scanner checkout refuses an empty job.workflow_sha")
      if (!bad) print "PASS scanner is read from job.workflow_sha, and an empty value is refused"
      exit bad
    }' "$1"
}

if [ "${1:-}" != "--self-test" ]; then check "$WF"; exit $?; fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "${tmp:?}"' EXIT
pass=0 fail=0
case_() { # $1 name, $2 expected rc, $3 sed program
  sed "$3" "$WF" > "$tmp/$1.yml"
  if [ "$3" != "" ] && cmp -s "$WF" "$tmp/$1.yml"; then echo "not ok $1: the plant changed nothing"; fail=$((fail + 1)); return; fi
  check "$tmp/$1.yml" > "$tmp/$1.out"; local rc=$?
  if [ "$rc" = "$2" ]; then pass=$((pass + 1)); echo "ok $1 rc=$rc"; else fail=$((fail + 1)); echo "not ok $1 rc=$rc want $2"; cat "$tmp/$1.out"; fi
}
case_ as-committed 0 ''
case_ moving-main 1 's/ref: \${{ job.workflow_sha }}/ref: main/'
case_ caller-input 1 's/ref: \${{ job.workflow_sha }}/ref: ${{ inputs.scanner_ref }}/'
case_ no-ref 1 '/ref: \${{ job.workflow_sha }}/d'
case_ no-scanner-checkout 1 '/repository: paiml\/\.github/d'
case_ guard-never-exits 1 's/exit 1/exit 0/'
case_ guard-any-value 1 's/ -eq 40/ -ge 0/'
echo "self-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
