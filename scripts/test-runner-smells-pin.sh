#!/usr/bin/env bash
# The runner-smells job reads its scanner from a fixed commit: the commit of the workflow file itself
# (job.workflow_sha), which is the one the caller pinned with uses:@. A moving ref must fail here, and
# so must a guard step that can be skipped, ignored or turned round.
#   test-runner-smells-pin.sh              check the runner-smells job of both shared workflows
#   test-runner-smells-pin.sh --self-test  planted defects must each go RED
set -uo pipefail
FILES=${FILES:-.github/workflows/runner-smells.yml .github/workflows/sovereign-ci.yml}
# The guard's whole script, one line, compared character by character.
export GUARD='[[ "$SCANNER_SHA" =~ ^[0-9a-f]+$ && ${#SCANNER_SHA} -eq 40 ]] || { echo "::error::job.workflow_sha is not a commit id; refusing to read the scanner from a moving ref"; exit 1; }'

check() { # $1 workflow file
  awk -v file="$1" '
    function fail(why) { print "FAIL " file ": " why; bad = 1 }
    function close_step() {
      if (scanner) { checkouts++; if (ref != "${{ job.workflow_sha }}") fail("scanner checkout ref is \"" ref "\", not ${{ job.workflow_sha }}") }
      if (env && shell && body == 1 && exact && !soft) guard_at = checkouts + 1
      scanner = 0; ref = ""; env = 0; shell = 0; inrun = 0; body = 0; exact = 0; soft = 0
    }
    /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { close_step(); injob = ($1 == "runner-smells:"); next }
    !injob || /^[[:space:]]*(#.*)?$/ { next }
    /^      - / { close_step() }
    /^    continue-on-error:/ { fail("the job has continue-on-error") }
    /^      (- |  )(if|continue-on-error):/ { soft = 1 }
    inrun && /^          / { line = $0; sub(/^[[:space:]]+/, "", line); body++; if (line == ENVIRON["GUARD"]) exact = 1; next }
    { inrun = 0 }
    /^        run: \|[[:space:]]*$/ { inrun = 1 }
    /^        shell: bash[[:space:]]*$/ { shell = 1 }
    /^          SCANNER_SHA: \$\{\{ job\.workflow_sha \}\}[[:space:]]*$/ { env = 1 }
    /^[[:space:]]+repository:[[:space:]]*["\047]?paiml\/\.github["\047]?[[:space:]]*$/ { scanner = 1 }
    /^[[:space:]]+ref:/ { ref = $0; sub(/^[[:space:]]+ref:[[:space:]]*/, "", ref) }
    END {
      close_step()
      if (checkouts != 1) fail("expected 1 scanner checkout in the runner-smells job, saw " checkouts + 0)
      if (guard_at != 1) fail("no step that always runs and refuses a bad job.workflow_sha comes before the scanner checkout")
      if (!bad) print "PASS " file ": scanner is read from job.workflow_sha, and a bad value is refused"
      exit bad
    }' "$1"
}

if [ "${1:-}" != "--self-test" ]; then
  rc=0
  for f in $FILES; do check "$f" || rc=1; done
  exit "$rc"
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "${tmp:?}"' EXIT
pass=0 fail=0
case_() { # $1 name, $2 expected rc, $3 sed program, applied from the runner-smells job on
  sed "/^  runner-smells:\$/,/^  gate:\$/{$3
  }" "$wf" > "$tmp/$1.yml"
  if [ -n "$3" ] && cmp -s "$wf" "$tmp/$1.yml"; then echo "not ok $wf $1: the plant changed nothing"; fail=$((fail + 1)); return; fi
  check "$tmp/$1.yml" > "$tmp/$1.out"; local rc=$?
  if [ "$rc" = "$2" ]; then pass=$((pass + 1)); echo "ok $wf $1 rc=$rc"; else fail=$((fail + 1)); echo "not ok $wf $1 rc=$rc want $2"; cat "$tmp/$1.out"; fi
}
for wf in $FILES; do
  case_ as-committed 0 ''
  case_ moving-main 1 's/ref: \${{ job.workflow_sha }}/ref: main/'
  case_ caller-input 1 's/ref: \${{ job.workflow_sha }}/ref: ${{ inputs.scanner_ref }}/'
  case_ no-ref 1 '/ref: \${{ job.workflow_sha }}/d'
  case_ no-scanner-checkout 1 '/repository: paiml\/\.github/d'
  case_ guard-never-exits 1 's/exit 1; }/exit 0; }/'
  case_ guard-any-value 1 's/ -eq 40/ -ge 0/'
  case_ guard-negated 1 's/\[\[ "\$SCANNER_SHA"/! [[ "$SCANNER_SHA"/'
  case_ guard-skipped-by-if 1 '/name: Scanner commit/a\        if: false'
  case_ guard-ignored 1 '/name: Scanner commit/a\        continue-on-error: true'
  case_ job-ignored 1 '/^    timeout-minutes:/a\    continue-on-error: true'
  case_ quoted-name 0 's/repository: paiml\/\.github/repository: "paiml\/.github"/'
  case_ single-quoted-name 0 "s/repository: paiml\\/\\.github/repository: 'paiml\\/.github'/"
  case_ quoted-moving-second 1 '/name: Runner smells within/i\      - uses: actions/checkout@v7\n        with:\n          repository: "paiml/.github"\n          ref: main'
done
echo "self-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
