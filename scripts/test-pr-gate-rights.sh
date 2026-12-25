#!/usr/bin/env bash
# pr-gate authorize, the whole step against a fake `gh`: allowed = may push; a question that
# fails never closes a PR; only the job token is used. --self-test: every planted fault is RED.
# Scratch files stay under RUNNER_TEMP or TMPDIR, which the runner or the container disposes of.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
WF=${WF_FILE:-.github/workflows/pr-gate.yml}
TMP=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/pr-gate-rights.XXXXXX") || exit 2
mkdir -p "$TMP/bin" "$TMP/machine" && : > "$TMP/machine/hosts.yml" # a sign-in lying on the machine

cat > "$TMP/bin/gh" <<'STUB'
#!/usr/bin/env bash
if [ "${GH_TOKEN:-}" = job-token ] && [ -d "${GH_CONFIG_DIR:-}" ] && [ ! -e "$GH_CONFIG_DIR/hosts.yml" ]
then echo job >> "$LOG"; else echo OTHER >> "$LOG"; fi
[ "$1" = api ] || exit 3
case "$2" in
  repos/o/r/collaborators/noahgift/permission) a=$M ;;
  repos/o/r/collaborators/paiml-pr-gate-sentinel-no-such-user/permission) a=$S ;;
  repos/o/r/collaborators/someone/permission) a=$A ;;
  *) exit 3 ;;
esac
case "$a" in
  nouser) echo '{"message":"x is not a user"}'; exit 1 ;;
  lost)   echo '{"message":"Not Found"}'; exit 1 ;;
  denied) echo '{"message":"Resource not accessible by integration"}'; exit 1 ;;
  junk)   echo 'not json' ;;
  *)      printf '{"permission":"%s"}\n' "$a" ;;
esac
STUB
chmod +x "$TMP/bin/gh"
run_suite() { # script-file -> 0 when every row passes
  local bad=0 n=0 who type a m s want got rc tok
  while IFS='|' read -r who type a m s want; do
    n=$((n + 1)); : > "$TMP/log"; : > "$TMP/out"
    tok=job-token; [ "$type" != NoToken ] || tok=""
    env PATH="$TMP/bin:$PATH" LOG="$TMP/log" A="$a" M="$m" S="$s" REPO=o/r GH_TOKEN="$tok" \
      GH_CONFIG_DIR="$TMP/machine" RUNNER_TEMP="$TMP" GITHUB_OUTPUT="$TMP/out" PR_AUTHOR="$who" \
      PR_AUTHOR_TYPE="$type" bash --noprofile --norc -eo pipefail "$1" >/dev/null 2>&1; rc=$?
    if [ "$rc" != 0 ]; then got=red
    elif grep -qx allow=true "$TMP/out"; then got=allow
    elif grep -qx allow=false "$TMP/out"; then got=close
    else got=nothing; fi
    ! grep -qx OTHER "$TMP/log" || got="$got,other-sign-in"
    [ "$got" = "$want" ] || { echo "FAIL $who/$type author=$a member=$m stranger=$s -> $got, want $want"; bad=$((bad + 1)); }
  done <<'ROWS'
someone|User|admin|admin|nouser|allow
someone|User|maintain|admin|nouser|allow
someone|User|write|admin|nouser|allow
someone|User|read|admin|nouser|close
someone|User|triage|admin|nouser|close
someone|User|none|admin|nouser|close
someone|User|nouser|admin|nouser|close
someone|User|denied|admin|nouser|red
someone|User|lost|admin|nouser|red
someone|User|junk|admin|nouser|red
someone|User|owner|admin|nouser|red
guyernest|User|read|admin|nouser|allow
renovate[bot]|Bot|read|admin|nouser|allow
renovate[bot]|Bot|read|read|nouser|red
renovate[bot]|Bot|read|denied|nouser|red
renovate[bot]|Bot|read|admin|write|red
renovate[bot]|Bot|read|admin|denied|red
someone|NoToken|write|admin|nouser|red
ROWS
  echo "$((n - bad)) passed, $bad failed (of $n)"
  [ "$n" -gt 0 ] && [ "$bad" -eq 0 ]
}

awk '/^        run: \|$/ && !seen {on=1; seen=1; next} on && /^      - name:/ {exit} on {sub(/^          /, ""); print}' "$WF" > "$TMP/step.sh"
grep -q '^rights() {' "$TMP/step.sh" || { echo "FAIL: rights() not found in $WF -- nothing to judge"; exit 1; }

run_suite "$TMP/step.sh" || exit 1
[ "${1:-}" = --self-test ] || exit 0

plant() { # name sed-expression: the planted copy must differ, parse, and be RED
  sed "$2" "$TMP/step.sh" > "$TMP/plant.sh"
  if cmp -s "$TMP/step.sh" "$TMP/plant.sh" || ! bash -n "$TMP/plant.sh"; then echo "SELF-TEST FAIL: bad plant: $1"; exit 2; fi
  if run_suite "$TMP/plant.sh" > "$TMP/plant.out"; then echo "SELF-TEST FAIL: passed with: $1"; exit 2; fi
  echo "self-test ok: $1 is RED ($(tail -n 1 "$TMP/plant.out"))"
}
plant "a stranger allowed" 's/admin|maintain|write)/admin|maintain|write|read)/'
plant "no answer treated as refused" 's/echo indeterminate ;;/echo refused ;;/'
plant "the machine's sign-in used" '/^GH_CONFIG_DIR=\$(mktemp/d'
plant "the member probe removed" 's/\[ "\$probe_pos" != "allowed" \]/false/'
plant "the stranger probe removed" 's/\[ "\$probe_neg" != "refused" \]/false/'
