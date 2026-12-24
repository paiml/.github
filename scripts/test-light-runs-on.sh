#!/usr/bin/env bash
# test-light-runs-on.sh — sovereign-ci.yml: only `security` and `provenance` may run on inputs.light_runs_on, by one expression.
# Both jobs have no container, so a caller may move them off the runners that need docker. Empty input means "as runs_on".
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}; fail=0
f=$root/.github/workflows/sovereign-ci.yml
ok(){ echo "ok   $1"; }; bad(){ echo "FAIL $1"; fail=1; }
want="    runs-on: \${{ fromJSON(inputs.light_runs_on != '' && inputs.light_runs_on || inputs.runs_on) }}"
# lines of one top-level job, comment lines dropped
job(){ awk -v j="  $1:" '/^jobs:$/{s=1;next} s&&$0==j{g=1;next} g&&/^  [^ #]/{g=0} g&&!/^[ \t]*#/' "$f"; }
for j in security provenance; do
  b=$(job "$j"); l=$(grep '^    runs-on:' <<<"$b")
  [ "$l" = "$want" ] && ok "$j: runs-on is the accepted expression" || bad "$j: runs-on is not the accepted expression: $l"
  if grep -q '^    container:' <<<"$b"; then bad "$j: a container job must not use light_runs_on"; fi
done
others=$(awk '/^jobs:$/{s=1;next} s&&/^  [^ #]/{j=$1;sub(/:.*/,"",j)} s&&!/^[ \t]*#/&&/light_runs_on/&&j!="security"&&j!="provenance"{print j}' "$f" | sort -u | tr '\n' ' ')
[ -z "$others" ] && ok "no other job uses light_runs_on" || bad "only security and provenance may use light_runs_on, also used by: $others"
# the input is an optional string with an empty default, so today's callers do not move
in=$(awk '/^      light_runs_on:$/{g=1;next} g&&(/^      [^ ]/||/^[^ ]/){exit} g' "$f")
for w in "type: string" "required: false" "default: ''"; do
  grep -qxF "        $w" <<<"$in" && ok "light_runs_on has $w" || bad "light_runs_on input lacks $w"
done
# planted faults: each sed must change the file, and the one refusal must be the named one
if [ -z "${LRO_INNER:-}" ]; then
  t=$(mktemp -d) || exit 2; trap 'rm -rf "${t:?}"' EXIT; mkdir -p "$t/.github/workflows"; m=$t/.github/workflows/sovereign-ci.yml
  mut(){ local n=$1 out; sed "$2" "$f" >"$m"
    cmp -s "$f" "$m" && { bad "mutant $n changed nothing"; return; }
    out=$(LRO_INNER=1 bash "$0" "$t" 2>&1) && { bad "mutant $n survived"; return; }
    out=$(grep '^FAIL' <<<"$out")
    [[ $out == *"$3"* && $out != *$'\n'* ]] && ok "mutant $n detected" || bad "mutant $n refused by the wrong check: $out"; }
  s='/^  security:$/,/^    runs-on:/'; p='/^  provenance:$/,/^    runs-on:/'; i='/^      light_runs_on:$/,/type:/'
  use="runs-on: \${{ fromJSON(inputs.light_runs_on != '' \\&\\& inputs.light_runs_on || inputs.runs_on) }}"
  mut M_SEC_LIST "$s s/runs-on: .*/runs-on: [self-hosted, ci]/" 'security: runs-on is not'
  mut M_PROV_LIST "$p s/runs-on: .*/runs-on: [self-hosted, ci]/" 'provenance: runs-on is not'
  mut M_SEC_OLD "$s s/runs-on: .*/runs-on: \${{ fromJSON(inputs.runs_on) }}/" 'security: runs-on is not'
  mut M_PROV_SHORT "$p s/inputs.light_runs_on != '' && //" 'provenance: runs-on is not'
  mut M_SEC_CONTAINER "$s s/^    runs-on:.*/&\\n    container: x/" 'security: a container job'
  mut M_TEST_USES "/^  test:\$/,/^    runs-on:/ s/runs-on: .*/$use/" 'also used by: test'
  mut M_SMELLS_USES "/^  runner-smells:\$/,/^    runs-on:/ s/runs-on: .*/$use/" 'also used by: runner-smells'
  mut M_DEFAULT_SET "$i s/default: ''/default: '[\"self-hosted\"]'/" "lacks default: ''"
  mut M_REQUIRED "$i s/required: false/required: true/" 'lacks required: false'
  mut M_TYPE "$i s/type: string/type: boolean/" 'lacks type: string'
fi
exit $fail
