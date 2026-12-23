#!/usr/bin/env bash
# test-gate-rollup-light.sh — a `gate` roll-up job never asks for a heavy runner (GATE-ROLLUP-LIGHT, 2026-11-10).
# A roll-up only sums `needs` results. On 2026-11-10 one waited 36 min for an intel clean-room seat with every input green.
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}; fail=0
ok(){ echo "ok   $1"; }; bad(){ echo "FAIL $1"; fail=1; }
# runs-on line of one top-level job in a workflow file
runs_on(){ awk -v j="  $2:" '$0==j{g=1;next} g&&/^  [A-Za-z0-9_-]+:$/{g=0} g&&/^    runs-on:/{print;exit}' "$1"; }
# The one accepted tier2 text (paiml/.github#149): this exact list, chosen by the input, in sovereign-ci.yml only.
pick="inputs.light_jobs_on_tier2_gate && "; t2="fromJSON('[\"self-hosted\",\"tier2-gate\"]')"
check(){ local f=$1 j=$2 l r; l=$(runs_on "$f" "$j"); r=$l
  [ -n "$l" ] || { bad "$f: no $j job runs-on found"; return; }
  # anchored on what precedes the input, so a negated choice is not accepted
  if [ "${f##*/}" = sovereign-ci.yml ]; then r=${r/"{{ $pick$t2"/"{{ "}; r=${r/"($pick$t2"/"("}; fi
  case "$r" in *clean-room*|*tier2*|*inputs.runs_on*|*intel*) bad "$f: job $j asks for a heavy runner: $l"; return;; esac
  case "$r" in *gate-light*) ok "$f: job $j runs on gate-light";; *) bad "$f: job $j not on gate-light: $l";; esac; }
s=$root/.github/workflows/sovereign-ci.yml
check "$root/.github/workflows/ci.yml" gate; check "$s" gate; check "$s" runner-smells
grep -q 'ubuntu-latest' <<<"$(runs_on "$s" gate)" && ok "fork-head branch still hosted (NO-FORK-1 kept)" || bad "NO-FORK-1 hosted branch lost"
o=$(awk '/^      light_jobs_on_tier2_gate:$/{g=1;next} g&&/^      [A-Za-z0-9_]+:$/{exit} g&&/^        default:/{print;exit}' "$s")
[ "$o" = "        default: false" ] && ok "light_jobs_on_tier2_gate defaults to false" || bad "light_jobs_on_tier2_gate default is not false: $o"
# the container image is amd64 only, so the default labels of runs_on must name the architecture
d=$(awk '/^      runs_on:$/{g=1;next} g&&/^        default:/{print;exit}' "$root/.github/workflows/sovereign-ci.yml")
case "$d" in *'"X64"'*) ok "runs_on default names X64";; *) bad "runs_on default does not name X64: $d";; esac
# mutants: putting the heavy pool back must be caught
t=$(mktemp -d); trap 'rm -rf "${t:?}"' EXIT; mkdir -p "$t/.github/workflows"
if [ -z "${GRL_INNER:-}" ]; then
  cp "$root/.github/workflows/"{ci.yml,sovereign-ci.yml} "$t/.github/workflows/"; sed -i 's/runs-on: \[self-hosted, gate-light\]/runs-on: [self-hosted, Linux, X64, clean-room, intel]/' "$t/.github/workflows/ci.yml"
  GRL_INNER=1 bash "$0" "$t" >/dev/null 2>&1 && bad "mutant M_CI_HEAVY survived" || ok "mutant M_CI_HEAVY detected"
  cp "$root/.github/workflows/"{ci.yml,sovereign-ci.yml} "$t/.github/workflows/"; sed -i "s/|| fromJSON('\[\"self-hosted\",\"gate-light\"\]')/|| fromJSON(inputs.runs_on)/" "$t/.github/workflows/sovereign-ci.yml"
  GRL_INNER=1 bash "$0" "$t" >/dev/null 2>&1 && bad "mutant M_SOV_HEAVY survived" || ok "mutant M_SOV_HEAVY detected"
  # planted faults: the sed must change the file, and the one refusal must be the named one
  mut(){ local n=$1 f=$2 out
    cp "$root/.github/workflows/"{ci.yml,sovereign-ci.yml} "$t/.github/workflows/"; sed -i "$3" "$t/.github/workflows/$f"
    cmp -s "$root/.github/workflows/$f" "$t/.github/workflows/$f" && { bad "mutant $n changed nothing"; return; }
    out=$(GRL_INNER=1 bash "$0" "$t" 2>&1) && { bad "mutant $n survived"; return; }
    out=$(grep '^FAIL' <<<"$out")
    [[ $out == *"$4"* && $out != *$'\n'* ]] && ok "mutant $n detected" || bad "mutant $n refused by the wrong check: $out"; }
  g='/^  gate:$/,/^    runs-on:/'; rs='/^  runner-smells:$/,/^    runs-on:/'; heavy='job gate asks for a heavy runner'
  mut M_TIER2 sovereign-ci.yml "$g s/\"tier2-gate\"/\"tier2\"/" "$heavy"
  mut M_TIER2_LONGER sovereign-ci.yml "$g s/\"tier2-gate\"/\"tier2-gate-x\"/" "$heavy"
  mut M_TIER2_CLEAN_ROOM sovereign-ci.yml "$g s/\"tier2-gate\"/\"tier2-gate\",\"clean-room\"/" "$heavy"
  mut M_TIER2_UNKNOWN sovereign-ci.yml "$g s/\"tier2-gate\"/\"tier2-gate\",\"gpu\"/" "$heavy"
  mut M_TIER2_NEGATED sovereign-ci.yml "$g s/inputs.light_jobs_on/!inputs.light_jobs_on/" "$heavy"
  mut M_TIER2_CI ci.yml "$g s/gate-light\]/gate-light, tier2-gate]/" "$heavy"
  mut M_GATE_RUNS_ON sovereign-ci.yml "$g s/|| fromJSON('\[\"self-hosted\",\"gate-light\"\]')/|| fromJSON(inputs.runs_on)/" "$heavy"
  mut M_SMELLS_HEAVY sovereign-ci.yml "$rs s/\"gate-light\"/\"clean-room\"/" 'job runner-smells asks for a heavy runner'
  mut M_DEFAULT_ON sovereign-ci.yml '/^      light_jobs_on_tier2_gate:$/,/default:/ s/default: false/default: true/' 'default is not false'
fi
exit $fail
