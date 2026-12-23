#!/usr/bin/env bash
# test-gate-seat.sh: in sovereign-ci.yml only the job `gate` may leave the runners of runs_on, only for tier2-gate, only when
# the caller asks for it, and it runs no code of a repository there. Every text is compared whole. Then it plants mistakes in a
# copy, and each must be refused.
# usage: test-gate-seat.sh [ROOT]
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
s=$root/.github/workflows/sovereign-ci.yml
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
job() { awk -v j="  $1:" '$0 == j {g = 1; next} g && /^  [A-Za-z0-9_-]+:$/ {exit} g' "$s"; }
seat() { job "$1" | grep -m1 '^    runs-on:'; }

caller="    runs-on: \${{ fromJSON(inputs.runs_on) }}"
choice="    runs-on: \${{ inputs.light_jobs_on_tier2_gate && fromJSON('[\"self-hosted\",\"tier2-gate\"]') || fromJSON(inputs.runs_on) }}"
jobs=$(awk '/^jobs:$/ {g = 1; next} g && /^  [A-Za-z0-9_-]+:$/ {gsub(/[ :]/, ""); print}' "$s")
[ "$(grep -c . <<<"$jobs")" -ge 7 ] || bad "fewer than 7 jobs were read"
for j in $jobs; do
    want=$caller; [ "$j" = gate ] && want=$choice
    if [ "$(seat "$j")" = "$want" ]; then ok "$j has its runner"; else bad "$j asks for another runner: $(seat "$j")"; fi
done
[ "$(grep -c '^    runs-on:' "$s")" = "$(grep -c . <<<"$jobs")" ] || bad "a job has no runs-on, or two"
if job gate | grep -qE '^ +(- )?uses:'; then bad "gate runs an action"; else ok "gate runs no action and no checkout"; fi
default=$(awk '/^      light_jobs_on_tier2_gate:$/ {g = 1; next} g && /^      [A-Za-z0-9_]+:$/ {exit} g && /^        default:/' "$s")
if [ "$default" = "        default: false" ]; then ok "the input is off by default"; else bad "the input is not off by default: $default"; fi

if [ -z "${INNER:-}" ]; then
    t=$(mktemp -d) || exit 2
    trap 'rm -rf -- "${t:?}"' EXIT
    mkdir -p "$t/.github/workflows"
    plant() { # name, sed expression, the one refusal it must cause
        local out
        sed "$2" "$s" >"$t/.github/workflows/sovereign-ci.yml"
        cmp -s "$s" "$t/.github/workflows/sovereign-ci.yml" && { bad "planted '$1' changed nothing"; return; }
        out=$(INNER=1 bash "$0" "$t" 2>&1) && { bad "planted '$1' was not seen"; return; }
        if [[ $(grep '^FAIL' <<<"$out") == "FAIL $3"* ]]; then ok "planted '$1' is refused"; else bad "planted '$1': wrong refusal: $(grep '^FAIL' <<<"$out")"; fi
    }
    g='/^  gate:$/,/^    runs-on:/'
    plant "the big tier2 runners" "$g s/tier2-gate\"/tier2\"/" "gate asks for another runner"
    plant "one label more" "$g s/\"tier2-gate\"/\"tier2-gate\",\"gpu\"/" "gate asks for another runner"
    plant "the choice turned round" "$g s/{{ inputs.light/{{ !inputs.light/" "gate asks for another runner"
    plant "a hosted runner" "$g s/runs-on: .*/runs-on: ubuntu-latest/" "gate asks for another runner"
    plant "the tests on the small runner too" "/^  test:\$/,/^    runs-on:/ s/{{ fromJSON/{{ inputs.light_jobs_on_tier2_gate \&\& fromJSON('[\"self-hosted\",\"tier2-gate\"]') || fromJSON/" "test asks for another runner"
    plant "on by default" "/^      light_jobs_on_tier2_gate:\$/,/default:/ s/default: false/default: true/" "the input is not off by default"
    plant "a checkout in gate" "/^  gate:\$/,\$ s/^    steps:\$/    steps:\n      - uses: actions\/checkout@v7/" "gate runs an action"
fi
exit $fail
