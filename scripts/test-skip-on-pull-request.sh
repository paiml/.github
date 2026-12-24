#!/usr/bin/env bash
# test-skip-on-pull-request.sh: sovereign-ci.yml, input skip_on_pull_request. It runs the real script of `gate` with planted
# results, and reads the jobs: a named job can be skipped only by its own `if:` (no `needs:`), so a `skipped` that the gate
# accepts has one cause. Then it plants mistakes in a copy, and each must be refused.
# usage: test-skip-on-pull-request.sh [ROOT]
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
f=$root/.github/workflows/sovereign-ci.yml
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
t=$(mktemp -d) || exit 2
trap 'rm -rf -- "${t:?}"' EXIT
job() { awk -v j="  $1:" '/^jobs:$/{s=1;next} s&&$0==j{g=1;next} g&&/^  [^ #]/{g=0} g&&!/^[ \t]*#/' "$f"; }

for j in test security provenance; do
    want="    if: \${{ !(github.event_name == 'pull_request' && contains(format(' {0} ', inputs.skip_on_pull_request), ' $j ')) }}"
    got=$(job "$j" | grep '^    if:')
    if [ "$got" = "$want" ]; then ok "$j has its own condition"; else bad "$j: condition is not the accepted one: $got"; fi
    if job "$j" | grep '^    needs:' >/dev/null; then bad "$j has needs: a skip could have a second cause"; else ok "$j has no needs"; fi
done
others=$(awk '/^jobs:$/{s=1;next} s&&/^  [^ #]/{j=$1;sub(/:.*/,"",j)} s&&!/^[ \t]*#/&&/skip_on_pull_request/&&j!="test"&&j!="security"&&j!="provenance"&&j!="gate"{print j}' "$f" | sort -u | tr '\n' ' ')
if [ -z "$others" ]; then ok "no other job reads the input"; else bad "another job reads the input: $others"; fi
default=$(awk '$0=="      skip_on_pull_request:"{g=1;next} g&&(/^      [^ ]/||/^[^ ]/){exit} g&&/^        default:/' "$f")
if [ "$default" = "        default: ''" ]; then ok "the input is empty by default"; else bad "the input is not empty by default: $default"; fi

# A step that only a pull request runs, or that reads the request, would run on NO event inside a job the request leaves out.
for j in test security provenance; do
    got=$(job "$j" | grep -E "^        if:.*pull_request|github\.event\.pull_request\.(base|head)" | head -n 1)
    if [ -z "$got" ]; then ok "$j has no step for pull requests only"; else bad "$j has a step that only a pull request can run: $got"; fi
done
parity=$(job lint | awk '/^      - name: roadmap-fragment-parity$/{g=1;next} g&&/^      - /{exit} g&&/^        if:/')
if [ "$parity" = "        if: \${{ github.event_name == 'pull_request' }}" ]; then ok "roadmap-fragment-parity is in lint, on pull requests"; else bad "roadmap-fragment-parity is not in lint on pull requests: $parity"; fi
if job lint | grep '^    if:' >/dev/null; then bad "lint has a condition: its steps could be left out"; else ok "lint has no condition"; fi
job provenance | grep '^    continue-on-error: true$' >/dev/null && ok "provenance is continue-on-error: a failed attest reads as success" || bad "provenance changed: judge its failure again"

# the script of the step "Check results", as it stands
awk '/^  gate:$/{g=1} g&&/^        run: \|$/{r=1;next} r' "$f" | sed 's/^          //' >"$t/gate.sh"
grep -q 'for pair in' "$t/gate.sh" || bad "the script of gate was not found"

# row NAME WANT EVENT LIST test lint coverage security provenance   (WANT: green | red)
row() {
    local name=$1 want=$2 event=$3 list=$4 got
    sed -e "s/\${{ needs.test.result }}/$5/g" -e "s/\${{ needs.lint.result }}/$6/g" -e "s/\${{ needs.coverage.result }}/$7/g" \
        -e "s/\${{ needs.security.result }}/$8/g" -e "s/\${{ needs.provenance.result }}/$9/g" "$t/gate.sh" >"$t/row.sh"
    if EVENT_NAME=$event SKIP_ON_PR=$list COVERAGE_ON=tag GIT_REF=refs/heads/x bash "$t/row.sh" >"$t/row.log" 2>&1; then got=green; else got=red; fi
    if [ "$got" = "$want" ]; then ok "row $name: $got"; else bad "row $name: $got, want $want"; fi
}
all='test security provenance'
S=success K=skipped
row "nothing named, all green"                green pull_request ""   $S $S $K $S $S
row "all three left out on a pull request"    green pull_request "$all" $K $S $K $K $K
row "left out, but they ran and passed"       green pull_request "$all" $S $S $K $S $S
i=0
for j in test security provenance; do
    for r in failure cancelled ""; do
        if [ "$j" = provenance ] && [ "$r" = failure ]; then continue; fi # continue-on-error: cannot be produced
        v=($S $S $S); v[i]=$r
        row "$j named, result '${r:-missing}'"  red pull_request "$all" "${v[0]:-}" $S $K "${v[1]:-}" "${v[2]:-}"
    done
    v=($S $S $S); v[i]=$K
    for e in push schedule merge_group workflow_dispatch pull_request_target; do
        row "$j skipped on $e although named"   red $e "$all" "${v[0]}" $S $S "${v[1]}" "${v[2]}"
    done
    others=${all/$j/}
    want=red; [ "$j" = provenance ] && want=green # as before: gate never judged provenance for a caller that does not name it
    row "$j skipped and not named"              $want pull_request "$others" "${v[0]}" $S $K "${v[1]}" "${v[2]}"
    i=$((i + 1))
done
row "lint skipped"                            red pull_request "$all" $S $K $K $S $S
for w in lint coverage gate tests Test '*' 'test,security'; do
    row "unknown word '$w'"                     red pull_request "$w" $S $S $K $S $S
done
row "unknown word on a push"                  red push "lint"       $S $S $S $S $S
row "push, all ran"                           green push "$all"     $S $S $K $S $S
row "a failed attest (the job reads success)"   green push "$all"     $S $S $K $S $S

if [ -z "${SKIP_INNER:-}" ]; then
    mkdir -p "$t/m/.github/workflows"
    plant() { # name, sed expression, a text that the refusals must contain
        local out
        sed "$2" "$f" >"$t/m/.github/workflows/sovereign-ci.yml"
        cmp -s "$f" "$t/m/.github/workflows/sovereign-ci.yml" && { bad "planted '$1' changed nothing"; return; }
        out=$(SKIP_INNER=1 bash "$0" "$t/m" 2>&1) && { bad "planted '$1' was not seen"; return; }
        if grep '^FAIL' <<<"$out" | grep -F -- "$3" >/dev/null; then ok "planted '$1' is refused"; else bad "planted '$1': wrong refusal"; fi
    }
    plant "a skip accepted on every event"  's/ && \[ "\$EVENT_NAME" = pull_request \]//' "skipped on push"
    plant "a skip accepted for any job"     's/ && \[\[ "\$left_out" == \*" \$job "\* \]\]//' "skipped and not named"
    plant "lint may be named"               's/test|security|provenance) left_out/test|security|provenance|lint) left_out/' "unknown word 'lint'"
    plant "a typing mistake is let pass"    's/is not one of test, security, provenance"; exit 1/is not one of test, security, provenance"/' "unknown word 'tests'"
    plant "provenance never judged"         's/provenance_pair="provenance:.*" ;; esac$/: ;; esac/' "provenance named, result 'cancelled'"
    plant "test with needs"                 '/^  test:$/,/^    runs-on:/ s/^    name: test$/&\n    needs: [lint]/' "test has needs"
    plant "security left out on push too"   "/^  security:\$/,/^    runs-on:/ s/github.event_name == 'pull_request' \&\& //" "security: condition"
    plant "a pull-request step in security" 's/^      - name: Audit$/&\n        if: ${{ github.event_name == \x27pull_request\x27 }}/' "security has a step"
    plant "a list by default"               '/^      skip_on_pull_request:$/,/type:/ s/default: .*/default: test/' "not empty by default"
fi
exit $fail
