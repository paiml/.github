#!/usr/bin/env bash
# RUSTC-WRAPPER GUARD (paiml/.github#145): in a container job, every step that runs cargo must set RUSTC_WRAPPER in its
# own env block, even when the value is ''. A pre-job hook on the self-hosted runners exports a host-absolute
# RUSTC_WRAPPER through GITHUB_ENV; the job container has no such path, so a cargo step that inherits it fails inside
# cargo's rustc probe ("never executed"). Only the step-level key counts: GITHUB_ENV is not visible in the workflow text.
# Read with scripts/cargo-rustc-wrapper-scan.awk (block layout only; yaml2json.awk refuses flow collections, which these
# workflows use). Comment lines never count. A file with a container job that yields no step rows is RED (unread, not clean).
# Usage: test-cargo-rustc-wrapper.sh [workflow.yml ...] | --self-test   (no file: every .github/workflows/*.yml)
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/.." && pwd)
command -v awk >/dev/null || { echo "::error::awk is not on PATH" >&2; exit 2; }
CRE='(^|[^A-Za-z0-9_./-])cargo([ \t"$]|$)'

# check FILE -> 0 clean; 1 offenders printed; 2 unreadable or a container job with no steps read.
check() {
  local f=$1 rows bad
  rows=$(awk -v cre="$CRE" -f "$here/cargo-rustc-wrapper-scan.awk" "$f") || { echo "RED: $f could not be read"; return 2; }
  if [ -z "$rows" ] && grep -q '^    container:' "$f"; then
    echo "RED: $f has a container job but no step was read (guard would be vacuous)"; return 2
  fi
  bad=$(printf '%s\n' "$rows" | awk -F'\t' -v file="$f" '$4 == 1 && $3 == 0 { printf "RED %s: job \"%s\" step \"%s\" runs cargo without an explicit RUSTC_WRAPPER\n", file, $1, $2 }')
  [ -z "$bad" ] && return 0
  printf '%s\n' "$bad"
  return 1
}

if [ "${1:-}" = "--self-test" ]; then
  T=$(mktemp -d); trap 'rm -rf "${T:?}"' EXIT
  fails=0
  mk() { printf '%s\n' "$2" > "$T/$1.yml"; }
  expect() { # NAME WANT: the verdict must be exactly WANT
    local got=0
    check "$T/$1.yml" >/dev/null 2>&1 || got=$?
    if [ "$got" = "$2" ]; then echo "ok: $1 -> $got"; else echo "FAIL: $1 want $2 got $got"; fails=1; fi
  }
  mk good 'name: fixture
on:
  workflow_call:
jobs:
  lint:
    runs-on: [self-hosted, clean-room]
    container:
      image: x
    steps:
      - uses: actions/checkout@v6
      - name: Supply chain audit (cargo deny)
        env:
          RUSTC_WRAPPER: ""
        run: |
          # cargo deny in a comment does not count
          cargo deny check
'
  mk mutant_no_key 'name: fixture
jobs:
  lint:
    container:
      image: x
    steps:
      - name: Supply chain audit (cargo deny)
        run: |
          cargo deny check
'
  mk mutant_single_line_run 'name: fixture
jobs:
  lint:
    container:
      image: x
    steps:
      - name: fmt
        run: cargo fmt --all -- --check
'
  mk host_job_exempt 'name: fixture
jobs:
  security:
    runs-on: [self-hosted]
    steps:
      - name: audit
        run: |
          cargo audit
'
  mk comment_only 'name: fixture
jobs:
  lint:
    container:
      image: x
    steps:
      - name: note
        run: |
          # cargo deny runs below
          echo ok
'
  mk key_on_other_step_only 'name: fixture
jobs:
  lint:
    container:
      image: x
    steps:
      - name: clippy
        env:
          RUSTC_WRAPPER: ""
        run: cargo clippy
      - name: deny
        run: cargo deny check
'
  mk empty_container_job 'name: fixture
jobs:
  lint:
    container:
      image: x
'
  expect good 0
  expect mutant_no_key 1
  expect mutant_single_line_run 1
  expect host_job_exempt 0
  expect comment_only 0
  expect key_on_other_step_only 1
  expect empty_container_job 2
  expect unreadable 2
  [ "$fails" = 0 ] && echo "GREEN: RUSTC_WRAPPER guard fires on a missing key and passes an explicit one" || { echo RED; exit 1; }
  exit 0
fi

files=("$@")
if [ "${#files[@]}" = 0 ]; then
  files=("$root"/.github/workflows/*.yml)
fi
rc=0
for f in "${files[@]}"; do
  v=0; check "$f" || v=$?
  [ "$v" = 0 ] || rc=1
done
if [ "$rc" = 0 ]; then echo "GREEN: every cargo step in a container job sets RUSTC_WRAPPER"; else echo RED; fi
exit "$rc"
