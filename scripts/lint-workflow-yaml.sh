#!/usr/bin/env bash
# lint-workflow-yaml.sh — the line rules of the workflow YAML lint, in shell, so the check needs no provisioned linter.
# Refuses trailing whitespace, CRLF line ends, a missing final newline and a second YAML document. It reads every
# *.yml and *.yaml under the folder, hidden ones and sub-folders too. Syntax and duplicate keys are actionlint's, which
# runs as the next step of `validate`; it reads only the first document, hence the last rule.
# Usage: lint-workflow-yaml.sh [dir]     (default .github/workflows)
#        lint-workflow-yaml.sh --self-test
set -uo pipefail

lint() {
  local dir=$1 f n=0 bad=0 hits list
  list=$(find -L "$dir" -type f \( -name '*.yml' -o -name '*.yaml' \) | LC_ALL=C sort) || { echo "FAIL $dir: cannot list"; return 1; }
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    n=$((n + 1))
    # CR is whitespace too, so this one pattern also refuses CRLF
    hits=$(grep -n '[[:space:]]$' "$f")
    case $? in
      0) echo "FAIL $f: trailing whitespace or CRLF on line(s): $(cut -d: -f1 <<<"$hits" | tr '\n' ' ')"; bad=1 ;;
      1) ;;
      *) echo "FAIL $f: cannot read"; bad=1 ;;
    esac
    # $(...) drops a final newline, so anything left means the last byte is not one
    [ -z "$(tail -c 1 "$f")" ] || { echo "FAIL $f: no newline at end of file"; bad=1; }
    # a marker is fine only before the first line of content
    hits=$(awk '/^(---|\.\.\.)([[:space:]]|$)/ { if (seen) { print NR; exit } seen = 1; next } !/^[[:space:]]*(#|$)/ { seen = 1 }' "$f")
    [ -z "$hits" ] || { echo "FAIL $f: second YAML document at line $hits"; bad=1; }
  done <<<"$list"
  [ "$n" -gt 0 ] || { echo "FAIL no workflow file under $dir: nothing was linted"; return 1; }
  [ "$bad" -eq 0 ] && echo "ok   $n workflow file(s): line ends clean, one document each"
  return "$bad"
}

self_test() {
  local fails=0
  t=$(mktemp -d) || return 2 # not local: the EXIT trap reads it after this function has returned
  trap 'rm -rf "${t:?}"' EXIT
  # row <name> <wanted rc> <wanted text> <file name> <printf format of the content>
  row() {
    local d="$t/$1" out rc
    mkdir -p "$d" "$(dirname "$d/$4")"
    # shellcheck disable=SC2059 # the content is a format on purpose
    printf -- "$5" >"$d/$4"
    out=$(lint "$d"); rc=$?
    if [ "$rc" -eq "$2" ] && [[ $out == *"$3"* ]]; then echo "ok   $1"
    else echo "FAIL $1: rc=$rc $out"; fails=1; fi
  }
  row clean            0 'line ends clean'     a.yml     'on: push\n\njobs: {}\n'
  row trailing-space   1 'line(s): 2'          a.yml     'on: push\njobs: {} \n'
  row trailing-tab     1 'line(s): 1'          a.yml     'on: push\t\njobs: {}\n'
  row crlf             1 'line(s): 1 2'        a.yml     'on: push\r\njobs: {}\r\n'
  row no-final-newline 1 'no newline at end'   a.yml     'on: push\njobs: {}'
  row yaml-suffix      1 'line(s): 1'          a.yaml    'on: push \n'
  row hidden-file      1 'line(s): 1'          .a.yml    'on: push \n'
  row sub-folder       1 'line(s): 1'          sub/a.yml 'on: push \n'
  row leading-marker   0 'one document each'   a.yml     '# note\n---\non: push\n'
  row second-document  1 'document at line 2'  a.yml     'on: push\n---\nb: 1\nb: 2\n'
  row two-markers      1 'document at line 3'  a.yml     '---\non: push\n--- # next\nb: 1\n'
  row end-marker       1 'document at line 2'  a.yml     'on: push\n...\nb: 1\n'
  row dashes-in-text   0 'one document each'   a.yml     'run: |\n  ---\n  ...\n---x: 1\n'
  row nothing-scanned  1 'nothing was linted'  a.txt     'on: push\n'
  return "$fails"
}

case ${1:-} in
  --self-test) self_test ;;
  *) lint "${1:-.github/workflows}" ;;
esac
