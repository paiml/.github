#!/usr/bin/env bash
# lint-workflow-yaml.sh — the line rules of the workflow YAML lint, in shell, so the check needs no provisioned linter.
# Refuses trailing whitespace, CRLF line ends, a missing final newline and a second YAML document. It also refuses a
# file or sub-folder name outside [A-Za-z0-9._-], a BOM at the start, and in the content CR, every other control
# character but LF and tab (a tab at a line end is trailing whitespace), U+0085, U+2028 and U+2029. It reads every
# *.yml and *.yaml under the folder, hidden ones and sub-folders too. Syntax and duplicate keys are actionlint's, which
# runs as the next step of `validate`; it reads only the first document, hence the last rule.
# Usage: lint-workflow-yaml.sh [dir]     (default .github/workflows)
#        lint-workflow-yaml.sh --self-test
set -uo pipefail

lint() {
  local dir=${1%/} f n=0 bad=0 hits files
  # NUL between names: a name may hold a newline
  mapfile -d '' files < <(set -o pipefail; find -L "$dir" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | LC_ALL=C sort -z)
  wait "$!" || { echo "FAIL $dir: cannot list"; return 1; }
  for f in "${files[@]}"; do
    n=$((n + 1))
    # %q: a name with a newline must not start a line of its own in the log
    (LC_ALL=C; [[ ${f#"$dir"/} != *[!A-Za-z0-9._/-]* ]]) || { printf 'FAIL %q: name has a character outside [A-Za-z0-9._-]\n' "$f"; bad=1; }
    # bytes, not the characters of this machine's language. A NUL cannot stand in a pattern, so it is counted
    hits=$(LC_ALL=C grep -a -n -e $'[\x01-\x08\x0b-\x1f\x7f]' -e $'\xc2[\x80-\x9f]' -e $'\xe2\x80[\xa8\xa9]' "$f")
    case $? in
      0) echo "FAIL $f: control character, CR or Unicode line break on line(s): $(cut -d: -f1 <<<"$hits" | tr '\n' ' ')"; bad=1 ;;
      1) ;;
      *) echo "FAIL $f: cannot read"; bad=1 ;;
    esac
    [ "$(LC_ALL=C tr -cd '\000' <"$f" | wc -c)" -eq 0 ] || { echo "FAIL $f: NUL byte"; bad=1; }
    [ "$(head -c 3 "$f" | od -An -tx1 | tr -d ' \n')" != efbbbf ] || { echo "FAIL $f: BOM at the start"; bad=1; }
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
  done
  [ "$n" -gt 0 ] || { echo "FAIL no workflow file under $dir: nothing was linted"; return 1; }
  [ "$bad" -eq 0 ] && echo "ok   $n workflow file(s): names, characters and line ends clean, one document each"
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
  # names
  row name-all-allowed 0 'line ends clean'     sub-1/A_z.0-9.yml 'on: push\n'
  row name-space       1 'name has a character' 'a b.yml' 'on: push\n'
  row name-non-ascii   1 'name has a character' $'\xc3\xa9.yml' 'on: push\n'
  row name-colon       1 'name has a character' 'a:b.yml' 'on: push\n'
  row name-newline     1 'name has a character' $'a\nb.yml' 'on: push\n'
  row name-sub-folder  1 'name has a character' 'x y/a.yml' 'on: push\n'
  # content: each sits in the middle of a line, so only the new rule can see it
  row tab-inside       0 'line ends clean'     a.yml     'a:\t1\n'
  # U+00A7 U+00B7 U+00D7 U+00F7 U+2013 U+2014, and the neighbours U+00A0, U+2027, U+202A
  row other-non-ascii  0 'line ends clean'     a.yml     '# \302\247 \302\267 \303\227 \303\267 \342\200\223 \342\200\224 \302\240x \342\200\247 \342\200\252x\n'
  row cr-inside        1 'break on line(s): 1' a.yml     'a: 1\rb: 2\n'
  row nul              1 'NUL byte'            a.yml     'a: x\000y\n'
  row c0-first         1 'break on line(s): 1' a.yml     'a: x\001y\n'
  row backspace        1 'break on line(s): 1' a.yml     'a: x\010y\n'
  row vertical-tab     1 'break on line(s): 1' a.yml     'a: x\013y\n'
  row form-feed        1 'break on line(s): 1' a.yml     'a: x\014y\n'
  row escape           1 'break on line(s): 2' a.yml     'a: 1\nb: x\033y\n'
  row c0-last          1 'break on line(s): 1' a.yml     'a: x\037y\n'
  row delete           1 'break on line(s): 1' a.yml     'a: x\177y\n'
  row c1-first         1 'break on line(s): 1' a.yml     'a: x\302\200y\n'
  row next-line        1 'break on line(s): 1' a.yml     'a: x\302\205y\n'
  row c1-last          1 'break on line(s): 1' a.yml     'a: x\302\237y\n'
  row line-separator   1 'break on line(s): 1' a.yml     'a: x\342\200\250y\n'
  row para-separator   1 'break on line(s): 1' a.yml     'a: x\342\200\251y\n'
  row bom              1 'BOM at the start'    a.yml     '\357\273\277on: push\n'
  return "$fails"
}

case ${1:-} in
  --self-test) self_test ;;
  *) lint "${1:-.github/workflows}" ;;
esac
