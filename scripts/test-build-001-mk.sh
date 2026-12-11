#!/usr/bin/env bash
# test-build-001-mk.sh - self-test for mk/build-001.mk (BUILD-002 section 6, U-12, U-13; R569/R574/R575).
# Builds two fixture workspaces and a git fixture under a temp root, runs the REAL targets with a fake `cargo` that
# delegates `metadata` to the real cargo and echoes every other call, so no build, test or coverage run happens.
# Then plants one mutant at a time in a copy of the include and requires the suite to go red.
set -u
H=$(cd "$(dirname "$0")/.." && pwd)
MK=$H/mk/build-001.mk
R=$(mktemp -d "${TMPDIR:-/mnt/nvme-raid0/tmp/noah}/b1-selftest.XXXXXX") || exit 1
REAL=$(command -v cargo) || { echo "FAIL no cargo on PATH"; exit 1; }
MAKE_BIN=$(command -v make)
REAL_MAKE=/usr/bin/make; [ -x "$REAL_MAKE" ] || REAL_MAKE=$MAKE_BIN
sf=0
ok() { [ "${QUIET:-0}" = 1 ] || echo "PASS $1"; }
no() { echo "FAIL $1"; sf=$((sf + 1)); }
norm() { local x=${1//$'\n'/ }; set -f; set -- $x; set +f; echo "$*"; }
is() { # is <name> <expected> <actual>
  local a; a=$(norm "$3")
  if [ "$a" = "$2" ]; then ok "$1"; else no "$1: expected [$2] got [$a]"; fi
}
has() { case "$3" in *"$2"*) ok "$1" ;; *) no "$1: missing [$2] in [$(norm "$3")]" ;; esac; }
mkdir -p "$R/bin" "$R/bin2"
cat > "$R/bin/cargo" <<EOF
#!/bin/sh
if [ "\$1" = metadata ]; then exec "$REAL" "\$@"; fi
echo "CARGO \$*"
EOF
chmod +x "$R/bin/cargo"
ln -s /bin/sh "$R/bin2/sh"
crate() { # crate <dir> <name> [dependency-lines]
  mkdir -p "$1/src"
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n%s\n' "$2" "${3:-}" > "$1/Cargo.toml"
  : > "$1/src/lib.rs"
}
build_virtual() { # a <- b <- c ; e dev-depends on a ; d alone
  local d=$1 mk=$2
  mkdir -p "$d/mk" "$d/notebooks" "$d/crates/a/contracts" "$d/crates/d/shaders"
  printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n' > "$d/Cargo.toml"
  crate "$d/crates/a" a
  crate "$d/crates/b" b $'[dependencies]\na = { path = "../a" }'
  crate "$d/crates/c" c $'[dependencies]\nb = { path = "../b" }'
  crate "$d/crates/d" d
  crate "$d/crates/e" e $'[dev-dependencies]\na = { path = "../a" }'
  : > "$d/crates/a/contracts/x.yaml"; : > "$d/crates/d/shaders/s.wgsl"; : > "$d/notebooks/n.ipynb"; : > "$d/README.md"
  cp "$mk" "$d/mk/build-001.mk"
  printf 'all: ; @echo default-all\ninclude mk/build-001.mk\n' > "$d/Makefile"
  printf 'include mk/build-001.mk\nall: ; @echo default-all\n' > "$d/top.mk"
}
build_extpath() { # ws members a, b; b -> shared/x (not a member, outside ws) -> a: a change in a must reach b through x
  local d=$1 mk=$2
  mkdir -p "$d/ws/mk"
  printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n' > "$d/ws/Cargo.toml"
  crate "$d/ws/crates/a" a
  crate "$d/ws/crates/b" b $'[dependencies]\nx = { path = "../../../shared/x" }'
  crate "$d/shared/x" x $'[dependencies]\na = { path = "../../ws/crates/a" }'
  cp "$mk" "$d/ws/mk/build-001.mk"; printf 'include mk/build-001.mk\n' > "$d/ws/Makefile"
}
build_rootpkg() { # a root package plus one member
  local d=$1 mk=$2
  mkdir -p "$d/mk" "$d/docs"
  printf '[package]\nname = "rootp"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\nresolver = "2"\nmembers = ["crates/z"]\n' > "$d/Cargo.toml"
  mkdir -p "$d/src"; : > "$d/src/lib.rs"; : > "$d/docs/x.md"
  crate "$d/crates/z" z
  cp "$mk" "$d/mk/build-001.mk"
  printf 'include mk/build-001.mk\n' > "$d/Makefile"
}
mk() { PATH=$R/bin:$PATH "$MAKE_BIN" -s -C "$@" 2>&1; }          # mk <dir> <make args...>
aff() { B1_CHANGED_FILES=$1 mk "$2" "${3:-affected}"; }           # aff <files> <dir> [target]
git_in() { git -C "$1" -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c core.hooksPath=/dev/null "${@:2}"; }
suite() { # suite <include-file>
  local mkf=$1 V=$R/fv.$2 P=$R/fr.$2 G=$R/fg.$2 S=$R/fs.$2 out
  build_virtual "$V" "$mkf"; build_rootpkg "$P" "$mkf"
  # U-13 and the affected set (virtual workspace)
  is "1 one crate: direct set" "a" "$(aff crates/a/src/lib.rs "$V")"
  is "1b check flags are direct only" "CARGO fmt --all -- --check CARGO clippy -p a --all-targets -j 8 -- -D warnings CARGO check -p a -j 8" "$(B1_CHANGED_FILES=crates/a/src/lib.rs mk "$V" check | grep -v '^build-001')"
  is "1c test-fast adds reverse deps, dev-deps too" "CARGO nextest run -p a -p b -p c -p e --profile default --test-threads 4" "$(B1_CHANGED_FILES=crates/a/src/lib.rs mk "$V" test-fast | grep -v '^build-001')"
  is "2 unrelated crate" "d" "$(aff crates/d/src/lib.rs "$V")"
  is "2b unrelated crate test-fast" "CARGO nextest run -p d --profile default --test-threads 4" "$(B1_CHANGED_FILES=crates/d/src/lib.rs mk "$V" test-fast | grep -v '^build-001')"
  is "3 root file selects the whole workspace" "a b c d e" "$(aff README.md "$V")"
  is "3b whole workspace uses --workspace" "CARGO nextest run --workspace --profile default --test-threads 4" "$(B1_CHANGED_FILES=README.md mk "$V" test-fast | grep -v '^build-001')"
  is "4 no changed file is never empty" "a b c d e" "$(aff '' "$V")"
  is "5 shader in a crate selects all" "a b c d e" "$(aff crates/d/shaders/s.wgsl "$V")"
  is "6 contract in a crate selects all" "a b c d e" "$(aff crates/a/contracts/x.yaml "$V")"
  is "6b singular contract dir selects all" "a b c d e" "$(aff crates/a/contract/x.yaml "$V")"
  is "7 notebook outside any crate selects all" "a b c d e" "$(aff notebooks/n.ipynb "$V")"
  is "7b shader extension anywhere selects all" "a b c d e" "$(aff crates/b/src/k.comp "$V")"
  is "8 two crates" "b d" "$(aff $'crates/b/src/lib.rs\ncrates/d/src/lib.rs' "$V")"
  is "8b two crates test-fast" "CARGO nextest run -p b -p c -p d --profile default --test-threads 4" "$(B1_CHANGED_FILES=$'crates/b/src/lib.rs\ncrates/d/src/lib.rs' mk "$V" test-fast | grep -v '^build-001')"
  is "9 root Cargo.toml selects all" "a b c d e" "$(aff Cargo.toml "$V")"
  is "10 a crate manifest is that crate" "b" "$(aff crates/b/Cargo.toml "$V")"
  # root package: owns only src/ tests/ examples/ benches/
  is "11 root package source" "rootp" "$(aff src/lib.rs "$P")"
  is "12 root package docs select all" "rootp z" "$(aff docs/x.md "$P")"
  is "13 member of a root-package workspace" "z" "$(aff crates/z/src/lib.rs "$P")"
  # the git path: committed, staged, unstaged, untracked, rename
  rm -rf -- "${G:?}"; cp -R "$V" "$G"; : > "$G/crates/d/src/extra.rs"
  git_in "$G" init -q -b main && git_in "$G" add -A && git_in "$G" commit -q -m base
  git_in "$G" checkout -q -b feat
  printf 'x\n' >> "$G/crates/b/src/lib.rs"; git_in "$G" add -A; git_in "$G" commit -q -m b
  printf 'x\n' >> "$G/crates/d/src/lib.rs"; git_in "$G" add -A
  printf 'x\n' >> "$G/crates/e/src/lib.rs"
  : > "$G/crates/c/src/new.rs"
  is "14 git: committed, staged, unstaged and untracked" "b c d e" "$(B1_BASE=main mk "$G" affected)"
  git_in "$G" add -A; git_in "$G" commit -q -m rest
  git_in "$G" checkout -q main; git_in "$G" checkout -q -b feat2
  git_in "$G" mv crates/d/src/extra.rs crates/b/src/moved.rs
  out=$(B1_BASE=main mk "$G" affected)
  is "15 git: a rename across crates counts both paths" "b d" "$out"
  out=$(B1_BASE=refs/none mk "$G" affected)
  has "16 git: no merge base selects the whole workspace" "a b c d e" "$(norm "$out")"
  has "16b git: no merge base says so" "no merge base" "$out"
  # a workspace in a git SUBDIRECTORY: paths are mapped to it, and a change outside it selects the whole workspace
  rm -rf -- "${S:?}"; mkdir -p "$S/rust"; cp -R "$V/." "$S/rust/"
  git_in "$S" init -q -b main && git_in "$S" add -A && git_in "$S" commit -q -m base
  git_in "$S" checkout -q -b feat
  printf 'x\n' >> "$S/rust/crates/b/src/lib.rs"; git_in "$S" add -A; git_in "$S" commit -q -m b
  is "16c git: workspace in a subdirectory, committed change" "b" "$(B1_BASE=main mk "$S/rust" affected)"
  printf 'x\n' >> "$S/rust/crates/d/src/lib.rs"; git_in "$S" add -A
  printf 'x\n' >> "$S/rust/crates/e/src/lib.rs"
  : > "$S/rust/crates/c/src/new.rs"
  is "16d git: subdirectory workspace, staged, unstaged and untracked" "b c d e" "$(B1_BASE=main mk "$S/rust" affected)"
  mkdir -p "$S/crates/b"; printf 'x\n' > "$S/crates/b/collide.rs"   # outside rust/, same relative name as a member dir
  is "16e git: a change outside the workspace dir selects the whole workspace" "a b c d e" "$(B1_BASE=main mk "$S/rust" affected)"
  git_in "$S" add -A; git_in "$S" commit -q -m outside
  is "16f git: the same, committed" "a b c d e" "$(B1_BASE=main mk "$S/rust" affected)"
  # make run from a directory BELOW the workspace root (-f points at the include in the root): same answer as from the root
  git_in "$S" reset -q --hard HEAD~1; mkdir -p "$S/rust/sub"; printf 'include ../mk/build-001.mk\n' > "$S/rust/sub/Makefile"
  mkdir -p "$S/.git/info"; printf 'rust/sub/\n' >> "$S/.git/info/exclude"
  printf 'x\n' >> "$S/rust/crates/b/src/lib.rs"
  is "16g git: make run below the workspace root" "b" "$(B1_BASE=main mk "$S/rust/sub" affected)"
  # a path dependency outside the workspace hides dependents: test-fast takes the whole workspace, affected stays direct
  X=$R/fx.$2; build_extpath "$X" "$mkf"
  is "16h extern path dep: affected stays the direct set" "a" "$(aff crates/a/src/lib.rs "$X/ws")"
  is "16i extern path dep: test-fast selects the whole workspace" "CARGO nextest run --workspace --profile default --test-threads 4" "$(B1_CHANGED_FILES=crates/a/src/lib.rs mk "$X/ws" test-fast | grep -v '^build-001')"
  # any dependency named like a member is an edge (a [patch] to a member shows up as a registry dependency)
  Y=$R/fy.$2; mkdir -p "$Y/mk"; printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n' > "$Y/Cargo.toml"
  crate "$Y/crates/lib" lib; crate "$Y/crates/app" app $'[dependencies]\nlib = "1.0"'; crate "$Y/crates/z" z
  cp "$mkf" "$Y/mk/build-001.mk"; printf 'include mk/build-001.mk\n' > "$Y/Makefile"
  is "16j a dependency named like a member is an edge" "CARGO nextest run -p app -p lib --profile default --test-threads 4" "$(B1_CHANGED_FILES=crates/lib/src/lib.rs mk "$Y" test-fast | grep -v '^build-001')"
  # a target whose source lies outside its own package dir selects the whole workspace
  Z=$R/fz.$2; mkdir -p "$Z/mk"; printf '[workspace]\nresolver = "2"\nmembers = ["crates/*"]\n' > "$Z/Cargo.toml"
  crate "$Z/crates/a" a; crate "$Z/crates/o" o $'[lib]\npath = "../a/src/lib.rs"'
  cp "$mkf" "$Z/mk/build-001.mk"; printf 'include mk/build-001.mk\n' > "$Z/Makefile"
  is "16k [lib] path into another member selects the whole workspace" "a o" "$(aff crates/a/src/lib.rs "$Z")"
  # default goal, either position; clash warning; the seven targets answer (U-12)
  is "17 include at the bottom keeps the default goal" "default-all" "$(mk "$V")"
  is "18 include at the top keeps the default goal" "default-all" "$(mk "$V" -f top.mk)"
  printf 'include mk/build-001.mk\ncheck: ; @echo repo-check\n' > "$V/clash.mk"
  has "19 a repo rule of the same name warns" "overriding recipe" "$(mk "$V" -f clash.mk check)"
  for t in affected check test-fast test cover bench release-check; do
    out=$(PATH=$R/bin:$PATH "$MAKE_BIN" -n -C "$V" "$t" 2>&1) && ok "20 make -n $t answers" || no "20 make -n $t failed: $out"
  done
  has "21 pin: test-fast" "--test-threads 4" "$(mk "$V" -n test-fast)"
  has "21b pin: test" "--test-threads 4" "$(mk "$V" -n test)"
  has "21c pin: override" "--test-threads 2" "$(mk "$V" -n test B1_TEST_THREADS=2)"
  has "22 check has -D warnings" "-D warnings" "$(mk "$V" -n check)"
  has "23 release-check: dry run and semver" "semver-checks" "$(mk "$V" -n release-check)"
  has "23b release-check: publish dry run" "cargo publish --dry-run" "$(mk "$V" -n release-check)"
  has "24 cover without B1_COVER_CMD refuses" "B1_COVER_CMD" "$(mk "$V" cover)"
  [ "$(PATH=$R/bin:$PATH "$MAKE_BIN" -s -C "$V" cover >/dev/null 2>&1; echo $?)" != 0 ] && ok "24b cover without B1_COVER_CMD exits non-zero" || no "24b cover exited 0"
  is "25 cover runs the repo command" "covered" "$(mk "$V" cover "B1_COVER_CMD=echo covered")"
  # a missing jq fails closed and prints no set (PATH holds only sh; the real make binary, a wrapper may need other tools)
  out=$(PATH=$R/bin2 B1_CHANGED_FILES=README.md "$REAL_MAKE" -s -C "$V" affected 2>&1); rc=$?
  [ "$rc" != 0 ] && has "26 no jq: non-zero and says so" "jq is required" "$out" || no "26 no jq exited 0: $out"
}
QUIET=0; suite "$MK" real
real_f=$sf
echo "--- mutants: each must turn the suite red"
QUIET=1
src=$(cat "$MK")
mutant() { # mutant <name> <old> <new>
  local m=$R/mutant.mk
  case "$src" in *"$2"*) ;; *) echo "FAIL mutant $1: pattern absent from the include"; real_f=$((real_f + 1)); return ;; esac
  printf '%s\n' "${src/"$2"/$3}" > "$m"
  sf=0; suite "$m" "m$mi" >/dev/null; mi=$((mi + 1))
  if [ "$sf" -gt 0 ]; then echo "PASS mutant $1 killed ($sf checks red)"; else echo "FAIL mutant $1 survived"; real_f=$((real_f + 1)); fi
}
mi=0
mutant "no thread pin" "--test-threads \$(B1_TEST_THREADS)" ""
mutant "contract class dropped" "(contracts?|shapes?|shaders?)" "(shapes?|shaders?)"
mutant "singular contract dropped" "(contracts?|shapes?|shaders?)" "(contracts|shapes?|shaders?)"
mutant "shader extension class dropped" "ipynb|wgsl|glsl|hlsl|spv|comp|vert|frag" "ipynb"
mutant "root package owns everything" "^(src|tests|examples|benches)/" ""
mutant "empty change set stays empty" "(\$\$fs | length == 0 or " "(\$\$fs | false or "
mutant "reverse deps off" "startswith(\"rdeps\")" "startswith(\"zzz\")"
mutant "default goal not restored" ".DEFAULT_GOAL := \$(_B1_GOAL)" ""
mutant "untracked files ignored" "; git -C \"\$\$top\" -c core.quotepath=off ls-files --others --exclude-standard" ""
mutant "workspace prefix not stripped" "\"\$\${p#\"\$\$pre\"}\"" "\"\$\$p\""
mutant "prefix taken from the cwd" "pre=\"\$\${wr#\"\$\$top\"/}/\"" "pre=\"\$\$(git rev-parse --show-prefix)\""
mutant "extern path deps ignored" "then (if \$\$ext then \$\$all else reduce" "then (if false then \$\$all else reduce"
mutant "only path dependencies are edges" "deps: [ .dependencies[] | .name ]," "deps: [ .dependencies[] | select(.source == null) | .name ],"
mutant "out-of-dir targets ignored" "any(\$\$pk[]; .odd) or " ""
mutant "outside paths not marked" "printf '../%s\\n'" "printf '%s\\n'"
mutant "renames collapsed" "--no-renames " ""
mutant "jq check removed" "command -v jq >/dev/null 2>&1 || { echo \"build-001: jq is required\" >&2; exit 1; }" "true"
mutant "clippy denies nothing" "-- -D warnings" ""
rm -rf -- "${R:?}"
[ -e "$R" ] && { echo "FAIL cleanup left $R"; real_f=$((real_f + 1)); } || echo "PASS temp root removed"
if [ "$real_f" -eq 0 ]; then echo "test-build-001-mk: all checks passed"; exit 0; fi
echo "test-build-001-mk: $real_f check(s) failed"; exit 1
