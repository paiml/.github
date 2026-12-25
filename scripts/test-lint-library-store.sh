#!/usr/bin/env bash
# The lint job's outside-library store (input lint_library_store). Runs the REAL seed and save scripts from
# sovereign-ci.yml: rows on a hand-made build folder, planted mistakes, and three real cargo cases where ONE folder
# shared between runs is green on wrong code and the store is red. SOV_NO_CARGO=1 leaves the cargo cases out (says so).
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/.." && pwd)}; wf=$root/.github/workflows/sovereign-ci.yml
t=$(mktemp -d); trap 'rm -rf "${t:?}"' EXIT
fail=0
ok(){ echo "ok   $1"; }; bad(){ echo "FAIL $1"; fail=1; }

extract(){ awk -v n="      - name: $1" '$0==n{g=1;next} g&&/^      (- |#)/{exit} g&&/^        run: \|$/{r=1;next} r{sub(/^          /,"");print}' "$wf"; }
mkdir -p "$t/real" "$t/stub"
extract 'Lint library store (seed an empty folder)' > "$t/real/seed.sh"
extract 'Lint library store (save, default branch only)' > "$t/real/save.sh"
for s in seed save; do
  [ -s "$t/real/$s.sh" ] && ! grep -F '${{' "$t/real/$s.sh" >/dev/null || { bad "$s step missing or holds an expression"; echo RED; exit 1; }
done
cp "$wf" "$t/real/wf.yml"
# shellcheck disable=SC2016
{ printf '#!/bin/sh\necho "rustc ${STUB_RUSTC:-1.0}"\n' > "$t/stub/rustc"; printf '#!/bin/sh\necho "libc ${STUB_PKGS:-1}"\n' > "$t/stub/dpkg-query"; }
chmod +x "$t/stub/rustc" "$t/stub/dpkg-query"

# step SCRIPT SCRIPTS_DIR WORKSPACE FOLDER STORE WRITE — GITHUB_ENV is carried from seed to save, as the runner does.
step(){ ( cd "$3" || exit 9; [ "$1" = seed ] && : > "$4.env"; set -a; . "$4.env"; set +a
  CARGO_TARGET_DIR=$4 SOV_STORE=$5 SOV_STORE_WRITE=$6 GITHUB_ENV="$4.env" bash --noprofile --norc -eo pipefail "$2/$1.sh" ) >>"$t/log" 2>&1; }

# ---- hand-made build folder: app, helper (path), gitlib (git), twin (path AND registry), dep (registry) ----
pkg(){ printf '[[package]]\nname = "%s"\nversion = "%s"\n' "$1" "$2"; [ -z "${3:-}" ] || printf 'source = "%s"\n' "$3"; }
fake(){ local ws=$1 d=$2 n i=0; mkdir -p "$ws" "$d" "$t/nostore"
  { pkg app 0.1.0; pkg helper 0.1.0; pkg gitlib 0.1.0 "git+https://example.invalid/g#1"; pkg twin 0.1.0; pkg twin 1.0.0 "registry+https://example.invalid/i"
    pkg dep 1.0.0 "registry+https://example.invalid/i"; printf '[[patch.unused]]\nname = "unused"\nversion = "1.0.0"\n'; } > "$ws/Cargo.lock"
  step seed "$s" "$ws" "$d" "$t/nostore" false; mkdir -p "$d/debug/deps" "$d/debug/incremental/app-x"
  for n in app helper gitlib twin dep; do i=$((i+1)); local h=000000000000000$i
    mkdir -p "$d/debug/.fingerprint/$n-$h" "$d/debug/build/$n-$h/out"; echo "$n" > "$d/debug/.fingerprint/$n-$h/fp"
    echo "$n" > "$d/debug/build/$n-$h/out/gen.rs"; echo "$n" > "$d/debug/deps/lib$n-$h.rmeta"; echo "$n" > "$d/debug/deps/$n-$h.d"; done
  echo bin > "$d/debug/app"; }
entries(){ find "$1" -mindepth 1 -maxdepth 1 ! -name '.*' | wc -l; }
listing(){ ( cd "$1" 2>/dev/null && find . -type f ! -name .complete ! -path './.sov*' | LC_ALL=C sort | tr '\n' ' ' ); }
WANT='./debug/.fingerprint/dep-0000000000000005/fp ./debug/build/dep-0000000000000005/out/gen.rs ./debug/deps/dep-0000000000000005.d ./debug/deps/libdep-0000000000000005.rmeta '

# rows SCRIPTS_DIR: prints one line per row, "ok <row>" or "FAIL <row>".
rows(){ local s=$1 r; r=$(mktemp -d "$t/r.XXXXXX"); local st=$r/store ws=$r/ws e
  mkdir -p "$st"
  row(){ local name=$1; shift; if "$@"; then echo "ok $name"; else echo "FAIL $name"; fi; }
  PATH="$t/stub:$PATH"; fake "$ws" "$r/main"
  step seed "$s" "$ws" "$r/main" "$st" false; step save "$s" "$ws" "$r/main" "$st" false
  row "a run that may not write leaves the store empty" [ "$(entries "$st")" = 0 ]
  step seed "$s" "$ws" "$r/main" "$st" true; step save "$s" "$ws" "$r/main" "$st" true
  e=$(find "$st" -mindepth 1 -maxdepth 1 ! -name '.*' | head -n 1)
  row "the store holds the outside library and nothing else" [ "$(listing "$e")" = "$WANT" ]
  mkdir -p "$r/pr1"; step seed "$s" "$ws" "$r/pr1" "$st" false
  row "an empty folder gets the entry" [ "$(listing "$r/pr1")" = "$WANT" ]
  mkdir -p "$r/left"   # a killed run left its seed folder, and this step has the same process id
  ( cd "$ws" && CARGO_TARGET_DIR=$r/left SOV_STORE=$st SOV_STORE_WRITE=false GITHUB_ENV="$r/left.env" bash -c 'mkdir -p "$CARGO_TARGET_DIR/.seed.$$/debug/stale" && exec bash -eo pipefail "$0"' "$s/seed.sh" ) >>"$t/log" 2>&1
  row "a leftover of a killed copy is never nested into" [ "$(listing "$r/left")" = "$WANT" -a ! -e "$r/left/debug/stale" ]
  echo poisoned > "$r/pr1/debug/deps/libdep-0000000000000005.rmeta"
  row "the folder holds a copy, not a link into the store" [ "$(cat "$e/debug/deps/libdep-0000000000000005.rmeta")" = dep ]
  step seed "$s" "$ws" "$r/pr2" "$t/nostore" false; mkdir -p "$r/pr2/debug"; step seed "$s" "$ws" "$r/pr2" "$st" false
  row "a folder that was already built in is left alone" [ -z "$(listing "$r/pr2")" ]
  mkdir -p "$r/c" "$r/i" "$r/l"
  STUB_RUSTC=2.0 step seed "$s" "$ws" "$r/c" "$st" false; row "another compiler does not get the entry" [ ! -e "$r/c/debug" ]
  STUB_PKGS=2 step seed "$s" "$ws" "$r/i" "$st" false;    row "another image does not get the entry" [ ! -e "$r/i/debug" ]
  cp -r "$ws" "$r/ws2"; pkg more 1.0.0 "registry+https://example.invalid/i" >> "$r/ws2/Cargo.lock"
  step seed "$s" "$r/ws2" "$r/l" "$st" false; row "another lock file does not get the entry" [ ! -e "$r/l/debug" ]
  mv "$e/.complete" "$r/mark"; mkdir -p "$r/h"; step seed "$s" "$ws" "$r/h" "$st" false
  row "a half written entry is not used" [ ! -e "$r/h/debug" ]
  mv "$r/mark" "$e/.complete"
  mkdir -p "$r/big"; step seed "$s" "$ws" "$r/main" "$r/big" true; SOV_STORE_MAX_MB=0 step save "$s" "$ws" "$r/main" "$r/big" true
  row "an entry over the size limit is not saved" [ "$(entries "$r/big")" = 0 ]
  mkdir -p "$st/unused/debug" "$st/recent/debug"; touch -d '30 days ago' "$st/unused/.complete"; touch "$st/recent/.complete"
  mkdir -p "$st/broken/debug"; touch -d '3 days ago' "$st/broken"
  step save "$s" "$ws" "$r/main" "$st" true
  row "the writer removes an entry unused for 14 days" [ ! -e "$st/unused" ]
  row "the writer removes a day-old leftover without the complete mark" [ ! -e "$st/broken" ]
  row "the writer keeps a recent entry and its own" [ -f "$st/recent/.complete" -a -f "$e/.complete" ]
  dd if=/dev/zero of="$st/recent/debug/big" bs=1M count=3 2>/dev/null
  SOV_STORE_MAX_MB=2 step save "$s" "$ws" "$r/main" "$st" true
  row "over the total limit the writer removes another entry, not its own" [ ! -e "$st/recent" -a -f "$e/.complete" ]
  SOV_STORE_MAX_MB=0 step save "$s" "$ws" "$r/main" "$st" true
  row "the writer never removes its own entry" [ -f "$e/.complete" ]
  # main's warm folder: kept for a new lock file, dropped for a new image, before anything is built in it or saved.
  fake "$ws" "$r/warm"; step seed "$s" "$r/ws2" "$r/warm" "$st" true
  row "the same image and another lock file keep the warm folder" [ -d "$r/warm/debug" ]
  mkdir -p "$r/s4"; STUB_PKGS=2 step seed "$s" "$ws" "$r/warm" "$r/s4" true; STUB_PKGS=2 step save "$s" "$ws" "$r/warm" "$r/s4" true
  row "a folder built on another image is dropped, not saved" [ ! -e "$r/warm/debug" -a "$(entries "$r/s4")" = 0 ]
  # dep was a path package in an earlier lint of this folder, and comes from the registry now.
  mkdir -p "$r/ws3" "$r/s5"; { pkg app 0.1.0; pkg dep 1.0.0; } > "$r/ws3/Cargo.lock"
  step seed "$s" "$r/ws3" "$r/mig" "$r/s5" true; fake "$r/ws3" "$r/mig"; step seed "$s" "$r/ws3" "$r/mig" "$r/s5" true; step save "$s" "$r/ws3" "$r/mig" "$r/s5" true
  row "a package that was a path package never reaches the store" [ "$(entries "$r/s5")" = 0 ]
  # Rust 1.100 and later: build/<name>/<hash>/. An own package "dep-own" is not the outside package "dep".
  mkdir -p "$r/ws4" "$r/s7"; { pkg dep-own 0.1.0; pkg dep 1.0.0 "registry+https://example.invalid/i"; } > "$r/ws4/Cargo.lock"
  step seed "$s" "$r/ws4" "$r/new" "$r/s7" true
  mkdir -p "$r/new/debug/.fingerprint"   # empty, as a seeded folder has it
  for n in dep dep-own; do mkdir -p "$r/new/debug/build/$n/01/fingerprint" "$r/new/debug/build/$n/01/out"; : > "$r/new/debug/build/$n/01/fingerprint/fp"; : > "$r/new/debug/build/$n/01/out/lib.rmeta"; done
  step save "$s" "$r/ws4" "$r/new" "$r/s7" true
  row "of the new layout the store holds the outside library only" [ "$(listing "$r"/s7/*)" = './debug/build/dep/01/fingerprint/fp ./debug/build/dep/01/out/lib.rmeta ' ]
  # a store that cannot be written (here: it is a file), and a save that fails half way (here: cp fails).
  : > "$r/notdir"; step seed "$s" "$ws" "$r/main" "$r/notdir" true; : > "$t/log"
  warned(){ step save "$s" "$ws" "$r/main" "$1" true && grep -F '::warning::lint store' "$t/log" >/dev/null; }
  row "a store that cannot be written is a warning, not a red lint" warned "$r/notdir"
  mkdir -p "$r/s6" "$r/badcp"; printf '#!/bin/sh\nexit 1\n' > "$r/badcp/cp"; chmod +x "$r/badcp/cp"
  step seed "$s" "$ws" "$r/main" "$r/s6" true; : > "$t/log"
  PATH="$r/badcp:$PATH" row "a save that fails half way is a warning too" warned "$r/s6"
  row "and it leaves nothing in the store" [ -z "$(find "$r/s6" -mindepth 1)" ]
}
# The workflow text: off by default, one writer rule, read only for every other run.
WRITER="(github.event_name == 'push' || github.event_name == 'schedule') && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
static(){ local f=$1/wf.yml
  awk '/^      lint_library_store:$/{g=1} g&&/default:/{print $2; exit}' "$f" | grep -x false >/dev/null && echo "ok input is off by default" || echo "FAIL input is off by default"
  grep -F "SOV_STORE_WRITE: \${{ $WRITER }}" "$f" >/dev/null && echo "ok only a push or schedule on the default branch writes" || echo "FAIL only a push or schedule on the default branch writes"
  grep -F "/lint-store{1}', inputs.repo, !($WRITER) && ':ro' || '')" "$f" >/dev/null && echo "ok the store is mounted read only for every other run" || echo "FAIL the store is mounted read only for every other run"
  grep -F "CARGO_TARGET_DIR: \${{ inputs.lint_library_store && '/workspace/target/lint' || '/workspace/target' }}" "$f" >/dev/null && echo "ok without the input lint builds where it did" || echo "FAIL without the input lint builds where it did"
  awk 'p{print;exit} /^      - name: Lint library store \(save/{p=1}' "$f" | grep -x -F '        if: ${{ inputs.lint_library_store }}' >/dev/null && echo "ok save runs only after a green lint" || echo "FAIL save runs only after a green lint"
  grep -F "format('/mnt/nvme-raid0/targets/sovereign-ci-{0}-lint-store:/lint-store{1}', inputs.repo," "$f" >/dev/null && echo "ok one store per repo" || echo "FAIL one store per repo"
}

out=$({ rows "$t/real"; static "$t/real"; })
printf '%s\n' "$out" | sed 's/^ok /ok   /'
printf '%s\n' "$out" | grep '^FAIL' >/dev/null && fail=1

# planted NAME FILE SED: the rows must notice.
planted(){ local name=$1 file=$2 red; rm -rf "${t:?}/m"; cp -r "$t/real" "$t/m"
  sed -i "$3" "$t/m/$file"; cmp -s "$t/real/$file" "$t/m/$file" && { bad "planted '$name' did not apply"; return; }
  red=$({ rows "$t/m"; static "$t/m"; } | sed -n 's/^FAIL //p' | tr '\n' ';')
  [ -n "$red" ] && ok "planted '$name' is red: $red" || bad "planted '$name' stayed green"; }
planted "a pull request may write"    save.sh 's/\[ "\$SOV_STORE_WRITE" = true \] && //'
planted "a pull request mounts rw"    wf.yml  "s/\&\& ':ro' || ''/\&\& '' || ''/"
planted "own packages stay in"        save.sh 's/ && \[ -n "\${outside\[\$name\]:-}" \]//'
planted "half written entry is used"  seed.sh 's/\[ -f "\$src\/.complete" \] && //g'
planted "compiler not in the key"     seed.sh 's/rustc -vV; //'
planted "lock file not in the key"    seed.sh 's/cat Cargo.lock; }/true; }/'
planted "image not in the key"        seed.sh 's/dpkg-query -W 2>\/dev\/null || true; //'
planted "save runs after a red lint" wf.yml '/name: Lint library store (save/{n;s/if: \${{ inputs/if: ${{ always() \&\& inputs/}'
planted "one store for all repos"    wf.yml  's/sovereign-ci-{0}-lint-store:/sovereign-ci-all-lint-store:/'
planted "warm folder kept across images" seed.sh 's/ || rm -rf "\${CARGO_TARGET_DIR:?}\/debug".*$/ || true/'
planted "path history forgotten"     save.sh 's/ "\$CARGO_TARGET_DIR"\/\.sov-locks\/\*//'
planted "a failed save fails the job" save.sh '/^trap .*ERR$/d'
planted "writer may remove its own entry" save.sh '/\[ "\$old" != "\$dst" \] || continue/d'
planted "seed folder named by process id" seed.sh 's/tmp="\$(mktemp.*# its own name$/tmp="$CARGO_TARGET_DIR\/.seed.$$"; mkdir -p "$tmp"/'
planted "new layout: a name cut at its hyphen" save.sh 's/name=\$base; \[ -z "\$old" \] || //'

# ---- real cargo: one shared folder is green on wrong code, the store is red ----
cargo_cases(){
  local r=$t/c h=0000000000000000000000000000000000000000000000000000000000000000
  export CARGO_HOME=$r/home CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0; unset RUSTC_WRAPPER
  mkdir -p "$CARGO_HOME" "$r/vendor/dep/src"
  printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "%s"\n[net]\noffline = true\n' "$r/vendor" > "$CARGO_HOME/config.toml"
  printf '[package]\nname = "dep"\nversion = "1.0.0"\nedition = "2021"\n' > "$r/vendor/dep/Cargo.toml"
  printf '{"files":{},"package":"%s"}' "$h" > "$r/vendor/dep/.cargo-checksum.json"
  dep(){ printf '%s\npub fn old() {}\n' "$1" > "$r/vendor/dep/src/lib.rs"; }
  dep '#[deprecated]'
  ws(){ mkdir -p "$1/src"; printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\ndep = "1.0.0"\n[workspace]\n' > "$1/Cargo.toml"; printf '%s\n' "$2" > "$1/src/main.rs"; ( cd "$1" && cargo generate-lockfile -q ); }   # a committed lock file
  clip(){ ( cd "$1" && CARGO_TARGET_DIR=$2 cargo clippy -- -D warnings ) > "$r/clip.log" 2>&1; }
  # lint WORKSPACE FOLDER STORE WRITE: seed, clippy, save after green.
  lint(){ mkdir -p "$2"; step seed "$t/real" "$1" "$2" "$3" "$4" || return 9; clip "$1" "$2" || return 1; step save "$t/real" "$1" "$2" "$3" "$4" || return 9; }
  # claim NAME WS_PR SHARED_FOLDER STORE: the same PR code on the shared folder (green = the defect) and with the store (red).
  claim(){ local a b; clip "$2" "$3"; a=$?; lint "$2" "$r/fresh.$5" "$4" false; b=$?
    [ "$a" = 0 ] && ok "$1: one shared folder is green (the defect)" || bad "$1: shared folder rc=$a, the case does not show the defect: $(tail -n 3 "$r/clip.log")"
    [ "$b" = 1 ] && ok "$1: with the store it is red" || bad "$1: with the store rc=$b, want red: $(tail -n 3 "$r/clip.log")"; }

  # 0 and 1: main, then a pull request that only adds clippy.toml.
  ws "$r/w1" 'fn main() { let _ = std::process::id(); }'; mkdir -p "$r/s1"
  lint "$r/w1" "$r/main1" "$r/s1" true && [ "$(entries "$r/s1")" = 1 ] && ok "green main lint saves one entry" || { bad "main lint: $(tail -n 5 "$r/clip.log")"; return; }
  lint "$r/w1" "$r/plain" "$r/s1" false && grep -F 'app v0.1.0' "$r/clip.log" >/dev/null && ! grep -F 'dep v1.0.0' "$r/clip.log" >/dev/null \
    && ok "with the store only the workspace is checked again" || bad "seeded folder still builds the outside library: $(cat "$r/clip.log")"
  clip "$r/w1" "$r/cold" && grep -F 'dep v1.0.0' "$r/clip.log" >/dev/null && ok "without the store the outside library is built" || bad "control: no dep line"
  printf 'disallowed-methods = ["std::process::id"]\n' > "$r/w1/clippy.toml"
  claim "new clippy.toml" "$r/w1" "$r/main1" "$r/s1" 1

  # 2: main's build script writes a file the source includes; the pull request's build script writes nothing.
  ws "$r/w2" 'include!(concat!(env!("OUT_DIR"), "/gen.rs")); fn main() { gen(); }'; mkdir -p "$r/s2"
  printf 'fn main() { let o = std::env::var("OUT_DIR").unwrap(); std::fs::write(format!("{o}/gen.rs"), "fn gen() {}").unwrap(); }\n' > "$r/w2/build.rs"
  lint "$r/w2" "$r/main2" "$r/s2" true || { bad "claim 2 main: $(tail -n 5 "$r/clip.log")"; return; }
  sleep 1; echo 'fn main() {}' > "$r/w2/build.rs"
  claim "build script no longer writes a file" "$r/w2" "$r/main2" "$r/s2" 2

  # 3: one pull request's build script overwrites the outside library with one that is not deprecated.
  ws "$r/w3" 'fn main() {}'; mkdir -p "$r/s3"
  dep ''; clip "$r/w3" "$r/other" || { bad "claim 3 variant: $(tail -n 5 "$r/clip.log")"; return; }; dep '#[deprecated]'
  local lib rel; lib=$(find "$r/other/debug" -name 'libdep-*.rmeta' | head -n 1); rel=${lib#"$r/other/debug/"}; rel=${rel#build/}   # as seen from OUT_DIR/../../..
  lint "$r/w3" "$r/main3" "$r/s3" true || { bad "claim 3 main: $(tail -n 5 "$r/clip.log")"; return; }
  ws "$r/evil" 'fn main() {}'
  printf 'fn main() { let o = std::env::var("OUT_DIR").unwrap(); std::fs::copy("%s", format!("{o}/../../../%s")).unwrap(); }\n' "$lib" "$rel" > "$r/evil/build.rs"
  clip "$r/evil" "$r/main3" || bad "claim 3: the writing build script did not run on the shared folder"
  lint "$r/evil" "$r/evilpr" "$r/s3" false || bad "claim 3: the writing build script did not run with the store"
  ws "$r/w3b" 'fn main() { dep::old(); }'
  claim "one build script overwrites a library" "$r/w3b" "$r/main3" "$r/s3" 3

  # 4: main's folder is warm, the image loses a system file a build script reads (declared: its own build.rs only).
  mkdir -p "$r/vendor/sys/src" "$r/s4"; : > "$r/vendor/sys/src/lib.rs"
  printf '[package]\nname = "sys"\nversion = "1.0.0"\nedition = "2021"\n' > "$r/vendor/sys/Cargo.toml"
  printf '{"files":{},"package":"%s"}' "$h" > "$r/vendor/sys/.cargo-checksum.json"
  printf 'fn main() { println!("cargo:rerun-if-changed=build.rs"); std::fs::read("%s").expect("system library missing"); }\n' "$r/system-lib" > "$r/vendor/sys/build.rs"
  ws "$r/w4" 'fn main() {}'; sed -i 's/^dep = /sys = /' "$r/w4/Cargo.toml"; ( cd "$r/w4" && cargo generate-lockfile -q )
  mkdir -p "$r/pk"; cp "$t/stub/dpkg-query" "$r/pk/"; local PATH="$r/pk:$PATH"   # only the image packages are faked here
  : > "$r/system-lib"; STUB_PKGS=1 lint "$r/w4" "$r/main4" "$r/s4" true || { bad "claim 4 main: $(tail -n 5 "$r/clip.log")"; return; }
  rm -f "${r:?}/system-lib"
  local a b; STUB_PKGS=2 lint "$r/w4" "$r/main4" "$r/s4" true; a=$?; STUB_PKGS=2 lint "$r/w4" "$r/fresh.4" "$r/s4" false; b=$?
  [ "$a" = 1 ] && ok "new image: main's warm folder is built anew and is red" || bad "new image: main rc=$a, want red"
  [ "$b" = 1 ] && ok "new image: a pull request's first lint is red" || bad "new image: pull request rc=$b, want red"
}
if [ "${SOV_NO_CARGO:-}" = 1 ]; then echo "NOT RUN: the three cargo cases (SOV_NO_CARGO=1)"
elif command -v cargo >/dev/null 2>&1; then cargo_cases
else bad "no cargo on PATH: the three cargo cases cannot run"; fi

[ "$fail" = 0 ] && echo "GREEN: lint library store" || { echo RED; exit 1; }
