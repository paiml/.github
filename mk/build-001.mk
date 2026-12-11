# mk/build-001.mk - the ONE make interface (BUILD-002 section 6; R569, R571, R574, R575).
#
# GENERATED: the copy in paiml/.github (mk/build-001.mk) is the source. A repo carries a byte-identical copy and
# never edits it (U-12). A repo adapts it only through the B1_* variables below, set BEFORE `include mk/build-001.mk`.
# Position independent: the include may sit at the top or the bottom of a Makefile; the default goal is restored.
#
# Targets (section 6): affected, check, test-fast, test, cover, bench, release-check.
# A repo rule that already has one of these names must be renamed in the repo's conversion PR: GNU make keeps the
# LAST recipe and warns on every run ("overriding recipe"); `::` against a `:` rule is a fatal error.
# Budgets are measurements, not gates (BUILD-002 Q-B1): this file enforces no time budget and no coverage ratchet.
#
# Variables (all optional):
#   B1_BASE          ref the change is measured against (default origin/main)
#   B1_JOBS          cargo build jobs, 1..8 (default 8; the lambda wrapper admits only 1..8)
#   B1_TEST_THREADS  nextest test threads (default 4; nextest's own default is one per CPU; the lambda wrapper
#                    clamps NEXTEST_TEST_THREADS to <= 4, and a larger value here would override that clamp)
#   B1_PROFILE       nextest profile (default: default)
#   B1_FEATURES      extra cargo flags for check/clippy/nextest, e.g. --features http
#   B1_NEXTEST_ARGS  extra nextest flags, e.g. -E 'not test(/slow/)'
#   B1_CLIPPY_TARGETS clippy target selection (default --all-targets)
#   B1_COVER_CMD     the repo's own coverage command, at the repo's floor (no default: the floor is repo policy)
#   B1_BENCH_CMD     the repo's fixed benchmark command (default: cargo bench --workspace)
#   B1_CLEAN_ROOM_CMD clean-room-p1 (default: $(MAKE) clean-room-p1)
#   B1_PUBLISH_CMD   publish dry run (default: cargo publish --dry-run --workspace)
#   B1_SEMVER_CMD    semver check (default: cargo semver-checks check-release --workspace)
#   B1_CHANGED_FILES newline list of changed paths; when SET (even empty) it replaces git (tests, CI); env or command line only, a Makefile assignment must `export` it

ifndef B1_LOADED
B1_LOADED := 1
_B1_GOAL := $(.DEFAULT_GOAL)

B1_BASE ?= origin/main
B1_JOBS ?= 8
B1_TEST_THREADS ?= 4
B1_PROFILE ?= default
B1_FEATURES ?=
B1_NEXTEST_ARGS ?=
B1_CLIPPY_TARGETS ?= --all-targets
B1_COVER_CMD ?=
B1_BENCH_CMD ?= cargo bench --workspace $(B1_FEATURES)
B1_CLEAN_ROOM_CMD ?= $(MAKE) clean-room-p1
B1_PUBLISH_CMD ?= cargo publish --dry-run --workspace
B1_SEMVER_CMD ?= cargo semver-checks check-release --workspace

# The affected-set program. POSIX sh plus jq. `$$` is make escaping: the shell and jq see a single `$`.
# Modes: names | flags | rdeps-names | rdeps-flags. A path is owned by the package with the longest directory that
# contains it; a root package owns only src/ tests/ examples/ benches/. A path owned by no package, a contract,
# shape, shader or notebook path in ANY directory, a changed path outside the workspace dir (workspace in a git
# subdirectory), no changed path at all, or no merge base, selects the whole
# workspace, and so does a package with a target whose source file lies outside its own directory ([lib] path = "../x").
# The rdeps modes also select the whole workspace when a member has a path dependency that is not a member (its
# dependents cannot be seen with --no-deps); any dependency named like a member is an edge (so [patch] to a member counts).
# The output is never empty; a failure exits non-zero and prints nothing.
# CONTRACT: this is a speed-up for local runs on conventional layouts, never a gate. NOT seen: symlinks between crates,
# include!/include_str! across crate dirs, build.rs reads outside the crate, and dependents reached only through a crate
# outside the workspace (including a [patch] that points outside the repo and depends back on a member). `check` lints
# the directly changed packages only; test-fast also runs their dependents. `make test` is the full run and the CI gate
# is unchanged by this file.
define B1_AFFECTED_SH
set -eu
mode=$$1; base=$$2
command -v jq >/dev/null 2>&1 || { echo "build-001: jq is required" >&2; exit 1; }
meta=$$(cargo metadata --no-deps --format-version 1) || { echo "build-001: cargo metadata failed" >&2; exit 1; }
if [ -n "$${B1_CHANGED_FILES+x}" ]; then files=$$B1_CHANGED_FILES
elif mb=$$(git merge-base HEAD "$$base" 2>/dev/null); then
  top=$$(git rev-parse --show-toplevel); wr=$$(printf '%s' "$$meta" | jq -r .workspace_root)
  case $$wr in "$$top") pre="" ;; "$$top"/*) pre="$${wr#"$$top"/}/" ;; *) pre="<outside-the-repo>/" ;; esac
  files=$$( { git -C "$$top" -c core.quotepath=off diff --name-only --no-renames "$$mb"; git -C "$$top" -c core.quotepath=off ls-files --others --exclude-standard; } \
    | while IFS= read -r p; do case $$p in "$$pre"*) printf '%s\n' "$${p#"$$pre"}";; *) printf '../%s\n' "$$p";; esac; done )
else
  echo "build-001: no merge base with $$base, selecting the whole workspace" >&2
  files="<no-merge-base>"
fi
printf '%s' "$$meta" | jq -r --arg mode "$$mode" --arg files "$$files" '
  def owner($$f; $$pk):
    [ $$pk[] | .dir as $$d | select( ($$d != "" and ($$f == $$d or ($$f | startswith($$d + "/"))))
                      or ($$d == "" and ($$f | test("^(src|tests|examples|benches)/"))) ) ]
    | sort_by(.dir | length) | last | .name;
  .workspace_root as $$root
  | [ .packages[] | { name: .name,
        dir: (.manifest_path | sub("/Cargo.toml$$"; "") | if . == $$root then "" elif startswith($$root + "/") then .[($$root | length) + 1:] else "../" + . end),
        deps: [ .dependencies[] | .name ],
        pdeps: [ .dependencies[] | select(.source == null) | .name ],
        odd: ((.manifest_path | sub("/Cargo.toml$$"; "")) as $$p | any(.targets[].src_path; (startswith($$p + "/") | not) or contains("/../"))) } ] as $$pk
  | ($$pk | map(.name) | unique) as $$all
  | any($$pk[].pdeps[]; . as $$x | ($$all | index($$x)) == null) as $$ext
  | ($$files | split("\n") | map(select(length > 0))) as $$fs
  | ($$fs | length == 0 or any($$pk[]; .odd) or any(.[]; owner(.; $$pk) == null or test("(^|/)(contracts?|shapes?|shaders?)/") or test("[.](ipynb|wgsl|glsl|hlsl|spv|comp|vert|frag)$$"))) as $$whole
  | (if $$whole then $$all else [ $$fs[] | owner(.; $$pk) ] | unique end) as $$d
  | (if ($$mode | startswith("rdeps"))
       then (if $$ext then $$all else reduce range(0; $$all | length) as $$_ ($$d; . as $$c | ($$c + [ $$pk[] | select(any(.deps[]; . as $$x | any($$c[]; . == $$x))) | .name ]) | unique) end)
       else $$d end) as $$set
  | if ($$mode | endswith("flags"))
      then (if ($$set | length) == ($$all | length) then "--workspace" else ($$set | map("-p " + .) | join(" ")) end)
      else $$set[] end'
endef

export B1_AFFECTED_SH

.PHONY: affected check test-fast test cover bench release-check

affected:
	@sh -c "$$B1_AFFECTED_SH" b1 names '$(B1_BASE)'

check:
	@set -eu; flags=$$(sh -c "$$B1_AFFECTED_SH" b1 flags '$(B1_BASE)'); echo "build-001 check: $$flags"; \
	  cargo fmt --all -- --check; \
	  cargo clippy $$flags $(B1_CLIPPY_TARGETS) $(B1_FEATURES) -j $(B1_JOBS) -- -D warnings; \
	  cargo check $$flags $(B1_FEATURES) -j $(B1_JOBS)

test-fast:
	@set -eu; flags=$$(sh -c "$$B1_AFFECTED_SH" b1 rdeps-flags '$(B1_BASE)'); echo "build-001 test-fast: $$flags"; \
	  CARGO_BUILD_JOBS=$(B1_JOBS) cargo nextest run $$flags $(B1_FEATURES) --profile $(B1_PROFILE) --test-threads $(B1_TEST_THREADS) $(B1_NEXTEST_ARGS)

test:
	@CARGO_BUILD_JOBS=$(B1_JOBS) cargo nextest run --workspace $(B1_FEATURES) --profile $(B1_PROFILE) --test-threads $(B1_TEST_THREADS) $(B1_NEXTEST_ARGS)

cover:
	@$(if $(strip $(B1_COVER_CMD)),$(B1_COVER_CMD),echo "build-001: set B1_COVER_CMD to the repo coverage command at its floor before the include" >&2; exit 2)

bench:
	@$(B1_BENCH_CMD)

release-check:
	@set -eu; $(B1_CLEAN_ROOM_CMD); $(B1_PUBLISH_CMD); $(B1_SEMVER_CMD)

.DEFAULT_GOAL := $(_B1_GOAL)
endif
