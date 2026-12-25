# cargo-rustc-wrapper-scan.awk — one row per step of every container job: JOB<TAB>STEP<TAB>HAS_RUSTC_WRAPPER<TAB>RUNS_CARGO.
# Reads the block layout these workflows use (jobs at 2 spaces, job keys at 4, step items "- " at 6, step keys at 8,
# env keys at 10, run bodies deeper than 8). Flow collections (runs-on: [..]) and folded scalars are not read, so this
# is NOT a YAML parser: it only locates the three facts the guard needs. Comment lines never count.
# Inputs: -v cre=<ERE that matches a cargo invocation in a run body>.
function flush() {
  if (inStep && job != "" && container) printf "%s\t%s\t%d\t%d\n", job, sname, wrap, cargo
  inStep = 0
}
function setkey(k, rest) {
  inEnv = (k == "env"); inRun = (k == "run")
  if (k == "name") sname = rest
  if (k == "run") {
    if (rest ~ /^[|>]/) inRun = 1
    else { inRun = 0; if (rest ~ cre) cargo = 1 }
  }
}
/^[ ]*$/ { next }
/^[ ]*#/ { next }
/^[^ #]/ { flush(); injobs = ($0 ~ /^jobs:/); job = ""; container = 0; insteps = 0; inRun = 0; inEnv = 0; next }
!injobs { next }
{ match($0, /^ */); ind = RLENGTH }
ind == 2 && /^  [A-Za-z0-9_-]+:[ ]*$/ {
  flush(); job = $0; sub(/^  /, "", job); sub(/:[ ]*$/, "", job)
  container = 0; insteps = 0; inRun = 0; inEnv = 0; next
}
job == "" { next }
ind == 4 && /^    [A-Za-z_-]+:/ {
  flush(); k = $0; sub(/^    /, "", k); sub(/:.*/, "", k)
  if (k == "container") container = 1
  insteps = (k == "steps"); inRun = 0; inEnv = 0; next
}
insteps && ind == 6 && /^      - / {
  flush(); inStep = 1; wrap = 0; cargo = 0; inRun = 0; inEnv = 0; sname = "(unnamed)"
  line = $0; sub(/^      - /, "", line)
  if (line ~ /^[A-Za-z_-]+:/) { k = line; sub(/:.*/, "", k); rest = line; sub(/^[^:]*:[ ]*/, "", rest); setkey(k, rest) }
  next
}
inStep && ind == 8 && /^        [A-Za-z_-]+:/ {
  k = $0; sub(/^ +/, "", k); rest = k; sub(/:.*/, "", k); sub(/^[^:]*:[ ]*/, "", rest)
  setkey(k, rest); next
}
inStep && inEnv && ind == 10 && /^          RUSTC_WRAPPER:/ { wrap = 1; next }
inStep && inRun && ind > 8 && $0 ~ cre { cargo = 1; next }
END { flush() }
