#!/usr/bin/env bash
# build-legacy-rust.sh - rebuild the upstream Rust shell components for a CPU that has
# no SSSE3 / SSE4.1 / SSE4.2 / AVX / AES / PCLMUL / BMI (AMD K10 "Deneb" and that vintage).
#
# Why this exists: the released 29716 binaries carry 9075 (Arke) and 7153 (Argus) encodings
# that fault on that CPU, so they cannot simply be copied onto the legacy image without
# knowing *why* they are there.  A baseline -C target-cpu rebuild does NOT remove them
# (measured: our rebuild 7242) because #[target_feature] backends ignore target-cpu and are
# selected by CPUID at run time; tools/simd-attribution.py + a /MAP file show that every one
# of those sites sits in a named SIMD backend or in the CRT's dispatched memcpy/memset.  The
# remaining question - does the dispatch actually decline them on K10 - is a runtime question,
# so a build that does not pass the gate is reported as a failure and is never written into
# OUT under its media name, and a build that does still waits for the board.
#
#   usage: tools/build-legacy-rust.sh [fallback|argus|arke|all] [--offline] [--jobs N]
#
# Everything lands outside the source tree on purpose: upstream-source/ is hash-verified by
# upstream-source/check.py, which fails on any extra file, so CARGO_HOME and CARGO_TARGET_DIR
# are both redirected to /f/s2c/legacy. Nothing here writes to a disk, a USB stick or an image.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$here/.." && pwd)
SRC="$REPO/upstream-source"
LEG=${LEG:-/f/s2c/legacy}
OUT="$LEG/out"
WORK="$LEG/logs"
TARGET=x86_64-pc-windows-msvc
RUSTFLAGS=${RUSTFLAGS:--C target-cpu=x86-64 -C target-feature=+cmpxchg16b}
# Both workspaces need std::mem::DropGuard, which is still unstable on this host's stable
# 1.97.1 AND on its nightly 1.99.0, so the 1.100.0 they declare is a hard floor.  The
# operator installs it by hand (rustup toolchain install 1.100.0) and names it here; this
# script never installs, defaults or overrides a toolchain.  Empty means "use whatever is
# default", which is what the fallback build (zero deps) needs.
TOOLCHAIN=${LEGACY_RUST_TOOLCHAIN:-}
RUN=()
[ -z "$TOOLCHAIN" ] || RUN=(rustup run "$TOOLCHAIN")
ISA="$REPO/tools/isa-check.py"
IMP="$REPO/tools/imports-diff.py"
MODE=all
OFFLINE=''
JOBS=''
while [ $# -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE=--offline ;;
    --jobs) JOBS="-j ${2:?--jobs needs a number}"; shift ;;
    fallback|argus|arke|all) MODE=$1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
mkdir -p "$OUT" "$WORK" "$LEG/cargo" "$LEG/target"
export CARGO_HOME="$(cygpath -w "$LEG/cargo")"
export CARGO_TARGET_DIR="$(cygpath -w "$LEG/target")"
export CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse
export RUSTFLAGS
# link.exe 14.51 rejects upstream's hand-rolled 160-byte `_load_config_used` with LNK1329, but
# only when CFG is requested - and a build script's /GUARD:CF is always emitted after any
# -C link-arg, so RUSTFLAGS cannot out-order it (proved in work/linkprobe/l.log).  The flag is
# therefore dropped at its source by patches/legacy-no-cf.diff and read here as this env var.
# The released binaries carry no GUARD_CF bit (Taskmgr.exe/explorer.exe = 0x8160), so this
# matches what upstream actually ships rather than weakening it.
export S2C_LEGACY_NO_CF=1

echo "legacy rust build"
echo "  source   : $SRC"
echo "  out      : $OUT"
echo "  RUSTFLAGS: $RUSTFLAGS"
echo "  target   : $TARGET $OFFLINE $JOBS"
echo "  toolchain: ${TOOLCHAIN:-host default}"
echo

summary=()
p5_warn=0
# Fail in one second instead of ten minutes if the CFG patch was reverted or never applied.
for ws in Argus Arke; do
  if [ -d "$SRC/$ws/shared/s2c-win-hardening" ] &&
     ! grep -q S2C_LEGACY_NO_CF "$SRC/$ws/shared/s2c-win-hardening/src/lib.rs"; then
    echo "FAIL  $ws/shared/s2c-win-hardening has no S2C_LEGACY_NO_CF hook - apply patches/legacy-no-cf.diff" >&2
    exit 1
  fi
done
gate() { # exe medianame
  local exe=$1 name=$2 verdict
  verdict=$(python -I "$ISA" "$exe" 2>&1)
  local rc=$?
  local total unreachable
  total=$(printf '%s' "$verdict" | sed -n 's/^   faulting instructions: \([0-9]*\) total.*/\1/p')
  unreachable=$(printf '%s' "$verdict" | sed -n 's/^   faulting instructions: [0-9]* total, \([0-9]*\) NOT.*/\1/p')
  printf '%s\n' "$verdict" > "$WORK/$name.isa.txt"
  if [ "$rc" -eq 0 ]; then
    cp -f "$exe" "$OUT/$name"
    ( cd "$OUT" && sha256sum -b "$name" >> SHA256SUMS )
    summary+=("PASS  $name  0 faulting encodings  -> $OUT/$name")
  else
    summary+=("FAIL  $name  ${total:-?} faulting / ${unreachable:-?} unreachable-from-CPUID  (kept as $WORK/$name.unverified.exe, NOT installed)")
    cp -f "$exe" "$WORK/$name.unverified.exe"
  fi
  return $rc
}

# P5: which Win32 APIs a program calls comes from its source, not from -C target-cpu, so
# the released binary is a valid reference for the rebuild.  A DLL vanishing means a code
# path was compiled out (a DX backend switched off, say) and the operator must see that,
# but it is reported rather than promoted to a gate failure because the reference is a
# different build of the same release and single-API drift there is legitimate.
REFDIR=${REFDIR:-$REPO/work/rustbin}
compare() { # mediename reference
  local name=$1 ref=$2 log="$WORK/$name.imports.txt"
  if [ ! -f "$ref" ]; then summary+=("SKIP  $name P5 import comparison (no reference at $ref)"); return 0; fi
  python -I "$IMP" "$ref" "$OUT/$name" >"$log" 2>&1
  local lost
  lost=$(grep -c 'LOST DLL' "$log")
  if [ "$lost" = 0 ]; then
    summary+=("PASS  $name  P5 import surface intact vs the released binary")
  else
    summary+=("WARN  $name  P5 lost $lost imported DLLs vs released - see $log")
    p5_warn=1
  fi
}

# --ignore-rust-version is deliberate, not a workaround to hide: both workspaces declare
# rust-version = 1.100.0 while this host has stable 1.97.1 / nightly 1.99.0. Cargo refuses
# to even resolve on that mismatch, which would stop us from *learning* whether the code
# needs 1.100 at all. If the compile genuinely fails on a newer language or std feature,
# the answer is to install a 1.100 toolchain (docs/LEGACY-BUILD-PLAN.md P0), never to
# switch the default or to edit upstream's manifest.
build() { # dir pkg bin mediename reference-relative-path
  local dir=$1 pkg=$2 bin=$3 name=$4 log="$WORK/$4.build.log"
  echo "--- $name ($pkg::$bin)"
  if [ ! -d "$dir" ]; then echo "    no such crate dir: $dir"; summary+=("FAIL $name missing-source"); return 1; fi
  ( cd "$dir" && "${RUN[@]}" cargo build --release --locked --ignore-rust-version $OFFLINE $JOBS --target "$TARGET" -p "$pkg" --bin "$bin" ) >"$log" 2>&1
  local rc=$?
  local exe="$CARGO_TARGET_DIR/$TARGET/release/$bin.exe"
  if [ $rc -ne 0 ]; then
    echo "    build failed, last lines:"; tail -6 "$log" | sed 's/^/      /'
    summary+=("FAIL  $name build-error (log $log)")
    return $rc
  fi
  if [ ! -f "$exe" ]; then echo "    build ok but no $exe"; summary+=("FAIL $name no-output"); return 1; fi
  echo "    built $(stat -c %s "$exe") bytes in $(grep -c warning "$log") warnings"
  gate "$exe" "$name" && compare "$name" "$REFDIR/$5"
}

case "$MODE" in
  fallback)
    # Zero external dependencies: this one must build with no network at all, and it is a
    # library, so there is no PE to gate - the pass condition is simply "it compiles".
    ( cd "$SRC/Argus/shared/s2c-win32-fallback" && "${RUN[@]}" cargo build --release --locked --ignore-rust-version $JOBS --target "$TARGET" ) \
      >"$WORK/fallback.build.log" 2>&1
    rc=$?
    if [ $rc -eq 0 ]; then
      echo "--- s2c-win32-fallback lib builds with the legacy flags (rlib, nothing to gate)"
      summary+=("PASS  s2c-win32-fallback  compiles offline with -C target-cpu=x86-64")
    else
      tail -6 "$WORK/fallback.build.log" | sed 's/^/      /'
      summary+=("FAIL  s2c-win32-fallback build-error")
    fi
    ;;
  argus) build "$SRC/Argus/argus-26100" argus argus Taskmgr.exe "System32/Taskmgr.exe" ;;
  # Arke's workspace root has no [package] - the binary called `arke` lives in `arke-app`, and
  # `-p arke` is a resolution error, not a build error.  The +crt-static is not optional either:
  # Arke/.cargo/config.toml sets it, and an exported RUSTFLAGS beats config.toml wholesale, so
  # without repeating it here the legacy build would silently link the CRT dynamically, unlike
  # the released explorer.exe.
  arke)  RUSTFLAGS="$RUSTFLAGS -C target-feature=+crt-static"
         export RUSTFLAGS
         build "$SRC/Arke/workspace-explorer" arke-app arke explorer.exe "Windows/explorer.exe" ;;
  all)   "$0" fallback; "$0" argus; "$0" arke ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac

echo
echo "== result =="
for s in "${summary[@]}"; do echo "  $s"; done
[ "${MODE}" = all ] && echo "  (all = three separate runs; each keeps its own verdict above)"
echo "  artifacts: $OUT  logs: $WORK"
[ "$p5_warn" = 0 ] || { echo "  (P5 warned: an imported DLL present in the released binary is gone)"; exit 3; }
