#!/usr/bin/env bash
# tools/package-release.sh - build, gate, hash and zip the binaries the legacy media carries.
#
# One path for both CI (.github/workflows/package.yml) and a person at a keyboard, because the failure
# this repo keeps hitting is "the artifact described in the notes is not the artifact that was staged":
# cpucheck.exe was documented as the CRT-static build while the stick held the dynamically linked one,
# which cannot start on an image whose System32 has no vcruntime140.dll.  So the build, the K10 gate and
# the hash list happen in one script that refuses to continue when a gate says otherwise.
#
# It never touches a partition table, a physical disk, a WIM or a registry: making the stick stays
# tools/make-usb.cmd, and that needs a human who can answer "which disk is this?".
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/dist"
MEDIA=""
REF=""
SKIP_BUILD=0
RUST_FLOOR=100            # rust 1.100.0: std::mem::DropGuard, used by the upstream crates we track
LEGACY_RUSTFLAGS="-C target-cpu=x86-64 -C target-feature=+cmpxchg16b"
STATIC_RUSTFLAGS="-C target-cpu=x86-64 -C target-feature=+cmpxchg16b -C target-feature=+crt-static"

usage() {
  cat <<EOF
usage: tools/package-release.sh [--out DIR] [--media DIR] [--ref FILE] [--skip-build] [--help]
  --out DIR      where to put bin/, LICENSE, NOTICE, SHA256SUMS.txt, manifest.json and the zip
                 (default ./dist)
  --media DIR    also copy the tools and notes into an already-staged media tree (must contain sources/)
  --ref FILE     compare the packaged cpucheck.exe with a binary already on the stick: only the link
                 timestamps and the code-view GUID may differ, anything else stops the package
  --skip-build   package what is already built, for re-hashing an existing tree
Builds winject.exe with the legacy flags and cpucheck.exe with +crt-static, runs the K10 ISA gate and
the CRT-dispatch proof over both, checks MEDIA-README's numbers against work/evidence, then hashes and
zips.  No partition tables, no physical disks, no WIM work, no registry writes.
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --media) MEDIA="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done
unp() { if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else echo "$1"; fi; }
[ -n "$REF" ] && REF="$(unp "$REF")"
[ -n "$MEDIA" ] && MEDIA="$(unp "$MEDIA")"
[ -n "$OUT" ] || { echo "--out must not be empty" >&2; exit 2; }
mkdir -p "$OUT"
# the build runs inside the crate directories, so every path handed to it has to be absolute
OUT="$(cd "$OUT" && pwd)"
BIN="$OUT/bin"
GATES="$OUT/gates"
mkdir -p "$BIN" "$GATES"

py() { command -v python >/dev/null 2>&1 && echo python || echo python3; }
PY="$(py)"
winp() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi; }
fail() { echo "FAIL  $*" >&2; exit 1; }
note() { echo "  ==> $*"; }
[ -f "$ROOT/winject/Cargo.toml" ] || fail "winject/ not next to this script, cannot package"$PY -c 'import capstone' 2>/dev/null || fail "python needs the capstone module for the ISA gate (pip install capstone)"

echo "=== toolchain ==="
if [ $SKIP_BUILD -eq 0 ]; then
  command -v cargo >/dev/null 2>&1 || fail "cargo not found"
  RV=$(rustc --version | grep -oE '^rustc 1\.[0-9]+' | grep -oE '1\.[0-9]+')
  MINOR=${RV#1.}
  # winject and cpucheck are dependency-free std code, so they build on older rustc than the upstream
  # Argus/Arke workspace needs (1.100.0 for std::mem::DropGuard).  Below that floor the media's own two
  # components still package; say so out loud instead of claiming a check that does not apply.
  [ "${MINOR:-0}" -ge 70 ] || fail "rustc $RV is too old for edition 2021"
  [ "${MINOR:-0}" -ge "$RUST_FLOOR" ] || note "rustc $RV is under 1.$RUST_FLOOR, the floor of the upstream workspace (not of these two crates)"
  echo "rustc $RV"
fi

echo "=== build ==="
declare -a SRCS=()
if [ $SKIP_BUILD -eq 0 ]; then
  WJ_MAP="$(winp "$GATES/winject.map")"
  CP_MAP="$(winp "$GATES/cpucheck.map")"
  ( cd "$ROOT/winject" && RUSTFLAGS="$LEGACY_RUSTFLAGS -C link-arg=/MAP:$WJ_MAP" \
      cargo build --release --locked --offline --target-dir "$(winp "$GATES/winject-target")" \
      >"$GATES/winject-build.log" 2>&1 ) || fail "winject build failed, see $GATES/winject-build.log"
  ( cd "$ROOT/tools/cpucheck" && RUSTFLAGS="$STATIC_RUSTFLAGS -C link-arg=/MAP:$CP_MAP" \
      cargo build --release --locked --offline --target-dir "$(winp "$GATES/cpucheck-target")" \
      >"$GATES/cpucheck-build.log" 2>&1 ) || fail "cpucheck build failed, see $GATES/cpucheck-build.log"
  cp "$(winp "$GATES/winject-target/release/winject.exe")" "$BIN/winject.exe" || fail "no winject.exe"
  cp "$(winp "$GATES/cpucheck-target/release/cpucheck.exe")" "$BIN/cpucheck.exe" || fail "no cpucheck.exe"
else
  [ -f "$BIN/winject.exe" ] && [ -f "$BIN/cpucheck.exe" ] || fail "--skip-build but $BIN does not hold both binaries"
  WJ_MAP="$(winp "$GATES/winject.map")"; CP_MAP="$(winp "$GATES/cpucheck.map")"
fi
ls -l "$BIN" | tail -n +2

echo "=== gates ==="
# winject is the case that must come out clean: baseline x86-64 only, so isa-check exits 0.
$PY -I "$ROOT/tools/isa-check.py" "$(winp "$BIN/winject.exe")" --emit-edges \
    --json "$(winp "$GATES/winject-isa.json")" >"$GATES/winject-isa.log" 2>&1
wj_rc=$?
tail -3 "$GATES/winject-isa.log"
[ $wj_rc -eq 0 ] || fail "isa-check says winject.exe still has ungated non-baseline code"
note "winject.exe: 0 faulting instructions"

# cpucheck is statically linked, so it carries the CRT's AVX memcpy/memset.  isa-check alone says "no";
# the CRT dispatch proof is what makes that acceptable, and both halves are pinned here.
$PY -I "$ROOT/tools/isa-check.py" "$(winp "$BIN/cpucheck.exe")" --emit-edges \
    --json "$(winp "$GATES/cpucheck-isa.json")" >"$GATES/cpucheck-isa.log" 2>&1
cp_rc=$?
tail -3 "$GATES/cpucheck-isa.log"
[ $cp_rc -ne 0 ] || note "cpucheck.exe: nothing non-baseline at all (static CRT is gone? recheck the flags)"
$PY -I "$ROOT/tools/crt-dispatch.py" "$(winp "$BIN/cpucheck.exe")" --map "$CP_MAP" \
    --from-json "$(winp "$GATES/cpucheck-isa.json")" >"$GATES/cpucheck-dispatch.log" 2>&1
cd_rc=$?
[ $cd_rc -eq 0 ] || fail "crt-dispatch exited $cd_rc on cpucheck.exe"
grep -q "__isa_available" "$GATES/cpucheck-dispatch.log" || fail "cpucheck faults are not attributed to __isa_available"
grep -q "named CPUID variable, 0 not" "$GATES/cpucheck-dispatch.log" || fail "some cpucheck fault is not gated"
note "cpucheck.exe: every faulting site is CRT memcpy/memset behind __isa_available / __favor"

# the README the stick carries must still agree with the scans it was written from
$PY -I "$ROOT/tools/readme-claims.py" --quiet >"$GATES/readme-claims.log" 2>&1
rc_rc=$?
[ $rc_rc -eq 0 ] || { cat "$GATES/readme-claims.log"; fail "MEDIA-README numbers no longer match work/evidence"; }
note "$(tail -1 "$GATES/readme-claims.log")"

echo "=== notes and plans ==="
for f in tools/MEDIA-README.txt tools/drivers-README.txt tools/autounattend-legacy.xml \
         tools/legacy-install.cmd; do
  [ -f "$ROOT/$f" ] || fail "the package is missing $f"
  cp "$ROOT/$f" "$BIN/$(basename "$f")" || fail "could not copy $f"
done
mkdir -p "$BIN/plans"
for f in plans/legacy-image.plan.tsv plans/ltsc-2021.plan.tsv; do
  [ -f "$ROOT/$f" ] || fail "the package is missing $f"
  cp "$ROOT/$f" "$BIN/plans/" || fail "could not copy $f"
done

# AGPL-3.0 section 6: this archive conveys winject.exe and cpucheck.exe, so the license text and the
# notice that names their corresponding source have to travel inside it.  A zip of binaries with no
# license is a distribution whose terms nobody receiving it can read, and no repository file fixes that.
echo "=== license ==="
for f in LICENSE NOTICE; do
  [ -f "$ROOT/$f" ] || fail "the package is missing $f - the archive cannot convey binaries without it"
  cp "$ROOT/$f" "$OUT/$f" || fail "could not copy $f"
done
note "LICENSE $(wc -c <"$OUT/LICENSE") bytes, NOTICE $(wc -c <"$OUT/NOTICE") bytes"

echo "=== reproducibility against a reference build ==="
if [ -n "$REF" ]; then
  [ -f "$REF" ] || fail "--ref $REF does not exist"
  # A relink is not byte-identical, so the comparison is by PE field: only the COFF and debug-directory
  # timestamps, the checksum and the RSDS code-view GUID may move.  Anything else - including a single
  # flipped .text byte - stops the package.  tools/ref-diff.py derives the entry layout from the file
  # rather than assuming it; with the wrong stride the code-view entry is invisible and this gate lies.
  $PY -I "$ROOT/tools/ref-diff.py" "$(winp "$BIN/cpucheck.exe")" "$(winp "$REF")" \
      >"$GATES/ref-diff.log" 2>&1
  rd_rc=$?
  cat "$GATES/ref-diff.log"
  [ $rd_rc -eq 0 ] || fail "the packaged binary is not the reference binary outside link metadata"
  note "same code, only TimeDateStamp and the RSDS GUID move between builds"
fi

echo "=== hashes ==="
# Paths carry the bin/ prefix, so one command works from wherever the archive lands: hashing from inside
# bin/ wrote ./cpucheck.exe while SHA256SUMS.txt itself sat one level up, and the verification the notes tell
# people to run - sha256sum -c SHA256SUMS.txt - failed on every line.  Then verify it for real, here, from the
# package root; a checksum file nobody could check is a receipt, not a gate.
( cd "$OUT" && find bin LICENSE NOTICE -type f -print0 | sort -z | xargs -0 -r sha256sum -b >"$OUT/SHA256SUMS.txt" )
[ -s "$OUT/SHA256SUMS.txt" ] || fail "SHA256SUMS.txt came out empty"
wc -l < "$OUT/SHA256SUMS.txt" | sed 's/^/  /;s/$/ files hashed/'
( cd "$OUT" && sha256sum -c --quiet SHA256SUMS.txt ) || fail "SHA256SUMS.txt does not verify from the package root"
note "SHA256SUMS.txt verifies from the package root"

$PY - "$OUT" "$ROOT" "$GATES" <<'PYPY'
import hashlib, json, os, subprocess, sys
out, root, gates = sys.argv[1:4]
def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()
try:
    rev = subprocess.run(['git', '-C', root, 'rev-parse', 'HEAD'], capture_output=True,
                         text=True).stdout.strip() or None
except OSError:
    rev = None
arts = []
for base, _d, files in os.walk(os.path.join(out, 'bin')):
    for name in sorted(files):
        p = os.path.join(base, name)
        arts.append({'path': os.path.relpath(p, out).replace('\\', '/'),
                     'size': os.path.getsize(p), 'sha256': sha(p)})
glog = {}
for key, fn in (('winject_isa', 'winject-isa.log'), ('cpucheck_isa', 'cpucheck-isa.log'),
                ('cpucheck_dispatch', 'cpucheck-dispatch.log'), ('readme_claims', 'readme-claims.log'),
                ('ref_diff', 'ref-diff.log')):
    p = os.path.join(gates, fn)
    if not os.path.exists(p):
        continue
    glog[key] = open(p, encoding='utf-8', errors='replace').read().strip().splitlines()[-3:]
json.dump({'generated_from': rev, 'rustc': subprocess.run(
               ['rustc', '--version'], capture_output=True, text=True).stdout.strip(),
           'gates': glog, 'artifacts': sorted(arts, key=lambda a: a['path'])},
          open(os.path.join(out, 'manifest.json'), 'w', encoding='utf-8'),
          indent=1, ensure_ascii=False)
print('  manifest.json: %d artifacts' % len(arts))
PYPY

# What a stranger downloads.  gates/ stays on the build machine: it holds the cargo target directories, so
# zipping it would ship several MB of .pdb debug symbols (full local paths inside them) next to the binaries
# that are the point of the archive.  manifest.json still carries the gate output verbatim.
$PY - "$OUT" <<'PYPY'
import os, sys, zipfile
out = sys.argv[1]
zip_path = out.rstrip('/\\') + '.zip'
with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as z:
    for base, _d, files in os.walk(os.path.join(out, 'bin')):
        for name in sorted(files):
            p = os.path.join(base, name)
            z.write(p, os.path.relpath(p, out))
    for name in ('LICENSE', 'NOTICE', 'SHA256SUMS.txt', 'manifest.json'):
        z.write(os.path.join(out, name), name)
print('  wrote %s (%d bytes)' % (zip_path, os.path.getsize(zip_path)))
PYPY

if [ -n "$MEDIA" ]; then
  [ -d "$MEDIA/sources" ] || fail "--media $MEDIA has no sources\\ directory, refusing to guess"
  mkdir -p "$MEDIA/plans"
  cp "$BIN/cpucheck.exe" "$MEDIA/cpucheck.exe"
  cp "$BIN/winject.exe" "$MEDIA/winject.exe"
  cp "$ROOT/tools/MEDIA-README.txt" "$MEDIA/_utf8-MEDIA-README.txt"
  $PY - "$ROOT/tools/MEDIA-README.txt" "$MEDIA/MEDIA-README.txt" <<'PYPY'
import sys
# WinPE's console is GBK; the repo keeps the notes as UTF-8 so they stay diffable.
text = open(sys.argv[1], encoding='utf-8').read()
open(sys.argv[2], 'wb').write(text.replace('\n', '\r\n').encode('gbk'))
PYPY
  rm -f "$MEDIA/_utf8-MEDIA-README.txt"
  cp "$ROOT/tools/legacy-install.cmd" "$MEDIA/legacy-install.cmd"
  cp "$BIN/plans/"*.tsv "$MEDIA/plans/"
  note "staged into $MEDIA (files only - no WIM work, no disk writes)"
fi

echo
echo "package ok: $OUT"
