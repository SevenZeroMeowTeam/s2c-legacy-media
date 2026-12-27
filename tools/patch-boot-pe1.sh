#!/usr/bin/env bash
# Rebuild sources\boot.wim so that BOTH indexes carry Setup\LabConfig bypasses.
#
#   bash tools/patch-boot-pe1.sh [--verify-only]
#
# Why: the media's boot\BCD names no index in its ramdisk device, and the two indexes
# of the published media are "Microsoft Windows PE (amd64)" (1) and "Microsoft Windows
# Setup (amd64)" (2). Only index 2 was patched earlier, so if the firmware lands on
# index 1 the hardware appraisal runs unpatched. Neither index of the published file
# carries a BOOTABLE attribute, so a plain capture/append is enough.
#
# Method, because /Mount-Wim stalls on this host (360FsFlt sits above WIMMount):
# apply index 1 with /Apply-Image, inject offline with winject, /Capture-Image the
# tree back as the new index 1, then /Append-Image the already patched index 2.
#
# Output: F:\s2c\work\boot-new.wim  (install image and the ISO are left alone)
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$HERE/winject/target/release/winject.exe"
SRC='F:\s2c\work\boot-legacy.wim'
SRCD=/f/s2c/work/boot-legacy.wim
PE1='F:\s2c\pe1'
PED=/f/s2c/pe1
PE2='F:\s2c\pe2'
PE2D=/f/s2c/pe2
NEW='F:\s2c\work\boot-new.wim'
NEWD=/f/s2c/work/boot-new.wim
PLAN="$HERE\\plans\\legacy-bypass.plan.tsv"
LOGD=/f/s2c/work
LOGW='F:\s2c\work'
NAME1='Microsoft Windows PE (amd64)'
NAME2='Microsoft Windows Setup (amd64)'

die() { echo "FATAL: $*" >&2; exit 1; }
[ -f "$SRCD" ] || die "missing $SRCD"
[ -x "$BIN" ] || die "missing $BIN (run: cargo build --release in winject/)"

# One DISM imaging session at a time on this host; overlapping sessions hung before.
if tasklist //FI "IMAGENAME eq Dism.exe" 2>/dev/null | grep -qi "dism.exe"; then
  die "a Dism.exe is running; wait for it instead of servicing two images at once"
fi

# run_dism <logfile> <command line> : write a batch wrapper so MSYS cannot touch the
# /switches, redirect into the log, and record errorlevel because /Quiet hides failures.
run_dism() {
  local log="$1"; shift
  local bat="$LOGW/run-$log.cmd"
  {
    printf '@echo off\r\n'
    printf '%s > %s\\%s 2>&1\r\n' "$*" "$LOGW" "$log"
    printf 'echo rc=%%errorlevel%% >> %s\\%s\r\n' "$LOGW" "$log"
  } > "$bat"
  cmd //c "$(cygpath -w "$bat")"
  tail -3 "$LOGW/$log" | tr -d '\000'
  grep -q 'rc=0' "$LOGW/$log"
}

verify() { # dir label
  local d="$1" label="$2" out n
  [ -f "$d/Windows/System32/config/SYSTEM" ] || { echo "FAIL $label: no SYSTEM hive"; return 1; }
  local w; w="$(cygpath -w "$d/Windows/System32/config/SYSTEM")"
  # A previous aborted run can leave the scratch mount attached, which blocks reg load.
  reg unload "HKLM\\BOOTCHK" >/dev/null 2>&1
  reg load "HKLM\\BOOTCHK" "$w" >/dev/null 2>&1 || { echo "FAIL $label: reg load refused"; return 1; }
  out=$(reg query "HKLM\\BOOTCHK\\Setup\\LabConfig" 2>/dev/null)
  reg unload "HKLM\\BOOTCHK" >/dev/null 2>&1
  n=$(printf '%s\n' "$out" | grep -c "REG_DWORD")
  if [ "${n:-0}" -ge 5 ]; then echo "OK   $label: LabConfig carries $n values"; return 0; fi
  echo "FAIL $label: LabConfig carries ${n:-0} values, expected 5"
  return 1
}

if [ "${1:-}" = "--verify-only" ]; then
  echo "== verifying =="
  rc=0
  if [ -d "$PED" ]; then verify "$PED" "applied index 1 tree" || rc=1; else echo "skip  $PED not applied"; fi
  if [ -d /f/s2c/pe2 ]; then verify /f/s2c/pe2 "applied index 2 tree" || rc=1; else echo "skip  /f/s2c/pe2 not applied"; fi
  if [ -f "$NEWD" ]; then
    rm -rf /f/s2c/pev; mkdir -p /f/s2c/pev
    run_dism verify.log dism "/Quiet /Apply-Image /ImageFile:$NEW /Index:1 /ApplyDir:F:\\s2c\\pev\\" \
      && verify /f/s2c/pev "boot-new.wim index 1 after rebuild" || rc=1
    "$BIN" probe "$NEWD" || rc=1
  else
    echo "skip  $NEWD not built yet"
  fi
  exit $rc
fi

echo "== 1. apply index 1 =="
rm -rf "$PED"; mkdir -p "$PED"
# /Apply-Image has no /Verify (error 87); the capture step is the one that checks.
run_dism pe1-apply.log dism "/Quiet /Apply-Image /ImageFile:$SRC /Index:1 /ApplyDir:$PE1\\" \
  || die "apply of index 1 failed, see $LOGW/pe1-apply.log"

echo "== 2. inject the bypasses =="
"$BIN" inject --root "$PE1" --plan "$PLAN" --report "$LOGW\\pe1-inject.json" || die "winject inject reported failures"

echo "== 3. verify the injected tree =="
verify "$PED" "index 1 tree" || die "injection did not land in the applied tree"

echo "== 4. capture the patched PE as the new index 1 =="
rm -f "$NEWD"
run_dism pe1cap.log dism "/Capture-Image /ImageFile:$NEW /CaptureDir:$PE1 /Name:\"$NAME1\" /Description:\"$NAME1\" /Compress:maximum /Verify" \
  || die "capture failed, see $LOGW/pe1cap.log"

echo "== 5. append the already patched Setup index =="
# /Append-Image captures a directory, it does not copy an index out of another wim, so
# the applied and patched Setup tree is the source here. No /Bootable: the published
# boot.wim carries no BOOTABLE attribute on either index.
[ -d "$PE2\\Windows\\System32\\config" ] || die "missing $PE2 - index 2 has to be re-appended from its applied tree"
verify "$PE2D" "index 2 tree before append" || die "the Setup tree is not patched"
run_dism pe2app.log dism "/Append-Image /ImageFile:$NEW /CaptureDir:$PE2 /Name:\"$NAME2\" /Description:\"$NAME2\" /Verify" \
  || die "append failed, see $LOGW/pe2app.log"

echo "== 6. indexes of the rebuilt file =="
"$BIN" probe "$NEWD" || die "probe of $NEW failed"

echo
echo "Built $NEWD"
echo "Confirm with:  bash tools/patch-boot-pe1.sh --verify-only"
echo "tools/build-media.sh takes boot-new.wim automatically and checks that it has two indexes."
