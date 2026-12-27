#!/usr/bin/env bash
# Assemble the legacy S2C install media tree.
#
#   bash tools/build-media.sh [iso-mount-dir] [media-dir]
#   SKIP_COPY=1 bash tools/build-media.sh    restage the small files and re-run the checks
#
# Defaults: /h (the joined ISO mounted) and /f/s2c/media.
# Requires the patched boot image under F:\s2c\work and the captured install image
# under F:\s2c\out. The result is a staging directory that tools/make-usb.cmd copies
# onto a stick; nothing on the stick is touched by this script.
#
# What changes compared to the published ISO:
#   sources\boot.wim     both indexes carry Setup\LabConfig bypasses (tools/patch-boot-pe1.sh)
#   sources\install.esd  dropped, the customised image takes its place
#   autounattend.xml     windowsPE answers plus the same bypasses as RunSynchronous reg add
#   legacy-install.cmd   direct apply installer for boards that cannot run Setup
#   drivers\             put vendor .inf files here, they get injected before first boot
set -uo pipefail

ISO="${1:-/h}"
MEDIA="${2:-/f/s2c/media}"
WORK="/f/s2c/work"
OUT="/f/s2c/out"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$HERE/winject/target/release/winject.exe"
# boot-new.wim is the rebuild where both indexes are patched; boot-legacy.wim is the
# earlier file with only the Setup index patched.
BOOTWIM="$WORK/boot-new.wim"
[ -f "$BOOTWIM" ] || BOOTWIM="$WORK/boot-legacy.wim"
MAXFAT=$(( 3900 * 1024 * 1024 ))

die() { echo "FATAL: $*" >&2; exit 1; }
[ -d "$ISO/sources" ] || die "$ISO does not look like the mounted S2C media"
[ -f "$BOOTWIM" ] || die "missing $BOOTWIM (patched boot image)"
if ! ls "$OUT"/install-custom.wim >/dev/null 2>&1 && ! ls "$OUT"/install-custom*.swm >/dev/null 2>&1; then
  die "missing $OUT/install-custom.wim or the install-custom*.swm set"
fi

# df -P without -b: GNU coreutils df on Windows has no byte unit, 1K blocks are stable.
free_kb=$(df -Pk "$MEDIA" 2>/dev/null | awk 'NR==2{print $4}')
[ -n "$free_kb" ] || free_kb=$(df -Pk "$(dirname "$MEDIA")" | awk 'NR==2{print $4}')
need_kb=$(( 2 * 1024 * 1024 + $(du -sk "$OUT" 2>/dev/null | awk '{print $1}') ))
[ "$free_kb" -gt "$need_kb" ] || die "need about $(( need_kb / 1048576 )) GB free on $MEDIA, have $(( free_kb / 1048576 )) GB"

mkdir -p "$MEDIA" || die "cannot create $MEDIA"
# cygpath gives "F:\s2c\media" and "H:\" - drop any trailing backslash so the batch can
# add its own separator instead of ending up with "H:\\boot".
MEDAW="$(cygpath -w "$MEDIA")"; MEDAW="${MEDAW%\\}"
ISOW="$(cygpath -w "$ISO")"; ISOW="${ISOW%\\}"

echo "== copying the media shell (boot, efi, sources without the image) =="
# robocopy because 981 small files over a mounted UDF volume are slow under cp.
# SKIP_COPY=1 re-runs the staging of the small files and the checks only.
if [ "${SKIP_COPY:-0}" = "1" ]; then
  echo "skipped (SKIP_COPY=1)"
else
# The heredoc is unquoted on purpose: bash fills in the two paths, %% stays for cmd.
cat > "$WORK/rc-media.cmd" <<EOF
@echo off
for %%d in (boot efi support) do robocopy "$ISOW\\%%d" "$MEDAW\\%%d" /E /NFL /NDL /NJH /NP /R:1 /W:1 >nul
if errorlevel 8 exit /b 1
robocopy "$ISOW\\sources" "$MEDAW\\sources" /E /XF install.esd boot.wim /NFL /NDL /NJH /NP /R:1 /W:1 >nul
if errorlevel 8 exit /b 1
for %%f in (bootmgr bootmgr.efi setup.exe autorun.inf) do copy /b "$ISOW\\%%f" "$MEDAW\\%%f" >nul
exit /b 0
EOF
sed -i 's/$/\r/' "$WORK/rc-media.cmd"
cmd //c "$(cygpath -w "$WORK/rc-media.cmd")" || die "media copy failed"
fi

echo "== patched boot image =="
if [ "${SKIP_COPY:-0}" = "1" ]; then
  echo "skipped (SKIP_COPY=1)"
else
  cp "$BOOTWIM" "$MEDIA/sources/boot.wim" || die "cannot copy the patched boot image"
fi

echo "== install image =="
[ "${SKIP_COPY:-0}" = "1" ] || rm -f "$MEDIA"/sources/install.esd "$MEDIA"/sources/install-custom*.swm "$MEDIA"/sources/install-custom.wim
# A FAT32 stick cannot hold a 5 GB single file, and legacy-install.cmd prefers a .wim
# over the split set, so staging both would put the unusable one on the stick.
wim_size=$(stat -c %s "$OUT/install-custom.wim" 2>/dev/null || echo 0)
swm_count=$(ls "$OUT"/install-custom*.swm 2>/dev/null | wc -l)
if [ "${SKIP_COPY:-0}" = "1" ]; then
  echo "skipped (SKIP_COPY=1)"
elif [ "$wim_size" -gt "$MAXFAT" ] && [ "$swm_count" -gt 0 ]; then
  cp "$OUT"/install-custom*.swm "$MEDIA/sources/" || die "cannot copy the swm set"
  echo "staged the split set: $swm_count parts, largest $(ls -l "$OUT"/install-custom*.swm | awk '{print $5}' | sort -n | tail -1) bytes"
elif [ -f "$OUT/install-custom.wim" ]; then
  cp "$OUT/install-custom.wim" "$MEDIA/sources/" || die "cannot copy install-custom.wim"
  echo "staged install-custom.wim ($(stat -c %s "$MEDIA/sources/install-custom.wim") bytes)"
else
  cp "$OUT"/install-custom*.swm "$MEDIA/sources/" || die "cannot copy the swm set"
  echo "staged the split set: $(ls "$MEDIA"/sources/install-custom*.swm | wc -l) parts"
fi

echo "== legacy extras =="
# The upstream answer file only carries the windowsPE answers. This variant adds the
# LabConfig writes as RunSynchronous commands, so Setup's appraisal is bypassed inside PE
# no matter which boot image the firmware ended up loading.
if [ -f "$HERE/tools/autounattend-legacy.xml" ]; then
  cp "$HERE/tools/autounattend-legacy.xml" "$MEDIA/autounattend.xml" || die "cannot copy autounattend-legacy.xml"
  echo "answer file: tools\autounattend-legacy.xml (LabConfig bypasses in windowsPE)"
else
  cp "$ISO/autounattend.xml" "$MEDIA/autounattend.xml" 2>/dev/null \
    && echo "answer file: upstream copy, no PE-side bypass - tools/autounattend-legacy.xml is missing" >&2 \
    || echo "answer file: NONE, Setup will run its hardware checks unattended-free" >&2
fi
cp "$HERE/tools/legacy-install.cmd" "$MEDIA/legacy-install.cmd" || die "missing tools/legacy-install.cmd"
# CPUID reader so the instruction-set question is answered on the board instead of guessed.
# The CRT-static build, not target/release: this image has no System32\vcruntime140.dll, so a
# dynamically linked cpucheck.exe would die with STATUS_DLL_NOT_FOUND before it printed anything.
if [ -f "$HERE/tools/cpucheck/target-static/release/cpucheck.exe" ]; then
  cp "$HERE/tools/cpucheck/target-static/release/cpucheck.exe" "$MEDIA/cpucheck.exe" \
    && echo "staged cpucheck.exe (crt-static, run it in the PE prompt)"
elif [ -f "$HERE/tools/cpucheck/target/release/cpucheck.exe" ]; then
  echo "WARN only the dynamically linked cpucheck.exe exists - it will not start without vcruntime140.dll" >&2
  cp "$HERE/tools/cpucheck/target/release/cpucheck.exe" "$MEDIA/cpucheck.exe"
fi
# WinPE's console is GBK. The repo keeps these notes as UTF-8 so they stay diffable,
# and the stick gets the codepage the offline command prompt actually renders.
stage_cn_txt() { # src dst
  if iconv -f UTF-8 -t GBK "$1" > "$2.tmp" 2>/dev/null; then
    sed 's/$/\r/' "$2.tmp" > "$2" && rm -f "$2.tmp"
    echo "staged $(basename "$2") as GBK with CRLF"
  else
    echo "WARN $1 is not valid UTF-8, copying it unchanged" >&2
    cp "$1" "$2" 2>/dev/null
  fi
}
[ -f "$HERE/tools/MEDIA-README.txt" ] && stage_cn_txt "$HERE/tools/MEDIA-README.txt" "$MEDIA/MEDIA-README.txt"
mkdir -p "$MEDIA/drivers"
if [ ! -f "$MEDIA/drivers/README.txt" ] && [ -f "$HERE/tools/drivers-README.txt" ]; then
  stage_cn_txt "$HERE/tools/drivers-README.txt" "$MEDIA/drivers/README.txt"
fi

echo "== checks =="
big=$(find "$MEDIA" -type f -size +"${MAXFAT}"c -printf '%s %p\n' 2>/dev/null)
if [ -n "$big" ]; then
  echo "these files do not fit on a FAT32 stick (use the NTFS layout):"
  echo "$big"
else
  echo "all files are under $(( MAXFAT / 1048576 )) MB, FAT32 layout is possible"
fi
[ -f "$MEDIA/boot/bootsect.exe" ] && echo "OK  boot\\bootsect.exe present" || echo "WARN boot\\bootsect.exe missing"
# The same boot chain tools/make-usb.cmd insists on, listed here so a missing piece is
# caught while staging instead of at the stick.
for f in bootmgr boot/bcd boot/boot.sdi efi/boot/bootx64.efi; do
  [ -f "$MEDIA/$f" ] && echo "OK  $f present" || echo "MISSING $MEDIA/$f - the stick would not boot" >&2
done
[ -f "$MEDIA/autounattend.xml" ] && echo "OK  autounattend.xml at the media root" || echo "WARN no autounattend.xml, Setup will ask for every answer"
grep -q RunSynchronous "$MEDIA/autounattend.xml" 2>/dev/null && echo "OK  answer file carries the LabConfig bypasses" || echo "WARN answer file has no PE-side bypass"
[ -f "$MEDIA/efi/boot/bootx64.efi" ] && echo "OK  efi\\boot\\bootx64.efi present" || echo "WARN no UEFI fallback"
[ -f "$MEDIA/sources/boot.wim" ] && echo "OK  boot.wim $(stat -c %s "$MEDIA/sources/boot.wim") bytes"
# The media's boot\BCD names no index, so every index in this file has to carry the
# bypasses; one patched index is not enough.
if [ -x "$BIN" ] && [ -f "$MEDIA/sources/boot.wim" ]; then
  nb="$("$BIN" probe "$(cygpath -w "$MEDIA/sources/boot.wim")" 2>/dev/null | grep -Ec '^[[:space:]]*index [0-9]+ :')"
  if [ "${nb:-0}" -ge 2 ]; then
    echo "OK  boot.wim has $nb indexes, all patched by tools/patch-boot-pe1.sh"
  else
    echo "WARN boot.wim has ${nb:-0} indexes; run tools/patch-boot-pe1.sh so each one carries LabConfig" >&2
  fi
fi
echo "files staged: $(find "$MEDIA" -type f | wc -l), size $(du -sh "$MEDIA" | cut -f1)"
echo
echo "Next: from an elevated cmd prompt run  tools\\make-usb.cmd DISK FAT32 F:\\s2c\\media"
echo "      (unplug the stick first, it erases the whole disk)"
