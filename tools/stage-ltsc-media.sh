#!/usr/bin/env bash
# Stage the 19044 (Win10 Enterprise/IoT LTSC 2021) stick tree.
#
#   tools/stage-ltsc-media.sh [ISO_MOUNT] [MEDIA_DIR]
#     ISO_MOUNT   mounted LTSC ISO (default /i)
#     MEDIA_DIR   tree to build (default /f/s2c/ltsc-media)
#     SKIP_COPY=1 leave the Microsoft files alone, redo only the tool layer and the hashes
#
# Separate from build-media.sh on purpose.  That script exists because the SV09 image needs the
# LabConfig writes inside boot.wim and a 3900 MB split set to survive FAT32.  Here nothing needs
# patching - 19044 Setup has no hardware appraisal - so this script's real job is to *prove* the
# image is untouched: it copies, then hashes both wims on both sides and stops if they differ.
#
# Nothing here touches a disk.  tools/make-usb.cmd is what writes the stick.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
ISO="${1:-/i}"
MEDIA="${2:-/f/s2c/ltsc-media}"
MAXFAT=4294967295
die() { echo "FATAL: $*" >&2; exit 1; }

ISOW="$(cygpath -w "$ISO" 2>/dev/null || echo "$ISO")"
MEDAW="$(cygpath -w "$MEDIA" 2>/dev/null || echo "$MEDIA")"

for f in bootmgr boot/bcd boot/boot.sdi sources/boot.wim; do
  [ -e "$ISO/$f" ] || die "$ISO has no $f - is the LTSC ISO mounted?  pass the mount point as argument 1"
done
IMG_NAME=""
for cand in install.wim install.esd; do
  [ -f "$ISO/sources/$cand" ] || continue
  IMG_NAME="$cand"
  break
done
[ -n "$IMG_NAME" ] || die "$ISO/sources has neither install.wim nor install.esd"
IMG="$ISO/sources/$IMG_NAME"

echo "== staging $ISO -> $MEDIA =="
echo "install image: sources/$IMG_NAME ($(stat -c %s "$IMG") bytes)"

if [ "${SKIP_COPY:-0}" != "1" ]; then
  mkdir -p "$MEDIA"
  # df -P reports 1024-byte blocks; -P and --output= cannot be combined in GNU coreutils.
  need=$(( $(find "$ISO" -type f -printf '%s\n' | awk '{s+=$1} END {print s}') / 1024 ))
  have="$(df -P "$MEDIA" | awk 'NR==2 {print $4}')"
  echo "free on target volume: $((have / 1024)) MB, tree is $((need / 1024)) MB"
  [ "$have" -gt $((need + 300 * 1024)) ] || die "not enough free space on the volume holding $MEDIA"
  # robocopy's 1..7 all mean "something was copied", so only >=8 is a failure.  Normalising inside the
  # wrapper matters: under set -e a bare `cmd //c robocopy` dies on the success case.
  cat > "$HERE/work/rc-ltsc.cmd" <<EOF
@echo off
robocopy "$ISOW" "$MEDAW" /E /COPY:DT /NFL /NDL /NJH /NP /R:1 /W:1
if errorlevel 8 exit /b 1
exit /b 0
EOF
  sed -i 's/$/\r/' "$HERE/work/rc-ltsc.cmd"
  rc=0
  cmd //c "$(cygpath -w "$HERE/work/rc-ltsc.cmd")" >"$HERE/work/stage-ltsc.log" 2>&1 || rc=$?
  [ $rc -eq 0 ] || die "robocopy failed (rc $rc), see work/stage-ltsc.log"
  echo "copied $(grep -c '' "$HERE/work/stage-ltsc.log") log lines, rc $rc"
fi

# "We did not modify Microsoft's image" is only worth saying if something checks it.  A truncated
# copy or a silent bad-sector read both produce a tree that boots and then fails mid-install.
echo "== byte-for-byte check against the ISO =="
for f in boot.wim "$IMG_NAME"; do
  a="$(sha256sum "$ISO/sources/$f" | cut -d' ' -f1)"
  b="$(sha256sum "$MEDIA/sources/$f" | cut -d' ' -f1)"
  sa="$(stat -c %s "$ISO/sources/$f")"; sb="$(stat -c %s "$MEDIA/sources/$f" 2>/dev/null || echo missing)"
  [ "$a" = "$b" ] || die "sources/$f differs from the ISO: $a vs $b"
  [ "$sa" = "$sb" ] || die "sources/$f size differs: $sa vs $sb"
  echo "OK  sources/$f $sb bytes  sha256 ${a:0:16}...  identical to the ISO"
done

echo "== tool layer =="
[ -f "$HERE/tools/autounattend-ltsc.xml" ] || die "missing tools/autounattend-ltsc.xml"
cp "$HERE/tools/autounattend-ltsc.xml" "$MEDIA/autounattend.xml"
echo "answer file: tools\\autounattend-ltsc.xml (no LabConfig; 19044 has nothing to bypass)"

# crt-static or nothing: this image has no System32\vcruntime140.dll, so a dynamically linked exe
# dies with STATUS_DLL_NOT_FOUND before it prints a single line.
if   [ -f "$HERE/work/dist-rel/bin/cpucheck.exe" ]; then CPUC="$HERE/work/dist-rel/bin/cpucheck.exe"
elif [ -f "$HERE/tools/cpucheck/target-static/release/cpucheck.exe" ]; then CPUC="$HERE/tools/cpucheck/target-static/release/cpucheck.exe"
elif [ -f "$HERE/tools/cpucheck/target/release/cpucheck.exe" ]; then
  CPUC="$HERE/tools/cpucheck/target/release/cpucheck.exe"
  echo "WARN $CPUC is the dynamically linked build - it needs vcruntime140.dll, which PE does not have" >&2
else die "no cpucheck.exe anywhere (release package, target-static, target)"; fi
cp "$CPUC" "$MEDIA/cpucheck.exe"
echo "cpucheck.exe from $CPUC ($(stat -c %s "$MEDIA/cpucheck.exe") bytes, sha256 $(sha256sum "$MEDIA/cpucheck.exe" | cut -c1-16)...)"

if   [ -f "$HERE/work/dist-rel/bin/winject.exe" ]; then WINJ="$HERE/work/dist-rel/bin/winject.exe"
elif [ -f "$HERE/winject/target/release/winject.exe" ]; then WINJ="$HERE/winject/target/release/winject.exe"
else die "no winject.exe (build it or run tools/package-release.sh)"; fi
cp "$WINJ" "$MEDIA/winject.exe"
echo "winject.exe from $WINJ ($(stat -c %s "$MEDIA/winject.exe") bytes, sha256 $(sha256sum "$MEDIA/winject.exe" | cut -c1-16)...)"

if [ -d "$HERE/work/dist-rel/bin/plans" ]; then
  mkdir -p "$MEDIA/plans" && cp "$HERE"/work/dist-rel/bin/plans/* "$MEDIA/plans/" 2>/dev/null || true
  echo "plans: $(ls "$MEDIA/plans" | wc -l) files"
fi
[ -f "$HERE/tools/legacy-install.cmd" ] || die "missing tools/legacy-install.cmd"
cp "$HERE/tools/legacy-install.cmd" "$MEDIA/legacy-install.cmd"

# WinPE's console is GBK; the repo keeps the notes UTF-8 so they stay diffable.
stage_cn_txt() { # src dst
  if iconv -f UTF-8 -t GBK "$1" > "$2.tmp" 2>/dev/null; then
    sed 's/$/\r/' "$2.tmp" > "$2" && rm -f "$2.tmp"
    echo "staged $(basename "$2") as GBK with CRLF"
  else
    echo "WARN $1 is not valid UTF-8, copying it unchanged" >&2
    cp "$1" "$2" 2>/dev/null
  fi
}
[ -f "$HERE/tools/MEDIA-README-ltsc.txt" ] \
  && stage_cn_txt "$HERE/tools/MEDIA-README-ltsc.txt" "$MEDIA/MEDIA-README.txt"
mkdir -p "$MEDIA/drivers"
if [ ! -f "$MEDIA/drivers/README.txt" ] && [ -f "$HERE/tools/drivers-README.txt" ]; then
  stage_cn_txt "$HERE/tools/drivers-README.txt" "$MEDIA/drivers/README.txt"
fi

echo "== what fits on a FAT32 stick =="
find "$MEDIA" -type f -printf '%s\t%p\n' | sort -rn | head -6 | awk -F'\t' \
  '{printf "  %14d  %s\n", $1, $2} $1 > 4294967295 {big=1} END {if (big) print "  OVER 4 GB - FAT32 will refuse it, split the image or use NTFS"; else print "  largest file fits under 4 GiB - FAT32 is fine"}'
echo "files: $(find "$MEDIA" -type f | wc -l), bytes: $(find "$MEDIA" -type f -printf '%s\n' | awk '{s+=$1} END {print s}')"
for f in autounattend.xml cpucheck.exe winject.exe legacy-install.cmd MEDIA-README.txt; do
  [ -f "$MEDIA/$f" ] && echo "OK  $f" || echo "MISSING  $f"
done
echo "next: tools\\make-usb.cmd <disk> FAT32 $(cygpath -w "$MEDIA")"
