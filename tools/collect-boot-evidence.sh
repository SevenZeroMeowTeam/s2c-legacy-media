#!/bin/bash
# tools/collect-boot-evidence.sh - regenerate the isa-check evidence behind the hardware-requirement rows.
#
#   tools/collect-boot-evidence.sh                    # only what is present on this machine
#   tools/collect-boot-evidence.sh --require-all      # fail if a source tree is missing
#
# Two pairs of scans, same file list, two bases:
#   boot chain   - the binaries winload starts before Setup can run (mounted boot.wim index 2)
#   setup payload - the uncompressed Setup binaries that sit in sources\ on the media itself
# The evidence is what suite section 23 reads; the mounts are transient, so a machine without them
# still checks the recorded numbers and only SKIPs the live re-scan.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE" || exit 2
REQ=0
[ "${1:-}" = "--require-all" ] && REQ=1
mkdir -p work/evidence

boot_files() {   # $1 = mount root
  local S="$1/Windows/System32" f
  for f in winload.efi winload.exe hal.dll ci.dll smss.exe csrss.exe wininit.exe services.exe \
           lsm.dll svchost.exe wimgapi.dll ntdll.dll kernelbase.dll bcrypt.dll ntoskrnl.exe \
           win32k.sys win32kbase.sys win32kfull.sys user32.dll gdi32.dll; do
    [ -f "$S/$f" ] && printf '%s\n' "$S/$f"
  done
  for f in ntfs.sys cng.sys disk.sys partmgr.sys classpnp.sys storahci.sys ataport.sys \
           usbport.sys usbstor.sys usbehci.sys usbhub.sys volmgr.sys fltmgr.sys; do
    [ -f "$S/Drivers/$f" ] && printf '%s\n' "$S/Drivers/$f"
  done
}

payload_files() { # $1 = directory holding the sources\ binaries
  local f
  for f in setup.exe appraiser.dll appraiserwc.dll setupcore.dll winsetup.dll setupplatform.dll \
           mediasetupuimgr.dll upgradeagent.dll gatherosstate.exe; do
    [ -f "$1/$f" ] && printf '%s\n' "$1/$f"
  done
}

scan() { # $1 label  $2 source description  $3.. files
  local label="$1" src="$2"; shift 2
  local n=0 jw ow
  for _ in "$@"; do n=$((n + 1)); done
  [ "$n" -eq 0 ] && { echo "ABSENT $label (no files)"; [ $REQ -eq 1 ] && return 1 || return 0; }
  jw="$(cygpath -w "work/evidence/$label.json")"
  python -I tools/isa-check.py --json "$jw" "$@" >"work/evidence/$label.raw.txt" 2>&1
  echo "scan $label: $n binaries, isa-check exit $? (non-zero is expected for dispatched variants)"
  python -I tools/summarize-isa.py "$label" "$jw" "work/evidence/$label.txt" "$src"
}

for pair in "19044-boot-chain|LTSC 2021 build 19044 boot.wim index 2 (Windows Setup), read-only DISM mount" \
            "sv09-boot-chain|SV09 build 29716 boot.wim index 2, staged at F:/s2c/media/sources/boot.wim" \
            "19044-setup-payload|LTSC 2021 ISO sources\\ (volume CES_X64FREV_ZH-CN_DV9), copied to F:/s2c/ltsc-scan" \
            "sv09-setup-payload|SV09 29716 media F:/s2c/media/sources"; do
  label="${pair%%|*}"; src="${pair#*|}"
  # named labels select a subset; --require-all on its own does not
  if [[ "$*" =~ [a-z0-9]-boot-chain|[a-z0-9]-setup-payload ]] && [[ " $* " != *" $label "* ]]; then
    echo "SKIP $label (not selected)"
    continue
  fi
  case "$label" in
    19044-boot-chain)   mapfile -t FL < <(boot_files /f/s2c/ltsc-boot) ;;
    sv09-boot-chain)    mapfile -t FL < <(boot_files /f/s2c/sv09-boot) ;;
    19044-setup-payload) mapfile -t FL < <(payload_files /f/s2c/ltsc-scan) ;;
    sv09-setup-payload)  mapfile -t FL < <(payload_files /f/s2c/media/sources) ;;
  esac
  if [ "${#FL[@]}" -eq 0 ]; then
    echo "ABSENT $label"
    [ $REQ -eq 1 ] && exit 1
    continue
  fi
  scan "$label" "$src" "${FL[@]}"
done
echo "evidence in work/evidence/"
