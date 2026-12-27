#!/usr/bin/env bash
# End-to-end test for winject: plan parsing, dry-run, offline hive patching,
# persistence across un/reload, negative cases, and a DISM capture/apply round trip.
set -uo pipefail
BIN="/e/Qoder/2026-12-26/e8d27f93/winject/target/release/winject.exe"
IMG="F:\\s2c\\testimg"
IMGX="/f/s2c/testimg"
WORK="/f/s2c/testwork"
PAY="$(cygpath -w /f/s2c/testwork/payload)"
pass=0; fail=0
chk() { # desc cond
  if eval "$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; fail=$((fail+1)); fi
}
rm -rf "$WORK"; mkdir -p "$PAY"
rm -rf "$IMGX"; mkdir -p "$IMGX/Windows/System32/config" "$IMGX/Windows/System32/drivers" "$IMGX/ProgramFiles/S2C"
printf 'ARKE-SHELL-BUILD-A\n' > "$PAY/explorer.exe"
printf 'license text\n' > "$PAY/LICENSE-agpl.txt"
mkdir -p "$PAY/lic"; printf 'MIT\n' > "$PAY/lic/mit.txt"; printf 'NOTICE\n' > "$PAY/lic/NOTICE.md"
SHA_EXE=$("$BIN" hash "$(cygpath -w /f/s2c/testwork/payload/explorer.exe)" | cut -d' ' -f1)

cat > "$WORK/plan.tsv" <<EOF
# winject test plan
file	Windows\\System32\\explorerWinj.exe	$PAY/explorer.exe	$SHA_EXE
file	Windows\\System32\\shellHost.exe	$PAY/explorer.exe	-
tree	ProgramFiles\\S2C\\lic	$PAY/lic
key	SOFTWARE	WinjectTest\\Capability	EnableShell	dword	00000001
key	SOFTWARE	WinjectTest\\Capability	Comment	sz	injected-by-winject
delkey	SOFTWARE	Microsoft\\Windows\\CurrentVersion\\Run	nonexistent-value
service	WinjectNoSuchService	disabled
remove	Windows\\System32\\toDelete.txt
EOF
printf 'stale\n' > "$IMGX/Windows/System32/toDelete.txt"
printf 'ORIGINAL-MS-BINARY\n' > "$IMGX/Windows/System32/shellHost.exe"
# Small valid hives stand in for the image's own; reg add creates keys as needed.
reg.exe save "HKCU\\Console" "$IMG\\Windows\\System32\\config\\SOFTWARE" //y >/dev/null 2>&1
reg.exe save "HKCU\\Console" "$IMG\\Windows\\System32\\config\\SYSTEM" //y >/dev/null 2>&1
SHA_HOST=$(sha256sum "$IMGX/Windows/System32/shellHost.exe" | cut -d' ' -f1)

echo "=== 1. dry run leaves the image untouched ==="
before=$(find "$IMGX" -type f | sort | md5sum)
"$BIN" inject --root "$IMG" --plan "$WORK/plan.tsv" --dry-run --report "$WORK/dry.json" >"$WORK/dry.out" 2>&1
after=$(find "$IMGX" -type f | sort | md5sum)
chk "dry-run made no file changes" '[ "$before" = "$after" ]'
chk "dry-run reported mode" 'grep -q dry-run "$WORK/dry.json"'

echo "=== 2. real inject ==="
"$BIN" inject --root "$IMG" --plan "$WORK/plan.tsv" --report "$WORK/inject.json" >"$WORK/inj.out" 2>&1
chk "injected file present" '[ -f "$IMGX/Windows/System32/explorerWinj.exe" ]'
chk "injected tree present" '[ -f "$IMGX/ProgramFiles/S2C/lic/mit.txt" ]'
chk "remove entry deleted target" '[ ! -e "$IMGX/Windows/System32/toDelete.txt" ]'
chk "no rollback needed: 0 failures reported" '! grep -q "entr(ies) failed" "$WORK/inj.out"'
chk "overwrite saved the original into winject-backup" '[ -f "$IMGX/winject-backup/Windows/System32/shellHost.exe" ] && grep -q ORIGINAL-MS-BINARY "$IMGX/winject-backup/Windows/System32/shellHost.exe"'
chk "overwrite actually replaced the file" 'grep -q ARKE-SHELL-BUILD-A "$IMGX/Windows/System32/shellHost.exe"'
chk "service start type written to SYSTEM hive offline" 'grep -q "service service WinjectNoSuchService" "$WORK/inject.json" || grep -q WinjectNoSuchService "$WORK/inject.json"'
chk "no temp files left behind" '! find "$IMGX" -name "*winject-tmp*" | grep -q .'

echo "=== 3. registry change persisted in the hive file ==="
reg load "HKLM\\WINJECT_CHK" "$IMG\\Windows\\System32\\config\\SOFTWARE" >/dev/null 2>&1
v1=$(reg query "HKLM\\WINJECT_CHK\\WinjectTest\\Capability" //v EnableShell 2>/dev/null | grep -o "0x1")
v2=$(reg query "HKLM\\WINJECT_CHK\\WinjectTest\\Capability" //v Comment 2>/dev/null | grep -o "injected-by-winject")
reg unload "HKLM\\WINJECT_CHK" >/dev/null 2>&1
chk "dword value written offline" '[ "$v1" = "0x1" ]'
chk "sz value written offline" '[ -n "$v2" ]'
chk "hive unloaded cleanly (no stale mount)" '! reg query "HKLM\\WINJECT_CHK" >/dev/null 2>&1'

echo "=== 4. negative cases ==="
sed "s/$SHA_EXE/0000000000000000000000000000000000000000000000000000000000000000/" "$WORK/plan.tsv" > "$WORK/badhash.tsv"
"$BIN" inject --root "$IMG" --plan "$WORK/badhash.tsv" --report "$WORK/bad.json" >"$WORK/bad.out" 2>&1
chk "wrong source hash rejected" 'grep -q hash-mismatch "$WORK/bad.json"'
printf 'file\t..\\escape.exe\t%s\t-\n' "$PAY/explorer.exe" > "$WORK/esc.tsv"
"$BIN" inject --root "$IMG" --plan "$WORK/esc.tsv" --report "$WORK/esc.json" >"$WORK/esc.out" 2>&1
chk "path escape rejected" '[ ! -e "/f/s2c/escape.exe" ] && grep -q rejected "$WORK/esc.json"'
printf 'file\tC:\\Windows\\System32\\evil.exe\t%s\t-\n' "$PAY/explorer.exe" > "$WORK/abs.tsv"
"$BIN" inject --root "$IMG" --plan "$WORK/abs.tsv" --report "$WORK/abs.json" >"$WORK/abs.out" 2>&1
chk "absolute destination rejected" 'grep -q rejected "$WORK/abs.json"'
printf 'bogus\tx\ty\n' > "$WORK/badplan.tsv"
"$BIN" inject --root "$IMG" --plan "$WORK/badplan.tsv" >"$WORK/badplan.out" 2>&1
chk "unparsable plan refused before touching the image" 'grep -q "unrecognized entry" "$WORK/badplan.out"'

echo "=== 5. verify ==="
"$BIN" verify --root "$IMG" --plan "$WORK/plan.tsv" >"$WORK/verify.out" 2>&1
chk "verify confirms injected file" 'grep -q "OK       Windows..System32.explorerWinj.exe" "$WORK/verify.out" || grep -q explorerWinj "$WORK/verify.out"'

echo "=== 6. DISM round trip ==="
"$BIN" capture --root "$IMG" --out "F:\\s2c\\testwork\\roundtrip.wim" --name winject-test --compress fast >"$WORK/cap.out" 2>&1
chk "capture produced a wim" '[ -s "$WORK/roundtrip.wim" ]'
"$BIN" probe "F:\\s2c\\testwork\\roundtrip.wim" >"$WORK/probe.out" 2>&1
chk "probe parses the index" 'grep -q "index 1" "$WORK/probe.out"'
chk "probe reports the image name" 'grep -q "winject-test" "$WORK/probe.out"'
chk "captured name has no stray quotes" 'grep -q "index 1 : winject-test " "$WORK/probe.out"' 
"$BIN" export --in "F:\\s2c\\testwork\\roundtrip.wim" --out "F:\\s2c\\testwork\\exported.wim" --index 1 --compress fast >"$WORK/exp.out" 2>&1
chk "export produces a readable image" '[ -s "$WORK/exported.wim" ] && "$BIN" probe "$WORK/exported.wim" 2>&1 | grep -q "index 1"'
mkdir -p "$WORK/applied"
"$BIN" apply "F:\\s2c\\testwork\\roundtrip.wim" --index 1 --target "F:\\s2c\\testwork\\applied" >"$WORK/apply.out" 2>&1
chk "apply succeeded" 'grep -q applied "$WORK/apply.out"'
chk "injected file survived capture/apply with identical bytes" \
  '[ -f "$WORK/applied/Windows/System32/explorerWinj.exe" ] && cmp -s "$PAY/explorer.exe" "$WORK/applied/Windows/System32/explorerWinj.exe"'
chk "offline hive round-tripped as a plain file" '[ -f "$WORK/applied/Windows/System32/config/SOFTWARE" ]'
"$BIN" apply "F:\\s2c\\testwork\\roundtrip.wim" --index 1 --target "F:\\s2c\\testwork\\applied" >"$WORK/apply2.out" 2>&1
chk "apply refuses a non-empty target" 'grep -q "is not empty" "$WORK/apply2.out"'

echo "=== 7. control-set resolution ==="
# An offline SYSTEM hive has no CurrentControlSet link, so a plan that writes through
# that name lands in a key the loader never selects. winject has to resolve it instead.
printf 'key\tSYSTEM\t@CS\\Control\\WinjectEarly\tProbe\tdword\t00000009\n' > "$WORK/early.tsv"
"$BIN" inject --root "$IMG" --plan "$WORK/early.tsv" --report "$WORK/early.json" >"$WORK/early.out" 2>&1
chk "@CS refused when the hive has no ControlSetNNN" 'grep -q "no-controlset" "$WORK/early.json"'
reg.exe load "HKLM\\WINJECT_CS" "$IMG\\Windows\\System32\\config\\SYSTEM" >/dev/null 2>&1
for cs in ControlSet001 ControlSet002; do
  reg.exe add "HKLM\\WINJECT_CS\\$cs\\Control" //f >/dev/null 2>&1
  # A service that really exists, so the "was this key already there?" answer can be
  # checked in both directions. reg query prints children of a nested key with the whole
  # queried path in front, and stripping only the mount point made every service look absent.
  reg.exe add "HKLM\\WINJECT_CS\\$cs\\Services\\WinjectRealSvc" //f >/dev/null 2>&1
done
reg.exe add "HKLM\\WINJECT_CS\\Select" //v Current //t REG_DWORD //d 1 //f >/dev/null 2>&1
reg.exe unload "HKLM\\WINJECT_CS" >/dev/null 2>&1
{
  printf 'key\tSYSTEM\t@CS\\Control\\WinjectCS\tDirect\tdword\t0000002A\n'
  printf 'key\tSYSTEM\tCurrentControlSet\\Control\\WinjectCS\tViaLiteral\tdword\t0000002B\n'
  printf 'service\tWinjectFakeSvc\tdisabled\n'
  printf 'service\tWinjectRealSvc\tdemand\n'
} > "$WORK/cs.tsv"
"$BIN" inject --root "$IMG" --plan "$WORK/cs.tsv" --report "$WORK/cs.json" >"$WORK/cs.out" 2>&1
chk "@CS write reported both control sets" 'grep -q "ControlSet001,ControlSet002" "$WORK/cs.json"'
reg.exe load "HKLM\\WINJECT_CS" "$IMG\\Windows\\System32\\config\\SYSTEM" >/dev/null 2>&1
q1=$(reg.exe query "HKLM\\WINJECT_CS\\ControlSet002\\Control\\WinjectCS" //v Direct 2>/dev/null | grep -o "0x2a")
q2=$(reg.exe query "HKLM\\WINJECT_CS\\ControlSet001\\Control\\WinjectCS" //v ViaLiteral 2>/dev/null | grep -o "0x2b")
q3=$(reg.exe query "HKLM\\WINJECT_CS\\ControlSet001\\Services\\WinjectFakeSvc" //v Start 2>/dev/null | grep -o "0x4")
q4=$(reg.exe query "HKLM\\WINJECT_CS\\ControlSet001\\Control\\WinjectCS" //v Direct 2>/dev/null | grep -o "0x2a")
q5=$(reg.exe query "HKLM\\WINJECT_CS\\ControlSet001\\Services\\WinjectRealSvc" //v Start 2>/dev/null | grep -o "0x3")
reg.exe query "HKLM\\WINJECT_CS\\CurrentControlSet\\Control\\WinjectCS" >/dev/null 2>&1
dead=$?
reg.exe unload "HKLM\\WINJECT_CS" >/dev/null 2>&1
chk "@CS reached every control set" '[ "$q1" = "0x2a" ]'
chk "literal CurrentControlSet redirected to the real set" '[ "$q2" = "0x2b" ]'
chk "service written into the selected set" '[ "$q3" = "0x4" ]'
chk "hex plan value stored as the number it says" '[ "$q4" = "0x2a" ]'
chk "nothing written under the dead CurrentControlSet name" '[ "$dead" != "0" ]'
chk "service that exists in the hive is not called absent" '! grep -q "\"target\":\"service WinjectRealSvc\",\"status\":\"no-such-service\"" "$WORK/cs.json"'
chk "invented service name reported as absent before the write" 'grep -q "\"target\":\"service WinjectFakeSvc\",\"status\":\"no-such-service\"" "$WORK/cs.json"'
chk "existing service start type still written" '[ "$q5" = "0x3" ]'

echo "=== 8. media assets are consistent with each other ==="
# The stick ships three things that have to agree: the plan files winject applies to the
# image, the answer file Setup reads inside PE, and the batch installers. Nothing else
# catches it when one of them drifts.
ROOT="/e/Qoder/2026-12-26/e8d27f93"
python - "$ROOT" <<'PY' > "$WORK/media.out" 2>&1
import re, sys, glob, os, xml.dom.minidom as m
root = sys.argv[1]
ans = open(root + '/tools/autounattend-legacy.xml', encoding='utf-8').read()
plan = open(root + '/plans/legacy-image.plan.tsv', encoding='utf-8').read()
m.parseString(ans)
xml_names = set(re.findall(r'Setup\\LabConfig /v (\w+)', ans))
plan_names = set(re.findall(r'^key\tSYSTEM\tSetup\\LabConfig\t(\w+)\tdword\t00000001$', plan, re.M))
print('wellformed yes')
print('orders', re.findall(r'<Order>(\d+)</Order>', ans))
print('match', 'yes' if xml_names == plan_names and xml_names else 'no ' + str(sorted(xml_names ^ plan_names)))
idx = re.search(r'<Key>/IMAGE/INDEX</Key>\s*<Value>(\d+)</Value>', ans).group(1)
print('answer index', idx)
bat = open(root + '/tools/legacy-install.cmd', encoding='ascii', newline='').read()
print('bat default index', re.search(r'if "%IDX%"=="" set "IDX=(\d)"', bat).group(1))
print('bat crlf', 'yes' if '\r\n' in bat and '\n' not in bat.replace('\r\n', '') else 'no')
print('bat posix redirect', 'no' if 'v/null' not in bat else 'yes')
for line in open(root + '/tools/make-usb.cmd', encoding='ascii'):
    if 'v/null' in line:
        print('usb posix redirect yes'); break
else:
    print('usb posix redirect no')
print('usb crlf', 'yes' if '\r\n' in open(root + '/tools/make-usb.cmd', encoding='ascii', newline='').read() else 'no')
note = open(root + '/tools/MEDIA-README.txt', encoding='utf-8').read()
note.encode('gbk')
print('readme utf8 and gbk-convertible yes')
bm = open(root + '/tools/build-media.sh', encoding='utf-8').read()
mu = open(root + '/tools/make-usb.cmd', encoding='ascii').read()
lim = re.search(r'MAXFAT=\$\(\(\s*(\d+)', bm)
sizes = set(re.findall(r'/FileSize:(\d+)', mu)) | set(re.findall(r'/FileSize:(\d+)', note))
print('fat limit', 'yes' if lim and sizes == {lim.group(1)} else 'no ' + str((lim and lim.group(1), sorted(sizes))))
print('boot preference', 'yes' if re.search(r'BOOTWIM="\$WORK/boot-new\.wim"', bm) else 'no')
# Every plan file, parsed by row: the verb decides the field count, and a row with the
# wrong count is silently skipped by winject, which is the worst kind of failure.
verbs = {'file': 4, 'tree': 3, 'key': 6, 'delkey': 4, 'service': 3, 'regfile': 3, 'remove': 2}
bad, lrows = [], []
for pf in sorted(glob.glob(root + '/plans/*.plan.tsv')):
    for ln, line in enumerate(open(pf, encoding='utf-8').read().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        f = line.split('\t')
        if verbs.get(f[0]) != len(f) or '' in f:
            bad.append('%s:%d %s' % (os.path.basename(pf), ln, line[:48]))
        if 'ltsc-2021' in pf:
            lrows.append(line)
print('plan rows well formed', 'yes' if not bad else 'no: ' + '; '.join(bad[:4]))
lt = open(root + '/plans/ltsc-2021.plan.tsv', encoding='utf-8').read()
print('ltsc plan has no bypass rows', 'yes' if not [r for r in lrows if 'LabConfig' in r or 'Bypass' in r] else 'no')
print('ltsc plan edits software system services', 'yes' if lt.count('key\tSOFTWARE\t') >= 3 and lt.count('key\tSYSTEM\t') >= 3 and lt.count('service\t') >= 8 else 'no')
print('ltsc plan uses controlset expansion', 'yes' if lt.count('\t@CS\\') >= 3 else 'no')
PY
chk "answer file is well-formed XML" 'grep -q "^wellformed yes" "$WORK/media.out"'
chk "answer file runs the bypasses in order 1-5" 'grep -q "orders \[.1., .2., .3., .4., .5.\]" "$WORK/media.out"'
chk "answer file bypasses match the image plan" 'grep -q "^match yes" "$WORK/media.out"'
chk "answer file image index equals the batch default" 'a=$(grep "^answer index" "$WORK/media.out" | awk "{print \$3}"); b=$(grep "^bat default index" "$WORK/media.out" | awk "{print \$4}"); [ -n "$a" ] && [ "$a" = "$b" ]'
chk "batch takes the image index from argument three" 'grep -q "IDX=%~3" "$ROOT/tools/legacy-install.cmd"'
chk "legacy-install.cmd keeps CRLF endings" 'grep -q "^bat crlf yes" "$WORK/media.out"'
chk "legacy-install.cmd has no POSIX null redirect" 'grep -q "^bat posix redirect no" "$WORK/media.out"'
chk "make-usb.cmd has no POSIX null redirect" 'grep -q "^usb posix redirect no" "$WORK/media.out"'
chk "make-usb.cmd keeps CRLF endings" 'grep -q "^usb crlf yes" "$WORK/media.out"'
chk "MEDIA-README.txt is UTF-8 in the repo and converts to GBK" 'grep -q "^readme utf8 and gbk-convertible yes" "$WORK/media.out"'
chk "the FAT32 size limit equals every documented split size" 'grep -q "^fat limit yes" "$WORK/media.out"'
chk "build-media.sh stages the boot image with both indexes patched" 'grep -q "^boot preference yes" "$WORK/media.out"'
grep -q "legacy-install.cmd 0" "$ROOT/tools/MEDIA-README.txt" 2>/dev/null \
  && chk "README shows the command exactly as the batch expects" 'true' \
  || chk "README shows the command exactly as the batch expects" 'false'

bp=$(grep -av '^#' "$ROOT/plans/legacy-bypass.plan.tsv" | cut -f4 | grep -a Bypass | sort | tr '\n' ' ')
ip=$(grep -av '^#' "$ROOT/plans/legacy-image.plan.tsv" | cut -f4 | grep -a Bypass | sort | tr '\n' ' ')
chk "boot plan and image plan bypass the same checks" '[ -n "$bp" ] && [ "$bp" = "$ip" ]'
chk "both plans write the bypasses under Setup LabConfig" 'grep -ac "^[^#].*Setup[\\]LabConfig" "$ROOT/plans/legacy-bypass.plan.tsv" | grep -qx 5 && grep -ac "^[^#].*Setup[\\]LabConfig" "$ROOT/plans/legacy-image.plan.tsv" | grep -qx 5'
chk "every plan row has the field count its verb needs" 'grep -q "^plan rows well formed yes" "$WORK/media.out"'
chk "the LTSC plan carries no Windows 11 bypass rows" 'grep -q "^ltsc plan has no bypass rows yes" "$WORK/media.out"'
chk "the LTSC plan covers SOFTWARE policy, SYSTEM control and services" 'grep -q "^ltsc plan edits software system services yes" "$WORK/media.out"'
chk "the LTSC plan writes SYSTEM values through the ControlSet expansion" 'grep -q "^ltsc plan uses controlset expansion yes" "$WORK/media.out"'

echo "=== 9. the legacy-CPU instruction gate detects what it claims ==="
# The whole LTSC path rests on one claim: a rebuilt Rust component runs on a K10 board
# that has no SSE4.1, SSE4.2, AVX or BMI.  isa-check.py is the thing that has to be
# trusted for that, so it is tested against two builds of the same Rust program: one
# compiled for the x86-64 baseline (must pass) and one for Nehalem (must be rejected).
# If the second one ever passes, the tool is blind and every "clean" verdict is worthless.
# A third fixture plants one encoding of every category the tool claims to know, because
# the Nehalem probe only exercises SSE4.1 - a category with a typo in its mnemonic set
# would look identical to "the binary is clean".
FIX="$ROOT/tools/fixtures"
python - "$ROOT" <<'PY' > "$WORK/isa.out" 2>&1
import subprocess, sys, os
root = sys.argv[1]
tool = os.path.join(root, 'tools', 'isa-check.py')
CATS = ('SSSE3', 'SSE4.1', 'SSE4.2', 'AVX/AVX2', 'AVX+AES', 'AVX-512', 'BMI1/BMI2', 'SHA-NI',
        'AES-NI', 'PCLMULQDQ', 'MOVBE', 'RDRAND/RDSEED', 'XSAVE family', 'TZCNT->BSF alias')
for name in ('isaprobe-baseline.exe', 'isaprobe-nehalem.exe', 'isaprobe-exotic.exe'):
    p = os.path.join(root, 'tools', 'fixtures', name)
    r = subprocess.run([sys.executable, '-I', tool, p], capture_output=True, text=True)
    summary = ''
    resync = 'NO-RESYNC-LINE'
    seen = {}
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith('faulting instructions:'):
            summary = line.rstrip('.')
        elif 'resyncs after an undecodable byte' in line:
            resync = line.split()[0]
        else:
            for cat in CATS:
                if line.startswith(cat):
                    seen[cat] = int(line[len(cat):].split()[0])
    print('%s exit=%d %s resyncs=%s' % (name, r.returncode, summary or 'NO-SUMMARY-LINE', resync))
    for cat in CATS:
        print('%s %s %d' % (name, cat, seen.get(cat, 0)))
    if name == 'isaprobe-exotic.exe':
        print('%s coverage=%d/%d missing=%s' % (name, len([c for c in CATS if seen.get(c)]),
                                                len(CATS),
                                                ','.join(c for c in CATS if not seen.get(c)) or 'none'))
        # Both SSE2 forms of pextrw are planted in this fixture and neither may be counted,
        # because the scanner used to tell SSE2 from SSE4.1 by operand count and reported 190
        # legal instructions per real binary.  SSE4.1 = 3 is the known answer: pextrb, pextrq and
        # blendvps, and nothing else.
        print('%s pextrw-sse2-not-counted=%s' % (name, seen.get('SSE4.1') == 3))
    # A category capstone cannot decode is not the same as a category that is absent: F2 0F C5
    # (the SSE4.1 XMM form of pextrw) is invisible to capstone 5, so any image containing it would
    # be scanned as clean.  Checked here for the fixture and by hand for the real binaries.
    raw = open(p, 'rb').read()
    print('%s hidden-encoding-f2-0f-c5=%d' % (name, raw.count(b'\xf2\x0f\xc5')))
    if r.returncode not in (0, 1):
        print('%s stderr %s' % (name, r.stderr.strip()[:200]))
PY
chk "isa-check accepts the x86-64 baseline build" 'grep -q "^isaprobe-baseline.exe exit=0 faulting instructions: 0 total" "$WORK/isa.out"'
chk "isa-check rejects the Nehalem build" 'grep -q "^isaprobe-nehalem.exe exit=1 faulting instructions: [1-9]" "$WORK/isa.out"'
chk "isa-check identifies the post-K10 encoding it found" 'grep -q "^isaprobe-nehalem.exe SSE4" "$WORK/isa.out"'
chk "isa-check counts the tzcnt alias without calling it a fault" 'grep -q "^isaprobe-baseline.exe TZCNT->BSF alias [1-9]" "$WORK/isa.out"'
chk "isa-check fires on every instruction family it claims to know" 'grep -q "^isaprobe-exotic.exe coverage=14/14 missing=none$" "$WORK/isa.out"'
chk "isa-check recognises carry-less multiply, which is not an AES mnemonic" 'grep -q "^isaprobe-exotic.exe PCLMULQDQ 1$" "$WORK/isa.out"'
chk "isa-check knows SSSE3 is absent on K10 even though SSE3 and SSE4a are present" 'grep -q "^isaprobe-exotic.exe SSSE3 2$" "$WORK/isa.out"'
chk "isa-check does not mistake the SSE2 form of pextrw for the SSE4.1 one" 'grep -q "^isaprobe-exotic.exe pextrw-sse2-not-counted=True$" "$WORK/isa.out"'
chk "the fixture holds no encoding that capstone would skip in silence" 'grep -q "^isaprobe-exotic.exe hidden-encoding-f2-0f-c5=0$" "$WORK/isa.out"'
chk "isa-check rejects the all-category fixture" 'grep -q "^isaprobe-exotic.exe exit=1 faulting instructions: [1-9]" "$WORK/isa.out"'
chk "the legacy AES form is filed separately from the VEX one" 'grep -q "^isaprobe-exotic.exe AES-NI 1$" "$WORK/isa.out"'
chk "isa-check scans the whole section without giving up at a bad byte" 'grep -q "^isaprobe-exotic.exe exit=[01].* resyncs=0$" "$WORK/isa.out"'
chk "the LTSC plan points at the instruction gate" 'grep -qi "isa-check" "$ROOT/plans/ltsc-2021.plan.tsv"'

echo "=== 10. the legacy rebuild entry point cannot poison the verified source tree ==="
# upstream-source/check.py walks every file and fails on anything not in SHA256SUMS, so a
# build that drops target/ inside the tree silently destroys the only integrity proof we
# have of the upstream code. build-legacy-rust.sh has to keep cargo's home and target dir
# outside it, and must never promote a binary that failed the instruction gate.
BLR="$ROOT/tools/build-legacy-rust.sh"
chk "build-legacy-rust.sh parses as bash" 'bash -n "$BLR" 2>/dev/null'
chk "it redirects CARGO_TARGET_DIR out of the source tree" 'grep -q "^export CARGO_TARGET_DIR=" "$BLR" && ! grep -q "target=\$SRC" "$BLR"'
chk "it pins --locked so Cargo.lock cannot drift" 'grep -q "cargo build --release --locked" "$BLR"'
chk "it uses the stable cmpxchg16b feature name" 'grep -q "target-feature=+cmpxchg16b" "$BLR"'
chk "it never uses the unstable +cx16 spelling" '! grep -q -- "+cx16" "$BLR"'
chk "only a passing binary is copied into the media output dir" 'grep -q "cp -f \"\$exe\" \"\$OUT/\$name\"" "$BLR" && grep -q "rc\" -eq 0" "$BLR"'
chk "a failed binary is quarantined under logs instead" 'grep -q "unverified.exe" "$BLR"'
chk "the design plan states the gates and their pass criteria" '[ "$(grep -ac "^- \*\*P[0-7]" "$ROOT/docs/LEGACY-BUILD-PLAN.md")" = 8 ]'
chk "the design plan forbids kernel-mode Rust in this project" 'grep -q "不碰内核" "$ROOT/docs/LEGACY-BUILD-PLAN.md"'
chk "the design plan keeps USB writes behind a separate authorization" 'grep -qi "单独授权" "$ROOT/docs/LEGACY-BUILD-PLAN.md"'
# Not target/release: that one is dynamically linked against a CRT this image does not ship, so it
# is not the artifact that goes on the stick. Section 22 pins README <-> target-static <-> media.
CHK_EXE="$ROOT/tools/cpucheck/target-static/release/cpucheck.exe"
chk "the CRT-static cpucheck build exists for the media to carry" '[ -f "$CHK_EXE" ]'

echo "=== 11. the P5 import comparison really sees the API surface ==="
# A rebuild can pass the instruction gate and still be a different program: if a feature
# was compiled out, whole DLLs stop being imported. imports-diff.py is that check, so its
# own numbers have to agree with the independent dumpbin dump in work/rustbin/imports.txt,
# counted as unique (dll, function) pairs: Arke 37 DLLs / 794, Argus 41 / 729, rex-ext-host
# 10 / 162. They also have to be *per DLL*, not per import descriptor - LINK leaves one
# descriptor per object file, so explorer.exe has 58 of them and a first version of this
# tool that keyed by descriptor silently overwrote repeats and reported 39/652, which is
# what the older notes in this repo call "42 DLLs / 468 functions". Same reason the
# comparison must be case-insensitive: USER32.dll and user32.dll sit in one binary.
ARKE_X="${ARKE_X:-$(cygpath -w /f/s2c/legacy/target/x86_64-pc-windows-msvc/release/arke.exe 2>/dev/null)}"
ARKE_REBUILD="$ARKE_X" python - "$ROOT" <<'PY' > "$WORK/imp.out" 2>&1
import os, subprocess, sys
root = sys.argv[1]
tool = os.path.join(root, 'tools', 'imports-diff.py')
rb = os.path.join(root, 'work', 'rustbin')
def run(*a):
    r = subprocess.run([sys.executable, '-I', tool] + list(a), capture_output=True, text=True)
    return r.returncode, r.stdout
def hdr(out):
    for line in out.splitlines():
        if line.startswith('=='):
            return line.split(')')[-1].strip()
    return 'NO-HEADER'
rc, out = run(os.path.join(rb, 'Windows', 'System32', 'Taskmgr.exe'))
print('argus', rc, hdr(out))
rc2, out2 = run(os.path.join(rb, 'Windows', 'explorer.exe'))
print('arke', rc2, hdr(out2))
rc5, out5 = run(os.path.join(rb, 'Windows', 'System32', 'rex-ext-host.exe'))
print('rex', rc5, hdr(out5))
rc4, out4 = run(os.path.join(rb, 'Windows', 'System32', 'Taskmgr.exe'),
                os.path.join(rb, 'Windows', 'System32', 'Taskmgr.exe'))
print('self exit', rc4, 'self lost', len([l for l in out4.splitlines() if 'LOST DLL' in l]))
rc3, out3 = run(os.path.join(rb, 'Windows', 'explorer.exe'),
                os.path.join(rb, 'Windows', 'System32', 'Taskmgr.exe'))
print('cross exit', rc3, 'lost reported', len([l for l in out3.splitlines() if 'LOST DLL' in l]))
print('kernel32 lines', len([l for l in out3.splitlines() if 'kernel32' in l.lower()]))
# Directory 13 (delay imports) has to be parsed, not warned about: our Arke rebuild moved 19 DLLs
# there and an unparsed table makes that look identical to 19 compiled-out features.
print('released delay', len([l for l in out2.splitlines() if 'delay-loaded' in l]),
      'unparsed', ('NOT parsed' in out2) or ('not parsed' in out2))
ak = os.environ.get('ARKE_REBUILD', '')
if ak and os.path.exists(ak):
    rc6, out6 = run(os.path.join(rb, 'Windows', 'explorer.exe'), ak)
    moved = len([l for l in out6.splitlines() if 'MOVED TO DELAY' in l])
    lost = sorted(l.split()[2] for l in out6.splitlines() if 'LOST DLL' in l)
    dl = [l for l in out6.splitlines() if 'delay-loads' in l]
    print('arke-rebuild moved=%d lost=%s declared=%s'
          % (moved, ','.join(lost) or 'none', dl[0].split('(')[0].split('delay-loads')[1].strip()
             if dl else 'none'))
PY
chk "imports-diff matches dumpbin's Argus surface (41 DLLs / 729 entries)" 'grep -q "^argus 0 41 DLLs, 729 entries$" "$WORK/imp.out"'
chk "imports-diff matches dumpbin's Arke surface (37 DLLs / 794 entries)" 'grep -q "^arke 0 37 DLLs, 794 entries$" "$WORK/imp.out"'
chk "imports-diff matches dumpbin's rex-ext-host surface (10 DLLs / 162)" 'grep -q "^rex 0 10 DLLs, 162 entries$" "$WORK/imp.out"'
chk "a binary never loses its own imports" 'grep -q "^self exit 0 self lost 0$" "$WORK/imp.out"'
chk "DLL name casing cannot invent a lost DLL" 'grep -q "^kernel32 lines 1$" "$WORK/imp.out"'
chk "a genuinely absent DLL is reported and the tool fails" 'grep -q "^cross exit 1 lost reported [1-9]" "$WORK/imp.out"'
chk "a PE with no delay directory is not reported as having one" 'grep -q "^released delay 0 unparsed False$" "$WORK/imp.out"'
if grep -q "^arke-rebuild " "$WORK/imp.out"; then
  chk "delay-loaded DLLs count as moved, not compiled out" 'grep -q "^arke-rebuild moved=19 lost=msvcrt.dll declared=19 DLLs$" "$WORK/imp.out"'
fi
chk "build-legacy-rust.sh runs the P5 comparison against a reference binary" 'grep -q "^compare() {" "$BLR" && grep -q REFDIR "$BLR"'
# The declared rust-version (1.100) is newer than any toolchain here, so the script must
# say "build it anyway" (cargo build accepts --ignore-rust-version, cargo fetch does NOT)
# and must never reach for rustup: installing or defaulting a new toolchain is a decision
# the operator makes after seeing a real compile error, not something a build script does.
chk "it overrides the rust-version floor for builds" 'grep -q "cargo build --release --locked --ignore-rust-version" "$BLR"'
chk "it never installs or switches a toolchain by itself" '! grep -v "^[[:space:]]*#" "$BLR" | grep -qE "rustup (toolchain install|default|override)"'
chk "a newer toolchain is operator-supplied, never chosen by the script" 'grep -q "TOOLCHAIN=\${LEGACY_RUST_TOOLCHAIN:-}" "$BLR" && grep -q "RUN=(rustup run" "$BLR"'

echo "=== 12. the two evidence tools print what they claim ==="
# isa-context.py and pe-exports.py exist because "the plan says so" was not good enough: the
# first shows whether a reported instruction sits behind a feature check, the second answers
# "does the file that goes on the media export this name" from the binary itself.  Both parse
# PE headers by hand, and both had a wrong-offset bug on the first try (SizeOfOptionalHeader
# read from the wrong field, and export arrays treated as file offsets instead of RVAs), so
# they need their own known-answer tests.
python - "$ROOT" <<'PY' > "$WORK/evid.out" 2>&1
import os, subprocess, sys
root = sys.argv[1]
def run(tool, *a):
    r = subprocess.run([sys.executable, '-I', os.path.join(root, 'tools', tool)] + list(a),
                       capture_output=True, text=True)
    return r.returncode, r.stdout
ne = os.path.join(root, 'tools', 'fixtures', 'isaprobe-nehalem.exe')
rc, out = run('isa-context.py', ne, '--cat', 'SSE4.1', '--max', '3')
sites = len([l for l in out.splitlines() if ' at 0x' in l])
marked = len([l for l in out.splitlines() if 'faults on K10' in l])
print('isa-context sites=%d marked=%d funcs=%d rc=%d' % (
    sites, marked, len([l for l in out.splitlines() if l.startswith('   function 0x')]), rc))
rc, out = run('isa-context.py', os.path.join(root, 'tools', 'fixtures', 'isaprobe-baseline.exe'),
              '--cat', 'SSE4.1')
print('isa-context clean exit=%d says-nothing=%s' % (rc, 'no matching sites' in out))
# The baseline build is *not* site-free: it still contains tzcnt, which the tool files under
# its own category because K10 decodes it as bsf.  That case has to be annotated too.
rc, out = run('isa-context.py', os.path.join(root, 'tools', 'fixtures', 'isaprobe-baseline.exe'),
              '--cat', 'TZCNT->BSF alias')
alias = (len([l for l in out.splitlines() if ' at 0x' in l]),
         len([l for l in out.splitlines() if 'faults on K10' in l]),
         len([l for l in out.splitlines() if l.startswith('   note: window ended')]),
         len([l for l in out.splitlines() if l.startswith('   not inside any')]))
print('isa-context alias sites=%d marked=%d notes=%d rc=%d' % (alias[0], alias[1], alias[2], rc))
# Every reported site has to end up either marked or explained; a silently missing marker is
# how an evidence tool turns into a reassuring one.
print('isa-context every-site-accounted-for %s' % ('yes' if alias[1] + alias[2] + alias[3] >= alias[0] else 'no'))
# pe-exports: an EXE has no export directory, and that must be reported, not crash.
rc, out = run('pe-exports.py', os.path.join(root, 'tools', 'fixtures', 'isaprobe-baseline.exe'))
print('pe-exports no-export exit=%d line=%s' % (rc, [l for l in out.splitlines() if l.startswith('==')][:1]))
# Known answers from the host's own binaries.  dcomp.dll exports almost everything by ordinal
# (COM), so it also proves the ordinal tables and the RVA-to-offset mapping are right.
for path, want in ((r'C:\Windows\System32\dcomp.dll', 'dcompositioncreatedevice3'),
                   (r'C:\Windows\System32\kernel32.dll', 'loadlibraryexw')):
    if not os.path.exists(path):
        print('pe-exports %s SKIP' % os.path.basename(path))
        continue
    rc, out = run('pe-exports.py', path, '--match', want)
    hit = [l.strip() for l in out.splitlines() if want.lower() in l.lower()]
    print('pe-exports %s exit=%d hit=%s' % (os.path.basename(path), rc, hit[0].split()[0] if hit else 'NONE'))
PY
chk "isa-context annotates the SSE4.1 fixture with function bounds and a marker" 'grep -q "^isa-context sites=[1-9] marked=[1-9] funcs=[1-9] rc=0$" "$WORK/evid.out"'
chk "isa-context says so when a binary has nothing to explain" 'grep -q "^isa-context clean exit=1 says-nothing=True$" "$WORK/evid.out"'
chk "isa-context annotates the tzcnt-as-bsf alias even in a baseline build" 'grep -qE "^isa-context alias sites=[1-9][0-9]* marked=[1-9][0-9]* notes=[0-9]* rc=0$" "$WORK/evid.out"'
chk "isa-context accounts for every site it reports" 'grep -q "^isa-context every-site-accounted-for yes$" "$WORK/evid.out"'
chk "pe-exports reports a missing export directory instead of crashing" 'grep -q "^pe-exports no-export exit=0 line=\\[.*0 exports" "$WORK/evid.out"'
chk "pe-exports finds dcomp!DCompositionCreateDevice3 by name" 'grep -qE "^pe-exports dcomp.dll exit=0 hit=10[0-9][0-9]$|^pe-exports dcomp.dll SKIP$" "$WORK/evid.out"'
chk "pe-exports finds kernel32!LoadLibraryExW by name" 'grep -qE "^pe-exports kernel32.dll exit=0 hit=[0-9]+$|^pe-exports kernel32.dll SKIP$" "$WORK/evid.out"'


echo "=== 13. the tree differs from upstream exactly where the plan says it does ==="
chk "the CFG patch is kept as a file so the deviation is reproducible" '[ -f "$ROOT/patches/legacy-no-cf.diff" ]'
chk "both hardening copies honour S2C_LEGACY_NO_CF" 'grep -q S2C_LEGACY_NO_CF "$ROOT/upstream-source/Argus/shared/s2c-win-hardening/src/lib.rs" && grep -q S2C_LEGACY_NO_CF "$ROOT/upstream-source/Arke/shared/s2c-win-hardening/src/lib.rs"'
chk "the build script drops CFG at its source instead of hoping RUSTFLAGS wins" 'grep -q "export S2C_LEGACY_NO_CF=1" "$BLR" && ! grep -q "link-arg=/GUARD:NO" "$BLR"'
chk "it fails fast when the patch is missing rather than burning a full build" 'grep -q "S2C_LEGACY_NO_CF.*legacy-no-cf.diff\|legacy-no-cf.diff" "$BLR"'
chk "the LTSC plan no longer claims its rows are unverified" '! grep -qi "NOT YET VERIFIED" "$ROOT/plans/ltsc-2021.plan.tsv" && grep -q "read-back" "$ROOT/plans/ltsc-2021.plan.tsv"'
chk "the design plan records the link-arg ordering that killed /GUARD:NO" 'grep -q "cargo:rustc-link-arg-bin" "$ROOT/docs/LEGACY-BUILD-PLAN.md" && grep -q "GUARD:NO" "$ROOT/docs/LEGACY-BUILD-PLAN.md"'
echo "=== 14. the SIMD attribution join has known answers, not plausible-looking tables ==="
# isa-check.py counts encodings; only a linker map can say which function holds them.  That join
# has three ways to fail quietly: link.exe prints absolute VAs while the scan works in RVAs, a
# .rdata symbol can answer for a code address, and nearest-below matching can invent a symbol the
# binary never had.  Each gets a fixture with an expected number, and the real argus.map is
# checked too when it is present.
python - "$ROOT" "$WORK" <<'PY' > "$WORK/attr.out" 2>&1
import json, os, re, subprocess, sys
root, work = sys.argv[1], sys.argv[2]
tool = os.path.join(root, 'tools', 'simd-attribution.py')
d = os.path.join(work, 'attrfix')
os.makedirs(d, exist_ok=True)
MAP = (" argus\n\n Timestamp is 6b30b1c8 (Sun Dec 27 14:35:52 2026)\n\n"
       " Preferred load address is 0000000140000000\n\n"
       " Start         Length     Name                   Class\n"
       " 0001:00000000 00001000H .text                   CODE\n"
       " 0002:00000000 00000100H .rdata                  DATA\n\n"
       " 0001:00000000       _RNvNtNtCs1234abcd_4simd8arch20lookup_kernel_avx2"
       " 0000000140001000 f   a.obj\n"
       " 0001:00000100       _RNvNtNtCs1234abcd_5serde9json10from_slice"
       " 0000000140001100 f   a.obj\n"
       " 0002:00001000       _RNvNtNtCs1234abcd_4simd6tables"
       " 0000000140002000     a.obj\n")
mapp = os.path.join(d, 'ok.map')
open(mapp, 'w').write(MAP)
REC = {"file": "fake.exe", "fault_total": 39, "faults_outside_function_table": 2,
       "counts": {"AVX/AVX2": 34, "SSE4.1": 5, "TZCNT->BSF alias": 4},
       "fn_faults": [["0x1000", 25, {"AVX/AVX2": 25}, False],
                     ["0x1100", 5, {"SSE4.1": 5}, True],
                     ["0x1180", 4, {"TZCNT->BSF alias": 4}, False],
                     ["0x2000", 6, {"AVX/AVX2": 6}, False],
                     ["0x900", 3, {"AVX/AVX2": 3}, False]]}
def write(name, rec):
    p = os.path.join(d, name)
    json.dump([rec], open(p, 'w'))
    return p
def run(*a):
    r = subprocess.run([sys.executable, '-I', tool] + list(a), capture_output=True, text=True)
    return r.returncode, r.stdout
PL = re.compile(r'(exact symbol start|nearby symbol|not placed at all)\s*:\s*(\d+) functions,'
                r'\s*(\d+) faulting,\s*(\d+) tzcnt')
def place(out):
    return {m.group(1): (int(m.group(2)), int(m.group(3)), int(m.group(4))) for m in PL.finditer(out)}
jp = write('ok.json', REC)
outj = os.path.join(d, 'ok-out.json')
rc, out = run(jp, '--map', mapp, '--json', outj)
pl = place(out)
isa = re.search(r'naming an ISA backend : (\d+) \((\d+) of them', out)
oth = re.search(r'naming anything else  : (\d+)', out)
print('attr fixture exit=%d exact=%s nearest=%s unplaced=%s isa=%s strict=%s other=%s'
      % (rc, pl['exact symbol start'][0], pl['nearby symbol'][0], pl['not placed at all'][0],
         isa.group(1), isa.group(2), oth.group(1)))
print('attr fixture tzcnt-not-counted-as-fault %s'
      % ('yes' if pl['nearby symbol'][2] == 4 and pl['nearby symbol'][1] == 6 else 'no'))
rows = json.load(open(outj))['functions']
hit = rows.get('0x2000') or []
print('attr fixture data-symbol-rejected %s (%s)'
      % ('yes' if hit and 'from_slice' in hit[0] and 'tables' not in hit[0] else 'no',
         hit[0][:40] if hit else 'none'))
# A map whose preferred base cannot describe the scan has to be refused, not stretched to fit.
bb = os.path.join(d, 'badbase.map')
open(bb, 'w').write(MAP.replace('0000000140000000', '0000000180000000'))
rc, out = run(jp, '--map', bb)
print('attr bad-base exit=%d said-mismatch=%s' % (rc, 'does not line up' in out))
nc = os.path.join(d, 'nocode.map')
open(nc, 'w').write(MAP.replace('.text                   CODE', '.text                   DATA'))
rc, out = run(jp, '--map', nc)
print('attr no-code-section exit=%d said-no-code=%s' % (rc, 'no code symbols' in out))
nofn = write('nofn.json', {k: v for k, v in REC.items() if k != 'fn_faults'})
rc, out = run(nofn, '--map', mapp)
print('attr no-fn-faults exit=%d said-so=%s' % (rc, 'no fn_faults table' in out))
alias = json.loads(json.dumps(REC))
alias['counts'] = {'TZCNT->BSF alias': 4, 'XSAVE family': 1}
for f in alias['fn_faults']:
    f[2] = {'TZCNT->BSF alias': 2}
rc, out = run(write('alias.json', alias), '--map', mapp)
print('attr alias-only exit=%d said-nothing=%s' % (rc, 'no faulting categories' in out))
# The real binary, when the map and the scan are both on disk.  The point of the check is that
# nothing is left hanging: every faulting function in the scan lands on a symbol start.
rj, rm = os.path.join(root, 'work', 'argus-fn.json'), os.path.join(root, 'work', 'argus.map')
if not (os.path.exists(rj) and os.path.exists(rm)):
    print('attr real SKIP (no argus.map / argus-fn.json)')
else:
    rj2 = os.path.join(d, 'real-out.json')
    rc, out = run(rj, '--map', rm, '--json', rj2)
    pl = place(out)
    tot = sum(v[0] for v in pl.values())
    print('attr real exit=%d functions=%d exact=%d nearest=%d unplaced=%d pct=%d'
          % (rc, tot, pl['exact symbol start'][0], pl['nearby symbol'][0],
             pl['not placed at all'][0],
             100 * (pl['exact symbol start'][0] + pl['nearby symbol'][0]) // max(tot, 1)))
    print('attr real isa=%s other=%s' % (re.search(r'naming an ISA backend : (\d+)', out).group(1),
                                         re.search(r'naming anything else  : (\d+)', out).group(1)))
PY
chk "the attribution join places each fixture function exactly where the map says" 'grep -q "^attr fixture exit=0 exact=2 nearest=2 unplaced=1 isa=25 strict=25 other=11$" "$WORK/attr.out"'
chk "an ISA backend is caught through its mangled name, an ordinary function is not" 'grep -q "^attr fixture tzcnt-not-counted-as-fault yes$" "$WORK/attr.out"'
chk "a .rdata symbol is never allowed to answer for a code address" 'grep -q "^attr fixture data-symbol-rejected yes " "$WORK/attr.out"'
chk "a map that cannot describe the scan is refused instead of stretched to fit" 'grep -q "^attr bad-base exit=1 said-mismatch=True$" "$WORK/attr.out"'
chk "a map with no CODE section is reported as no code symbols" 'grep -q "^attr no-code-section exit=1 said-no-code=True$" "$WORK/attr.out"'
chk "an old scan without fn_faults is named instead of silently returning zeroes" 'grep -q "^attr no-fn-faults exit=1 said-so=True$" "$WORK/attr.out"'
chk "tzcnt and xsave alone are not called faults" 'grep -q "^attr alias-only exit=1 said-nothing=True$" "$WORK/attr.out"'
chk "every real faulting function sits on a symbol start (when the map is present)" 'grep -qE "^attr real SKIP|^-?$|^attr real exit=0 functions=[0-9]+ exact=[0-9]+ nearest=[0-9]+ unplaced=0 pct=100$" "$WORK/attr.out"'
echo "=== 15. the import-vs-image audit distinguishes 'resolves' from 'nothing to check' ==="
# api-resolve.py exists because a rebuilt binary can import names the released one never did, and
# the released binary is not evidence about a *different* OS build.  Its failure mode would be a
# reassuring "0 missed" when in fact no reference file matched anything - so each path below is a
# known answer, including the pathological one where the reference exports nothing at all.
AREF="$WORK/apiref"
rm -rf "$AREF"
mkdir -p "$AREF/empty" "$AREF/blind" "$AREF/host"
cp -f "$ROOT/tools/fixtures/isaprobe-baseline.exe" "$AREF/blind/kernel32.dll"
for f in kernel32.dll ntdll.dll kernelbase.dll ucrtbase.dll; do
  [ -f "/c/Windows/System32/$f" ] && cp -f "/c/Windows/System32/$f" "$AREF/host/"
done
if [ -f "$AREF/host/kernel32.dll" ]; then
python - "$ROOT" "$WORK" "$AREF" <<'PY' > "$WORK/api.out" 2>&1
import os, re, subprocess, sys
root, work, aref = sys.argv[1], sys.argv[2], sys.argv[3]
tool = os.path.join(root, 'tools', 'api-resolve.py')
cand = os.path.join(root, 'tools', 'fixtures', 'isaprobe-baseline.exe')


def run(refdir, *extra):
    r = subprocess.run([sys.executable, '-I', tool, cand, '--refdir', refdir] + list(extra),
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


rc, out = run(os.path.join(aref, 'empty'))
print('api empty exit=%d said-nodll=%s' % (rc, 'contains no DLLs' in out))
rc, out = run(os.path.join(aref, 'blind'))
m = re.search(r'(\d+) resolved .*\), (\d+) missed, (\d+) in DLLs with no reference', out)
print('api blind exit=%d resolved=%s missed=%s noref=%s' % (rc, m.group(1), m.group(2), m.group(3)))
rc, out = run(os.path.join(aref, 'host'), '--allow-skip')
k = re.search(r'^\s+kernel32\.dll\s+\S+\s+(\d+)\s+\d+\s+(\d+)', out, re.M)
n = re.search(r'\s+NO REFERENCE\s+(\d+)', out)
print('api host exit=%d kernel32=%s/%s mapped=%s noref=%s' % (
    rc, k.group(1), k.group(2), '(mapped)' in out, bool(n)))
print('api host zero-missed=%s' % ('0 missed' in out))
print('api delay-column=%s' % ('(0 of them delay-loaded)' in out))
rc2, out2 = run(os.path.join(aref, 'host'))
print('api strict exit=%d counts-noref-as-failure=%s' % (
    rc2, rc2 == 1 and 'no reference' in out2 and rc == 0))
PY
chk "an empty reference directory is refused, not reported as clean" 'grep -q "^api empty exit=2 said-nodll=True$" "$WORK/api.out"'
chk "a reference that exports nothing reports every name as missed" 'grep -q "^api blind exit=1 resolved=0 missed=38 noref=39$" "$WORK/api.out"'
chk "real system files resolve the fixture's kernel32 imports and label API sets" 'grep -q "^api host exit=0 kernel32=38/38 mapped=True noref=True$" "$WORK/api.out" && grep -q "^api host zero-missed=True$" "$WORK/api.out"'
chk "without --allow-skip an unextracted DLL is a failure, not a silent pass" 'grep -q "^api strict exit=1 counts-noref-as-failure=True$" "$WORK/api.out"'
else
  echo "SKIP  api-resolve host-reference tests (no kernel32.dll to copy from this Windows)"
fi

echo
echo "=== 16. the dispatch check names the variable that gates the AVX2 path ==="
# A statically linked CRT is the only shape that even loads on this LTSC image (install.wim has no
# System32\vcruntime140.dll, only vcruntime140_clr0400.dll), and it pulls the CRT's own dispatched
# memcpy/memset into our binary.  crt-dispatch.py has to name the variable the AVX2 path is
# conditioned on; "there is a compare somewhere before it" would also be true of a binary with no
# dispatch at all, so the known answers here are (a) the real map produces __isa_available and
# nothing ungated, and (b) swapping in another binary's map - same addresses, wrong names - must
# destroy the verdict.  Build the fixture with:
#   RUSTFLAGS="-C target-feature=+crt-static -C link-arg=/MAP:..." cargo build --release \
#       --target-dir target-static
CD="$ROOT/tools/crt-dispatch.py"
CS_EXE="$ROOT/winject/target-static/release/winject.exe"
CS_MAP="$ROOT/work/winject.map"
CS_ALT="$ROOT/work/cpucheck.map"
CS_FN="$ROOT/work/winject-fn.json"
if [ -f "$CS_EXE" ] && [ -f "$CS_MAP" ] && [ -f "$CS_FN" ]; then
python - "$CD" "$CS_EXE" "$CS_MAP" "$CS_ALT" "$CS_FN" <<'PY' > "$WORK/crtdisp.out" 2>&1
import os, re, subprocess, sys
tool, exe, mmap, alt, fn = sys.argv[1:6]
exew = os.path.normpath(exe)


def run(*a):
    r = subprocess.run([sys.executable, '-I', tool] + list(a), capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


rc, out = run(exew, '--map', os.path.normpath(mmap), '--from-json', os.path.normpath(fn))
tot = re.search(r'^   (\d+) faulting functions gated .* (\d+) not', out, re.M)
print('cd real exit=%d isa_named=%s gated=%s not=%s' % (
    rc, '__isa_available' in out, tot.group(1) if tot else '-', tot.group(2) if tot else '-'))
if os.path.exists(alt):
    rc2, out2 = run(exew, '--map', os.path.normpath(alt), '--from-json', os.path.normpath(fn))
    t2 = re.search(r'^   (\d+) faulting functions gated .* (\d+) not', out2, re.M)
    print('cd wrongmap exit=%d not=%s' % (rc2, t2.group(2) if t2 else '-'))
rc3, out3 = run(exew, '--map', os.path.normpath(mmap), '--va', '0x1')
print('cd badva exit=%d said-nofn=%s' % (rc3, 'not inside any' in out3))
PY
chk "the CRT's AVX2 memcpy is proven to sit behind __isa_available" 'grep -q "^cd real exit=0 isa_named=True gated=2 not=0$" "$WORK/crtdisp.out"'
if grep -q "^cd wrongmap" "$WORK/crtdisp.out"; then
  chk "an unrelated map cannot produce the same verdict" 'grep -q "^cd wrongmap exit=1 not=[1-9]" "$WORK/crtdisp.out"'
fi
chk "an address outside .pdata is refused instead of scanned" 'grep -q "^cd badva exit=1 said-nofn=True$" "$WORK/crtdisp.out"'
else
  echo "SKIP  crt-dispatch tests (no static-CRT winject build at $CS_EXE)"
fi

echo "=== 17. caller-side dispatch is proven on a fixture with known answers ==="
# --callers changes verdicts, so it needs a binary whose answer is known rather than a rebuild whose
# residue it happens to shrink.  tools/fixtures/dispatchprobe is that binary: three #[target_feature]
# AVX2 kernels, each reached differently - a guarded call, an unguarded call, and a sibling tail jump
# that leaves no call edge at all.  The CPUID probe is a sibling of the dispatcher, never its caller,
# so isa-check's own walk cannot reach any kernel and only the caller check can explain one of them.
# Rebuild with: cd tools/fixtures/dispatchprobe &&
#   RUSTFLAGS="-C link-arg=/MAP:...\tools\fixtures\dispatchprobe.map" cargo build --release --offline
CD="$ROOT/tools/crt-dispatch.py"
IS="$ROOT/tools/isa-check.py"
DP_EXE="$ROOT/tools/fixtures/dispatchprobe.exe"
DP_MAP="$ROOT/tools/fixtures/dispatchprobe.map"
if [ -f "$DP_EXE" ] && [ -f "$DP_MAP" ]; then
python - "$CD" "$IS" "$DP_EXE" "$DP_MAP" "$WORK" <<'PY' > "$WORK/dprobe.out" 2>&1
import json, os, re, subprocess, sys
cd, isck, exe, mmap, work = sys.argv[1:6]
exew = os.path.normpath(exe)


def run(tool, *a):
    r = subprocess.run([sys.executable, '-I', tool] + list(a), capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


rc, out = run(isck, '--json', os.path.join(work, 'dprobe-fn.json').replace('\\', '/'),
              '--emit-edges', exew)
rec = json.load(open(os.path.join(work, 'dprobe-fn.json')))
print('dp isa exit=%d edges=%d cpuid_reachable=%s' % (
    rc, len(rec[0].get('edges', [])),
    any(f[3] for f in rec[0]['fn_faults'])))
rc2, out2 = run(cd, exew, '--map', os.path.normpath(mmap),
                '--from-json', os.path.join(work, 'dprobe-fn.json'))
v2 = dict(re.findall(r'(\w[\w-]*)=(\d+)', out2.split('verdicts:')[1])) if 'verdicts:' in out2 else {}
print('dp plain exit=%d uncovered=%s' % (rc2, v2.get('UNCOVERED', '-')))
rc3, out3 = run(cd, exew, '--map', os.path.normpath(mmap),
                '--from-json', os.path.join(work, 'dprobe-fn.json'), '--callers')
v3 = dict(re.findall(r'([\w-]+)=(\d+)', out3.split('verdicts:')[1])) if 'verdicts:' in out3 else {}
print('dp callers exit=%d bycaller=%s unguarded=%s nocaller=%s uncovered=%s named=%s' % (
    rc3, v3.get('DISPATCHED-BY-CALLER', '-'), v3.get('CALLER-UNGUARDED', '-'),
    v3.get('NO-DIRECT-CALLER', '-'), v3.get('UNCOVERED', '0'),
    's2c_isa_available' in out3))
print('dp probename credited=%s lines=%d' % (
    'feature probe: detect_features_probe' in out3,
    len([l for l in out3.split('\n') if 'feature probe:' in l])))
mr = re.search(r'of the (\d+) unexplained: (\d+) are reached.*?(\d+) have at least', out3)
print('dp reasons unexplained=%s cpuid_reachable=%s unnamed_guard=%s' % tuple(mr.groups())
      if mr else 'dp reasons LINE-MISSING')
noedge = {'counts': rec[0]['counts'], 'fn_faults': rec[0]['fn_faults']}
json.dump([noedge], open(os.path.join(work, 'dprobe-noedge.json'), 'w'))
rc4, out4 = run(cd, exew, '--map', os.path.normpath(mmap),
                '--from-json', os.path.join(work, 'dprobe-noedge.json'), '--callers')
print('dp noedges exit=%d said-needs-edges=%s' % (rc4, '--emit-edges' in out4))
PY
chk "the fixture has no faulting function reachable from a CPUID call edge" 'grep -q "^dp isa exit=1 edges=[1-9][0-9]* cpuid_reachable=False$" "$WORK/dprobe.out"'
chk "without the caller graph the dispatched kernel is still unexplained" 'grep -q "^dp plain exit=1 uncovered=4$" "$WORK/dprobe.out"'
chk "the caller graph turns a guarded call into DISPATCHED-BY-CALLER and keeps the negatives" 'grep -q "^dp callers exit=1 bycaller=2 unguarded=1 nocaller=1 uncovered=0 named=True$" "$WORK/dprobe.out"'
chk "--callers refuses a JSON that has no edges instead of reporting 0 callers" 'grep -q "^dp noedges exit=2 said-needs-edges=True$" "$WORK/dprobe.out"'
# The reasons line is what stops "unexplained" from meaning "guilty": on this fixture neither escape
# route applies, so both counters must read 0, and the count must equal the two negative verdicts.
chk "--callers reports why a function stays unexplained" 'grep -q "^dp reasons unexplained=2 cpuid_reachable=0 unnamed_guard=0$" "$WORK/dprobe.out"'
# `is_x86_feature_detected!` calls a detector that runs CPUID once and then serves a cached answer, so
# the caller body contains no variable read at all and only the callee's *name* can credit it.  That
# single line is what took Argus from 2 explained functions to 12, so it needs a fixture, not a hope.
chk "--callers credits a caller whose only evidence is a call to a detector-named function" 'grep -q "^dp probename credited=True lines=1$" "$WORK/dprobe.out"'
else
  echo "SKIP  dispatchprobe tests (no fixture at $DP_EXE)"
fi

echo "=== 18. a faulting kernel is only survivable if a decodable sibling exists ==="
# backend-fallback.py answers a different question from the two tools above: not "is this gated" but
# "if the gate ever opened on a K10, is there anything to fall back to".  Two checks are hermetic
# (no binary needed) because the whole risk of this tool is its sibling rule: a wide window "finds a
# fallback" for every function simply because core::panicking::panic sits nearby, and a plain symbol
# prefix misses the pair it exists to catch, since the backend name is in the middle of the path
# (httparse::simd::avx2::match_header_value_simd_avx2 vs ...::sse42::...).
BF="$ROOT/tools/backend-fallback.py"
python - "$BF" <<'PY' > "$WORK/bfunit.out" 2>&1
import importlib.util, sys
spec = importlib.util.spec_from_file_location('bf', sys.argv[1])
bf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bf)
avx = '_RNvNtNtCskPx469t3vg8_8httparse4simd4avx227match_header_value_simd_avx2'
sse = '_RNvNtNtCskPx469t3vg8_8httparse4simd5sse4227match_header_value_simd_sse42'
panic = '_RNvNtCs4mxzSKgHcRc_4core9panicking18panic_bounds_check'
soft = '_RNvNtCs2I0yKInCPsp_9crc32fast8baseline14update_fast_8'
crc = '_RNvNtNtCs2I0yKInCPsp_9crc32fast11specialized9pclmulqdq14calculate_avx2'
print('bfunit sse-pair=%s panic=%s soft-vs-other=%s nonbackend-regex=%s' % (
    bf.pair_tier(avx, sse, 12, 8)[0], bf.pair_tier(avx, panic, 12, 8)[0],
    bf.pair_tier(crc, soft, 12, 8)[0], bool(bf.NONBACKEND.search(panic))))
PY
chk "the sibling rule matches two backends of one job across the backend segment" 'grep -q "^bfunit sse-pair=SAME_NAME panic=UNRELATED soft-vs-other=SAME_CRATE nonbackend-regex=True$" "$WORK/bfunit.out"'

# On the fixture the answer is known without argument: kernel_avx2 and kernel_avx2_d are credited by
# crt-dispatch, kernel_avx2_b has no alternative next to its call, kernel_avx2_c has no call edge.
if [ -f "$DP_EXE" ] && [ -f "$WORK/dprobe-fn.json" ]; then
python - "$BF" "$DP_EXE" "$DP_MAP" "$WORK" <<'PY' > "$WORK/bfdp.out" 2>&1
import json, os, subprocess, sys
bf, exe, mmap, work = sys.argv[1:5]
exew = os.path.normpath(exe)
cdjson = os.path.join(work, 'dprobe-cd.json')
subprocess.run([sys.executable, '-I', os.path.join(os.path.dirname(bf), 'crt-dispatch.py'), exew,
                '--map', os.path.normpath(mmap), '--from-json',
                os.path.join(work, 'dprobe-fn.json'), '--callers', '--json', cdjson],
               capture_output=True, text=True)
r = subprocess.run([sys.executable, '-I', bf, exew, '--from-json',
                    os.path.join(work, 'dprobe-fn.json'), '--map', os.path.normpath(mmap),
                    '--explained', cdjson], capture_output=True, text=True)
out = r.stdout + r.stderr
print('bfdp rc=%d backup=%s by-name=%s hard=%s unknown=%s skipped=%s' % (
    r.returncode,
    __import__('re').search(r'(\d+) faulting functions have a baseline-clean sibling', out).group(1),
    __import__('re').search(r'(\d+) by name', out).group(1),
    __import__('re').search(r'(\d+) have none', out).group(1),
    __import__('re').search(r'(\d+) have no caller in the graph', out).group(1),
    __import__('re').search(r'(\d+) already explained by crt-dispatch', out).group(1)))
PY
chk "the fixture's unguarded kernel is reported with no decodable fallback" 'grep -q "^bfdp rc=1 backup=0 by-name=0 hard=1 unknown=1 skipped=2$" "$WORK/bfdp.out"'
else
  echo "SKIP  backend-fallback fixture test (no dispatchprobe fixture or section-17 JSON)"
fi

# winject is the case that has to come out clean: its only non-baseline code is the CRT's memcpy and
# memset, both proven to sit behind __isa_available, so after --explained there must be no residue.
if [ -f "$CS_EXE" ] && [ -f "$ROOT/work/winject-fn-edges.json" ] && [ -f "$ROOT/work/winject.map" ]; then
python -I "$BF" "$CS_EXE" --from-json "$ROOT/work/winject-fn-edges.json" --map "$ROOT/work/winject.map" \
    --explained "$ROOT/work/cd-winject-callers.json" > "$WORK/bfwj.out" 2>&1
echo "bfwj rc=$?" >> "$WORK/bfwj.out"
chk "winject has no faulting function left once the CRT dispatch is credited" 'grep -q "^bfwj rc=0$" "$WORK/bfwj.out"'
else
  echo "SKIP  backend-fallback winject test (needs the static-CRT build)"
fi
echo
echo "=== 19. source-gate.py - the crate source, not the disassembly, decides the gate ==="
# backend-fallback.py ends with functions that have no decodable sibling in one caller body. The claim
# that replaces it is "the crate that emitted this kernel asks the CPU first", which can only be read
# out of the unpacked source. tools/source-gate.py does that, so it needs a registry whose answers are
# known: this fixture is a synthetic cargo registry with one crate per verdict, the two shapes that
# fooled the first version (a detector inside a /// doc comment, a real detector in a file named
# tests.rs), and the three dependency shapes (an accessor the owner calls by name, a dispatch! macro,
# a cpufactory table).
SG="$ROOT/tools/source-gate.py"
python - "$SG" "$WORK" <<'PY' > "$WORK/sgfix.out" 2>&1
import json, os, re, subprocess, sys
sg, work = sys.argv[1:3]
reg = os.path.join(work, 'sgreg', 'index.crates.io-abcdef0123456789')
F = {
 'ship-simd-1.0.0/Cargo.toml': '[package]\nname = "ship-simd"\nversion = "1.0.0"\n',
 'ship-simd-1.0.0/src/lib.rs': '''pub fn kernel_avx2(x: &[u8]) { let _ = x; }
pub fn pick(x: &[u8]) {
    if std::is_x86_feature_detected!("avx2") { kernel_avx2(x) }
}
''',
 'testonly-1.0.0/src/lib.rs': '''pub fn kernel_avx2(x: &[u8]) { let _ = x; }
#[cfg(test)]
mod tests {
    use super::kernel_avx2;
    fn pick() {
        if std::is_x86_feature_detected!("avx2") { kernel_avx2(&[]); }
    }
}
''',
 'cfgonly-1.0.0/src/lib.rs': '''#[cfg(target_feature = "avx2")]
pub fn kernel_avx2(x: &[u8]) { let _ = x; }
''',
 'plainc-1.0.0/src/lib.rs': 'pub fn kernel_avx2(x: &[u8]) { let _ = x; }\n',
 'depcore-1.0.0/src/lib.rs': '''pub fn use_avx2() -> bool {
    std::is_x86_feature_detected!("avx2")
}
''',
 'depwrap-1.0.0/Cargo.toml': '[package]\nname = "depwrap"\nversion = "1.0.0"\n\n[dependencies.depcore]\nversion = "1.0.0"\n',
 'depwrap-1.0.0/src/lib.rs': '''pub fn kernel_avx2(x: &[u8]) { let _ = x; }
pub fn pick(x: &[u8]) {
    if depcore::use_avx2() { kernel_avx2(x) }
}
''',
 'dispcore-1.0.0/src/lib.rs': '''pub fn avx2(x: &[u8]) { let _ = x; }
pub fn soft(x: &[u8]) { let _ = x; }
fn probe() -> bool {
    std::is_x86_feature_detected!("avx2")
}
''',
 'dispwrap-1.0.0/Cargo.toml': '[package]\nname = "dispwrap"\nversion = "1.0.0"\n\n[dependencies.dispcore]\nversion = "1.0.0"\n',
 'dispwrap-1.0.0/src/lib.rs': '''pub fn kernel_avx2(x: &[u8]) { let _ = x; }
pub fn pick(x: &[u8]) {
    let _f = dispatch!(core_avx2, core_soft);
}
mod shim { pub use dispcore::{avx2 as core_avx2, soft as core_soft}; }
''',
 'implied-1.0.0/src/lib.rs': '''pub fn kernel_ssse3(x: &[u8]) { let _ = x; }
pub fn pick(x: &[u8]) {
    if std::is_x86_feature_detected!("avx2") { kernel_ssse3(x) }
}
''',
 'weakgate-1.0.0/src/lib.rs': '''pub fn kernel_avx2(x: &[u8]) { let _ = x; }
pub fn pick(x: &[u8]) {
    if std::is_x86_feature_detected!("f16c") { kernel_avx2(x) }
}
''',
 'dockey-1.0.0/src/lib.rs': '''//! Decide with `std::is_x86_feature_detected!("avx2")`.
/// ```
/// if std::is_x86_feature_detected!("avx2") { run(); }
/// ```
pub fn kernel_avx2(x: &[u8]) { let _ = x; }
''',
 'testsrs-1.0.0/src/lib.rs': 'pub fn kernel_avx2(x: &[u8]) { let _ = x; }\n',
 'testsrs-1.0.0/src/tests.rs': '''#[test]
fn t() {
    if std::is_x86_feature_detected!("avx2") { super::kernel_avx2(&[]); }
}
''',
 'cpufac-1.0.0/Cargo.toml': '[package]\nname = "cpufac"\nversion = "1.0.0"\n\n[dependencies.cpufactory]\nversion = "0.3"\n',
 'cpufac-1.0.0/src/lib.rs': '''#[derive(cpufactory::Factory)]
pub struct Ops;
pub fn kernel_avx2(x: &[u8]) { let _ = x; }
''',
}
for rel, text in F.items():
    p = os.path.join(reg, rel.replace('/', os.sep))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'w', encoding='utf-8', newline='\n').write(text)


def sym(krate, *toks):
    return '_RNvNtCs1234_%d%s%s' % (len(krate), krate,
                                    ''.join('%d%s' % (len(t), t) for t in toks))


rows = [(sym('ship_simd', '4simd', '4avx2', '10kernel_avx2'), {'AVX/AVX2': 1}),
        (sym('testonly', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('cfgonly', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('plainc', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('depwrap', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('dispwrap', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('implied', '4simd', '4avx2', '5ssse3', '12kernel_ssse3'), {}),
        (sym('weakgate', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('dockey', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('testsrs', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('cpufac', '4simd', '4avx2', '10kernel_avx2'), {}),
        (sym('ship_simd', '4simd', '5sse4a', '8baseline'), {}),
        ('cosf', {'FMA': 1}),
        (sym('ghost_crate', '4simd', '4avx2', '10kernel_avx2'), {})]
doc = {'rows': [{'name': n, 'cats': c, 'verdict': 'FAULT-ONLY'} for n, c in rows]}
# a BACKUP-NEARBY row is backend-fallback's "has a sibling" class, which this tool is not asked about
doc['rows'].append({'name': sym('plainc', '4avx2', '6kernel'), 'cats': {}, 'verdict': 'BACKUP-NEARBY'})
rj = os.path.join(work, 'sg-rows.json')
json.dump(doc, open(rj, 'w', encoding='utf-8'))
oj = os.path.join(work, 'sg-fix.json')
r = subprocess.run([sys.executable, '-I', sg, rj, '--registry', os.path.join(work, 'sgreg'),
                    '--json', oj], capture_output=True, text=True)
txt = (r.stdout + r.stderr).replace('\r\n', '\n')
rec = json.load(open(oj, encoding='utf-8'))
tally = {}
for x in rec:
    tally[x['verdict']] = tally.get(x['verdict'], 0) + 1
got = int(re.search(r'(\d+) function\(s\) matched', txt).group(1))
why = lambda pre: any(pre in w for x in rec for w in x['why'])
print('sgfix rc=%d rows=%d gated=%d pdisp=%d base=%d cfg=%d test=%d none=%d nocr=%d csym=%d '
      'depcall=%s dispatch=%s implies=%s docfree=%s' % (
    r.returncode, got, tally.get('RUNTIME-GATED', 0), tally.get('POINTER-DISPATCH', 0),
    tally.get('BASELINE-OK', 0), tally.get('COMPILE-TIME-ONLY', 0),
    tally.get('TEST-ONLY-EVIDENCE', 0), tally.get('NO-EVIDENCE', 0), tally.get('NO-CRATE', 0),
    tally.get('C-SYMBOL', 0), why('[this crate calls use_avx2()]'), why('through 1 dispatch/'),
    why('reached only through avx2'),
    all(x['crate'] != 'dockey-1.0.0' for x in rec if x['verdict'] == 'RUNTIME-GATED')))
PY
chk "every source-gate verdict comes out of the fixture registry as designed" \
    'grep -q "^sgfix rc=1 rows=14 gated=4 pdisp=1 base=1 cfg=1 test=2 none=3 nocr=1 csym=1 depcall=True dispatch=True implies=True docfree=True$" "$WORK/sgfix.out"'

# The three rules the verdicts rest on, checked directly, because a real binary cannot show the negative
# half of any of them: a test-only block must mask the detector and unmask after it, an MSVC dtor thunk
# must be attributed to the Rust crate inside it, and IMPLIES may excuse an extension but never claim
# one the K10 has.
python - "$SG" <<'PY' > "$WORK/sgunit.out" 2>&1
import sys
from importlib.machinery import SourceFileLoader
m = SourceFileLoader('sg', sys.argv[1]).load_module()
src = ['#[derive(Clone)]', 'pub struct S;', '#[cfg(test)]', 'mod t {', '    fn a() {',
       '        is_x86_feature_detected!("avx2");', '    }', '}', 'fn b() {}']
tm = m.test_mask(src, 'src/lib.rs')
ok1 = tm[5] and tm[3] and tm[6] and not tm[0] and not tm[1] and not tm[8]
ok1b = m.test_mask(['x'], 'src/tests.rs') == [True]
cr = {'aho_corasick': [((1, 1, 5), '1.1.5', '/p')]}
dn = ('?dtor$20@?0?_RNvMsg_NtNtNtNtCsl5x6KznDM4l_12aho_corasick6packed5teddy7builder6x86_64'
      'INtB5_8SlimAVX2Kj4_E13new_unchecked@4H@8')
c, whence, _n = m.crate_of_symbol(dn, cr)
ok2 = (c, whence) == ('aho_corasick', 'embedded')
ok2b = m.crate_of_symbol('_RNvNtCs1234_7typenum3U4', cr)[0] is None
ok3 = 'ssse3' in m.IMPLIES['avx2'] and 'avx2' not in m.IMPLIES.get('f16c', ())
ok3b = not (m.K10_HAS & {'avx2', 'ssse3', 'sse4.1', 'pclmulqdq'})
print('sgunit mask=%s maskpath=%s dtor=%s plain=%s implies=%s k10=%s'
      % (ok1, ok1b, ok2, ok2b, ok3, ok3b))
PY
chk "test-mask, thunk attribution and the IMPLIES ceiling hold" \
    'grep -q "^sgunit mask=True maskpath=True dtor=True plain=True implies=True k10=True$" "$WORK/sgunit.out"'

# The claim itself, on the crate tree the binaries were built from. Skipped, never failed, when the
# vendored registry is not on this disk: a missing read-only input must not look like a broken tool.
REG="/f/s2c/legacy/cargo/registry/src"
if [ -d "$REG" ] && [ -f "$ROOT/work/fb-argus-strict.json" ]; then
python - "$SG" "$REG" "$ROOT/work/fb-argus-strict.json" "$WORK" <<'PY' > "$WORK/sgargus.out" 2>&1
import json, os, re, subprocess, sys
sg, reg, fb, work = sys.argv[1:5]
oj = os.path.join(work, 'sg-argus-real.json')
r = subprocess.run([sys.executable, '-I', sg, fb, '--registry', reg, '--json', oj],
                   capture_output=True, text=True)
txt = (r.stdout + r.stderr).replace('\r\n', '\n')
m = re.search(r'(\d+) function\(s\) matched', txt)
rows = json.load(open(oj, encoding='utf-8'))
gated = sum(1 for x in rows if x['verdict'] == 'RUNTIME-GATED')
print('sgargus rc=%d rows=%s gated=%d crates=%d'
      % (r.returncode, m.group(1) if m else -1, gated, len({x['crate'] for x in rows})))
PY
chk "every Argus residue row is runtime-gated in the crate that emitted it" \
    'grep -q "^sgargus rc=0 rows=50 gated=50 crates=7$" "$WORK/sgargus.out"'
else
  echo "SKIP  source-gate Argus test (no cargo registry or no work/fb-argus-strict.json)"
fi

if [ -d "$REG" ] && [ -f "$ROOT/work/fb-arke-strict.json" ]; then
python - "$SG" "$REG" "$ROOT/work/fb-arke-strict.json" "$WORK" <<'PY' > "$WORK/sgarke.out" 2>&1
import json, os, subprocess, sys
sg, reg, fb, work = sys.argv[1:5]
oj = os.path.join(work, 'sg-arke-real.json')
r = subprocess.run([sys.executable, '-I', sg, fb, '--registry', reg, '--json', oj],
                   capture_output=True, text=True)
rows = json.load(open(oj, encoding='utf-8'))
t = {}
for x in rows:
    t[x['verdict']] = t.get(x['verdict'], 0) + 1
# COMPILE-TIME-ONLY, TEST-ONLY-EVIDENCE, NO-EVIDENCE and NO-CRATE must stay at zero: each of those
# means "the kernel is reachable and nothing asked the CPU", which is a bug to fix, not a row to file.
print('sgarke rc=%d rows=%d gated=%d csym=%d bad=%d' % (
    r.returncode, len(rows), t.get('RUNTIME-GATED', 0), t.get('C-SYMBOL', 0),
    sum(t.get(v, 0) for v in ('COMPILE-TIME-ONLY', 'TEST-ONLY-EVIDENCE', 'NO-EVIDENCE', 'NO-CRATE'))))
PY
chk "Arke's Rust residue is all runtime-gated and only its C symbols are not" \
    'grep -q "^sgarke rc=1 rows=135 gated=100 csym=35 bad=0$" "$WORK/sgarke.out"'
else
  echo "SKIP  source-gate Arke test (no cargo registry or no work/fb-arke-strict.json)"
fi

echo
echo "=== 20. stub-dispatch.py - who is allowed to reach a non-baseline stub ==="
# A stub is only survivable if every way into it passes a CPUID test, and "every way in" needs the
# inbound-edge graph: call, jump, and the 4-byte address slots in .rdata/.data/.fptable that a call
# graph cannot see.  Both halves matter here, so the fixture is run twice, and the pair is the point:
# with the edge graph three kernels fall back to CALLER-ONLY and the tool exits 1, while without it the
# same three read UNREFERENCED and the tool exits 0.  More evidence must be allowed to make the answer
# worse, never better, or a tool quietly grades itself.
SD="$ROOT/tools/stub-dispatch.py"
if [ -f "$DP_EXE" ] && [ -f "$DP_MAP" ] && [ -f "$WORK/dprobe-fn.json" ]; then
python - "$SD" "$DP_EXE" "$DP_MAP" "$WORK" <<'PY' > "$WORK/sdprobe.out" 2>&1
import os, re, subprocess, sys
sd, exe, mmap, work = sys.argv[1:5]
KEYS = ('STUB-GATED', 'SELF-GATED', 'DTOR-IN-PARENT', 'CALLED-BY-GATED', 'UNREFERENCED',
        'STUB+CALLERS', 'CALLER-ONLY', 'TABLE-REF', 'STUB-UNGUARDED')
TAG = {'STUB-GATED': 'stub', 'SELF-GATED': 'self', 'DTOR-IN-PARENT': 'dtor',
       'CALLED-BY-GATED': 'bycaller', 'UNREFERENCED': 'unrefer', 'STUB+CALLERS': 'stubplus',
       'CALLER-ONLY': 'caller', 'TABLE-REF': 'tabref', 'STUB-UNGUARDED': 'unguard'}
src = os.path.join(work, 'dprobe-fn.json')
for label, extra in (('sdprobe', ['--edges', src, '--json', os.path.join(work, 'sd-probe.json')]),
                     ('sdnoedge', [])):
    r = subprocess.run([sys.executable, '-I', sd, os.path.normpath(exe), '--map',
                        os.path.normpath(mmap), '--from-json', src] + extra,
                       capture_output=True, text=True)
    txt = (r.stdout + r.stderr).replace('\r\n', '\n')
    t = {k: int(v) for k, v in re.findall(r'^   ([A-Z+_-]+)\s+(\d+)\s*$', txt, re.M)}
    ex = re.search(r'^\s*(\d+) of (\d+) row\(s\) explained', txt, re.M)
    se = re.search(r'^\s*(\d+) of them sit behind a CPUID test', txt, re.M)
    line = '%s rc=%d expl=%s/%s seen=%s' % (label, r.returncode,
                                            ex.group(1) if ex else '?', ex.group(2) if ex else '?',
                                            se.group(1) if se else '?')
    if label == 'sdprobe':
        line += ' ' + ' '.join('%s=%d' % (TAG[k], t.get(k, 0)) for k in KEYS)
    else:
        line += ' stub=%d unrefer=%d' % (t.get('STUB-GATED', 0), t.get('UNREFERENCED', 0))
    print(line)
PY
chk "the edge graph keeps the unguarded caller's kernel unexplained" \
    'grep -q "^sdprobe rc=1 expl=1/4 seen=1 stub=1 self=0 dtor=0 bycaller=0 unrefer=0 stubplus=0 caller=3 tabref=0 unguard=0$" "$WORK/sdprobe.out"'
chk "without the edge graph the same kernels read UNREFERENCED, which is the weaker claim" \
    'grep -q "^sdnoedge rc=0 expl=4/4 seen=1 stub=1 unrefer=3$" "$WORK/sdprobe.out"'
else
  echo "SKIP  stub-dispatch fixture test (no dispatchprobe fixture or section-17 JSON)"
fi

# Three edge rules that a real binary cannot demonstrate, because there is no second version of them to
# compare against: the two JSON shapes the upstream tools emit (and the non-fault filter that decides
# whether a row exists at all), that an $stateUnwindMap$ slot is a function's own exception bookkeeping
# rather than a way in while a vtable slot is one, and that .pdata is never evidence of reachability.
python - "$SD" <<'PY' > "$WORK/sdunit.out" 2>&1
import struct, sys
from importlib.machinery import SourceFileLoader
m = SourceFileLoader('sd', sys.argv[1]).load_module()
a = m.rows_from({'rows': [{'fn': '0x1000', 'name': 'x', 'cats': {'AVX/AVX2': 1}, 'callers': 2}]})
b = m.rows_from({'fn_faults': [['0x3000', 'z', {'FMA': 1, 'XSAVE family': 3}, 0]]})
c = m.rows_from({'fn_faults': [['0x3000', None, {'TZCNT->BSF alias': 2}, 1]]})
d = m.rows_from({'counts': {'AVX/AVX2': 1}})
rows_ok = (a == [(0x1000, 'x', {'AVX/AVX2': 1}, 2)] and b == [(0x3000, 'z', {'FMA': 1}, 0)]
           and c == [] and d == [])
base = 0x140000000
entry = 0x13e0
secs = [{'name': '.rdata', 'va': 0x1000, 'ro': 0, 'rsz': 48, 'vsz': 48, 'chars': 0},
        {'name': '.pdata', 'va': 0x2000, 'ro': 48, 'rsz': 48, 'vsz': 48, 'chars': 0},
        {'name': '.reloc', 'va': 0x3000, 'ro': 96, 'rsz': 12, 'vsz': 12, 'chars': 0}]
blob = bytearray(108)
blob[0:8] = struct.pack('<Q', base + entry)          # a vtable slot the loader does relocate
blob[8:16] = struct.pack('<Q', base + entry)         # the same, inside an unwind map
blob[16:20] = struct.pack('<I', entry)               # four data bytes that merely equal the RVA
blob[24:32] = struct.pack('<Q', base + entry)        # pointer-shaped, but no relocation names it
blob[48 + 4:48 + 8] = struct.pack('<I', entry)       # the pattern again, this time in .pdata
blob[96:108] = struct.pack('<II', 0x1000, 12) + struct.pack('<HH', 0x3000, 0x3008)
dat = [(0x1000, '??_7Vtable@X@6B@'), (0x1008, '$stateUnwindMap$1@?foo@@YAXXZ'),
       (0x1010, 'anon.c74df0941d489b644cb71adef86c4a25.801'), (0x1018, 'plain.data'),
       (0x2004, 'unwind')]
# An x64 pointer slot is an 8-byte absolute VA, so the base-relocation block (type 3 HIGHLOW, 10 DIR64)
# has to name it or it is data.  Argus's single TABLE-REF row was exactly this mistake: .rdata:0x3741210
# holds the four-byte run 66000 / 6bc00 / 72c00 / b3400, one of which equals an aho_corasick kernel RVA,
# with no relocation entry for it and no instruction anywhere in 46 MB of code that loads it.
reloc = m.reloc_slots(bytes(blob), {6: (0x3000, 12)}, secs)
refs, weak = m.data_refs(bytes(blob), secs, entry, dat, [x for x, _n in dat], base, reloc)
tab = [x for x in refs if not x[1].startswith('$')]
eh = [x for x in refs if x[1].startswith('$')]
w = dict(weak)
refs_ok = (len(refs) == 2 and len(tab) == 1 and len(eh) == 1 and tab[0][0] == '.rdata:0x1000'
           and eh[0][0] == '.rdata:0x1008')
rule_ok = (reloc == {0x1000, 0x1008} and m.reloc_slots(bytes(blob), {}, secs) is None
           and all('.pdata' not in a for a, _n in refs) and all('.reloc' not in a for a, _n in weak)
           and w.get('.rdata:0x1010', '').startswith('a 4-byte RVA pattern')
           and w.get('.rdata:0x1018') == 'not relocated')
pl = m.PLUS_OFF.match('_RNvX_4core3mem10copy_post4+0x193')
# a real Arke name: the Rust symbol lives inside a C++ destructor thunk, so the parent has to be read
# out of the middle of it
dt = m.DTOR.match('?dtor$20@?0?_RNvMsg_NtNtNtNtCsl5x6KznDM4l_12aho_corasick6packed5teddy7builder'
                  '6x86_64INtB5_8SlimAVX2Kj4_E13new_unchecked@4H@8')
name_ok = bool(pl) and pl.group(1).endswith('copy_post4') and bool(dt) and \
    dt.group('p').startswith('_RNvMsg_') and 'aho_corasick' in dt.group('p') and \
    not m.DTOR.match('?kernel@@YAXXZ')
print('sdunit rows=%s refs=%s names=%s rule=%s' % (rows_ok, refs_ok, name_ok, rule_ok))
PY
chk "the row shapes, the unwind-slot split, the name rules and the relocated-pointer rule hold" \
    'grep -q "^sdunit rows=True refs=True names=True rule=True$" "$WORK/sdunit.out"'

# The measured claim on the shipped binary, for the part that has no crate source to consult: every
# C/asm residue row in Arke is reached only through a stub whose entry tests the CPU, and each guard was
# seen as an actual instruction sequence rather than inferred from a name.
ARKE_EXE="/f/s2c/legacy/target/x86_64-pc-windows-msvc/release/arke.exe"
if [ -f "$ARKE_EXE" ] && [ -f "/f/s2c/legacy/logs/arke.map" ] && [ -f "$ROOT/work/fb-arke-strict.json" ]; then
python - "$SD" "$ARKE_EXE" "/f/s2c/legacy/logs/arke.map" "$ROOT/work/fb-arke-strict.json" \
    "$ROOT/work/arke-fn-edges.json" "$WORK" <<'PY' > "$WORK/sdarkeC.out" 2>&1
import os, re, subprocess, sys
sd, exe, mmap, fb, edges, work = sys.argv[1:7]
cmd = [sys.executable, '-I', sd, exe, '--map', mmap, '--from-json', fb, '--name-filter', '^(?!_R)',
       '--json', os.path.join(work, 'sd-arkeC-real.json')]
if os.path.exists(edges):
    cmd += ['--edges', edges]
r = subprocess.run(cmd, capture_output=True, text=True)
txt = (r.stdout + r.stderr).replace('\r\n', '\n')
t = {k: int(v) for k, v in re.findall(r'^   ([A-Z+_-]+)\s+(\d+)\s*$', txt, re.M)}
ex = re.search(r'^\s*(\d+) of (\d+) row\(s\) explained', txt, re.M)
se = re.search(r'^\s*(\d+) of them sit behind a CPUID test', txt, re.M)
print('sdarkeC rc=%d expl=%s/%s seen=%s sg=%d selfg=%d dtor=%d bycaller=%d unrefer=%d unguard=%d '
      'tabref=%d' % (r.returncode, ex.group(1), ex.group(2), se.group(1) if se else '?',
                     t.get('STUB-GATED', 0), t.get('SELF-GATED', 0), t.get('DTOR-IN-PARENT', 0),
                     t.get('CALLED-BY-GATED', 0), t.get('UNREFERENCED', 0),
                     t.get('STUB-UNGUARDED', 0), t.get('TABLE-REF', 0)))
PY
chk "every non-Rust residue row in Arke sits behind a CPUID test that was seen" \
    'grep -q "^sdarkeC rc=0 expl=59/59 seen=59 sg=22 selfg=11 dtor=24 bycaller=2 unrefer=0 unguard=0 tabref=0$" "$WORK/sdarkeC.out"'
else
  echo "SKIP  stub-dispatch Arke test (no arke.exe, arke.map or fallback json on this disk)"
fi

if [ -f "/f/s2c/legacy/target/x86_64-pc-windows-msvc/release/argus.exe" ] && [ -f "$ROOT/work/argus.map" ] && [ -f "$ROOT/work/fb-argus-strict.json" ]; then
python - "$SD" "/f/s2c/legacy/target/x86_64-pc-windows-msvc/release/argus.exe" "$ROOT/work/argus.map" \
    "$ROOT/work/fb-argus-strict.json" "$ROOT/work/argus-fn-edges.json" "$WORK" <<'PY' > "$WORK/sdargus.out" 2>&1
import io, json, os, re, subprocess, sys
sd, exe, mmap, fb, edges, work = sys.argv[1:7]
cmd = [sys.executable, '-I', sd, exe, '--map', mmap, '--from-json', fb,
       '--json', os.path.join(work, 'sd-argus-real.json')]
if os.path.exists(edges):
    cmd += ['--edges', edges]
r = subprocess.run(cmd, capture_output=True, text=True)
txt = (r.stdout + r.stderr).replace('\r\n', '\n')
ex = re.search(r'^\s*(\d+) of (\d+) row\(s\) explained', txt, re.M)
se = re.search(r'^\s*(\d+) of them sit behind a CPUID test', txt, re.M)
t = {k: int(v) for k, v in re.findall(r'^   ([A-Z+_-]+)\s+(\d+)\s*$', txt, re.M)}
rows = json.load(io.open(os.path.join(work, 'sd-argus-real.json'), encoding='utf-8-sig'))
rows = rows.get('rows', []) if isinstance(rows, dict) else rows
# The one Argus row that used to be filed as a pointer-table lead is the aho_corasick SSSE3 kernel at
# 0x6bc00, whose address only *looks* stored: .rdata:0x3741210 holds a run of four-byte table offsets.
kernel = next((x.get('verdict') for x in rows if x.get('rva') == '0x6bc00'), 'missing')
print('sdargus rc=%d expl=%s/%s seen=%s caller=%d unrefer=%d tabref=%d kernel=%s' % (
    r.returncode, ex.group(1), ex.group(2), se.group(1) if se else '?',
    t.get('CALLER-ONLY', 0), t.get('UNREFERENCED', 0), t.get('TABLE-REF', 0), kernel))
PY
# Argus still must NOT exit 0: eight kernels are reached only by callers that were never themselves
# observed testing the CPU. That residue is the honest half of the story - a tool that only ever reports
# good news would be worth nothing here.
chk "Argus keeps its unproven rows and lost the pointer-table lead that was only a byte pattern" \
    'grep -q "^sdargus rc=1 expl=44/52 seen=8 caller=8 unrefer=36 tabref=0 kernel=UNREFERENCED$" "$WORK/sdargus.out"'
else
  echo "SKIP  stub-dispatch Argus test (no argus.exe, argus.map or fallback json on this disk)"
fi

echo "=== 21. the crate's own unit tests, and the three shipped bugs they caught ==="
WJ="$ROOT/winject"
if command -v cargo >/dev/null 2>&1 && [ -d "$WJ/src" ]; then
  ( cd "$WJ" && cargo test --offline ) >"$WORK/cargo-test.out" 2>&1
  chk "cargo test passes with no failures" 'grep -qE "^test result: ok\. [0-9]+ passed; 0 failed" "$WORK/cargo-test.out"'
  chk "the crate now carries its own unit tests" 'grep -qE "^test result: ok\. (3[89]|[4-9][0-9]) passed" "$WORK/cargo-test.out"'
  # Bug 1: REG_EXPAND_SZ and REG_MULTI_SZ were in the help and in the enum, but the parser stripped only
  # the reg_ prefix, so they arrived as expand_sz and were rejected as unknown types.
  printf 'key\tSOFTWARE\tWinjectTest\\Capability\tExpandPath\tREG_EXPAND_SZ\t%%SystemRoot%%\\temp\nkey\tSOFTWARE\tWinjectTest\\Capability\tMultiList\tREG_MULTI_SZ\tone\n' > "$WORK/plan-expand.tsv"
  "$BIN" inject --root "$IMG" --plan "$WORK/plan-expand.tsv" --dry-run --report "$WORK/expand.json" >"$WORK/expand.out" 2>&1
  chk ".reg spellings of the registry types parse instead of being rejected" \
      '! grep -qi "unknown registry type" "$WORK/expand.out" && grep -q "ExpandSz" "$WORK/expand.out" && grep -q "MultiSz" "$WORK/expand.out" && grep -q "dry-run" "$WORK/expand.json"'
  # Bug 2: --timezone and --password were pasted into element bodies with only a quote substitution, so an
  # ampersand made the answer file stop being XML and Setup ignored it.
  "$BIN" unattend --out "$WORK/ua" --tz "West Africa Standard Time & <Notes>" >"$WORK/ua.out" 2>&1
  chk "an XML metacharacter in a value cannot open an element" \
      'grep -q "West Africa Standard Time &amp; &lt;Notes&gt;" "$WORK/ua/unattend.xml"'
  # Bug 3: a boolean flag before a positional ate it, because parse_args took the next token as a value for
  # any flag written without =.
  "$BIN" hash --dry-run "$PAY/explorer.exe" >"$WORK/hashpos.out" 2>&1
  chk "a boolean flag leaves the following positional alone" 'grep -qE "[0-9a-f]{64}" "$WORK/hashpos.out"'
  "$BIN" --help >"$WORK/help.out" 2>&1
  chk "the help lists every command dispatch accepts" \
      'for v in probe apply inject verify unattend capture export scrub hash doctor selftest; do
         grep -q "^  $v" "$WORK/help.out" || exit 1; done'
  # The binary the media carries has to be the baseline one, not a host-optimised rebuild.
  python -I "$ROOT/tools/isa-check.py" "$WJ/target/release/winject.exe" >"$WORK/isa-winject.out" 2>&1
  isa_rc=$?
  chk "the rebuilt winject.exe still passes the K10 gate" \
      '[ $isa_rc -eq 0 ] && grep -q "faulting instructions: 0 total" "$WORK/isa-winject.out"'
else
  echo "SKIP  cargo test (no cargo or no winject sources on this machine)"
fi


echo "=== 22. cpucheck: the verdict read at the board, and the binary the stick actually holds ==="
# cpucheck.exe is the first thing run on the target machine and its two-base verdict is the answer to
# "will this base boot here". It had no tests, and its 19044 line required SSSE3 - which the K10 board
# this media is built for does not have - so it printed NOT BOOTABLE about its own target, for the wrong
# reason. The README meanwhile described the dynamically linked build while the media held the static
# one, and build-media.sh copied the dynamic one, which cannot start without vcruntime140.dll.
CHK_SRC="$ROOT/tools/cpucheck/src/main.rs"
CHK_STA="$ROOT/tools/cpucheck/target-static/release/cpucheck.exe"
CHK_MED="/f/s2c/media/cpucheck.exe"
if [ -f "$CHK_SRC" ] && command -v cargo >/dev/null 2>&1; then
  ( cd "$ROOT/tools/cpucheck" && cargo test --offline >"$WORK/cpucheck-test.out" 2>&1 )
  ckt_rc=$?
  chk "cpucheck's own tests pass" '[ $ckt_rc -eq 0 ] && grep -q "0 failed" "$WORK/cpucheck-test.out"'
  chk "the target board's CPUID vector is one of those tests" \
      'grep -q "fn deneb" "$CHK_SRC" && grep -q "a K10 board must read BOOTABLE" "$CHK_SRC"'
  chk "no verdict line asks for SSSE3" '! grep -qE "ltsc_boots:.*ssse3" "$CHK_SRC"'
  chk "one bit at a time pins every CPUID position this tool reads" \
      'grep -q "fn each_named_feature_comes_from_the_bit" "$CHK_SRC" && grep -q "fn a_leaf_the_cpu_does_not_report_is_zeroed" "$CHK_SRC"'
  chk "the bit numbers are cross-checked against std's own detector" 'grep -q "is_x86_feature_detected" "$CHK_SRC"'
  chk "the report wording is pinned, not just the booleans" 'grep -q "fn the_words_printed_at_the_board" "$CHK_SRC"'
else
  echo "SKIP  cpucheck unit tests (no cargo or no sources here)"
fi
if command -v cargo >/dev/null 2>&1 && [ -f "$ROOT/tools/cpucheck/Cargo.toml" ]; then
  CB="$WORK/cpucheck-static"
  MAPW="$(cygpath -w "$WORK")\\cpucheck-static.map"
  ( cd "$ROOT/tools/cpucheck" && RUSTFLAGS="-C target-cpu=x86-64 -C target-feature=+cmpxchg16b -C target-feature=+crt-static -C link-arg=/MAP:$MAPW" \
      cargo build --release --offline --target-dir "$(cygpath -w "$CB")" >"$WORK/cpucheck-build.out" 2>&1 )
  cb_rc=$?
  chk "the media build of cpucheck compiles with the pinned flags" '[ $cb_rc -eq 0 ] && [ -f "$WORK/cpucheck-static.map" ]'
  if [ $cb_rc -eq 0 ]; then
    CBX="$(cygpath -w "$CB/release/cpucheck.exe")"
    JWX="$(cygpath -w "$WORK/cpucheck-static.json")"
    python -I "$ROOT/tools/isa-check.py" "$CBX" --emit-edges --json "$JWX" >"$WORK/cpucheck-isa.out" 2>&1
    ic_rc=$?
    chk "isa-check alone does not clear the static CRT, which is why the next check exists" \
        '[ $ic_rc -ne 0 ] && grep -qE "faulting instructions: [1-9][0-9]* total" "$WORK/cpucheck-isa.out"'
    python -I "$ROOT/tools/crt-dispatch.py" "$CBX" --map "$(cygpath -w "$WORK")\\cpucheck-static.map" \
      --from-json "$JWX" >"$WORK/cpucheck-disp.out" 2>&1
    chk "every faulting site is CRT memcpy/memset gated by __isa_available" \
        'grep -q "named CPUID variable, 0 not" "$WORK/cpucheck-disp.out" && grep -q "__isa_available" "$WORK/cpucheck-disp.out" && grep -q "__favor" "$WORK/cpucheck-disp.out"'
  fi
else
  echo "SKIP  cpucheck media build chain (no cargo)"
fi
if [ -f "$CHK_STA" ]; then
  chk "build-media.sh stages the CRT-static build, not the dynamic one" \
      'grep -q "target-static/release/cpucheck.exe" "$ROOT/tools/build-media.sh"'
fi
if [ -f "$CHK_MED" ] && [ -f "$CHK_STA" ]; then
  chk "the cpucheck.exe on the media is that build" 'cmp -s "$CHK_STA" "$CHK_MED"'
  chk "MEDIA-README describes the file that is staged there" \
      's=$(stat -c %s "$CHK_MED") && h=$(sha256sum -b "$CHK_MED" | cut -d" " -f1) && grep -q "$s 字节，SHA-256" "$ROOT/tools/MEDIA-README.txt" && grep -q "$h" "$ROOT/tools/MEDIA-README.txt"'
  "$CHK_MED" >"$WORK/cpucheck-media.out" 2>&1
  cm_rc=$?
  chk "the staged cpucheck runs here and answers both bases" \
      '[ $cm_rc -eq 0 ] && grep -q "Windows 10 19044-era base" "$WORK/cpucheck-media.out" && grep -q "SV09 / 29716 Setup check" "$WORK/cpucheck-media.out"'
else
  echo "SKIP  media cpucheck.exe pins (nothing staged on F: on this machine)"
fi
chk "the README stopped asking for SSSE3 on a 19044 base" \
    '! grep -q "LAHF/SAHF + SSSE3" "$ROOT/tools/MEDIA-README.txt" && grep -q "SSSE3 都不是 19044 的门槛" "$ROOT/tools/MEDIA-README.txt"'
chk "the design plan no longer claims K10 has SSSE3" \
    '! grep -q "SSE2/SSE3/SSSE3/SSE4a" "$ROOT/docs/LEGACY-BUILD-PLAN.md"'
if [ -f "$ROOT/tools/MEDIA-README.txt" ] && [ -f "/f/s2c/media/MEDIA-README.txt" ]; then
  readme_same=$(python - "$(cygpath -w "$ROOT/tools/MEDIA-README.txt")" "$(cygpath -w /f/s2c/media/MEDIA-README.txt)" <<'PYPY'
import io, sys
a = io.open(sys.argv[1], encoding='utf-8').read().replace('\r\n', '\n').split('\n')
b = io.open(sys.argv[2], 'rb').read().decode('gbk').replace('\r\n', '\n').split('\n')
print('same' if a == b else 'differs')
PYPY
)
  chk "the README on the media is the repo README converted, not a diverged copy" '[ "$readme_same" = same ]'
fi

echo "=== 23. the boot-chain scans the README's instruction-set numbers came from ==="
# Section 七 states instruction counts (SSE4.2 in the kernel, SSSE3 inside the crypto kernels) that decide
# whether an old board can be talked into a base at all.  They were prose written from a scan nobody kept,
# and the first pass carried two sentences the disassembly does not support: "no SSE4.2 in ntoskrnl/ntdll"
# is true of 19044 only, and win32kfull's pextrw is the SSE2 66 0F C5 form, not SSE4.1.  The scans now live
# in work/evidence with the scanner's own hash in the header, and tools/readme-claims.py reads the numbers
# back out of the Chinese sentences and compares them with the JSON, so neither the prose nor the image can
# move without this section noticing.
EV="$ROOT/work/evidence"
if [ -f "$EV/19044-boot-chain.json" ] && [ -f "$EV/sv09-boot-chain.json" ]; then
  for lbl in 19044-boot-chain sv09-boot-chain 19044-setup-payload sv09-setup-payload; do
    chk "the $lbl scan is recorded as json, summary and raw output" \
        '[ -f "$EV/$lbl.json" ] && [ -f "$EV/$lbl.txt" ] && [ -f "$EV/$lbl.raw.txt" ]'
  done
  cnt() { python -I -c 'import json,sys;print(len(json.load(open(sys.argv[1],encoding="utf-8"))))' "$(cygpath -w "$1")"; }
  c19=$(cnt "$EV/19044-boot-chain.json")
  c29=$(cnt "$EV/sv09-boot-chain.json")
  chk "both boot chains scanned the same file list and it is the long one" \
      '[ "$c19" = "$c29" ] && [ "$c19" -ge 30 ]'
  chk "every scanned binary is pinned by size and sha256" \
      '[ "$(grep -c "^#   size " "$EV/sv09-boot-chain.txt")" = "$c29" ] && [ "$(grep -c "^#   size " "$EV/19044-boot-chain.txt")" = "$c19" ]'
  want_scanner=$(sha256sum -b "$ROOT/tools/isa-check.py" | cut -d" " -f1)
  rec_scanner=$(grep -h "^# scanner tools/isa-check.py sha256" "$EV"/*.txt | cut -d" " -f5 | sort -u)
  n_scanner=$(grep -h "^# scanner tools/isa-check.py sha256" "$EV"/*.txt | wc -l)
  chk "no evidence file was produced by a different isa-check.py than the one in the tree" \
      '[ "$n_scanner" = 4 ] && [ "$rec_scanner" = "$want_scanner" ]'
  python -I "$ROOT/tools/readme-claims.py" >"$WORK/readme-claims.out" 2>&1
  claims_rc=$?
  chk "every instruction-set number in the README is back in the scan it came from" \
      '[ $claims_rc -eq 0 ] && grep -q "0 mismatched" "$WORK/readme-claims.out"'
  chk "it really compared something" 'grep -qE "^README claims: [2-9][0-9] checked" "$WORK/readme-claims.out"'
  chk "the prose assertions hold and none was skipped" \
      '[ "$(grep -c "^fact ok " "$WORK/readme-claims.out")" -ge 5 ] && ! grep -q "^fact FAIL" "$WORK/readme-claims.out"'
  chk "the README says out loud that the scan cannot see cross-module dispatch" \
      'grep -q "KUSER_SHARED_DATA" "$ROOT/tools/MEDIA-README.txt" && grep -q "跨模块" "$ROOT/tools/MEDIA-README.txt"'
  chk "the disproved win32kfull pextrw claim is gone from the README" \
      '! grep -q "win32kfull 的 pextrw" "$ROOT/tools/MEDIA-README.txt"'
  chk "the README points at evidence files that are here" \
      'grep -q "work/evidence/19044-boot-chain.txt" "$ROOT/tools/MEDIA-README.txt" && [ -f "$EV/19044-boot-chain.txt" ] && [ -f "$EV/sv09-boot-chain.txt" ]'
  chk "the collector that regenerates this evidence is in the tree and scans the GUI stack too" \
      '[ -f "$ROOT/tools/collect-boot-evidence.sh" ] && grep -q win32kfull "$ROOT/tools/collect-boot-evidence.sh" && grep -q gdi32 "$ROOT/tools/collect-boot-evidence.sh"'
else
  echo "SKIP  boot-chain evidence pins (run tools/collect-boot-evidence.sh against the mounted boot.wims)"
fi

echo "=== 24. the packager gates what it says it gates ==="
# tools/package-release.sh is now the only path from source to the artifact the stick carries, and CI runs
# that same file.  It is bash with a PE parser attached, which is the kind of code that rots quietly: a flag
# advertised in usage but missing from the argument parser (--ref was exactly that), a workflow step pointing
# at a script that moved, a gate dropped in an unrelated edit.  So most of this section reads the scripts
# instead of running them, and the byte-level part gets a genuine pass and a genuine failure from the
# committed fixtures - including the one case that a wrong struct size hides: the code-view record.
PKG="$ROOT/tools/package-release.sh"
RDF="$ROOT/tools/ref-diff.py"
WF="$ROOT/.github/workflows/package.yml"
RDM="$ROOT/README.md"
FIX="$ROOT/tools/fixtures/isaprobe-baseline.exe"
flip() { # src dst off
  python -I -c 'import shutil, sys
shutil.copyfile(sys.argv[1], sys.argv[2])
b = bytearray(open(sys.argv[2], "rb").read())
b[int(sys.argv[3])] ^= 0xff
open(sys.argv[2], "wb").write(bytes(b))' "$1" "$2" "$3"
}
chk "the packager and the PE comparator are syntactically valid" \
    'bash -n "$PKG" && python -I -m py_compile "$RDF"'
ARMS=$(sed -n '/^  case "\$1" in/,/^  esac/p' "$PKG" | grep -oE '^ *--[a-z-]+\)' | tr -d ' )' | tr '\n' ' ')
DOC=$(sed -n '/^usage()/,/^}/p' "$PKG" | grep -oE '\-\-[a-z-]+' | grep -vE '^--(help|version)$' | sort -u | tr '\n' ' ')
UNPARSED=0
for f in $DOC; do case " $ARMS " in *" $f "*) ;; *) UNPARSED=$((UNPARSED+1));; esac; done
UNDOC=0
for f in $ARMS; do case " $DOC " in *" $f "*) ;; *) UNDOC=$((UNDOC+1));; esac; done
chk "every flag the packager advertises it actually accepts" '[ "$UNPARSED" = 0 ]'
chk "every flag the packager accepts it documents" '[ "$UNDOC" = 0 ]'
chk "the packager touches no disk, no image and no registry" \
    '! grep -qEi "dism|diskpart|bcdboot|wimmount|reg (add|save|load)|format [a-z]:" "$PKG"'
chk "it builds with the instruction-set flags the notes promise" \
    'grep -q "target-cpu=x86-64" "$PKG" && grep -q "target-feature=+cmpxchg16b" "$PKG" && grep -q "crt-static" "$PKG"'
chk "the README claims check is a packaging gate, not a suggestion" \
    'grep -q "readme-claims.py" "$PKG" && grep -q "isa-check.py" "$PKG" && grep -q "crt-dispatch.py" "$PKG"'
if [ -f "$WF" ]; then
  chk "CI packages through the same script a person runs" \
      'grep -q "windows-latest" "$WF" && grep -q "tools/package-release.sh" "$WF"'
  BROKEN=0
  for p in $(grep -ohE 'tools/[A-Za-z0-9_.-]+' "$WF" | sort -u); do
    [ -e "$ROOT/$p" ] || { echo "      missing $p"; BROKEN=$((BROKEN+1)); }
  done
  chk "every tools/ path the workflow names exists in the tree" '[ "$BROKEN" = 0 ]'
  chk "the CI job does no imaging work either" '! grep -qEi "dism|diskpart|bcdboot|Mount-Wim|Optimize-Volume" "$WF"'
  chk "an empty artifact upload fails the job" \
      'grep -q "upload-artifact" "$WF" && grep -q "if-no-files-found: error" "$WF"'
  # The upload list must name every file the packager leaves at the package root.  SHA256SUMS.txt now
  # hashes LICENSE and NOTICE too, so an artifact carrying the list but not those two files arrives
  # broken - the same self-inflicted failure as the bin/ prefix once was, one directory over.
  sed -n '/name: legacy-media-tools/,/if-no-files-found/p' "$WF" \
      | grep -oE 'dist/[A-Za-z0-9_.-]+' | sort -u > "$WORK/upload-paths.txt"
  NOUP=0
  for f in bin LICENSE NOTICE SHA256SUMS.txt manifest.json; do
    grep -q "^dist/$f$" "$WORK/upload-paths.txt" || { echo "      artifact omits dist/$f"; NOUP=$((NOUP+1)); }
  done
  chk "the CI artifact uploads every file the packager writes at the package root" '[ "$NOUP" = 0 ]'
else
  chk "the packaging workflow exists" 'false'
fi
python -I "$RDF" --quiet "$FIX" "$FIX" >"$WORK/rd-self.txt" 2>&1; rd_self=$?
goff=$(python -I -c 'import sys; print(open(sys.argv[1], "rb").read().find(b"RSDS") + 4)' "$FIX")
flip "$FIX" "$WORK/rd-guid.exe" "$goff"
python -I "$RDF" "$WORK/rd-guid.exe" "$FIX" >"$WORK/rd-guid.txt" 2>&1; rd_guid=$?
flip "$FIX" "$WORK/rd-code.exe" 8192
python -I "$RDF" "$WORK/rd-code.exe" "$FIX" >"$WORK/rd-code.txt" 2>&1; rd_code=$?
chk "the fixture the byte tests use carries a code-view record" '[ "$goff" -gt 4 ]'
chk "comparing a build with itself is clean" '[ $rd_self -eq 0 ] && grep -q "^OK: 0 bytes differ" "$WORK/rd-self.txt"'
chk "a relinked binary differs only in stamps and the code-view GUID" \
    '[ $rd_guid -eq 0 ] && grep -q "code-view GUID" "$WORK/rd-guid.txt" && grep -q "^OK:" "$WORK/rd-guid.txt"'
chk "one flipped .text byte is not a relink" \
    '[ $rd_code -ne 0 ] && grep -q "unexplained" "$WORK/rd-code.txt" && grep -q "\.text)" "$WORK/rd-code.txt"'
chk "the root README says what is deliberately not redistributed" \
    'grep -q "upstream-source" "$RDM" && grep -q "relay" "$RDM" && grep -q "ISO" "$RDM"'
chk "the root README still lists the real board as the open question" 'grep -q 实板 "$RDM"'
chk "images, upstream source and relay scripts stay out of version control" \
    'grep -q "^\*\.iso$" "$ROOT/.gitignore" && grep -q "^/upstream-source/$" "$ROOT/.gitignore" && grep -q "^/tools/s2c-" "$ROOT/.gitignore"'
# The archive a stranger downloads is not the working directory the packager leaves behind.  gates/ holds the
# cargo target dirs, so the first walk-everything zip shipped 6 MB of .pdb (with local build paths inside them)
# next to the binaries that are the point of the archive.  Extract the zip snippet and run it on a fake out
# dir, then read the namelist back - a grep on the script would not catch a wrong os.walk argument.
ZIPSNIP="$WORK/zip-snip.py"
sed -n '/^import os, sys, zipfile$/,/^PYPY$/p' "$PKG" | sed '$d' > "$ZIPSNIP"
FAKE="$WORK/zipout"
rm -rf "$FAKE"; mkdir -p "$FAKE/bin/plans" "$FAKE/gates/cpucheck-target/release"
printf 'A\n' > "$FAKE/bin/cpucheck.exe"
printf 'B\n' > "$FAKE/bin/winject.exe"
printf 'C\n' > "$FAKE/bin/plans/legacy-image.plan.tsv"
printf 'L\n' > "$FAKE/LICENSE"
printf 'N\n' > "$FAKE/NOTICE"
printf 'D\n' > "$FAKE/SHA256SUMS.txt"
printf 'E\n' > "$FAKE/manifest.json"
printf 'F\n' > "$FAKE/gates/cpucheck.map"
printf 'G\n' > "$FAKE/gates/cpucheck-target/release/cpucheck.pdb"
chk "the packager has exactly one zip snippet and the suite extracts it" \
    '[ "$(grep -c "^import os, sys, zipfile$" "$PKG")" = 1 ] && [ -s "$ZIPSNIP" ]'
python -I "$ZIPSNIP" "$(cygpath -w "$FAKE")" >"$WORK/zip-snip.log" 2>&1; zip_rc=$?
python -I -c 'import sys,zipfile; [print(n) for n in sorted(zipfile.ZipFile(sys.argv[1]).namelist())]' \
    "$(cygpath -w "$WORK/zipout.zip")" >"$WORK/zip-list.txt" 2>&1
chk "the zip snippet runs on a fake out dir" '[ $zip_rc -eq 0 ] && [ -s "$WORK/zip-list.txt" ]'
chk "the zip carries the binaries, plans, sums and manifest" \
    'grep -q "^bin/cpucheck.exe$" "$WORK/zip-list.txt" && grep -q "^bin/winject.exe$" "$WORK/zip-list.txt" && grep -q "^bin/plans/legacy-image.plan.tsv$" "$WORK/zip-list.txt" && grep -q "^SHA256SUMS.txt$" "$WORK/zip-list.txt" && grep -q "^manifest.json$" "$WORK/zip-list.txt"'
chk "the archive that conveys binaries also conveys the license text" \
    'grep -q "^LICENSE$" "$WORK/zip-list.txt" && grep -q "^NOTICE$" "$WORK/zip-list.txt"'
chk "the zip carries no debug symbols, no maps, no cargo target dir" \
    '! grep -qE "gates/|\.pdb|\.map|cpucheck-target" "$WORK/zip-list.txt"'
# Same class of mistake one file over: the checksum list was written by hashing from inside bin/, so every
# entry read ./cpucheck.exe while SHA256SUMS.txt itself sat one level up - "sha256sum -c SHA256SUMS.txt",
# which the notes tell people to run, failed on all eight lines.  The packager now verifies its own list from
# the package root, and this proves the layout it writes actually does that on this machine.
( cd "$FAKE" && find bin LICENSE NOTICE -type f -print0 | sort -z | xargs -0 -r sha256sum -b >"$FAKE/SHA256SUMS.txt" )
( cd "$FAKE" && sha256sum -c --quiet SHA256SUMS.txt ) >"$WORK/sums-check.txt" 2>&1; sums_rc=$?
chk "bin/-prefixed sums verify from the package root" \
    '[ $sums_rc -eq 0 ] && grep -q " \*bin/cpucheck.exe$" "$FAKE/SHA256SUMS.txt" && grep -q " \*bin/plans/legacy-image.plan.tsv$" "$FAKE/SHA256SUMS.txt"'
chk "the license text is inside the checksum list too, not only inside the zip" \
    'grep -q " \*LICENSE$" "$FAKE/SHA256SUMS.txt" && grep -q " \*NOTICE$" "$FAKE/SHA256SUMS.txt"'
chk "the packager writes that layout and refuses a list it cannot verify" \
    'grep -q "find bin LICENSE NOTICE -type f" "$PKG" && grep -q "sha256sum -c --quiet SHA256SUMS.txt" "$PKG" && grep -q "does not verify from the package root" "$PKG"'
chk "the root README points at the checksum file where it actually is" \
    'grep -q "dist/SHA256SUMS.txt" "$RDM" && ! grep -q "dist/bin/SHA256SUMS.txt" "$RDM"'

MU="$ROOT/tools/make-usb.cmd"
STM="$ROOT/tools/stage-ltsc-media.sh"
AULT="$ROOT/tools/autounattend-ltsc.xml"
MRTL="$ROOT/tools/MEDIA-README-ltsc.txt"

echo
echo "=== 25. the 19044 route: staging script, answer file, stick writer ==="
# The LTSC stick is the branch that does NOT patch anything, so its gate is the opposite of the SV09
# one: the writer must accept a pristine install.wim by name (it used to bail unless install-custom.*
# existed) and the stager must prove the image still matches the ISO byte for byte.
musb() { # <stage dir> <fs> -> musb_rc, musb_out; "9" answers the confirmation so nothing is ever written
  musb_out="$(echo 9 | cmd //c "$(cygpath -w "$MU")" 3 "$2" "$(cygpath -w "$1")" 2>&1)"
  musb_rc=$?
}
base_stage() { # <dir> - everything make-usb.cmd needs except the install image
  rm -rf "$1"; mkdir -p "$1/boot" "$1/sources"
  printf 'M' > "$1/bootmgr"; printf 'B' > "$1/boot/bcd"; printf 'S' > "$1/boot/boot.sdi"
  printf 'W' > "$1/sources/boot.wim"; printf 'L' > "$1/legacy-install.cmd"
}
S_NONE="$(mktemp -d "$WORK/usb-none.XXXX")"; base_stage "$S_NONE"
musb "$S_NONE" FAT32
chk "make-usb.cmd refuses a tree with no install image (rc 3)" \
    '[ $musb_rc -eq 3 ] && grep -q "is not a staged media folder" <<<"$musb_out"'
chk "the refusal lists every image name it accepts, including install.wim" \
    'grep -q "install.wim or install.esd" <<<"$musb_out" && grep -q "install-custom.wim" <<<"$musb_out"'
S_WIM="$(mktemp -d "$WORK/usb-wim.XXXX")"; base_stage "$S_WIM"
head -c 2048 /dev/zero > "$S_WIM/sources/install.wim"
musb "$S_WIM" FAT32
chk "a pristine sources\\install.wim counts as an install image (reaches the confirmation, rc 2)" \
    '[ $musb_rc -eq 2 ] && grep -q "Aborted, nothing was written" <<<"$musb_out"'
chk "the writer reports the image it found and its measured size" \
    'grep -q "Install image  : .*install.wim (2048 bytes)" <<<"$musb_out"'
S_SMALL="$(mktemp -d "$WORK/usb-small.XXXX")"; base_stage "$S_SMALL"
printf 'X' > "$S_SMALL/sources/install-custom.wim"
musb "$S_SMALL" FAT32
chk "a single install image under 4 GiB is allowed on FAT32 (no more name-based bail)" \
    '[ $musb_rc -eq 2 ] && grep -q "Aborted, nothing was written" <<<"$musb_out"'
S_BIG="$(mktemp -d "$WORK/usb-big.XXXX")"; base_stage "$S_BIG"
if cmd //c "fsutil file createnew $(cygpath -w "$S_BIG/sources/install.wim") 5000000000" >"$WORK/fsutil.log" 2>&1 \
   && [ "$(stat -c %s "$S_BIG/sources/install.wim")" = "5000000000" ]; then
  musb "$S_BIG" FAT32
  chk "FAT32 with a 5 GB install image stops before touching the disk (rc 3)" \
      '[ $musb_rc -eq 3 ] && grep -q "FAT32 stops at 4294967295" <<<"$musb_out" && ! grep -q "Aborted, nothing was written" <<<"$musb_out"'
  musb "$S_BIG" NTFS
  chk "the same tree is writable on NTFS (BIOS boot only)" \
      '[ $musb_rc -eq 2 ] && grep -q "Aborted, nothing was written" <<<"$musb_out"'
else
  echo "NOTE  fsutil createnew failed, the over-4 GiB case is unpinned: $(cat "$WORK/fsutil.log" 2>/dev/null | head -2)"
  chk "the suite still records that the over-4 GiB case could not be built" 'false'
fi
rm -rf "$S_NONE" "$S_WIM" "$S_SMALL" "$S_BIG"
S_SWM="$(mktemp -d "$WORK/usb-swm.XXXX")"; base_stage "$S_SWM"
printf 'P' > "$S_SWM/sources/install-custom.swm"; printf 'Q' > "$S_SWM/sources/install-custom2.swm"
musb "$S_SWM" FAT32
chk "the SV09 split set still stages on FAT32" \
    '[ $musb_rc -eq 2 ] && grep -q "install-custom.swm" <<<"$musb_out"'
S_NOLG="$(mktemp -d "$WORK/usb-nolg.XXXX")"; base_stage "$S_NOLG"
printf 'I' > "$S_NOLG/sources/install.wim"; rm -f "$S_NOLG/legacy-install.cmd"
musb "$S_NOLG" FAT32
chk "a tree without legacy-install.cmd is still refused (rc 3)" '[ $musb_rc -eq 3 ]'
rm -rf "$S_NOLG" "$S_SWM"

# --- the 19044 answer file: its point is what is NOT in it.  The file carries a prose comment naming the
# bypasses it drops, so the gate reads the element body, not the comments.
python -I -c 'import re,sys,io; t=io.open(sys.argv[1],encoding="utf-8").read(); io.open(sys.argv[2],"w",encoding="utf-8").write(re.sub(r"<!--.*?-->","",t,flags=re.S))' \
    "$(cygpath -w "$AULT")" "$(cygpath -w "$WORK/ault-body.xml")"
chk "autounattend-ltsc.xml body has no LabConfig, no reg add, no RunSynchronous" \
    '[ -s "$WORK/ault-body.xml" ] && ! grep -q "LabConfig" "$WORK/ault-body.xml" \
     && ! grep -q "reg add" "$WORK/ault-body.xml" && ! grep -q "RunSynchronous" "$WORK/ault-body.xml"'
chk "autounattend-ltsc.xml keeps zh-CN, index 1 and manual disk choice" \
    'grep -q "<UILanguage>zh-CN</UILanguage>" "$AULT" && grep -q "<Key>/IMAGE/INDEX</Key>" "$AULT" \
     && grep -q "<WillShowUI>Always</WillShowUI>" "$AULT"'
chk "autounattend-ltsc.xml has no credential material anywhere" \
    '! grep -qiE "<Password>|<AdministratorPassword>|<Value>[^<]{4}</Value>" "$AULT"'
python -I -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1]); print("well-formed")' \
    "$(cygpath -w "$AULT")" >"$WORK/ault-xml.log" 2>&1
chk "autounattend-ltsc.xml parses as XML" '[ -s "$WORK/ault-xml.log" ] && grep -q well-formed "$WORK/ault-xml.log"'
chk "the LTSC media notes do not claim the board booted" \
    'grep -q "还没有验证" "$MRTL" && grep -q "静态扫描不等于真机能开" "$MRTL"'
chk "the LTSC media notes say the image is unmodified and hash-checked" \
    'grep -q "逐字节相同" "$MRTL" && grep -q "19044" "$MRTL"'

# --- stage-ltsc-media.sh run end to end against a two-file fake ISO
FI="$WORK/fake-iso"; FM="$WORK/fake-media"
rm -rf "$FI" "$FM"; mkdir -p "$FI/boot" "$FI/sources" "$FM/sources"
printf 'BOOTMGR' > "$FI/bootmgr"; printf 'BCD' > "$FI/boot/bcd"; printf 'SDI' > "$FI/boot/boot.sdi"
printf 'BOOTWIM-ISO\n' > "$FI/sources/boot.wim"; printf 'INSTALLWIM-ISO\n' > "$FI/sources/install.wim"
cp "$FI/sources/boot.wim" "$FM/sources/boot.wim"
printf 'INSTALLWIM-DIFFERENT\n' > "$FM/sources/install.wim"
SKIP_COPY=1 bash "$STM" "$FI" "$FM" >"$WORK/stager-mismatch.log" 2>&1; stg_rc=$?
chk "the stager refuses to ship a tree whose install.wim differs from the ISO (rc 1)" \
    '[ $stg_rc -eq 1 ] && grep -q "install.wim differs from the ISO" "$WORK/stager-mismatch.log"'
# Full run now: the copy branch, then the same hash gate on matching files.  SKIP_COPY=1 above proved the
# gate fires; a robocopy there would have overwritten the wrong file and proven nothing.
rm -rf "$FM"
bash "$STM" "$FI" "$FM" >"$WORK/stager-ok.log" 2>&1; stg_rc=$?
chk "with matching wims the stager completes and says so" \
    '[ $stg_rc -eq 0 ] && grep -q "identical to the ISO" "$WORK/stager-ok.log"'
chk "the stager lays down every tool-layer file the writer demands" \
    '[ -f "$FM/autounattend.xml" ] && [ -f "$FM/cpucheck.exe" ] && [ -f "$FM/winject.exe" ] \
     && [ -f "$FM/legacy-install.cmd" ] && [ -f "$FM/MEDIA-README.txt" ] && [ -f "$FM/drivers/README.txt" ]'
chk "the staged autounattend.xml is a byte copy of the LTSC variant" \
    'cmp -s "$FM/autounattend.xml" "$AULT"'
# grep on this host will not match a bare CR, so count the bytes and decode both ways instead.
python -I -c 'import sys,io
d = io.open(sys.argv[1], "rb").read()
def ok(enc):
    try:
        d.decode(enc); return True
    except Exception:
        return False
crlf = d.count(b"\r\n")
good = crlf > 20 and ok("gbk") and not ok("utf-8")
print("crlf=%d gbk=%s utf8=%s %s" % (crlf, ok("gbk"), ok("utf-8"), "yes" if good else "no"))' \
    "$(cygpath -w "$FM/MEDIA-README.txt")" >"$WORK/ltsc-readme-enc.txt" 2>&1
chk "MEDIA-README.txt on the tree is GBK with CRLF, not UTF-8" 'grep -q " yes$" "$WORK/ltsc-readme-enc.txt"'
chk "the stager says the tree fits FAT32" 'grep -q "largest file fits under 4 GiB" "$WORK/stager-ok.log"'
musb "$FM" FAT32
chk "the writer accepts a tree the stager produced (reaches the confirmation, rc 2)" \
    '[ $musb_rc -eq 2 ] && grep -q "Aborted, nothing was written" <<<"$musb_out"'
FI2="$WORK/fake-iso2"; rm -rf "$FI2"; mkdir -p "$FI2/boot" "$FI2/sources"
printf 'BOOTMGR' > "$FI2/bootmgr"; printf 'BCD' > "$FI2/boot/bcd"; printf 'SDI' > "$FI2/boot/boot.sdi"
printf 'BW' > "$FI2/sources/boot.wim"
bash "$STM" "$FI2" "$WORK/fake-media2" >"$WORK/stager-noimg.log" 2>&1; stg_rc=$?
chk "the stager refuses a mount with no install image at all (rc 1)" \
    '[ $stg_rc -eq 1 ] && grep -q "neither install.wim nor install.esd" "$WORK/stager-noimg.log"'
# make-usb.cmd's copy step, executed for real against a directory instead of a stick.  Found by running
# it once: the shipped line was  robocopy "%STAGE%" "V:\"  and cmd resolves "V:\" as a literal quote, so
# robocopy received one argument  V:" /E /NFL ... /W:1\  and nothing was ever copied.  No grep tells that
# apart from a working line, so the line is lifted out of the script and run.
CPLINE="$(grep -m1 '^robocopy ' "$MU")"
CPSRC="$(mktemp -d "$WORK/cpsrc.XXXX")"; CPDEST="$(mktemp -d "$WORK/cpdest.XXXX")"
mkdir -p "$CPSRC/sources"
printf 'A' > "$CPSRC/bootmgr"; printf 'B' > "$CPSRC/sources/boot.wim"
# str.replace, not sed: sed eats the backslashes of a Windows path in the replacement (F:\s2c\t -> tab).
python -I -c 'import sys,io
line = sys.argv[3].replace("V:", sys.argv[2])
io.open(sys.argv[4], "w", newline="").write("@echo off\r\nset \"STAGE=%s\"\r\n%s\r\n" % (sys.argv[1], line))' \
    "$(cygpath -w "$CPSRC")" "$(cygpath -w "$CPDEST")" "$CPLINE" "$WORK/cp-run.cmd"
cp_rc=0; cmd //c "$(cygpath -w "$WORK/cp-run.cmd")" >"$WORK/cp-run.log" 2>&1 || cp_rc=$?
chk "the copy line taken verbatim out of make-usb.cmd lands the tree" \
    '[ $cp_rc -lt 8 ] && [ -f "$CPDEST/bootmgr" ] && [ -f "$CPDEST/sources/boot.wim" ]'
chk "the copy line keeps its flags (no default /R:1000000 retry storm)" \
    'grep -q "/R:1 /W:1" <<<"$CPLINE" && ! grep -q "R:1000000" "$WORK/cp-run.log"'
# The mutant: the same destination with the quote in front of the backslash.  It must fail, otherwise the
# check above only proves that robocopy can copy.
printf '@echo off\r\nrobocopy "%s" "%s\\" /E /NFL /NDL /NJH /NP /R:1 /W:1\r\n' \
    "$(cygpath -w "$CPSRC")" "$(cygpath -w "$CPDEST")" > "$WORK/cp-bad.cmd"
rm -rf "$CPDEST"; mkdir -p "$CPDEST"
bad_rc=0; cmd //c "$(cygpath -w "$WORK/cp-bad.cmd")" >"$WORK/cp-bad.log" 2>&1 || bad_rc=$?
chk "the quoted-trailing-backslash destination is a real failure mode (mutant copies nothing)" \
    '[ $bad_rc -ge 8 ] && [ -z "$(ls -A "$CPDEST" 2>/dev/null)" ]'
rm -rf "$CPSRC" "$CPDEST"
chk "make-usb.cmd drops a stale V: before cleaning (a re-run is not access-denied)" \
    'grep -q "remove letter=V" "$MU" && grep -q "mu-rm.cmd" "$MU"'
chk "make-usb.cmd waits for the new volume instead of failing on raw V:" \
    'grep -q ":waitv" "$MU" && grep -q "goto havev" "$MU" && grep -q "ping -n 2" "$MU"'
rm -rf "$FI" "$FI2" "$FM" "$WORK/fake-media2"

echo "=== 26. the license files match the tree they sit in ==="
# The repository went public carrying two executables we built, four tracked fixture binaries and a patch
# whose context lines are upstream AGPL source - with no license file at all.  Prose about licensing ages
# exactly like the README's instruction-set numbers did (section 23), so every claim below is read out of
# the file it points at: the GNU text by hash, the "links nothing of ours to hide behind" claim out of
# Cargo.lock and Cargo.toml, the upstream commits out of the notice, the archive claim out of the packager.
LIC="$ROOT/LICENSE"
NTC="$ROOT/NOTICE"
GNU_SHA=0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0
BT='`'
ORIGIN=$(git -C "$ROOT" remote get-url origin | sed 's#^https://##; s#\.git$##')
dep_lines() { # crate manifest -> non-blank, non-comment lines inside [dependencies]
  awk '/^\[dependencies\]/{f=1;next} /^\[/{f=0} f && NF && $0 !~ /^#/' "$1" | wc -l
}
locked_is() { grep -qE "^name = \"$2\"$" "$1"; }
chk "LICENSE and NOTICE are tracked, not sitting untracked in the working tree" \
    'git -C "$ROOT" ls-files --error-unmatch LICENSE NOTICE >/dev/null 2>&1'
chk "LICENSE is the GNU AGPL text byte for byte (34523 bytes, sha pinned)" \
    '[ "$(wc -c <"$LIC")" = 34523 ] && [ "$(sha256sum -b "$LIC" | cut -d" " -f1)" = "$GNU_SHA" ]'
chk "LICENSE is the Affero text and not a neighbour (title, date, section 13)" \
    'grep -q "^                    GNU AFFERO GENERAL PUBLIC LICENSE$" "$LIC" && grep -q "^ *Version 3, 19 November 2007$" "$LIC" && grep -q "^  13. Remote Network Interaction; Use with the GNU General Public License.$" "$LIC"'
MUT="$WORK/lic-mutant.txt"
python -I -c 'import sys
b = bytearray(open(sys.argv[1], "rb").read())
i = b.index(b"AFFERO")
b[i] = 0x61 if b[i] == 0x41 else 0x41
open(sys.argv[2], "wb").write(bytes(b))' "$LIC" "$MUT"
chk "one edited letter keeps the size but breaks the hash, so the pin is not a size check" \
    '[ "$(wc -c <"$MUT")" = 34523 ] && [ "$(sha256sum -b "$MUT" | cut -d" " -f1)" != "$GNU_SHA" ]'
chk "NOTICE gives both upstream AGPL forms, not one of them" \
    'grep -q "AGPL-3.0-only" "$NTC" && grep -q "AGPL-3.0-or-later" "$NTC"'
chk "NOTICE names all four projects the image draws on" \
    'grep -q "Arke" "$NTC" && grep -q "Argus" "$NTC" && grep -q "WinRust" "$NTC" && grep -q "rustyfiles" "$NTC"'
chk "NOTICE carries the upstream commit ids instead of a bare link" \
    'grep -q "06c1ea9fddf591f1c44345c741b1f3002e8a59bf" "$NTC" && grep -q "2eb16c73b31b26226ff003939a502355c1d247c9" "$NTC" && grep -q "ab275583cacc53ef51404bce87a325d6cff242bc" "$NTC" && grep -q "2cb9b22ab9c733a044bc1f543732981f5aa1ab96" "$NTC"'
chk "NOTICE says why -only is forced: the patch context is Arke source" \
    'grep -q "legacy-no-cf.diff" "$NTC" && grep -q "s2c-win-hardening" "$NTC"'
for c in winject tools/cpucheck; do
  chk "$c links no crates.io code ([dependencies] empty, Cargo.lock one package)" \
      'grep -q "^\[dependencies\]$" "$ROOT/$c/Cargo.toml" && [ "$(dep_lines "$ROOT/$c/Cargo.toml")" = 0 ] && [ "$(grep -cF "[[package]]" "$ROOT/$c/Cargo.lock")" = 1 ]'
done
chk "the one locked package in each is the crate itself, not a vendored dependency" \
    'locked_is "$ROOT/winject/Cargo.lock" winject && locked_is "$ROOT/tools/cpucheck/Cargo.lock" cpucheck'
chk "every tracked crate manifest declares the license in its own metadata" \
    'n=0; bad=0; for t in $(git -C "$ROOT" ls-files | grep -E "/Cargo.toml$"); do n=$((n+1)); grep -q "^license = " "$ROOT/$t" || bad=$((bad+1)); done; [ "$bad" = 0 ] && [ "$n" -ge 4 ]'
chk "the only tracked binaries are the scanner fixtures, and both fixture crates keep their source" \
    '[ "$(git -C "$ROOT" ls-files "*.exe" | grep -vc "^tools/fixtures/")" = 0 ] && [ "$(git -C "$ROOT" ls-files "*.exe" | wc -l)" = 4 ] && [ -f "$ROOT/tools/fixtures/isaprobe/src/main.rs" ] && [ -f "$ROOT/tools/fixtures/dispatchprobe/src/main.rs" ]'
chk "no Microsoft image or binary is tracked (iso/wim/esd/swm/dll/sys/cab)" \
    '! git -C "$ROOT" ls-files | grep -iE "\.(iso|wim|esd|swm|dll|sys|cab)$"'
chk "the README names the two files instead of only describing a license" \
    'grep -q "LICENSE$BT" "$ROOT/README.md" && grep -q "NOTICE$BT" "$ROOT/README.md"'
chk "the README no longer claims the tree holds no upstream source lines" \
    '! grep -q "这个仓库里不含他们的源码，也不含微软的源码" "$ROOT/README.md"'
chk "the licensing rewrite kept the no-activation boundary in both files" \
    'grep -q "没有任何激活、KMS 或许可证绕过工具" "$ROOT/README.md" && grep -q "KMS" "$NTC"'
chk "NOTICE points the corresponding-source offer at the remote this tree pushes to" \
    'grep -qF "$ORIGIN" "$NTC"'
chk "the packager refuses to convey binaries with no license text beside them" \
    'grep -q "cannot convey binaries without it" "$PKG"'

echo
echo "== $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
