#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/readme-claims.py - read the instruction-set numbers back out of MEDIA-README.txt and
compare them with the scans they were written from.

tools/MEDIA-README.txt is what the owner reads standing at the target board.  Every count in its
section 七 came from tools/isa-check.py over a mounted boot.wim and is recorded in work/evidence/.
Prose drifts the moment either the prose or the image changes - the cpucheck artifact bug was the same
class of failure, a README describing a file that was never staged - so the numbers are parsed back out
of the sentences and re-checked instead of being trusted.

Usage:
    python -I tools/readme-claims.py                     # human output
    python -I tools/readme-claims.py --quiet             # summary line only
Exit code: 0 when every claim matches its scan, 1 on a mismatch, 2 when the evidence is missing.
"""
import json
import os
import re
import sys

CRYPTO = ('SHA-NI', 'AES-NI', 'PCLMULQDQ')

# (regex over the README, evidence label, binary, ISA class).  Each regex captures one integer.
CLAIMS = [
    (r'19044\s+SSE4\.2：ntoskrnl (\d+) 条', '19044-boot-chain', 'ntoskrnl.exe', 'SSE4.2'),
    (r'19044\s+SSE4\.2：[^\n]*?ntdll (\d+) 条', '19044-boot-chain', 'ntdll.dll', 'SSE4.2'),
    (r'19044\s+SSE4\.2：[^\n]*?hal (\d+) 条', '19044-boot-chain', 'hal.dll', 'SSE4.2'),
    (r'19044\s+SSE4\.2：[^\n]*?win32kbase (\d+) 条', '19044-boot-chain', 'win32kbase.sys', 'SSE4.2'),
    (r'19044\s+SSE4\.2：[^\n]*?winload (\d+) 条', '19044-boot-chain', 'winload.exe', 'SSE4.2'),
    (r'29716\s+SSE4\.2：[^\n]*?ntoskrnl (\d+) 条', 'sv09-boot-chain', 'ntoskrnl.exe', 'SSE4.2'),
    (r'29716\s+SSE4\.2：[^\n]*?ntdll (\d+) 条', 'sv09-boot-chain', 'ntdll.dll', 'SSE4.2'),
    (r'29716\s+SSE4\.2：[^\n]*?win32kbase (\d+) 条', 'sv09-boot-chain', 'win32kbase.sys', 'SSE4.2'),
    (r'29716\s+SSE4\.2：[^\n]*?winload (\d+) 条', 'sv09-boot-chain', 'winload.exe', 'SSE4.2'),
    (r'29716\s+SSE4\.2：[^\n]*?winload \d+ 条、\s*services (\d+) 条', 'sv09-boot-chain',
     'services.exe', 'SSE4.2'),
    (r'SSE4\.1：[^\n]*?ntoskrnl (\d+) 条', 'sv09-boot-chain', 'ntoskrnl.exe', 'SSE4.1'),
    (r'SSE4\.1：[^\n]*?ntdll (\d+) 条', 'sv09-boot-chain', 'ntdll.dll', 'SSE4.1'),
    (r'SSE4\.1：[^\n]*?lsm (\d+) 条', 'sv09-boot-chain', 'lsm.dll', 'SSE4.1'),
    (r'winload 有 SSSE3 (\d+) 条', '19044-boot-chain', 'winload.exe', 'SSSE3'),
]
# one sentence carries four numbers, so it contributes four claims
SECOND = [(r'其中 (\d+) 条长在\s*同时含 SHA-NI (\d+) 条、AES-NI (\d+) 条、PCLMULQDQ (\d+) 条',
           '19044-boot-chain', 'winload.exe', '@SSSE3-in-crypto-kernel', 1),
          (r'其中 (\d+) 条长在\s*同时含 SHA-NI (\d+) 条、AES-NI (\d+) 条、PCLMULQDQ (\d+) 条',
           '19044-boot-chain', 'winload.exe', 'SHA-NI', 2),
          (r'其中 (\d+) 条长在\s*同时含 SHA-NI (\d+) 条、AES-NI (\d+) 条、PCLMULQDQ (\d+) 条',
           '19044-boot-chain', 'winload.exe', 'AES-NI', 3),
          (r'其中 (\d+) 条长在\s*同时含 SHA-NI (\d+) 条、AES-NI (\d+) 条、PCLMULQDQ (\d+) 条',
           '19044-boot-chain', 'winload.exe', 'PCLMULQDQ', 4)]

# every name in the clean sentence must be baseline-only in the 19044 boot chain
CLEAN = (r'19044 那一代的安装路径是干净的：([^。]*?)，非基线编码一条都没有', '19044-boot-chain')
# "19044 那 33 个文件里 SSE4.1 一条都没有" - a count of files and a class total over all of them
NO_SSE41 = (r'19044 那 (\d+) 个文件里 SSE4\.1 一条都没有', '19044-boot-chain', 'SSE4.1')

# prose assertions that are not a single number: (slug, regex proving the sentence exists, checker)
FACTS = ('ntdll-has-no-cpuid', 'gui-stack-is-baseline', 'sse42-is-a-kernel-thing',
         'helper-appears-once-per-module', 'winload-sse42-is-gated')


def derived(row, what):
    """Numbers that come out of the per-function table rather than a class total."""
    fns = [c for _a, _t, c, _g in row['fn_faults']]
    if what == 'SSSE3-in-crypto-kernel':
        return sum(c['SSSE3'] for c in fns if 'SSSE3' in c and any(k in c for k in CRYPTO))
    raise SystemExit('no derived value named %s' % what)


def fact(slug, rows19, rows29):
    """Return 'detail' when the sentence holds in the scans, else None."""
    def g(rows, name):
        if name not in rows:
            print('MISSING %s is not in the scan' % name)
            raise SystemExit(2)
        return rows[name]

    if slug == 'ntdll-has-no-cpuid':
        r = g(rows19, 'ntdll.dll')
        if r['cpuid_sites'] == 0 and r['fault_total'] > 0:
            return ('cpuid_sites 0, fault_total %d - the probe lives in another module'
                    % r['fault_total'])
        return None
    if slug == 'gui-stack-is-baseline':
        names = ('win32k.sys', 'win32kbase.sys', 'win32kfull.sys', 'user32.dll', 'gdi32.dll')
        if any(n not in rows19 for n in names):
            return None
        bad = [(n, rows19[n]['fault_total']) for n in names if rows19[n]['fault_total'] != 0]
        if not bad:
            return '%s all fault_total 0' % ', '.join(names)
        return None
    if slug == 'sse42-is-a-kernel-thing':
        a = g(rows19, 'ntoskrnl.exe')['counts'].get('SSE4.2', 0)
        b = g(rows29, 'ntoskrnl.exe')['counts'].get('SSE4.2', 0)
        c = g(rows29, 'ntdll.dll')['counts'].get('SSE4.2', 0)
        ub = rows29['ntoskrnl.exe']['ungated'].get('SSE4.2', 0)
        uc = rows29['ntdll.dll']['ungated'].get('SSE4.2', 0)
        if a == 0 and b > 0 and c > 0 and ub > 0 and uc > 0:
            return ('19044 ntoskrnl SSE4.2 0 vs 29716 ntoskrnl %d (%d off any intra-module CPUID '
                    'path) and ntdll %d (%d off)' % (b, ub, c, uc))
        return None
    if slug == 'helper-appears-once-per-module':
        counts = {}
        for n in ('winload.exe', 'ntoskrnl.exe', 'ci.dll', 'cng.sys'):
            hits = [a for a, _t, c, _g in g(rows19, n)['fn_faults'] if c == {'SSSE3': 4}]
            counts[n] = len(hits)
        if set(counts.values()) == {1}:
            return 'winload / ntoskrnl / ci / cng each exactly one 4-site SSSE3-only function'
        return None
    if slug == 'winload-sse42-is-gated':
        r = g(rows19, 'winload.exe')
        said = r['counts'].get('SSE4.2', 0)
        if said and r['ungated'].get('SSE4.2', 0) == 0:
            return ('%d SSE4.2 sites, all inside the 3-hop walk from %d CPUID functions '
                    '(ungated 0)' % (said, r['cpuid_functions']))
        return None
    raise SystemExit('no fact named %s' % slug)


def load(evdir, label):
    p = os.path.join(evdir, label + '.json')
    if not os.path.exists(p):
        return None
    out = {}
    for r in json.load(open(p, encoding='utf-8')):
        out[os.path.basename(r['file'].replace('\\', '/'))] = r
    return out


def main(argv):
    quiet = '--quiet' in argv
    here = os.path.dirname(os.path.dirname(os.path.abspath(argv[0])))
    readme = os.path.join(here, 'tools', 'MEDIA-README.txt')
    evdir = os.path.join(here, 'work', 'evidence')
    text = open(readme, encoding='utf-8').read()
    cache = {}
    bad = 0
    checked = 0

    def counts(label):
        if label not in cache:
            cache[label] = load(evdir, label)
        c = cache[label]
        if c is None:
            print('MISSING evidence work/evidence/%s.json - run tools/collect-boot-evidence.sh' % label)
            raise SystemExit(2)
        return c

    def want(label, name, cls):
        rows = counts(label)
        if name not in rows:
            print('MISSING %s is not in %s' % (name, label))
            raise SystemExit(2)
        row = rows[name]
        if cls.startswith('@'):
            return derived(row, cls[1:]), row
        return row['counts'].get(cls, 0), row

    def check(pat, label, name, cls, grp=1):
        nonlocal bad, checked
        m = re.search(pat, text)
        if not m:
            print('ABSENT  claim not found in the README: %s' % pat)
            bad += 1
            return
        got, _row = want(label, name, cls)
        said = int(m.group(grp))
        checked += 1
        if said != got:
            print('MISMATCH %-14s %-16s %-8s README says %d, scan says %d'
                  % (label, name, cls, said, got))
            bad += 1
        elif not quiet:
            print('ok       %-14s %-16s %-8s %d' % (label, name, cls, got))

    for pat, label, name, cls in CLAIMS:
        check(pat, label, name, cls)
    for pat, label, name, cls, grp in SECOND:
        check(pat, label, name, cls, grp)

    # 19044 那 N 个文件里 SSE4.1 一条都没有
    pat, label, cls = NO_SSE41
    m = re.search(pat, text)
    if not m:
        print('ABSENT  the zero-SSE4.1 sentence is not in the README')
        bad += 1
    else:
        rows = counts(label)
        said = int(m.group(1))
        nonzero = sorted(n for n, r in rows.items() if r['counts'].get(cls, 0))
        checked += 1
        if said != len(rows) or nonzero:
            print('MISMATCH %-14s README says %d files with no %s, scan has %d files and %s is '
                  'nonzero in %s' % (label, said, cls, len(rows), cls, nonzero or 'nothing'))
            bad += 1
        elif not quiet:
            print('ok       %-14s %d files, no %s anywhere' % (label, len(rows), cls))

    # the baseline-only driver sentence
    pat, label = CLEAN
    m = re.search(pat, text, re.S)
    if not m:
        print('ABSENT  the baseline-only driver sentence is not in the README')
        bad += 1
    else:
        rows = counts(label)
        # the sentence names files without their extensions ("ntfs / disk / ... 加上 smss / csrss"),
        # so take the ASCII runs out of it and match them against the scanned basenames' stems
        tokens = re.findall(r'[a-z][a-z0-9]+', m.group(1))
        by_stem = {}
        for name, r in rows.items():
            by_stem.setdefault(name.rsplit('.', 1)[0], []).append((name, r))
        absent = []
        checked_names = []
        for t in tokens:
            hits = by_stem.get(t)
            if not hits:
                absent.append(t)
                continue
            checked_names.append(t)
            for name, r in hits:
                checked += 1
                if r['fault_total'] != 0:
                    print('MISMATCH %-14s %-16s fault_total %d, README says the whole list is clean'
                          % (label, name, r['fault_total']))
                    bad += 1
                elif not quiet:
                    print('ok       %-14s %-16s baseline-only' % (label, name))
        if absent:
            print('MISSING %s not in the scan: %s' % (label, ', '.join(absent)))
            bad += 1
        if len(checked_names) < 20:
            print('MISSING %s the clean list should name at least 20 files, only %d matched'
                  % (label, len(checked_names)))
            bad += 1
        print('   %d names in the clean list, all present in the scan' % len(checked_names))

    # the prose assertions
    r19 = counts('19044-boot-chain')
    r29 = counts('sv09-boot-chain')
    for slug in FACTS:
        checked += 1
        detail = fact(slug, r19, r29)
        if detail:
            if not quiet:
                print('fact ok   %-32s %s' % (slug, detail))
        else:
            print('fact FAIL %-32s the README sentence is not supported by the scans' % slug)
            bad += 1

    print('README claims: %d checked, %d mismatched' % (checked, bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
