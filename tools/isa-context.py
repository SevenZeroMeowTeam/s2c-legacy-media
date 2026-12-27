#!/usr/bin/env python3
"""isa-context.py - show what surrounds the instruction sites isa-check.py reported.

isa-check.py counts encodings a K10 cannot decode and asks "is this behind a CPUID probe".
That question is answerable for a Rust user-mode binary, whose SIMD dispatchers really do run
CPUID inline.  It is the wrong question for ntoskrnl.exe and win32kbase.sys: the Windows kernel
caches feature bits in the KeFeatureBits global and dispatches on a `test`/`bt` + branch, so a
call-graph walk from CPUID finds nothing and every site looks ungated.

This tool therefore stops short of a verdict and prints evidence instead: for each reported
address, the enclosing .pdata function, and the disassembly from that function's entry up to and
past the site, annotated with the feature-probing instructions seen on the way.  A human (or a
later note in docs/LEGACY-BUILD-PLAN.md) then decides whether the site sits in a dispatched
backend or on a straight-line path.

Usage:
    python -I tools/isa-context.py PE --from-json work/isa_19044.json [--cat SSE4.1] [--max N]
    python -I tools/isa-context.py PE --va 0x134c73 [--window 24]
Exit code is 0 unless nothing matched, so it is safe to chain after the gate.
"""
import bisect
import importlib.util
import json
import os
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, CS_MODE_32, Cs  # noqa: E402

# isa-check.py has a hyphen in its name, so it cannot be imported the usual way.  Reuse it by
# path rather than copying its classifier - two copies of the byte rules is how the AES blind
# spot happened in the first place.
_spec = importlib.util.spec_from_file_location(
    'isa_check', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'isa-check.py'))
isa_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(isa_check)
pe_sections, rva_to_off, functions, classify = (isa_check.pe_sections, isa_check.rva_to_off,
                                               isa_check.functions, isa_check.classify)

# Instructions that mean "this code checked the CPU before getting here".
PROBE = ('cpuid', 'xgetbv', 'test', 'bt', 'and', 'cmp')


def sites(path):
    data = open(path, 'rb').read()
    machine, dirs, secs = pe_sections(data)
    mode = CS_MODE_64 if machine == 0x8664 else CS_MODE_32
    funcs = functions(data, dirs, secs)
    starts = [f[0] for f in funcs]
    ends = [f[1] for f in funcs]
    md = Cs(CS_ARCH_X86, mode)
    md.detail = True
    out = []

    def enclosing(va):
        k = bisect.bisect_right(starts, va) - 1
        if k >= 0 and starts[k] <= va < ends[k]:
            return funcs[k]
        return None

    for s in secs:
        if not (s['chars'] & 0x20000000) or s['rsz'] == 0:
            continue
        pos, stop = s['ro'], s['ro'] + s['rsz']
        while pos < stop:
            base = s['va'] + (pos - s['ro'])
            nxt = pos
            buf = []
            for ins in md.disasm(data[pos:stop], base):
                cat = classify(ins)
                addr = ins.address
                nxt = pos + (ins.address - base) + len(ins.bytes)
                if cat in ('safe',):
                    continue
                fn = enclosing(addr)
                buf.append((cat, addr, fn))
            for cat, addr, fn in buf:
                out.append({'cat': cat, 'va': addr, 'func': fn})
            if nxt >= stop:
                break
            pos = max(nxt, pos + 1)
    return data, secs, mode, out, enclosing


def annotate(path, want_cats, max_sites, window):
    data, secs, mode, found, enclosing = sites(path)
    md = Cs(CS_ARCH_X86, mode)
    want = set(want_cats) if want_cats else None
    shown = 0
    for hit in found:
        if want and hit['cat'] not in want:
            continue
        if shown >= max_sites:
            print('  ... capped at %d sites for this file' % max_sites)
            break
        shown += 1
        print('== %s  %s at 0x%x' % (os.path.basename(path), hit['cat'], hit['va']))
        fn = hit['func']
        if fn is None:
            print('   not inside any .pdata function - probably a thunk, packer stub, or data')
            continue
        print('   function 0x%x - 0x%x (%d bytes)' % (fn[0], fn[1], fn[1] - fn[0]))
        off = rva_to_off(secs, fn[0])
        if off is None:
            print('   cannot map function entry to a file offset')
            continue
        probes = []
        reached = False
        n = 0
        for ins in md.disasm(data[off:off + (fn[1] - fn[0])], fn[0]):
            n += 1
            if ins.mnemonic in PROBE and (ins.address - fn[0]) < (hit['va'] - fn[0]):
                if len(probes) < 6:
                    probes.append('%s %s' % (ins.mnemonic, ins.op_str))
            if ins.address == hit['va']:
                reached = True
                break
            if n > window * 40:
                break
        print('   entry is %d instructions before the site; feature probes seen on the way: %s'
              % (n, '; '.join(probes) if probes else 'none'))
        lo = max(fn[0], hit['va'] - 16)
        o = rva_to_off(secs, lo)
        print('   around the site:')
        marked = False
        for ins in md.disasm(data[o:o + 64], lo):
            mark = ''
            if ins.address == hit['va']:
                mark = '  <== faults on K10'
                marked = True
            print('      %x  %-14s %s%s' % (ins.address, ins.bytes.hex()[:14],
                                            (ins.mnemonic + ' ' + ins.op_str).strip()[:46], mark))
            if ins.address >= hit['va']:
                break
        if not marked:
            # The reported address came from a resynced sweep, so a fixed window that starts
            # 16 bytes earlier can walk into it as data and never land on it.  Say so instead
            # of quietly printing an unlabelled stretch of bytes.
            print('   note: window ended at a different boundary, the site itself was not '
                  'reached - it is still a faulting encoding, this listing is just not aligned to it')
        print()
    return shown


def main(argv):
    args = list(argv)
    if not args:
        print(__doc__)
        return 2
    path = args[0]
    rest = args[1:]
    want, cap, window = None, 40, 24
    i = 0
    while i < len(rest):
        if rest[i] == '--cat':
            want = (want or []) + [rest[i + 1]]
            i += 2
        elif rest[i] == '--max':
            cap = int(rest[i + 1])
            i += 2
        elif rest[i] == '--window':
            window = int(rest[i + 1])
            i += 2
        elif rest[i] == '--from-json':
            # Accepted for chaining convenience; the site list is recomputed from the binary so
            # the disassembly here cannot disagree with the scan.
            i += 2
        else:
            print('ignoring %s' % rest[i])
            i += 1
    shown = annotate(path, want, cap, window)
    if not shown:
        print('no matching sites in %s' % path)
    return 0 if shown else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
