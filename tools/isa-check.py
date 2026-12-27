#!/usr/bin/env python3
"""isa-check.py - report which x86 instructions in a PE would fault on an old CPU.

Written for the AMD Phenom II X4 955 (K10 / "Deneb") target board: that CPU has
MMX, SSE, SSE2, SSE3, SSE4a, POPCNT and LZCNT, but no SSSE3, no SSE4.1, no SSE4.2,
no AVX, no AES-NI and no BMI1/BMI2.  SSSE3 is the easy one to miss: Intel shipped it with Core 2
and AMD only with Bulldozer, so a K10 has SSE3 and SSE4a while #UD-ing on pshufb.  So the interesting question for a shipped binary is
not "does it use SSE2" (fine) but "does it execute an instruction the K10 cannot
decode".

Non-baseline encodings are grouped by what happens on K10:
  fault  - SSSE3, SSE4.1, SSE4.2, SHA-NI, PCLMULQDQ (0F 38 C8-CD), legacy AES-NI (66 0F 38 DB-DF), MOVBE,
           RDRAND/RDSEED, and any VEX/EVEX form (AVX, AVX2, AVX-512, AES, BMI).
  alias  - TZCNT (F3 0F BC).  K10 ignores the F3 prefix and runs BSF, so no fault,
           but BSF leaves the destination undefined when the source is 0 while
           TZCNT returns the source.  Correctness hazard, not a crash.
  gated  - XSAVE family: would fault, but std only reaches it after testing
           CPUID.1:ECX.OSXSAVE, so it is reported without counting as a fault.
  safe   - POPCNT, LZCNT: native on K10 (AMD ABM).

Reachability matters as much as the count.  Rust dispatches a SIMD backend by
running CPUID in one function and calling a function pointer elsewhere, so an AVX
kernel never contains CPUID itself.  This tool therefore walks the x64 call graph
outward from every CPUID-bearing function (following direct `call` targets through
the .pdata function table) and reports how much faulting code is reachable from a
probe.  That approximates "only runs when the CPU says so"; it is not a proof,
because an indirect call through a jump table is invisible here.

Usage:
    python -I tools/isa-check.py FILE [FILE ...]        # human report
    python -I tools/isa-check.py --json out.json FILES  # machine readable
    python -I tools/isa-check.py --json out.json --emit-edges FILES   # also dump the direct call
                                                       # graph as [caller, call site, callee]
Disassembly restarts at the next byte whenever capstone stops on something it cannot
decode (jump tables, string pools, ColdPatching padding), and a scan that exhausts the
resync budget is reported as incomplete rather than clean.

Exit code: 0 when no *unreachable* faulting instruction was found and the scan finished,
1 otherwise, 2 on a usage error - so it can gate a rebuild for the legacy board.
"""
import bisect
import json
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

# K10 has none of these.  Mnemonics as capstone prints them.
SSE41 = {
    # The blend family is SSE4.1 and is easy to miss because it is scalar-ish float, not packed:
    # 66 0F 38 0C/0D (blendps/pd, imm form) and 66 0F 38 0F/14 (blendvpd/vps, mask in xmm0).
    'blendps', 'blendpd', 'blendvps', 'blendvpd',
    'pextrb', 'pextrd', 'pextrq', 'pinsrb', 'pinsrd', 'pinsrq', 'ptest',
    'pblendvb', 'pblendps', 'pblendpd', 'pblendw', 'pminsb', 'pminuw',
    'pminud', 'pminsd', 'pmaxsb', 'pmaxuw', 'pmaxud', 'pmaxsd', 'pcmpeqq',
    'phminposuw', 'pmulld', 'packusdw', 'dpps', 'dppd', 'mpsadbw', 'insertps',
    'roundps', 'roundpd', 'roundss', 'roundsd',
    'pmovsxbw', 'pmovsxbd', 'pmovsxbq', 'pmovsxwd', 'pmovsxwq', 'pmovsxdq',
    'pmovzxbw', 'pmovzxbd', 'pmovzxbq', 'pmovzxwd', 'pmovzxwq', 'pmovzxdq',
}
SSE42 = {'pcmpistri', 'pcmpistrm', 'pcmpgtq', 'crc32'}
# SSSE3 (0F 38 / 0F 3A forms).  K10 has SSE3 and SSE4a but not these, so they fault exactly like
# an SSE4.1 instruction does.  Only Bulldozer (2011) and later AMD parts have them.
SSSE3 = {'pshufb', 'palignr', 'phaddw', 'phaddd', 'phaddsw', 'phsubw', 'phsubd', 'phsubsw',
         'pmaddubsw', 'pmulhrsw', 'pabsb', 'pabsw', 'pabsd', 'psignb', 'psignw', 'psignd'}
BMI = {'andn', 'bextr', 'blsr', 'blsi', 'blsmsk', 'tzmsk', 'bzhi', 'pdep', 'pext',
       'shlx', 'sarx', 'shrx', 'mulx', 'rorx'}
AES = {'aesenc', 'aesenclast', 'aesdec', 'aesdeclast', 'aesimc'}
# Carry-less multiply, 66 0F 3A 44 /r ib.  Not an AES mnemonic, so it needs its own entry: a K10
# has neither AES nor PCLMUL (both arrived on Westmere), and crc32fast's folding hash uses this
# form for its non-VEX path.  The VEX form has a different mnemonic (vpclmulqdq) and is caught by
# the prefix test below.
PCLMUL = {'pclmulqdq'}
VCVT16 = {'vcvtph2ps', 'vcvtps2ph'}   # F16C, VEX-encoded, kept in the AVX bucket
# Intel SHA extensions (0F 38 C8-CD, F2 0F 38 CB).  Zen and later only; a K10 raises #UD.
# sha2, sha3 and argus-update-signature's ml-dsa all carry these kernels, so missing them
# would make the gate blind to the most likely offender in a Rust task manager.
SHA = {'sha1c', 'sha1msg1', 'sha1msg2', 'sha1nexte', 'sha1rnds4', 'sha256rnds2',
       'sha256msg1', 'sha256msg2', 'sha512msg1', 'sha512msg2', 'sha512rndlsgstm',
       'sha512rnds2', 'sha512msg2q', 'vsha512msg1', 'vsha512msg2', 'vsha512rnds2'}
# 0F 38 F0/F1 - little/big endian byte swap.  Bulldozer and Atom, absent on K10.
MOVBE = {'movbe', 'movbez'}
# 0F C7 F0 / F8 - absent on every AMD CPU before Zen.
RAND = {'rdrand', 'rdseed'}
# XSAVE family (0F AE /0,/1,/4,/5,/6 and 0F 01 D0/D1).  K10 has none of it, but std only
# executes xgetbv after testing CPUID.1:ECX.OSXSAVE, so this stays informational.
XSAVE = {'xsave', 'xsaveopt', 'xsavec', 'xsaves', 'xrstor', 'xrstors', 'xsavechk',
         'xgetbv', 'xsetbv', 'xrstorchk'}
ALIAS = {'tzcnt'}            # F3 0F BC -> BSF on K10
SAFE = {'popcnt', 'lzcnt'}   # AMD ABM on K10
# Present on K10 and worth naming because some of them share a mnemonic with a later,
# unsupported form, which is why the byte check exists below.  pshufb/palignr used to be listed
# here: they are SSSE3 and a K10 cannot decode them, which is why SSSE3 is a fault category now.
EARLY_OK = {'pminub', 'pmaxub', 'pminsw', 'pmaxsw', 'paddq', 'pmuludq', 'pextrw', 'pshufd',
            'pshufhw', 'pshuflw', 'movntdq', 'lddqu'}
RESYNC_BUDGET = 200000

CATS = ('SSSE3', 'SSE4.1', 'SSE4.2', 'AVX/AVX2', 'AVX+AES', 'AVX-512', 'BMI1/BMI2', 'SHA-NI',
        'AES-NI', 'PCLMULQDQ', 'MOVBE', 'RDRAND/RDSEED', 'XSAVE family', 'TZCNT->BSF alias')


def pe_sections(data):
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    machine = struct.unpack_from('<H', data, e_lfanew + 4)[0]
    nsec = struct.unpack_from('<H', data, e_lfanew + 6)[0]
    optsz = struct.unpack_from('<H', data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    dir_off = opt + (112 if magic == 0x20b else 96)
    dirs = {}
    for i in range(16):
        rva, size = struct.unpack_from('<II', data, dir_off + i * 8)
        if rva:
            dirs[i] = (rva, size)
    sec_off = opt + optsz
    secs = []
    for i in range(nsec):
        name = data[sec_off + i * 40:sec_off + i * 40 + 8].rstrip(b'\x00').decode('latin1')
        vsz, va, rsz, ro = struct.unpack_from('<IIII', data, sec_off + i * 40 + 8)
        chars = struct.unpack_from('<I', data, sec_off + i * 40 + 36)[0]
        secs.append({'name': name, 'va': va, 'ro': ro, 'rsz': rsz, 'vsz': vsz, 'chars': chars})
    return machine, dirs, secs


def rva_to_off(secs, rva):
    for s in secs:
        if s['va'] <= rva < s['va'] + max(s['vsz'], s['rsz']):
            return s['ro'] + (rva - s['va'])
    return None


def functions(data, dirs, secs):
    """x64 .pdata -> sorted list of (begin_va, end_va).  Empty for 32-bit images."""
    if 3 not in dirs:
        return []
    rva, size = dirs[3]
    off = rva_to_off(secs, rva)
    if off is None:
        return []
    out = set()
    for i in range(size // 12):
        b, e, _ = struct.unpack_from('<III', data, off + i * 12)
        b &= 0x7fffffff
        e &= 0x7fffffff
        if e > b:
            out.add((b, e))
    return sorted(out)


def classify(ins):
    b = ins.bytes
    m = ins.mnemonic
    # Checked before the VEX branch on purpose: AES-NI has a legacy SSE form
    # (66 0F 38 DC/DE/DD/DF/DB) that a VEX-only test would file away as safe.
    if m in SHA:
        return 'SHA-NI'
    if m in PCLMUL:
        return 'PCLMULQDQ'
    if m in AES or m in ('vaesenc', 'vaesenclast', 'vaesdec', 'vaesdeclast', 'vaesimc'):
        return 'AVX+AES' if (b and b[0] in (0xc4, 0xc5, 0x62)) else 'AES-NI'
    if m in MOVBE:
        return 'MOVBE'
    if m in RAND:
        return 'RDRAND/RDSEED'
    if m in XSAVE:
        return 'XSAVE family'
    if b and b[0] in (0xc4, 0xc5, 0x62):
        if m in BMI:
            return 'BMI1/BMI2'
        if b[0] == 0x62 or 'zmm' in ins.op_str:
            return 'AVX-512'
        return 'AVX/AVX2'
    if m in SSE42:
        return 'SSE4.2'
    if m in SSSE3:
        return 'SSSE3'
    if m in ALIAS:
        return 'TZCNT->BSF alias'
    if m in SAFE:
        return 'safe'
    if m in EARLY_OK:
        if m == 'pextrw':
            # Two different instructions share this mnemonic and the operand count does not tell
            # them apart - both forms take three operands.  66 0F C5 /r ib is PEXTRW r/m16, xmm,
            # imm8 (SSE2, destination is a GPR, fine on K10); F2 0F C5 /r ib is PEXTRW xmm,
            # xmm/m128, imm8 (SSE4.1, added by Intel in Merom, absent on K10).  The prefix byte
            # is the discriminator.  Reading the destination register class is the reliable way
            # to tell them apart: a GPR destination is the SSE2 store, an XMM destination is the
            # SSE4.1 register form.  (Measured on both binaries: all 291 pextrw in .text have a
            # GPR destination, so every one of them was being reported as a K10 fault for free.)
            dst = ins.op_str.split(',')[0].strip().lower()
            return 'SSE4.1' if dst.startswith('xmm') else 'safe'
        return 'safe'
    if m in SSE41:
        return 'SSE4.1'
    return 'safe'


def scan(path, want_bytes=12, emit_edges=False):
    data = open(path, 'rb').read()
    machine, dirs, secs = pe_sections(data)
    if machine not in (0x14c, 0x8664):
        return {'file': path, 'error': 'not an x86/x64 image (machine 0x%x)' % machine}
    mode = CS_MODE_64 if machine == 0x8664 else CS_MODE_32
    funcs = functions(data, dirs, secs)
    starts = [f[0] for f in funcs]
    ends = [f[1] for f in funcs]
    md = Cs(CS_ARCH_X86, mode)
    md.detail = True
    state = {'f': None, 'e': 0}

    def here(addr):
        if state['f'] is not None and state['f'] <= addr < state['e']:
            return state['f']
        k = bisect.bisect_right(starts, addr) - 1
        if k >= 0 and starts[k] <= addr < ends[k]:
            state['f'], state['e'] = starts[k], ends[k]
        else:
            state['f'] = None
            state['e'] = 0
        return state['f']

    counts = {}
    examples = {}
    cpuid_sites = 0
    fn_faults = {}     # function begin -> {category: count}
    fn_edges = {}      # function begin -> set((call site, direct call target))
    cpuid_funcs = set()
    outside = 0
    resyncs = 0

    def handle(ins):
        nonlocal cpuid_sites, outside
        m = ins.mnemonic
        if m == 'cpuid':
            cpuid_sites += 1
            f0 = here(ins.address)
            if f0 is not None:
                cpuid_funcs.add(f0)
            return
        if m == 'call':
            o = ins.op_str
            if o.startswith('0x'):
                f0 = here(ins.address)
                if f0 is not None:
                    fn_edges.setdefault(f0, set()).add((ins.address, int(o.split()[0], 16)))
            return
        cat = classify(ins)
        if cat == 'safe':
            return
        counts[cat] = counts.get(cat, 0) + 1
        if len(examples.setdefault(cat, [])) < want_bytes:
            examples[cat].append({'addr': hex(ins.address), 'bytes': ins.bytes.hex(),
                                  'text': (m + ' ' + ins.op_str).strip()})
        f0 = here(ins.address)
        if f0 is None:
            outside += 1
            return
        d = fn_faults.setdefault(f0, {})
        d[cat] = d.get(cat, 0) + 1

    # A capstone generator ends at the first byte it cannot decode, and .text is full of
    # such bytes (jump tables, string pools, ColdPatching padding).  Without resyncing, the
    # whole rest of the section silently counts as clean - the exotic fixture proved it by
    # hiding nine planted encodings behind the one that failed to decode.  So restart the
    # sweep one byte past the failure, with a hard budget, and refuse to claim a pass if the
    # budget runs out.
    truncated = False
    for s in secs:
        if not (s['chars'] & 0x20000000) or s['rsz'] == 0:
            continue
        state['f'] = None
        pos, stop = s['ro'], s['ro'] + s['rsz']
        while pos < stop:
            base = s['va'] + (pos - s['ro'])
            nxt = pos
            for ins in md.disasm(data[pos:stop], base):
                handle(ins)
                nxt = pos + (ins.address - base) + len(ins.bytes)
            if nxt >= stop:
                break
            if resyncs >= RESYNC_BUDGET:
                truncated = True
                break
            resyncs += 1
            pos = max(nxt, pos + 1)

    faults = {c: n for c, n in counts.items() if c not in ('TZCNT->BSF alias', 'XSAVE family')}

    def callee_fn(target):
        """The .pdata function a direct call target belongs to.  A call into a thunk or an
        embedded block lands inside a real entry, so resolution is by containment, not equality;
        a target past every entry is dropped (it is an import thunk outside .text)."""
        k = bisect.bisect_right(starts, target) - 1
        if k < 0:
            return None
        if target >= ends[k] and target not in fn_faults:
            return None
        return starts[k]

    by_depth = {0: set(cpuid_funcs)}
    depth = {f: 0 for f in cpuid_funcs}
    frontier = set(cpuid_funcs)
    for d in range(1, 4):
        nxt = set()
        for f in frontier:
            for _site, callee in fn_edges.get(f, ()):
                g = callee_fn(callee)
                if g is None or g in depth:
                    continue
                depth[g] = d
                nxt.add(g)
        by_depth[d] = nxt
        frontier = nxt
        if not nxt:
            break
    reachable = set(depth)
    gated = {c: sum(v.get(c, 0) for f, v in fn_faults.items() if f in reachable) for c in faults}
    ungated = {c: n - gated.get(c, 0) for c, n in faults.items()}
    worst = sorted(((sum(v.values()), f, v) for f, v in fn_faults.items()
                    if f not in reachable), reverse=True)[:8]
    out = {
        'file': path,
        'arch': 'x64' if mode == CS_MODE_64 else 'x86',
        'size': len(data),
        'exec_sections': [[s['name'], s['rsz']] for s in secs
                          if (s['chars'] & 0x20000000) and s['rsz']],
        'functions': len(funcs),
        # call_edges stays one-per-(caller, distinct target) as it always was; call_sites counts the
        # individual `call` instructions, which is what a caller-side guard has to sit in front of.
        'call_edges': sum(len({t for _s, t in v}) for v in fn_edges.values()),
        'call_sites': sum(len(v) for v in fn_edges.values()),
        'cpuid_sites': cpuid_sites,
        'cpuid_functions': len(cpuid_funcs),
        'reachable_functions': len(reachable),
        'new_faulting_functions_per_depth': {str(d): len([f for f in by_depth[d] if f in fn_faults])
                                             for d in sorted(by_depth)},
        'counts': counts,
        'reachable_from_cpuid': gated,
        'ungated': ungated,
        'fault_total': sum(faults.values()),
        'ungated_total': sum(ungated.values()),
        'faults_outside_function_table': outside,
        'resyncs': resyncs,
        'scan_truncated': truncated,
        'examples': examples,
        'worst_unreachable_functions': [[n, hex(f), c] for (n, f, c) in worst],
        # Every function that holds at least one faulting site, plus whether the CPUID walk
        # reached it.  Alone this is only an address table; joined against a linker map by
        # tools/simd-attribution.py it answers "which Rust function is this AVX inside", which
        # is the difference between a bug and a dispatched SIMD backend.
        'fn_faults': [[hex(f), sum(c.values()), c, f in reachable]
                      for f, c in sorted(fn_faults.items())],
    }
    if emit_edges:
        # (caller, call site, callee) triples, every address already resolved to a .pdata function
        # start except the call site, which a caller-side guard check needs verbatim.
        out['edges'] = [[hex(f), hex(site), hex(g)]
                        for f, targets in sorted(fn_edges.items())
                        for site, target in sorted(targets)
                        for g in [callee_fn(target)] if g is not None]
    return out


def report(r):
    print('== %s  (%s, %d bytes, %s)' % (r['file'], r['arch'], r['size'],
                                        ', '.join('%s %d' % tuple(x) for x in r['exec_sections'])))
    print('   %d functions in .pdata, %d direct call edges from %d call sites, '
          '%d CPUID sites in %d functions'
          % (r['functions'], r['call_edges'], r.get('call_sites', 0), r['cpuid_sites'],
             r['cpuid_functions']))
    print('   reachable from a CPUID function within 3 hops: %d functions  %s'
          % (r['reachable_functions'], r['new_faulting_functions_per_depth']))
    for cat in sorted(r['counts'], key=lambda c: -r['counts'][c]):
        if cat == 'TZCNT->BSF alias':
            note = 'no fault, differs on 0'
        elif cat == 'XSAVE family':
            note = 'would fault, but std tests CPUID.1:ECX.OSXSAVE first'
        else:
            note = 'would fault on K10'
        print('   %-16s %8d  (%d reachable from CPUID)  %s'
              % (cat, r['counts'][cat], r['reachable_from_cpuid'].get(cat, 0), note))
        for e in r['examples'][cat][:4]:
            print('        %s  %-16s %s' % (e['addr'], e['bytes'][:16], e['text'][:44]))
    print('   faulting instructions: %d total, %d NOT reachable from a CPUID function'
          % (r['fault_total'], r['ungated_total']))
    print('   %d resyncs after an undecodable byte%s'
          % (r['resyncs'], ', SCAN INCOMPLETE' if r['scan_truncated'] else ''))
    if r['faults_outside_function_table']:
        print('   %d faulting instructions sit outside the .pdata table'
              % r['faults_outside_function_table'])
    if r['worst_unreachable_functions']:
        print('   biggest unreachable faulting functions:')
        for n, a, cats in r['worst_unreachable_functions']:
            print('        %8d at %s  %s' % (n, a, ', '.join(
                '%s x%d' % kv for kv in sorted(cats.items(), key=lambda kv: -kv[1])[:4])))
    print()


def main(argv):
    args = list(argv)
    out_json = None
    if '--json' in args:
        i = args.index('--json')
        if i + 1 >= len(args):
            print('--json needs a path', file=sys.stderr)
            return 2
        out_json = args[i + 1]
        del args[i:i + 2]
    emit_edges = '--emit-edges' in args
    if emit_edges:
        args.remove('--emit-edges')
    if not args:
        print(__doc__)
        return 2
    results = []
    rc = 0
    for path in args:
        r = scan(path, emit_edges=emit_edges)
        results.append(r)
        if 'error' in r:
            print('== %s: %s\n' % (path, r['error']))
            rc = max(rc, 1)
            continue
        report(r)
        if r['ungated_total'] or r['scan_truncated']:
            rc = 1
    if out_json:
        with open(out_json, 'w', encoding='utf-8') as fh:
            json.dump(results, fh, indent=1, default=str)
        print('json -> %s' % out_json)
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
