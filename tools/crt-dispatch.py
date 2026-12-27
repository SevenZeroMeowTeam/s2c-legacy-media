#!/usr/bin/env python3
"""crt-dispatch.py - show which variable gates a faulting instruction, by name.

isa-check.py can say "this binary has 105 encodings a K10 cannot decode" and simd-attribution.py can
say "all 105 sit in `memmove` and `memset`, none in our code".  Neither answers the question that
decides whether the binary survives: *what is the AVX2 path conditioned on?*  For the statically
linked MSVC CRT the answer is a data symbol - `libvcruntime` carries several memcpy implementations
and `libcmt:cpu_disp.obj` fills in `__isa_available` at process start by running CPUID and XGETBV.
So a `cmp dword ptr [rip + 0x261c8], 3` in front of the first `vmovdqu` is not a guess about
dispatch, it is a reference to a named variable that only the CPUID probe can raise.

This tool joins three things it can each verify on its own:

  the faulting functions   - from isa-check.py's `--json` (`fn_faults`), or one `--va` you name;
  their bounds             - from the image's own `.pdata`, not from the map;
  the operands they read   - every guard against `[rip + disp]` before the first non-baseline
                           encoding, resolved to the nearest data symbol in a linker map produced
                           by `-C link-arg=/MAP:...`.

A guard is recognised in both shapes that real compilers emit.  The CRT compares the variable
directly (`cmp dword ptr [rip + 0x261c8], 3`); Rust and MSVC's libm loaders copy it into a register
first (`mov eax, [rip + disp]` then `cmp eax, 3`), so a register loaded from a named CPUID-derived
variable stays credited until that register is overwritten.  Register aliases (eax/rax/al) are
folded onto one name, otherwise a widening or narrowing read loses the credit.

`--callers` adds the second half of the story.  A kernel whose own body has no guard is still
dispatched if *every caller* reads a CPUID-derived variable before the call that reaches it - that
is exactly how the CRT's AVX2 libm routines (pow_fma, tan, log) are arranged.  It needs the direct
call graph, so pass a JSON written by `isa-check.py --emit-edges`.  Only direct `call` targets are
in that graph: an indirect call through a function pointer is invisible here, so a kernel with no
recorded caller is reported as NO-DIRECT-CALLER and counted as unexplained rather than passed.

An unexplained function is not one binary answer.  `--callers` therefore also counts, over the
unexplained set, how many are reachable from a CPUID function within three hops (isa-check's
reachability flag, so a dispatcher exists somewhere further up the stack - a hint, not a proof) and
how many have a caller that *does* compare a `[rip + disp]` before the call site but under a symbol
name outside ISA_VARS.  The second case is the common one in Rust: `crc32fast` and `cpufactory`
cache the CPUID answer in a struct field or a differently-named static, so the gate is real and
merely unnamed here.  Neither count moves a function out of the unexplained set.

A field-cache dispatch is deliberately *not* credited, even though it is the shape `crc32fast`
actually uses.  Measured in argus.exe: `flate2::crc::Crc::update` at 0x1b4b92f does
`movzx eax, byte ptr [rcx + 0xc]` (a strategy byte inside the struct, filled in when the `Crc` was
created) and branches across four backends - 0x1b26d50 (legacy `pclmulqdq`), 0x1b26af0 and 0x1b27210
(the VEX/AVX forms), 0x1b264a0 (scalar, nothing non-baseline).  Treating "a register came from
somewhere, and is compared" as a gate would credit every `if` in the binary, so a function reached
this way stays unexplained and has to be argued about by name, or shown on hardware.

Verdicts, and what each costs:
    DISPATCHED              guard or CPUID inside the function itself, before the first fault
    DISPATCHED-BY-CALLER    every direct caller is guarded before its call site (--callers)
    PARTIAL-CALLER-GATE     some but not all direct callers are guarded - unexplained
    CALLER-UNGUARDED        no direct caller reads a CPUID-derived variable - unexplained
    NO-DIRECT-CALLER        reached only through a pointer, or it is an entry point - unexplained
    UNCOVERED               no guard found and no caller information loaded - unexplained

A caller counts as guarded on either of two pieces of evidence.  Reading a CPUID-derived variable
(ISA_VARS) is the strong one.  The other is a *call* to a function the map names as a detector
(DETECTOR: `std_detect::...detect_and_cache_features`, `__isa_available_init`, `cpufactory`, ...),
which is how Rust actually dispatches - `is_x86_feature_detected!` asks that cache, the cache runs
CPUID on its first call and never again, so the caller body holds neither a `cpuid` nor a reference
to a recognizable variable.  Measured on the two rebuilds, this one rule is the difference between
"the caller hop explains nothing" and it explaining 6 of Arke's and 10 of Argus's functions:
Argus went 2 -> 12 explained with CALLER-UNGUARDED falling 18 -> 8.  A name is weaker evidence than
an instruction, so the credited call is always printed with the symbol it matched.

Exit code is 0 when every faulting function ended up DISPATCHED or DISPATCHED-BY-CALLER, 1
otherwise, 2 on a usage error.  A pass means "the dispatch exists and is named"; it does not mean
"this ran on a K10" - only the board or a masked-CPUID run shows that.

Usage:
    python -I tools/crt-dispatch.py PE --map PE.map --from-json work/pe-fn.json
    python -I tools/crt-dispatch.py PE --map PE.map --from-json work/pe-fn.json --callers
    python -I tools/crt-dispatch.py PE --map PE.map --va 0x6ddc0
"""
import argparse
import bisect
import importlib.util
import json
import os
import re
import sys
from importlib.machinery import SourceFileLoader as _S

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_at = _S('crt_dispatch_attr', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          'simd-attribution.py')).load_module()
_spec = importlib.util.spec_from_file_location(
    'isa_check', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'isa-check.py'))
isa_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(isa_check)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

# Symbol names that mean "the CPU was asked before this value was written".  CRT/NT internals:
# __isa_available / __favor / __cpu_features come from libvcruntime + libcmt, KeFeatureBits from nt,
# and libucrt's math library keeps its answers in per-feature flags named __use_<ext>_lib, written by
# __acrt_initialize_<ext> (which runs cpuid + xgetbv) and read by 22-byte stubs in front of exp2, pow,
# acos, atan2 - the shape tools/stub-dispatch.py exists to follow.
ISA_VARS = re.compile(r'(__isa_available|__favor|__cpu_features|__enable_fast_strings|'
                      r'KeFeatureBits|_cpu_feat|isa_avail|__use_[a-z0-9_]+_lib)', re.I)
# Functions whose job is to ask the CPU.  Matching a *name* here is what lets a caller be credited
# for a probe it performs by call rather than by reading a variable we can resolve.
DETECTOR = re.compile(r'(std_detect|detect_and_cache_features|is_x86_feature_detected|'
                     r'__isa_available_init|init_cpu_features|check_for_cpu_features|'
                     r'detect_features|cpufactory|KeCheckProcessorFeatures|'
                     r'acrt_initialize_[a-z0-9]*fma[a-z0-9_]*|acrt_initialize_(avx|sse|isa)|'
                     r'_set_math_specific)', re.I)
GUARD = ('cmp', 'test', 'bt', 'and')
RIPDISP = re.compile(r'rip \+ (0x[0-9a-f]+)')
# Instructions that overwrite their first operand.  `cmp`/`test`/`bt` are deliberately absent -
# they read, and crediting them is the whole point.
WRITERS = ('mov', 'lea', 'add', 'adc', 'sub', 'sbb', 'and', 'or', 'xor', 'shl', 'shr', 'sar',
           'rol', 'ror', 'neg', 'not', 'inc', 'dec', 'bsf', 'bsr', 'tzcnt', 'lzcnt', 'pop',
           'movzx', 'movsx', 'movsxd', 'set')
_ALIASES = {'al': 'ax', 'ah': 'ax', 'cl': 'cx', 'ch': 'cx', 'dl': 'dx', 'dh': 'dx', 'bl': 'bx',
            'bh': 'bx', 'spl': 'sp', 'bpl': 'bp', 'sil': 'si', 'dil': 'di',
            'r8b': 'r8', 'r9b': 'r9', 'r10b': 'r10', 'r11b': 'r11', 'r12b': 'r12', 'r13b': 'r13',
            'r14b': 'r14', 'r15b': 'r15'}
_W16 = ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp')


def reg_name(op):
    """First operand of an Intel-syntax string, if it is a bare general-purpose register."""
    op = op.split(',')[0].strip().lower()
    if not op or '[' in op or 'ptr' in op or ' ' in op:
        return None
    if op in _ALIASES:
        return _ALIASES[op]
    if op in _W16:
        return op
    if op[:1] in 'er' and op[1:] in _W16:
        return op[1:]
    if op[0] == 'r' and op[1:].isdigit():
        return op
    if op[0] == 'r' and op[-1] in 'dwb' and op[1:-1].isdigit():
        return 'r' + op[1:-1]
    return None


def name_at(dat, addrs, rva):
    j = bisect.bisect_right(addrs, rva) - 1
    if j < 0:
        return '?(below every data symbol)'
    return dat[j][1] if dat[j][0] == rva else '%s+0x%x' % (dat[j][1], rva - dat[j][0])


def body_scan(md, blob, secs, lo, hi, dat, daddrs, stop_at=None, probe_ranges=None):
    """Guards, CPUID probes and the first non-baseline encoding in [lo, min(hi, stop_at)).

    `probe_ranges` is a `(starts, [(start, end, name), ...])` pair for functions that ask the CPU
    what it supports - Rust's `std_detect::detect::cache::detect_and_cache_features` above all, which
    is what `is_x86_feature_detected!` calls.  It executes CPUID only on its first run and caches the
    answer, so a caller that reaches a faulting kernel after calling it has queried the CPU even
    though no `cpuid` instruction sits inside the window.  Without this the commonest Rust dispatch
    shape is invisible: the probe lives in another module, reached by a call, not a variable read.
    """
    off = isa_check.rva_to_off(secs, lo)
    if off is None:
        return [], [], None, False
    end = hi if stop_at is None else min(hi, stop_at)
    guards, probes, first, tainted = [], [], None, {}
    for ins in md.disasm(blob[off:off + (end - lo)], lo):
        m, ops = ins.mnemonic, ins.op_str
        if m in ('cpuid', 'xgetbv'):
            probes.append('%s  %s' % (hex(ins.address), m))
            continue
        if m == 'call' and ops.startswith('0x'):
            if probe_ranges:
                pstarts, pdet = probe_ranges
                j = bisect.bisect_right(pstarts, int(ops.split()[0], 16)) - 1
                if j >= 0 and pdet[j][0] <= int(ops.split()[0], 16) < pdet[j][1]:
                    probes.append('%s  call %s (feature probe: %s)'
                                  % (hex(ins.address), hex(pdet[j][0]), pdet[j][2]))
            continue
        op1 = reg_name(ops)
        if 'rip +' in ops:
            mt = RIPDISP.search(ops)
            tgt = ins.address + ins.size + int(mt.group(1), 16) if mt else None
            sym = name_at(dat, daddrs, tgt) if tgt is not None else None
            isa = bool(sym and ISA_VARS.search(sym))
            if m == 'mov' and op1:
                # `mov eax, [rip+disp]` - the variable is now in a register; keep the credit there.
                if isa:
                    tainted[op1] = sym
                else:
                    tainted.pop(op1, None)
            if m in GUARD:
                guards.append({'addr': hex(ins.address), 'text': m + ' ' + ops,
                               'target': hex(tgt) if tgt else None, 'symbol': sym or '(no operand)',
                               'isa': isa})
                continue
        else:
            src2 = ops.split(',')[1].strip().lower() if ',' in ops else ''
            hit = next((tainted[r] for r in set(filter(None, (op1, reg_name(src2)))) if r in tainted),
                       None)
            if hit and m in GUARD:
                guards.append({'addr': hex(ins.address), 'text': m + ' ' + ops, 'target': None,
                               'symbol': hit, 'isa': True})
            if m in WRITERS and op1:
                tainted.pop(op1, None)
        if ins.bytes[0] in (0xc4, 0xc5, 0x62) or isa_check.classify(ins) != 'safe':
            first = {'addr': hex(ins.address), 'text': m + ' ' + ops}
            break
    return guards, probes, first, True


def main(argv):
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument('pe')
    ap.add_argument('--map')
    ap.add_argument('--from-json')
    ap.add_argument('--va')
    ap.add_argument('--callers', action='store_true')
    ap.add_argument('--max-callers', type=int, default=24)
    ap.add_argument('--json')
    ns = ap.parse_args(argv)
    if not ns.map:
        print(__doc__)
        return 2
    if not ns.from_json and not ns.va:
        print('need --from-json FN.json or --va START')
        return 2
    blob = open(ns.pe, 'rb').read()
    machine, dirs, secs = isa_check.pe_sections(blob)
    if machine != 0x8664:
        print('crt-dispatch.py is written for x64 images (machine 0x%x)' % machine)
        return 2
    funcs = isa_check.functions(blob, dirs, secs)
    starts = [f[0] for f in funcs]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    _base, code, dat, nsyms, _n = _at.load_map(ns.map)
    if not dat:
        print('%s has no data symbols (parsed %d rows) - is it a linker map?' % (ns.map, nsyms))
        return 2
    daddrs = [a for a, _ in dat]
    caddrs = [a for a, _ in code]
    # Detector symbols resolved to the .pdata function that contains them, so a call to a thunk or an
    # odd mid-function address still counts.  Reported up front: whatever this credits is a named call.
    det = []
    for a, n in code:
        if DETECTOR.search(n):
            k = bisect.bisect_right(starts, a) - 1
            if k >= 0 and funcs[k][0] <= a < funcs[k][1]:
                det.append((funcs[k][0], funcs[k][1], n))
    det = sorted(set(det))
    probe_ranges = ([d[0] for d in det], det) if det else None

    rec = None
    if ns.from_json:
        rec = json.load(open(ns.from_json, encoding='utf-8-sig'))
        rec = rec[0] if isinstance(rec, list) else rec
        fault_cats = set(rec.get('counts', {})) - set(_at.NONFAULT)
        want = [(int(h, 16), c) for h, n, c, r in rec.get('fn_faults', [])
                if any(k in fault_cats for k in (c or {}))]
    else:
        want = [(int(ns.va, 16), None)]

    rev = {}
    if ns.callers:
        if rec is None or 'edges' not in rec:
            print('--callers needs a JSON written by isa-check.py --emit-edges (no "edges" key in '
                  '%s)' % (ns.from_json or '--va'))
            return 2
        for caller, site, callee in rec['edges']:
            rev.setdefault(int(callee, 16), []).append((int(caller, 16), int(site, 16)))
        print('   caller graph: %d callees, %d call sites'
              % (len(rev), sum(len(v) for v in rev.values())))

    out, covered, uncovered = [], 0, 0
    tally = {}
    unnamed_guard_fns = 0
    unexplained_cpuid_reachable = 0
    reach = {}
    if rec is not None:
        reach = {int(h, 16): bool(r) for h, _n, _c, r in rec.get('fn_faults', [])}
    print('== %s  (%d .pdata functions, %d map symbols, %d of them data)'
          % (ns.pe, len(funcs), nsyms, len(dat)))
    print('   %d function(s) named as a CPUID detector by DETECTOR: %s'
          % (len(det), '; '.join(d[2][:52] for d in det[:4]) or 'none'))
    for va, cats in want:
        k = bisect.bisect_right(starts, va) - 1
        if k < 0 or not (funcs[k][0] <= va < funcs[k][1]):
            print('   %s is not inside any .pdata function - cannot bound the scan' % hex(va))
            uncovered += 1
            tally['OUTSIDE-PDATA'] = tally.get('OUTSIDE-PDATA', 0) + 1
            continue
        lo, hi = funcs[k]
        guards, probes, first, ok = body_scan(md, blob, secs, lo, hi, dat, daddrs,
                                     probe_ranges=probe_ranges)
        if not ok:
            print('   %s has no file offset - not inside a mapped section' % hex(lo))
            uncovered += 1
            tally['UNMAPPED'] = tally.get('UNMAPPED', 0) + 1
            continue
        named = [g for g in guards if g['isa']]
        verdict = 'DISPATCHED' if (named or probes) and first else 'UNCOVERED'
        callers, gated_by, other_guards = [], [], []
        if verdict == 'UNCOVERED' and first and ns.callers:
            cs = rev.get(lo, [])
            seen = set()
            all_gated, any_gated, n = True, False, 0
            for caller, site in cs:
                if caller in seen or (caller, site) in seen:
                    continue
                seen.add((caller, site))
                if n >= ns.max_callers:
                    break
                n += 1
                kk = bisect.bisect_right(starts, caller) - 1
                if kk < 0:
                    all_gated = False
                    continue
                cg, cp, _cf, cok = body_scan(md, blob, secs, funcs[kk][0], funcs[kk][1],
                                            dat, daddrs, stop_at=site,
                                            probe_ranges=probe_ranges)
                cl = name_at(code, caddrs, caller)
                why = ['%s  %s -> %s' % (x['addr'], x['text'], x['symbol'])
                       for x in cg if x['isa']] + list(cp[:1])
                if cok and why:
                    any_gated = True
                    gated_by.append({'caller': hex(caller), 'name': cl, 'site': hex(site),
                                     'why': why[:2]})
                else:
                    all_gated = False
                    callers.append({'caller': hex(caller), 'name': cl, 'site': hex(site)})
                    other_guards.extend(
                        {'caller': hex(caller), 'site': hex(site), 'text': g['text'],
                         'symbol': g['symbol']} for g in cg if not g['isa'])
            if n and all_gated:
                verdict = 'DISPATCHED-BY-CALLER'
            elif any_gated:
                verdict = 'PARTIAL-CALLER-GATE'
            elif n:
                verdict = 'CALLER-UNGUARDED'
            else:
                verdict = 'NO-DIRECT-CALLER'
        if verdict in ('DISPATCHED', 'DISPATCHED-BY-CALLER'):
            covered += 1
        else:
            uncovered += 1
            if other_guards:
                unnamed_guard_fns += 1
            if reach.get(lo):
                unexplained_cpuid_reachable += 1
        tally[verdict] = tally.get(verdict, 0) + 1
        print('   %s-%s (%d bytes%s) -> first non-baseline at %s  %s  [%s]'
              % (hex(lo), hex(hi), hi - lo,
                 ', ' + ', '.join('%s x%d' % kv for kv in sorted((cats or {}).items())) if cats
                 else '', first['addr'] if first else '-',
                 first['text'] if first else '(nothing faulting inside the span)', verdict))
        for g in guards[:6]:
            print('        guard  %-46s -> %s%s'
                  % (g['text'], ('.data ' + g['target'] + '  ') if g['target'] else '',
                     g['symbol'] + ('   <== CPUID-derived' if g['isa'] else '')))
        for p in probes[:3]:
            print('        probe  %s  (same function)' % p)
        for g in gated_by[:3]:
            print('        caller %s (%s) at %s is guarded: %s'
                  % (g['caller'], g['name'], g['site'], '; '.join(g['why'])))
        for c in callers[:3]:
            print('        caller %s (%s) at %s reads no CPUID-derived variable'
                  % (c['caller'], c['name'], c['site']))
        for g in other_guards[:3]:
            print('        caller %s at %s does compare [rip+disp] -> %s, a name this tool does not '
                  'recognise as CPUID-derived' % (g['caller'], g['site'], g['symbol']))
        if not guards and not probes and verdict == 'UNCOVERED':
            print('        no [rip+disp] guard and no cpuid/xgetbv before the site')
        out.append({'fn': hex(lo), 'guards': guards, 'probes': probes, 'first': first,
                    'verdict': verdict, 'gated_by': gated_by, 'ungated_callers': callers,
                    'caller_other_guards': other_guards})
    print('   %d faulting functions gated by a named CPUID variable, %d not' % (covered, uncovered))
    if ns.callers and uncovered:
        print('   of the %d unexplained: %d are reached from a CPUID function within 3 hops (a '
              'dispatcher exists somewhere upstream, which is a hint and not a proof), %d have at '
              'least one caller that compares a [rip+disp] this tool cannot name'
              % (uncovered, unexplained_cpuid_reachable, unnamed_guard_fns))
    if tally:
        print('   verdicts: %s' % ', '.join('%s=%d' % kv for kv in sorted(tally.items())))
    if ns.json:
        json.dump(out, open(ns.json, 'w', encoding='utf-8'), indent=1)
        print('   json -> %s' % ns.json)
    return 0 if uncovered == 0 else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
