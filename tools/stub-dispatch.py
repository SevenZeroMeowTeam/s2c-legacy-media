#!/usr/bin/env python3
"""stub-dispatch.py - follow the tail-jump stubs, which neither the caller graph nor the kernel sees.

crt-dispatch.py asks whether a *caller* reads a CPUID-derived variable before its call site;
backend-fallback.py asks whether a *sibling* call target sits nearby.  libucrt's math library uses a
third shape - a 22-byte public entry that tests a flag and tail-jumps to one of two kernels:

    exp2 (rva 0x2df6d50)      mov eax, [rip + 0xbc8c4a]   ; __use_fma3_lib (libucrt:fma3_available.obj)
                              and eax, 3
                              cmp al, 3
                              je  0x2dff5e0               ; exp2_fma      - the AVX2/FMA kernel
                              jmp 0x2df6d70               ; exp2_internal - the baseline kernel
    __acrt_initialize_fma3    mov eax, 1 ; cpuid ; and ecx, 0x18001000 ; cmp ecx, 0x18001000 ; jne out
    (rva 0x2dff990)           xgetbv ...                  ; sets __use_fma3_lib only if AVX+FMA+OSXSAVE

The kernel is entered by `jmp`, so it has no caller in a graph built from call sites, and the guard sits
in the stub, so scanning the kernel's own body finds nothing.  isa-check therefore files `exp2_fma`,
`pow_fma`, `acos_fma`, `__remainder_piby2_fma3` and friends as FAULT-ONLY with zero callers - 35 rows in
arke.exe, the whole of its non-Rust residue.  This tool builds the jump graph over short functions and
answers, for each faulting function, whether every way in is preceded by a CPUID-derived comparison.

Verdicts:
    STUB-GATED      every way in is a jump from a stub that tests a CPUID-derived value first - either a
                    variable read (`exp2` -> `__use_fma3_lib`) or a call whose own body executes CPUID
                    (`crc32fast::hash` -> `specialized::pclmulqdq::State::detect`)
    STUB-UNGUARDED  a stub jumps here before testing anything - the kernel runs whatever the CPU is
    STUB+CALLERS    guarded by a stub, but something also calls it: caller side is crt-dispatch.py's job
    SELF-GATED      the function tests a CPUID-derived value (or calls a detector) before its own first
                    non-baseline encoding - libucrt's `cosf` opens with `cmp [rip+__use_fma3_lib],0 /
                    je baseline`, so the AVX path sits inside a public entry with no stub at all
    DTOR-IN-PARENT  a `?dtor$N@?0?_R...` destructor thunk: it is reached only from inside the function
                    whose static it destroys, so it runs iff that function ran - explained when the
                    parent is explained, and the parent's verdict is named in the row
    TABLE-REF       no call and no jump, but the address is stored in a relocated 8-byte slot in
                    .rdata/.data/.fptable - a vtable, a cpufactory array or an atexit slot; the owning
                    symbol is printed, and this is a pointer-table question, not a dead function.  Four
                    bytes equal to the RVA are not a slot (see data_refs), so Argus's `.rdata:0x3741214`
                    lead is reported as data instead, and the count of dismissed patterns is printed.
    CALLER-ONLY     no stub jumps here, only calls: same, run crt-dispatch.py --callers
    CALLED-BY-GATED every caller of it is itself only entered past a guard, so the kernel runs iff a
                    guarded kernel runs - transitivity, one level down the call graph
    UNREFERENCED    neither called, jumped to, nor stored in a relocated pointer anywhere this scan
                    covers - a limit of the graph, and the weakest verdict this tool can give
    OUTSIDE-PDATA   not inside a function the exception table describes

A row may point mid-function (`exp2_fma+0x193`).  `.pdata` splits some libucrt kernels into several
unwind entries, so the exception table's own start is *not* the address the stub jumps to; the linker map
is what ties the offset back to `exp2_fma`, and both are consulted before a row is called unreferenced.

Exit code 0 when every row is explained (STUB-GATED, SELF-GATED, CALLED-BY-GATED, DTOR-IN-PARENT with an
explained parent, or UNREFERENCED), 1 otherwise, 2 on a usage error.

The guard is printed with each edge because a jump *after* a `cmp` is not automatically the taken branch:
`jmp exp2_internal` follows `je exp2_fma`, so it runs when the flag says *no*, which is fine for a
baseline kernel and would be a real hazard for a vector one.  Read the branch, not just the tally.

Exit code 0 when every row is STUB-GATED or UNREFERENCED, 1 otherwise, 2 on a usage error.

Usage:
    python -I tools/stub-dispatch.py arke.exe --map arke.map --from-json work/fb-arke-strict.json
    python -I tools/stub-dispatch.py arke.exe --map MAP --from-json work/arke-fn.json --show-stub 3
    python -I tools/stub-dispatch.py PE --map MAP --from-json F.json --name-filter '^(?!_R)'
"""
import argparse
import bisect
import importlib.util
import json
import os
import re
import struct
import sys
from importlib.machinery import SourceFileLoader as _S

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_here = os.path.dirname(os.path.abspath(__file__))
_at = _S('stub_dispatch_attr', os.path.join(_here, 'simd-attribution.py')).load_module()


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_here, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


isa_check = _load('isa_check', 'isa-check.py')
crt = _load('crt_dispatch_mod', 'crt-dispatch.py')
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

GUARD_BEFORE = ('isa-guard', 'detector-probe')
THUNK_MAX = 16          # a jump this short out of a symbol this short is the linker routing a call site


def stub_edges(md, blob, secs, code, dat, daddrs, probe_ranges, max_stub):
    """Every jump out of a code symbol no longer than `max_stub` bytes.

    The population comes from the linker map, not from .pdata: the 22-byte `exp2` stub has no unwind
    info at all (the .pdata entry that *contains* its address is a different function that ends 12 bytes
    earlier), so a .pdata-driven scan never looks at it.  Map symbols cover it, and the window between a
    symbol and the next one is the stub body.

    Returns target_rva -> [{'stub', 'stub_name', 'size', 'at', 'kind', 'to', 'guard', 'detail', 'calls'}],
    where `calls` lists the call targets seen before that jump, because a stub can ask the CPU through a
    function rather than a variable - `crc32fast::hash` ends with `cmp eax, 1 / jg / jmp ..._clmul` and the
    value in eax comes from `call crc32fast::specialized::pclmulqdq::State::detect`, which runs CPUID.
    """
    out = {}
    syms = sorted(set(code))
    n_short = 0
    for i, (lo, nm) in enumerate(syms):
        size = (syms[i + 1][0] if i + 1 < len(syms) else lo) - lo
        if size <= 0 or size > max_stub:
            continue
        n_short += 1
        off = isa_check.rva_to_off(secs, lo)
        if off is None:
            continue
        guards, probes, _first, _ok = crt.body_scan(md, blob, secs, lo, lo + size, dat, daddrs,
                                                   probe_ranges=probe_ranges)
        gaddr = [int(g['addr'], 16) for g in guards if g.get('isa')]
        paddr = [int(p.split()[0], 16) for p in probes]
        seen_calls = []
        for ins in md.disasm(blob[off:off + size], lo):
            if ins.mnemonic == 'call' and re.match(r'0x[0-9a-f]+$', ins.op_str.strip()):
                seen_calls.append((ins.address, int(ins.op_str.strip(), 16)))
                continue
            if not ins.mnemonic.startswith('j'):
                continue
            m = re.match(r'0x([0-9a-f]+)$', ins.op_str.strip())
            if not m:
                continue                      # register/indirect jumps are the cpufactory shape, not this
            prior = [a for a in gaddr + paddr if a <= ins.address]
            out.setdefault(int(m.group(1), 16), []).append(
                {'stub': lo, 'stub_name': nm, 'size': size, 'at': hex(ins.address),
                 'kind': ins.mnemonic, 'to': int(m.group(1), 16),
                 'guard': ('isa-guard' if any(a in gaddr for a in prior)
                           else 'detector-probe' if prior else 'none'),
                 'detail': next((g['text'] + ' -> ' + g['symbol'] for g in guards
                                 if g.get('isa') and int(g['addr'], 16) in prior), ''),
                 'calls': [(hex(a), t) for a, t in seen_calls if a <= ins.address]})
    return out, n_short


def rows_from(doc):
    """[(rva, name, cats, n_callers)] from either tool's JSON.

    backend-fallback.py already counted direct callers per row, which is what decides UNREFERENCED vs
    CALLER-ONLY when no --edges graph is handed to this tool.  isa-check.py's `fn_faults` rows carry a fault
    count in the same slot instead of a name; those come out nameless and main() fills them from the map.
    """
    if 'rows' in doc:
        return [(int(r['fn'], 16), r.get('name', ''), r.get('cats') or {},
                 int(r.get('callers') or 0)) for r in doc['rows']]
    if 'fn_faults' in doc:
        out = []
        for handle, nm, cats, _reach in doc['fn_faults']:
            cats = {k: v for k, v in (cats or {}).items() if k not in _at.NONFAULT}
            if cats:
                out.append((int(handle, 16), nm if isinstance(nm, str) else '', cats, 0))
        return out
    return []


PLUS_OFF = re.compile(r'^(.*?)\+0x[0-9a-f]+$', re.I)
DTOR = re.compile(r'^\?dtor\$\d+@.*?\?(?P<p>_R[0-9A-Za-z_]+)')
TABLE_SECTIONS = ('.rdata', '.data', '.fptable')
_MISS = object()          # "do not consult the relocation table" - weaker, but never silent


def reloc_slots(blob, dirs, secs):
    """RVAs whose 8 bytes the loader rewrites - the only places an absolute pointer can live.

    Data directory 6 is the base-relocation block.  A stored function address survives ASLR only because
    an entry here says so, so the entry list is what separates a vtable slot from four data bytes that
    happen to look like an RVA.  Types 3 (HIGHLOW) and 10 (DIR64) are the ones that cover a slot; type 0
    is page padding.  None when the directory is absent, which makes the caller's check weaker, not
    absent.
    """
    ent = (dirs or {}).get(6)
    if not ent:
        return None
    rva, size = ent
    s = next((x for x in secs if x['va'] <= rva < x['va'] + max(x['rsz'], x['vsz'])), None)
    if not s:
        return None
    out, p = set(), s['ro'] + (rva - s['va'])
    end = p + size
    while p + 8 <= end:
        page, blk = struct.unpack('<II', blob[p:p + 8])
        if blk < 8:
            break
        for i in range(min((blk - 8) // 2, max(0, (end - (p + 8)) // 2))):
            e, = struct.unpack('<H', blob[p + 8 + 2 * i:p + 10 + 2 * i])
            if e >> 12 in (3, 10):
                out.add(page + (e & 0xFFF))
        p += blk
    return out


def data_refs(blob, secs, entry, dat, daddrs, base=0, rels=_MISS, cap=8):
    """(pointer slots, unrelocated 4-byte patterns) for `entry` in the data sections.

    A function can be live with no call site and no jump: the linker stores its address in a vtable, a
    function-pointer factory array or a terminator/`_onexit` slot.  Those are exactly the ways in that a
    call-edge graph cannot see, so an UNREFERENCED row has to be checked against them before it is called
    dead.  Two things make that check mean what it says.  On x64 Windows the slot is an **8-byte absolute
    VA**, so the four bytes equal to the RVA are not a pointer - in Argus, `.rdata:0x3741214` is one of a
    run of four-byte table offsets (`0x66000, 0x6bc00, 0x72c00, 0xb3400`) that happen to contain a kernel's
    RVA, and the only thing that reaches it is a DFA table, which is why the first version of this tool
    reported a TABLE-REF that no instruction ever loads.  And a real slot is relocated, so `rels` (from
    reloc_slots(); pass `_MISS` to skip the check) has to name it.  Not every slot is a way in either: a
    `$stateUnwindMap$`/`$ip2state$`/`$chain$` block is the function's own exception-handling metadata,
    which the caller classifies separately.  .pdata and .rsrc are skipped - the first repeats every
    function start as unwind bookkeeping by design, the second has no business pointing at code.
    `rels` is skipped only when it is `_MISS`, or when the PE carries no relocation block at all.
    """
    hits, weak = [], []
    seen = set()
    p8 = struct.pack('<Q', base + entry) if base else None
    p4 = struct.pack('<I', entry)
    for s in secs:
        if s['name'] not in TABLE_SECTIONS:
            continue
        seg = blob[s['ro']:s['ro'] + s['rsz']]
        if p8:
            q = 0
            while len(hits) < cap:
                r = seg.find(p8, q)
                if r < 0:
                    break
                if r % 8 == 0:
                    addr = s['va'] + r
                    where = '%s:%s' % (s['name'], hex(addr))
                    if rels is _MISS or rels is None or addr in rels:
                        hits.append((where, crt.name_at(dat, daddrs, addr)))
                        seen.add(where)
                    elif where not in seen:
                        weak.append((where, 'not relocated'))
                        seen.add(where)
                q = r + 8
        q = 0
        while len(weak) < cap:
            r = seg.find(p4, q)
            if r < 0:
                break
            addr = s['va'] + r
            where = '%s:%s' % (s['name'], hex(addr))
            if r % 4 == 0 and where not in seen:
                seen.add(where)
                weak.append((where, 'a 4-byte RVA pattern in data, not a relocated slot'))
            q = r + 4
    return hits, weak


def main(argv):
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument('pe')
    ap.add_argument('--map', required=True)
    ap.add_argument('--from-json', required=True)
    ap.add_argument('--edges', help='isa-check.py --emit-edges JSON, for exact call sites')
    ap.add_argument('--max-stub', type=int, default=96)
    ap.add_argument('--name-filter', help='keep rows whose name matches this regex, e.g. "^(?!_R)"')
    ap.add_argument('--show-stub', type=int, default=2, help='print N stub bodies per verdict class')
    ap.add_argument('--limit', type=int, default=12)
    ap.add_argument('--json')
    ns = ap.parse_args(argv)
    blob = open(ns.pe, 'rb').read()
    machine, dirs, secs = isa_check.pe_sections(blob)
    if machine != 0x8664:
        print('stub-dispatch.py is written for x64 images (machine 0x%x)' % machine)
        return 2
    funcs = isa_check.functions(blob, dirs, secs)
    starts = [f[0] for f in funcs]
    rels = reloc_slots(blob, dirs, secs)
    base, code, dat, nsyms, _n = _at.load_map(ns.map)
    if not dat:
        print('%s has no data symbols - is it a linker map?' % ns.map)
        return 2
    daddrs = [a for a, _ in dat]
    by_name = {}
    for a, nm in code:
        by_name.setdefault(nm, []).append(a)
    cname = dict(code)
    caddrs = sorted({a for a, _ in code})

    def name_of(rva):
        """The map's name for an address, as `sym` or `sym+0xoff`.

        isa-check.py's `fn_faults` carries a fault count where backend-fallback.py's rows carry a name, and
        a name is needed twice over: `--name-filter` has to have something to match, and a row in the
        middle of a function is only tied back to its entry through `sym+0xoff`.
        """
        if rva in cname:
            return cname[rva]
        i = bisect.bisect_right(caddrs, rva) - 1
        return '%s+0x%x' % (cname[caddrs[i]], rva - caddrs[i]) if i >= 0 else ''

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    det = []
    for a, n in code:
        if crt.DETECTOR.search(n):
            k = bisect.bisect_right(starts, a) - 1
            if k >= 0 and funcs[k][0] <= a < funcs[k][1]:
                det.append((funcs[k][0], funcs[k][1], n))
    det = sorted(set(det))
    probe_ranges = ([d[0] for d in det], det) if det else None
    doc = json.load(open(ns.from_json, encoding='utf-8-sig'))
    # isa-check.py --json writes a one-element list wrapping its report; backend-fallback.py writes a bare
    # dict.  Both are legitimate inputs here.
    if isinstance(doc, list) and doc and isinstance(doc[0], dict):
        doc = doc[0]
    rows = [(rva, name or name_of(rva), cats, nc) for rva, name, cats, nc in rows_from(doc)]
    if ns.name_filter:
        pat = re.compile(ns.name_filter)
        rows = [r for r in rows if pat.search(r[1])]
    if not rows:
        print('%s yields no rows%s' % (ns.from_json, ' with that --name-filter' if ns.name_filter
                                       else ''))
        return 2
    edges, short = stub_edges(md, blob, secs, code, dat, daddrs, probe_ranges, ns.max_stub)
    calls = {}
    if ns.edges:
        # isa-check.py --emit-edges writes a one-element list wrapping its report; the `edges` key holds
        # [caller, site, callee] triples.  Accept a bare triple list too.
        rec = json.load(open(ns.edges, encoding='utf-8-sig'))
        rec = rec[0] if isinstance(rec, list) and rec and isinstance(rec[0], dict) else rec
        edge_list = rec['edges'] if isinstance(rec, dict) else rec
        for caller, site, callee in edge_list:
            calls.setdefault(int(callee, 16), []).append((int(caller, 16), int(site, 16)))
    print('== %s  (%d .pdata functions, %d map code symbols, %d of them <= %d bytes, %d jump edges)'
          % (ns.pe, len(funcs), nsyms, short, ns.max_stub, sum(len(v) for v in edges.values())))
    print('   %d function(s) named as a CPUID detector: %s'
          % (len(det), '; '.join(d[2][:44] for d in det[:3]) or 'none'))

    by_name = {}
    for a, nm in code:
        by_name.setdefault(nm, []).append(a)
    cname = dict(code)
    caddrs = sorted({a for a, _ in code})

    def map_entries(name, rva):
        """The linker-map entry for a row, which `.pdata` alone does not give.

        `exp2_fma+0x193` sits inside the *second* unwind entry of a kernel whose first entry is at
        0x2dff5e0; taking the exception table's start would look up jump edges for the wrong address and
        report a stub-gated kernel as unreferenced.
        """
        m = PLUS_OFF.match(name or '')
        out = list(by_name.get(m.group(1), ())) if m else []
        i = bisect.bisect_right(caddrs, rva) - 1
        if i >= 0:
            out.append(caddrs[i])
        return out

    def inbound(addr, depth=0, seen=()):
        """(guarded jumps, unguarded stub jumps, callers) for one address, following pure `jmp` thunks.

        A 5-byte `jmp target` in front of a function is the linker routing call sites, not an ISA
        dispatch: read as a stub it would brand everything behind it STUB-UNGUARDED, a false alarm.  So a
        one-instruction unconditional jump is replaced by whatever reaches the thunk, and a thunk nothing
        reaches disappears.  THUNK_MAX stays small on purpose - `jmp exp2_internal` after
        `cmp al, 3` is a dispatch and must not be swallowed here.
        """
        guarded, bare, callers = [], [], []
        for j in edges.get(addr, ()):
            if j['guard'] != 'none' or j['kind'] != 'jmp' or j['size'] > THUNK_MAX:
                (guarded if j['guard'] != 'none' else bare).append(dict(j, via=''))
                continue
            if j['stub'] in seen:
                bare.append(dict(j, via=''))
                continue
            g2, b2, c2 = inbound(j['stub'], depth + 1, seen + (j['stub'],))
            tag = '%s@%x' % (j['stub_name'], j['stub'])
            if not (g2 or b2 or c2):
                continue
            guarded += [dict(x, via=tag) for x in g2]
            bare += [dict(x, via=tag) for x in b2]
            callers += [(a, b, tag) for a, b in c2]
        callers += [(a, b, '') for a, b in calls.get(addr, ())]
        return guarded, bare, callers

    def self_guard(fstart, fend):
        """How the function's own body reaches its first non-baseline encoding.

        libucrt's `cosf` (rva 0x2df8940) opens with `cmp dword [rip+0xbc7059], 0 / je 0x2df86a0`, i.e. the
        flag test lives in the public entry and the VEX path is the fall-through, so there is no separate
        stub to find - the guard is the first thing the function does.
        """
        guards, probes, first, _ok = crt.body_scan(md, blob, secs, fstart, fend, dat, daddrs,
                                                  probe_ranges=probe_ranges)
        if not first:
            return None
        isa = [g for g in guards if g.get('isa')]
        pre = [p for p in probes if int(p.split()[0], 16) <= int(first['addr'], 16)]
        if isa:
            return ('%s: %s -> %s' % (isa[0]['addr'], isa[0]['text'], isa[0]['symbol']), first['addr'])
        if pre:
            return (pre[0], first['addr'])
        fa = int(first['addr'], 16)
        off = isa_check.rva_to_off(secs, fstart)
        for ins in md.disasm(blob[off:off + max(0, fa - fstart)], fstart):
            if ins.mnemonic != 'call' or not re.match(r'0x[0-9a-f]+$', ins.op_str.strip()):
                continue
            t = int(ins.op_str.strip(), 16)
            got = asks_cpu(t)
            if got:
                return ('call %s (%s) at %s [%s]' % (hex(t), cname.get(t, '?')[:44],
                                                      hex(ins.address), got), first['addr'])
        return None

    asks = {}

    def asks_cpu(addr, depth=0, seen=()):
        """How the function at `addr` asks the CPU what it supports, or None if it does not.

        crt-dispatch.py's rule is a name list (`std_detect`, `__isa_available_init`, `cpufactory`), which is
        blind to a crate-private helper with an ordinary name - `crc32fast::specialized::pclmulqdq::
        State::detect` at 0x2c1bb0 is precisely that, and `crc32fast::hash` dispatches three kernels on the
        value it returns.  Executing CPUID is a fact about the body, not about the name, so ask capstone,
        and follow one level of calls so a wrapper that only forwards to the probe still pays.
        """
        if addr in asks:
            return asks[addr]
        if addr in seen or depth > 1:
            return None
        k = bisect.bisect_right(starts, addr) - 1
        if k < 0 or not (funcs[k][0] <= addr < funcs[k][1]):
            return None
        lo, hi = funcs[k][0], min(funcs[k][1], funcs[k][0] + 0x3000)
        off = isa_check.rva_to_off(secs, lo)
        if off is None:
            return None
        sub, verdict = [], None
        for ins in md.disasm(blob[off:off + (hi - lo)], lo):
            if ins.mnemonic in ('cpuid', 'xgetbv'):
                verdict = '%s at %s' % (ins.mnemonic, hex(ins.address))
                break
            if ins.mnemonic == 'mov' and 'rip +' in ins.op_str:
                m = crt.RIPDISP.search(ins.op_str)
                if m:
                    sym = crt.name_at(dat, daddrs, ins.address + ins.size + int(m.group(1), 16))
                    if sym and crt.ISA_VARS.search(sym):
                        verdict = 'reads %s' % sym[:44]
                        break
            if ins.mnemonic == 'call' and re.match(r'0x[0-9a-f]+$', ins.op_str.strip()):
                sub.append(int(ins.op_str.strip(), 16))
        if not verdict:
            for c in sub:
                got = asks_cpu(c, depth + 1, seen + (addr,))
                if got:
                    verdict = '%s, reached through %s' % (got, cname.get(addr, hex(addr))[:40])
                    break
        asks[addr] = verdict
        return verdict

    def how(rva, name, ncalls, depth=0):
        k = bisect.bisect_right(starts, rva) - 1
        inside = k >= 0 and funcs[k][0] <= rva < funcs[k][1]
        ment = map_entries(name, rva)
        if not inside and not ment:
            return ('OUTSIDE-PDATA', ['not inside a function the exception table describes, and no '
                                      'linker-map symbol covers it either'], [], False, False)
        guarded, bare, callers = [], [], []
        for kk in dict.fromkeys([rva] + ([funcs[k][0]] if inside else []) + ment):
            g, b, c = inbound(kk)
            guarded += g
            bare += b
            callers += c
        guarded = list({(j['stub'], j['at']): j for j in guarded}.values())
        bare = list({(j['stub'], j['at']): j for j in bare}.values())
        callers = list(dict.fromkeys(callers))
        for j in bare:
            # `crc32fast::hash` asks a function, not a variable, so the jump looks bare until the callee's
            # own body is read; upgrade it before calling it an unguarded dispatch.
            if not j.get('calls'):
                continue
            for ca, ct in j['calls']:
                got = asks_cpu(ct)
                if got:
                    j['guard'] = 'detector-call'
                    j['detail'] = 'call %s (%s) at %s [%s], then %s at %s' % (
                        hex(ct), cname.get(ct, '?')[:44], ca, got, j['kind'], j['at'])
                    guarded.append(j)
                    break
        bare = [j for j in bare if j['guard'] == 'none']
        n = len(callers) if ns.edges else ncalls
        fstart = funcs[k][0] if inside else min(ment)
        fend = funcs[k][1] if inside else fstart + 0x800
        entry = min(ment + [fstart])
        if bare:
            j = bare[0]
            return ('STUB-UNGUARDED', ['%s (%#x, %d bytes) %s here at %s without testing anything first%s'
                                       % (j['stub_name'], j['stub'], j['size'], j['kind'], j['at'],
                                          (' via %s' % j['via']) if j['via'] else '')], guarded + bare,
                    False, False)
        if guarded:
            kinds = '/'.join(sorted({j['kind'] for j in guarded}))
            if n:
                return ('STUB+CALLERS', ['guarded by %s (%s) but %d caller(s) reach it too'
                                         % (guarded[0]['stub_name'], guarded[0]['detail'], n)] +
                        ['via thunk %s' % j['via'] for j in guarded if j['via']][:1], guarded,
                        False, False)
            return ('STUB-GATED', ['%s from %s (%#x, %d bytes)%s after %s'
                                   % (kinds, guarded[0]['stub_name'], guarded[0]['stub'],
                                      guarded[0]['size'], (' via thunk ' + guarded[0]['via'])
                                      if guarded[0]['via'] else '', guarded[0]['guard'])] +
                    [j['detail'] for j in guarded if j['detail']][:2], guarded, True, True)
        sg = self_guard(fstart, fend)
        if sg:
            return ('SELF-GATED', ['own body %s, first non-baseline encoding at %s' % (sg[0], sg[1])] +
                    (['also %d caller(s); they reach the dispatcher, which tests the flag' % n] if n else
                     []), guarded, True, True)
        if depth == 0:
            m = DTOR.match(name or '')
            if m:
                par = m.group('p')
                pa = by_name.get(par) or [a for a, nm in code if nm.startswith(par)]
                if pa:
                    pv, pw, _j, pexp, pguard = how(min(pa), par, 0, depth + 1)
                    why = ['thunk of %s, whose own entry is %s%s'
                           % (par[:56], pv, '' if pexp else ' (itself unexplained)')]
                    if pw:
                        why.append(pw[0][:96])
                    return ('DTOR-IN-PARENT', why, guarded, pexp, pguard)
        if not n:
            refs, weak = data_refs(blob, secs, entry, dat, daddrs, base, rels)
            tab = [r for r in refs if not r[1].startswith('$')]
            eh = [r for r in refs if r[1].startswith('$')]
            if tab:
                return ('TABLE-REF', ['no call and no jump, but the address is stored at %s inside %s'
                                      ' (a relocated 8-byte slot), which is a pointer-table question'
                                      % (tab[0][0], tab[0][1][:80])],
                        guarded, False, False)
            return ('UNREFERENCED', ['no call site, no jump from a short symbol, and no relocated '
                                     '.rdata/.data/.fptable pointer outside its own exception metadata'] +
                    (['%d slot(s) do hold it, all in %s, which is this function\'s own unwind bookkeeping'
                      % (len(eh), eh[0][1][:52])] if eh else []) +
                    (['%d byte-pattern match(es) like %s were not counted: an x64 pointer is 8 bytes and '
                      'relocated, and these are neither' % (len(weak), weak[0][0])] if weak else []),
                    guarded, True, False)
        if n and depth < 3:
            # Inheriting "explained" is not enough: `UNREFERENCED` means this scan found no way in, which is
            # a limit of the graph, not a guard.  A kernel may only borrow a caller's safety when that
            # caller's entry was actually seen to test the CPU, otherwise an unguarded chain rooted at
            # nothing-at-all turns every kernel below it green.  The dispatchprobe fixture has exactly such
            # a chain (dispatch -> kernel_sse42 -> unguarded), and this rule is what keeps it visible.
            sub = [how(a, '', 0, depth + 1) for a, _b, _via in callers]
            if all(s[4] for s in sub):
                return ('CALLED-BY-GATED', ['%d caller(s), every one entered only past a CPUID test this '
                                            'tool saw (%s)' % (n, '/'.join(sorted({s[0] for s in sub})))] +
                        ['call from %s (%s)' % (hex(a), cname.get(a, '?')[:60])
                         for a, _b, _via in callers[:2]], guarded, True, True)
            return ('CALLER-ONLY', ['%d caller(s), %d of them without an observed CPUID test on their own '
                                    'way in (%s), so the caller side stays crt-dispatch.py --callers\' '
                                    'question' % (n, sum(1 for s in sub if not s[4]),
                                                  '/'.join(sorted({s[0] for s in sub})) or 'none')],
                    guarded, False, False)
        return ('CALLER-ONLY', ['%d caller(s) and no stub jump; the caller side is crt-dispatch.py '
                                '--callers\' question' % n], guarded, False, False)

    tally, detail = {}, []
    for rva, name, cats, row_callers in rows:
        verdict, why, jumpers, ok, gflag = how(rva, name, row_callers)
        tally[verdict] = tally.get(verdict, 0) + 1
        detail.append((verdict, rva, name, cats, why, jumpers, ok, gflag))

    for v in ('STUB-GATED', 'SELF-GATED', 'DTOR-IN-PARENT', 'CALLED-BY-GATED', 'UNREFERENCED',
              'STUB+CALLERS', 'CALLER-ONLY', 'TABLE-REF', 'STUB-UNGUARDED', 'OUTSIDE-PDATA'):
        if tally.get(v):
            print('   %-15s %d' % (v, tally[v]))
    for verdict in ('STUB-UNGUARDED', 'CALLER-ONLY', 'STUB+CALLERS', 'TABLE-REF', 'SELF-GATED',
                    'DTOR-IN-PARENT', 'CALLED-BY-GATED', 'OUTSIDE-PDATA'):
        if not tally.get(verdict):
            continue
        brief = verdict in ('SELF-GATED', 'DTOR-IN-PARENT', 'TABLE-REF', 'CALLED-BY-GATED')
        if brief:
            print('   %s - the guard shape this tool did not have when it was written:' % verdict)
        seen = 0
        for v, rva, name, cats, why, jumpers, ok, gflag in detail:
            if v != verdict or (brief and seen >= ns.limit):
                continue
            seen += 1
            print('   %-15s %#-10x %-40s %s' % (v, rva, name[:40],
                                                ', '.join('%s x%d' % (k, n) for k, n in
                                                          sorted(cats.items()))[:34]))
            for w in why[:2]:
                print('       %s' % w[:110])
    shown = {}
    for v, rva, name, cats, why, jumpers, ok, gflag in detail:
        if v in ('STUB-GATED', 'STUB+CALLERS') and len(shown) < ns.show_stub:
            key = jumpers[0]['stub'] if jumpers else None
            if key not in shown:
                shown[key] = (v, rva, why, jumpers[0]['stub_name'])
    for key, (v, rva, why, snm) in shown.items():
        off = isa_check.rva_to_off(secs, key)
        print('   %s: %s at %#x -> target %#x' % (v, snm, key, rva))
        for ins in md.disasm(blob[off:off + 96], key):
            print('       %-4x %-16s %s %s' % (ins.address - key, ins.bytes.hex(), ins.mnemonic,
                                               ins.op_str))
            if ins.mnemonic.startswith('j'):
                break
    explained = sum(1 for d in detail if d[6])
    print('   %d of %d row(s) explained (STUB-GATED, SELF-GATED, CALLED-BY-GATED, a DTOR-IN-PARENT whose '
          'parent is explained, or no inbound edge at all); the rest are a caller-side question, which '
          'crt-dispatch.py --callers answers, or a pointer-table question.' % (explained, len(rows)))
    print('   A STUB-GATED row says the *entry* is conditional; it does not say the flag is written by a '
          'probe that asks for the right feature. __acrt_initialize_fma3 asks cpuid leaf 1 for AVX+FMA '
          'and then xgetbv, so a K10 leaves __use_fma3_lib at zero - check the writer for any new flag '
          'name this tool has not seen.')
    if ns.json:
        json.dump([{'verdict': v, 'rva': hex(r), 'name': n, 'cats': c, 'why': w, 'explained': ok,
                    'stubs': [{'at': hex(j['stub']), 'from': j['at'], 'kind': j['kind'],
                              'guard': j['guard'], 'via': j['via'], 'detail': j['detail']}
                             for j in js]}
                   for v, r, n, c, w, js, ok, gg in detail],
                  open(ns.json, 'w', encoding='utf-8'), indent=1)
        print('   json -> %s' % ns.json)
    print('   %d of them sit behind a CPUID test that was actually seen; "explained" is the wider word and '
          'includes a function nothing reaches at all, which is weaker evidence than a guard.'
          % sum(1 for d in detail if d[7]))
    return 0 if explained == len(rows) else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
