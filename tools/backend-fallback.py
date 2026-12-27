#!/usr/bin/env python3
"""backend-fallback.py - does a faulting function have a decodable sibling at its dispatch site?

crt-dispatch.py answers "is this AVX2 kernel gated by something we can name".  For the Rust rebuilds
the answer is often no, which leaves the question that actually decides whether the legacy board
survives: **is there a non-SIMD implementation of the same job at all?**  Two very different things
look identical from a faulting-instruction count.

  crc32fast's `Crc::update` switches over four backends - legacy `pclmulqdq`, two VEX forms, and a
  scalar loop containing nothing a K10 cannot decode.  If the probe runs and the field is filled, the
  K10 takes the scalar branch and survives.

  a kernel that is the *only* implementation of its job, reached from an ordinary function with no
  alternative nearby.  On a K10 that is a hard #UD, and no amount of "it's dispatched somewhere"
  reasoning saves it.

This tool separates them without executing anything.  From `isa-check.py --emit-edges` it takes the
direct call graph, and for every function holding a non-baseline encoding it looks at the call sites
that reach it.  A *sibling* is another direct call target whose site sits within `--window` bytes in
the same caller - which is what an LLVM-lowered dispatch block looks like - and it only counts as a
backup when three things hold: its own body has no faulting encoding, its map symbol shares a long
prefix with the faulting function's symbol (same crate, same module: `zune_jpeg::color_convert::avx2::
ycbcr_to_rgb_avx2` next to `...::generic::ycbcr_to_rgb`), and it is not a panic/alloc/format helper.

That third condition is not decoration.  Measured on argus.exe with the prefix rule off, widening the
window from 0x60 to 0x400 "found a fallback" for 5 more functions and every one of them was a nearby
`core::panicking::panic` or `alloc::raw_vec::handle_error` - clean code, but not a backend.  Without
the module rule the tool gets more confident as it gets more wrong.

Verdicts:
    FAULT-ONLY          faulting, has direct callers, no baseline-clean sibling nearby
    FAULT-ONLY-UNKNOWN  faulting, but the graph records no caller for it (pointer dispatch)
    BACKUP-NEARBY       at least one believable fallback sits inside the dispatch window

Both halves stay approximate and the tool says so: a same-module sibling in the window is a strong
lead, not proof that the two calls compute the same thing, and a function absent from the fault table
only means "no faulting instruction inside the .pdata table".  So FAULT-ONLY is a list to act on
(rebuild with that backend off, or don't ship the component) and BACKUP-NEARBY is a list to read.

Usage:
    python -I tools/backend-fallback.py PE --from-json work/pe-fn-edges.json --map PE.map
    python -I tools/backend-fallback.py PE --from-json work/pe-fn-edges.json --map PE.map \
        --window 0x400 --min-common 12 --json work/fb.json

Exit code: 0 when no faulting function came out FAULT-ONLY, 1 otherwise, 2 on a usage error.
"""
import argparse
import bisect
import importlib.util
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    'isa_check_bf', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'isa-check.py'))
isa_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(isa_check)
_at_spec = importlib.util.spec_from_file_location(
    'simd_attribution_bf', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       'simd-attribution.py'))
at = importlib.util.module_from_spec(_at_spec)
_at_spec.loader.exec_module(at)

# Never a SIMD backend for anything: unwinding, bounds checks, allocation failure, formatting.
NONBACKEND = re.compile(r'(panicking|panic_const|panic_handler|slice5index|slice_index|raw_vec|'
                       r'unwind|__CxxThrowException|fmt5|fmt6|alloc6string|handle_error|'
                       r'TryFromSliceError|range_end_match)', re.I)


CHUNK = re.compile(r'[A-Za-z_][A-Za-z0-9_]{7,}')


def path_tokens(sym):
    """The length-prefixed identifiers inside a legacy-mangled Rust symbol.

    `..._9crc32fast11specialized9pclmulqdq14calculate_avx2` -> crc32fast, specialized, pclmulqdq,
    calculate_avx2.  Parsing this way keeps the 13-character crate hash (`Cs2I0yKInCPsp`) out of the
    comparison, which matters: two symbols from the same crate share that hash, and matching on it
    "proves" a crc32fast AVX2 kernel and an unrelated function in the same crate are the same job.
    """
    toks, i, n = [], 0, len(sym)
    while i < n:
        if sym[i].isdigit():
            j = i
            while j < n and sym[j].isdigit():
                j += 1
            ln = int(sym[i:j])
            if 0 < ln <= 64 and j + ln <= n and re.match(r'^[A-Za-z_][A-Za-z0-9_]*$',
                                                          sym[j:j + ln]):
                toks.append(sym[j:j + ln])
                i = j + ln
                continue
            i = j
        else:
            i += 1
    return toks


def lcs(a, b):
    best = ''
    for i in range(len(a)):
        for ln in range(len(a) - i, 0, -1):
            if ln <= len(best):
                break
            if a[i:i + ln] in b:
                if ln > len(best):
                    best = a[i:i + ln]
                break
    return best


def pair_tier(a, b, min_common, min_token):
    """How strongly two symbols look like two implementations of one job.

    SAME_NAME  a long shared run inside one identifier (`match_header_value_simd_avx2` vs
               `match_header_value_simd_sse42`) - the backend segment sits in the middle of the path,
               so a *prefix* test misses exactly this pair.
    SAME_CRATE only a whole path token in common (module or crate name) - a lead worth reading, and
               deliberately not a claim that the two functions compute the same thing.
    """
    ta, tb = path_tokens(a), path_tokens(b)
    best = ''
    for xa in ta:
        for xb in tb:
            m = lcs(xa, xb)
            if len(m) >= min_common:
                return 'SAME_NAME', m
            if len(m) > len(best):
                best = m
    shared = [x for x in ta if x in tb and len(x) >= min_token]
    if shared:
        return 'SAME_CRATE', sorted(shared, key=len)[-1]
    return 'UNRELATED', best


def main(argv):
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument('pe')
    ap.add_argument('--from-json', required=True)
    ap.add_argument('--map', required=True)
    ap.add_argument('--window', type=lambda x: int(x, 0), default=0x400)
    ap.add_argument('--min-common', type=int, default=12,
                    help='character run inside one identifier that makes two symbols the same job')
    ap.add_argument('--min-token', type=int, default=8,
                    help='length a whole shared path token must have to count as same-crate evidence')
    ap.add_argument('--strict', action='store_true',
                    help='only SAME_NAME pairs count as a fallback at all')
    ap.add_argument('--limit', type=int, default=12)
    ap.add_argument('--explained',
                    help='crt-dispatch.py --json output; functions it already proved gated are left '
                         'out, so FAULT-ONLY is the residue rather than the whole fault table')
    ap.add_argument('--json')
    ns = ap.parse_args(argv)
    if not os.path.exists(ns.pe):
        print('%s does not exist' % ns.pe)
        return 2
    rec = json.load(open(ns.from_json, encoding='utf-8-sig'))
    rec = rec[0] if isinstance(rec, list) else rec
    if 'edges' not in rec:
        print('%s has no "edges" key - re-run isa-check.py with --emit-edges' % ns.from_json)
        return 2
    base, code, dat, nsyms, _n = at.load_map(ns.map)
    if not code:
        print('%s yielded no code symbols - is it a linker map?' % ns.map)
        return 2
    caddrs = [a for a, _ in code]

    def name(a):
        j = bisect.bisect_right(caddrs, a) - 1
        return code[j][1] if j >= 0 and code[j][0] == a else (
            '%s+0x%x' % (code[j][1], a - code[j][0]) if j >= 0 else '(below map base at %s)' % hex(a))

    explained = set()
    if ns.explained:
        for r in json.load(open(ns.explained, encoding='utf-8-sig')):
            if r.get('verdict') in ('DISPATCHED', 'DISPATCHED-BY-CALLER'):
                explained.add(int(r['fn'], 16))
        if not explained:
            print('%s lists no DISPATCHED / DISPATCHED-BY-CALLER function' % ns.explained)
            return 2
    fault_cats = set(rec.get('counts', {})) - set(isa_check.SAFE) - {'TZCNT->BSF alias',
                                                                   'XSAVE family'}
    faults = {}
    for h, _n2, cats, _r in rec.get('fn_faults', []):
        if any(k in fault_cats for k in (cats or {})):
            faults[int(h, 16)] = cats or {}
    fwd, callers = {}, {}
    for c, site, callee in rec['edges']:
        fwd.setdefault(int(c, 16), []).append((int(site, 16), int(callee, 16)))
        callers.setdefault(int(callee, 16), []).append((int(c, 16), int(site, 16)))

    tally, hard, rows = {}, [], []
    print('== %s  (%d faulting functions, %d already explained by crt-dispatch and skipped, '
          '%d callers in graph, window %#x, min shared run %d%s)'
          % (ns.pe, len(faults), len(explained), len(callers), ns.window, ns.min_common,
             ', strict' if ns.strict else ''))
    for f in sorted(faults):
        if f in explained:
            continue
        cats = faults[f]
        sites = callers.get(f, [])
        fname = name(f)
        backups = []
        for caller, site in sites:
            if NONBACKEND.search(name(caller)):
                continue
            for osite, ocallee in fwd.get(caller, []):
                if ocallee == f or ocallee in faults or NONBACKEND.search(name(ocallee)):
                    continue
                if abs(osite - site) > ns.window:
                    continue
                tier, why = pair_tier(fname, name(ocallee), ns.min_common, ns.min_token)
                if tier == 'UNRELATED':
                    continue
                backups.append((caller, site, osite, ocallee, tier, why))
        strong = [b for b in backups if b[4] == 'SAME_NAME']
        if ns.strict:
            backups = strong
        tally['same-name' if strong else ('same-crate' if backups else 'none')] = \
            tally.get('same-name' if strong else ('same-crate' if backups else 'none'), 0) + 1
        verdict = ('FAULT-ONLY-UNKNOWN' if not sites else
                   'BACKUP-NEARBY' if backups else 'FAULT-ONLY')
        tally[verdict] = tally.get(verdict, 0) + 1
        rows.append({'fn': hex(f), 'name': fname, 'cats': cats, 'verdict': verdict,
                     'callers': len(sites),
                     'backups': [[hex(x) for x in b[:4]] + list(b[4:6])
                                 for b in backups[:3]]})
        if verdict == 'FAULT-ONLY':
            hard.append((sum(cats.values()), f, fname, len(sites), cats))
        if verdict != 'BACKUP-NEARBY':
            continue
        if len([r for r in rows if r['verdict'] == 'BACKUP-NEARBY']) <= ns.limit:
            b = sorted(backups, key=lambda x: x[4] != 'SAME_NAME')[0]
            print('   %-10s %-46s %2d callers -> %-10s %s  (via %s)'
                  % (hex(f), fname[:46], len(sites), b[4], name(b[3])[:46], b[5][:20]))
    print('   %d faulting functions have a baseline-clean sibling within %#x (%d by name, %d only by '
          'shared path token), %d have none, %d have no caller in the graph'
          % (tally.get('BACKUP-NEARBY', 0), ns.window, tally.get('same-name', 0),
             tally.get('same-crate', 0), tally.get('FAULT-ONLY', 0),
             tally.get('FAULT-ONLY-UNKNOWN', 0)))
    if hard:
        print('   FAULT-ONLY: faulting code, real callers, and no decodable implementation of the '
              'same job within %#x - on a K10 these fault whenever they run' % ns.window)
        for n, f, fn, k, cats in sorted(hard, reverse=True)[:ns.limit]:
            print('     %6d sites  %-10s %d callers  %s  [%s]'
                  % (n, hex(f), k, fn[:74], ', '.join(sorted(cats))))
    print('   tiers: same-name = an identifier run of %d+ characters says it is the same job under a '
          'different backend; same-crate = only a path token in common, which is a lead to read, not a '
          'claim. A function missing from the fault table only means no fault inside .pdata.'
          % ns.min_common)
    if ns.json:
        json.dump({'tally': tally, 'rows': rows}, open(ns.json, 'w', encoding='utf-8'), indent=1)
        print('   json -> %s' % ns.json)
    return 1 if tally.get('FAULT-ONLY') else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
