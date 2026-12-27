#!/usr/bin/env python3
"""simd-attribution.py - answer "which Rust function is this faulting instruction inside?".

isa-check.py can only say how many encodings a K10 cannot decode and whether a static walk from
CPUID reaches them.  Both numbers are about the same for the released Taskmgr.exe (7153) and for
our own baseline rebuild of it (7242), which means the instructions are not a target-cpu mistake: they are
runtime-dispatched SIMD backends that `#[target_feature(enable = "...")]` compiles regardless of
-C target-cpu.  Whether that is safe depends on the function they sit in, and a bare address
table cannot show that.

A linker map can.  `cargo rustc ... -- -C 'link-arg=/MAP:out.map'` (quote the whole -C argument or
bash eats the backslashes in a Windows path) gives one symbol per function,
so each faulting function from isa-check's JSON joins onto a name, and a name like
`crc32fast::specialized::pclmulqdq::calculate_avx2` reads very differently from
`serde_json::from_slice`.

Three things about the join are worth stating because getting them wrong makes the report silently
lie.  First, link.exe prints map symbol addresses as *absolute* VAs against the "Preferred load
address" in the header, while isa-check walks sections at their RVA, so the base has to be
subtracted (read from the header, not assumed).  Second, .pdata's BeginAddress is a function start
and so is a map code symbol, so the join is by *exact address equality* wherever it can be; a
nearest-below fallback is counted and reported separately instead of merged in.  Third, the map
lists .rdata objects too, so only sections the map itself labels CODE may answer for code.

Categories are split the way isa-check splits them: only encodings that actually raise #UD on K10
count as faults.  TZCNT and the XSAVE family are reported as their own numbers, because tzcnt is a
wrong-answer hazard rather than a crash and lumping them together would hide both.

This tool is evidence, not a verdict: it groups the sites and prints the ones a human should look
at.  Anything it cannot place is reported as unplaced, and a function holding a fault whose name
does not mention an instruction set stays on the list.

Usage:
    python -I tools/simd-attribution.py work/argus-fn.json --map work/argus.map
    python -I tools/simd-attribution.py work/argus-fn.json --map argus.map --show 25 --json out.json
Exit code is 0 when the join placed most sites, 1 when too little could be placed to say anything.
"""
import bisect
import json
import os
import re
import sys

# Instruction-set names that mean "this is a hardware backend picked at runtime".  Deliberately
# narrow: matching "vector" or "simd" alone sweeps in ordinary code and makes the report lie.
ISA = re.compile(r'(^|[^a-z0-9])(avx ?-?512|avx2|avx|sse ?4\.?[12]|sse4a|fma3?f?|f16c|bmi ?[12]|'
                 r'sha ?(256|512|ni|1|0)|clmul|pclmul|xrstors?|xsave[a-z]*|xgetbv|la57|rdrand|rdseed|'
                 r'movbe|gfni|vpclmul|wasm[a-z0-9_]*|neon|sve|altivec|hard_float|_simd|simd_|'
                 r'detect|feature_?detect|is_x86_feature)', re.I)
# The same idea without a boundary rule, because v0 mangling glues every identifier to its
# decimal length: "...12simd_adler323imp4avx23imp10update_imp" has no non-alnum character before
# "avx2", so the strict form above cannot see it and the report would claim a dispatched AVX2
# kernel is unexplained.  Splitting on digits restores the segment boundary.  Kept as a separate
# number from the strict match so widening the rule stays visible in the output, and deliberately
# narrow per token: "sve" needs a separator after it or it matches "reserve", "fma" is only fma3
# or it matches "format", and bare "sha" would match "shared".
ISA_SEG = re.compile(r'(?i)(avx|sse4|ssse3|f16c|bmi|pclmul|clmul|gfni|movbe|fma3|xsave|xrstor|'
                     r'xgetbv|rdrand|rdseed|tzcnt|popcnt|lzcnt|wasm|_simd|simd_|_sha[1235]?|'
                     r'sha[1235]_|_aes[0-9]?|aes_|neon|sve[0-9_])')
# Words that look like a backend name but are not one.
NOISE = re.compile(r'(nonsimd|unsimd|no_simd|simde?_compat)', re.I)
# isa-check counts these in fn_faults but neither raises #UD on K10 (see its docstring).
NONFAULT = ('TZCNT->BSF alias', 'XSAVE family')
ALIAS = 'TZCNT->BSF alias'

HEAD_BASE = re.compile(r'Preferred load address is ([0-9a-fA-F]+)')
# Section table: " 0001:00000000 02e100b0H .text  CODE".  Needed because the symbol table also
# lists .rdata/.data objects, and a data symbol must not be allowed to answer for code.
HEAD_SEC = re.compile(r'^([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)H\s+(\S+)\s+(\S+)')
# Symbol table: " 0001:00000000  _RINv...  0000000140001000 f  argus.foo.rcgu.o".  The name is
# non-greedy so a decorated name with spaces still ends up left of the 16-hex column.
SYM = re.compile(r'^([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(.+?)\s+([0-9a-fA-F]{16})\s*(\S*)\s*(.*)$')


def demangle(name):
    """Legacy Rust mangling (_ZN...E) -> a::b::c.  v0 mangling (_RN...) is left intact for
    matching; crate_of() pulls the readable crate out of it instead of half-decoding it."""
    if name.startswith('_ZN') or name.startswith('_ZNK'):
        body = name[3:]
        segs, i = [], 0
        while i < len(body):
            if body[i] == 'E':
                break
            if body[i].isdigit():
                j = i
                while j < len(body) and body[j].isdigit():
                    j += 1
                n = int(body[i:j])
                segs.append(body[j:j + n])
                i = j + n
            else:
                segs.append(body[i])
                i += 1
        if segs:
            return '::'.join(segs)
    return name


# v0: `...Cs<hash>_<len><crate><len><item>...` - the crate is the first length-prefixed identifier
# after a hash.  Only the crate is pulled out; decoding inlining, generics and closures from a
# regex would produce confident nonsense.
V0_CRATE = re.compile(r'C[sp][0-9A-Za-z]+_(\d{1,3})([A-Za-z_][A-Za-z0-9_]*)')


def crate_of(name):
    m = V0_CRATE.search(name)
    if m:
        return m.group(2)[:int(m.group(1))]
    if name.startswith('_ZN') or name.startswith('_RN'):
        return name[:24]
    if name.startswith('?'):        # C / CRT symbol, e.g. ?memcpy@@YAXPEA_K0_K@Z
        return 'CRT/native'
    return name.split('::')[0][:32]


def load_map(path):
    """-> (base, code_syms, data_syms, n_rows, n_code_sections).  Addresses come back as RVAs,
    i.e. with the map's own preferred base subtracted, so they join isa-check directly."""
    base = None
    code_secs = set()
    rows = []
    with open(path, 'r', errors='replace') as fh:
        for line in fh:
            if base is None:
                m = HEAD_BASE.search(line)
                if m:
                    base = int(m.group(1), 16)
                    continue
            m = HEAD_SEC.match(line.strip())
            if m:
                if m.group(5).upper() == 'CODE':
                    code_secs.add(m.group(1))
                continue
            m = SYM.match(line.strip())
            if not m:
                continue
            rows.append((m.group(1), int(m.group(4), 16), demangle(m.group(3))))
    code = sorted((a - (base or 0), n) for s, a, n in rows if s in code_secs)
    dat = sorted((a - (base or 0), n) for s, a, n in rows if s not in code_secs)
    return base, code, dat, len(rows), len(code_secs)


def isa_named(name):
    """True when the symbol's own name says it is an instruction-set backend.  ISA_SEG needs no
    boundary around its tokens because every token in it is technical (there is no English word
    containing "movbe" or "f16c"), which is also what lets it read through mangled form."""
    if NOISE.search(name):
        return False
    return bool(ISA.search(name) or ISA_SEG.search(name))


def sites(cats, want):
    return sum(v for c, v in (cats or {}).items() if c in want)


def main(argv):
    args = list(argv)
    if not args or '--map' not in args:
        print(__doc__)
        return 2
    map_path = args[args.index('--map') + 1]
    show = 12
    if '--show' in args:
        show = int(args[args.index('--show') + 1])
    out_json = args[args.index('--json') + 1] if '--json' in args else None
    rest = [a for a in args if not a.startswith('--') and a not in (map_path, str(show), out_json)]
    if not rest:
        print('need the isa-check --json file')
        return 2
    src = rest[0]

    data = json.load(open(src, encoding='utf-8-sig'))
    rec = data[0] if isinstance(data, list) else data
    fn_faults = rec.get('fn_faults')
    if not fn_faults:
        print('%s has no fn_faults table - re-run isa-check.py with the current tools tree '
              '(the field was added after this scan)' % src)
        return 1

    base, code, dat, parsed, nsecs = load_map(map_path)
    if not code:
        print('no code symbols found in %s (%d symbol rows parsed, %d sections labelled CODE) - is '
              'this a linker map produced by /MAP?' % (map_path, parsed, nsecs))
        return 1
    if base is None:
        print('the map has no "Preferred load address" line; matching the two tables as-is')
        base = 0
    lo = code[0][0]
    # Sanity, not guesswork: link.exe's first code symbol is the first byte of the first code
    # section, so if subtracting the preferred base does not land near 0 the files disagree.
    if not 0 < lo < 0x20000:
        print('map does not line up: first code symbol is 0x%x with preferred base 0x%x '
              '(expected a small RVA) - %s and %s are probably different binaries'
              % (code[0][0] + base, base, map_path, src))
        return 1

    fault_cats = set(rec.get('counts', {})) - set(NONFAULT)
    if not fault_cats:
        print('the scan lists no faulting categories, so there is nothing to attribute')
        return 1
    addrs = [a for a, _ in code]
    at = dict(code)

    per = {}
    rows = {}
    stats = {'exact': 0, 'nearest': 0, 'unplaced': 0}
    fs = {'exact': 0, 'nearest': 0, 'unplaced': 0}       # faulting sites per placement kind
    ts = {'exact': 0, 'nearest': 0, 'unplaced': 0}       # tzcnt sites per placement kind
    for hexva, n, cats, reached in fn_faults:
        va = int(hexva, 16)
        fault = sites(cats, fault_cats)
        alias = sites(cats, {ALIAS})
        where, off = None, ''
        if va in at:
            where = 'exact'
        else:
            j = bisect.bisect_right(addrs, va) - 1
            if j >= 0 and va - addrs[j] < 0x10000:
                where, off = 'nearest', '+0x%x' % (va - addrs[j])
        if where is None:
            stats['unplaced'] += 1
            fs['unplaced'] += fault
            ts['unplaced'] += alias
            rows[hexva] = None
            continue
        name = at[va] if where == 'exact' else code[j][1]
        stats[where] += 1
        fs[where] += fault
        ts[where] += alias
        clean = name.lstrip('_')
        hit = isa_named(clean)
        key = (crate_of(clean), hit)
        b = per.setdefault(key, {'fault': 0, 'tzcnt': 0, 'fns': 0, 'gated': 0, 'cats': {},
                                 'example': '', 'example_n': -1})
        b['fault'] += fault
        b['tzcnt'] += alias
        b['fns'] += 1
        b['gated'] += 1 if reached else 0
        for c, v in (cats or {}).items():
            b['cats'][c] = b['cats'].get(c, 0) + v
        if fault > b['example_n']:
            b['example_n'] = fault
            b['example'] = (clean[:140] + off) if len(clean) > 140 else clean + off
        rows[hexva] = [clean[:180] + off, where, hit, fault, alias, bool(reached)]

    all_faults = sum(f[3] for f in rows.values() if f) + fs['unplaced']
    all_alias = sum(f[4] for f in rows.values() if f) + ts['unplaced']
    isa_sites = sum(v['fault'] for (c, h), v in per.items() if h)
    other_sites = sum(v['fault'] for (c, h), v in per.items() if not h)
    strict = sum(r[3] for r in rows.values() if r and ISA.search(r[0]) and not NOISE.search(r[0]))

    print('simd-attribution  %s' % os.path.basename(str(rec.get('file', src))))
    print('   %d code symbols + %d data symbols from %s, preferred base 0x%x'
          % (len(code), len(dat), os.path.basename(map_path), base))
    print('   %d functions hold an unusual instruction; %d of those sites fault on K10, '
          '%d are tzcnt, %d sit outside the .pdata table'
          % (len(fn_faults), all_faults, all_alias, rec.get('faults_outside_function_table', 0)))
    for k, label in (('exact', 'placed on an exact symbol start '),
                     ('nearest', 'placed inside a nearby symbol   '),
                     ('unplaced', 'not placed at all               ')):
        print('   %s : %4d functions, %5d faulting, %5d tzcnt' % (label, stats[k], fs[k], ts[k]))
    print('   faulting sites inside a symbol naming an ISA backend : %d (%d of them by strict '
          'word boundary alone)' % (isa_sites, strict))
    print('   faulting sites inside a symbol naming anything else  : %d' % other_sites)
    if all_faults and fs['exact'] + fs['nearest'] == 0:
        print('   nothing placed - the map and the scan do not describe the same binary')
        return 1

    def table(title, keep):
        sel = sorted(((v, k) for k, v in per.items() if keep(k) and v['fault']),
                     key=lambda kv: -kv[0]['fault'])
        print('   %s (%d sites across %d crates):'
              % (title, sum(v['fault'] for v, _ in sel), len({k[0] for _, k in sel})))
        for v, (crate, hit) in sel[:show]:
            print('     %5d faults %4d tzcnt %3d fn %2d gated  [%s] %s  %s'
                  % (v['fault'], v['tzcnt'], v['fns'], v['gated'], 'ISA' if hit else '   ', crate,
                     ', '.join('%s x%d' % kv for kv in
                               sorted(v['cats'].items(), key=lambda kv: -kv[1])[:3])))
            print('              %s' % v['example'][:140])

    table('holders that do NOT explain themselves as an ISA backend', lambda k: not k[1])
    table('holders that DO name an ISA backend', lambda k: k[1])
    unplaced = sorted((h for h, v in rows.items() if v is None), key=lambda h: int(h, 16))
    print('   unplaced functions: %d, e.g. %s' % (len(unplaced), ' '.join(unplaced[:6])))
    if out_json:
        json.dump({'file': rec.get('file'), 'map': map_path, 'base': hex(base),
                   'placement': stats,
                   'faulting_sites': {'exact': fs['exact'], 'nearest': fs['nearest'],
                                      'unplaced': fs['unplaced']},
                   'tzcnt_sites': {'exact': ts['exact'], 'nearest': ts['nearest'],
                                   'unplaced': ts['unplaced']},
                   'isa_named_sites': isa_sites, 'other_sites': other_sites,
                   'buckets': [{'crate': k[0], 'isa_named': k[1], **v}
                               for k, v in sorted(per.items(), key=lambda kv: -kv[1]['fault'])],
                   'functions': rows,
                   },
                  open(out_json, 'w', encoding='utf-8'), indent=1)
        print('   json -> %s' % out_json)
    # If most of the sites cannot be placed, any conclusion about dispatch is unsupported.
    return 0 if (fs['exact'] + fs['nearest']) * 2 > all_faults else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
