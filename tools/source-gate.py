#!/usr/bin/env python3
"""source-gate.py - prove the runtime gate from the crate source instead of guessing from machine code.

backend-fallback.py ends with a list of faulting functions that have no decodable sibling visible in
one caller body.  That is a limitation of looking at *one caller*: every crate on that list dispatches
through `std::is_x86_feature_detected!`, whose CPUID answer is cached, or through a function-pointer
table (`cpufactory`), and neither shape shows up as a `[rip+disp]` comparison next to the call.

This tool closes that gap with the thing that actually decides the question - the source of the crate
that emitted the kernel.  For each function name handed to it (usually the rows of a
`backend-fallback.py --json` file) it:

  1. reads the crate name out of the mangled symbol (`..._9zune_jpeg4idct4avx2...` -> zune-jpeg),
  2. finds that crate inside a cargo registry (`<registry>/<hash>/index.crates.io-*/zune-jpeg-0.5.17`),
  3. collects every runtime gate in its `src/` tree - `is_x86_feature_detected!("<ext>")` and
     `cpufeatures::new!(handle, "<ext>", ...)` - with file and line, then, when the crate itself has
     none, the same gates one dependency deep (sha2's SHA-NI path is guarded by cpufeatures, and
     rand_chacha's AVX2 refill by ppv-lite86's `dispatch!` macro).  A `target_feature = "<ext>"` cfg is
     recorded separately because compile-time selection is *not* a gate: if the kernel is in the binary,
     the cfg was true.
  4. asks whether the extensions that function actually uses - read from its name, or from the
     fault categories isa-check filed it under when the name says nothing - are all absent on the
     target CPU.

Verdicts:
    RUNTIME-GATED      the crate asks the CPU for that extension in code that is compiled into the
                       library, and the K10 says no, so the kernel's entry condition is false at run
                       time.  An extension with no detector of its own counts as covered when a gated
                       extension implies it (see IMPLIES): the kernel needs both, so the one answer "no"
                       is what decides.
    POINTER-DISPATCH   the crate selects backends through cpufactory function pointers; a soft backend
                       exists but no textual gate guards the call site
    COMPILE-TIME-ONLY  the only evidence is `target_feature` cfg - the code would run and fault
    TEST-ONLY-EVIDENCE the only detector for that extension sits inside `#[cfg(test)]` code, which is not
                       in the binary; the gate is real in the test suite and absent on the board
    NO-EVIDENCE        no detection found for the extension this function's name claims
    NO-CRATE           the crate is not in the registry (workspace member, patched copy, ...)
    C-SYMBOL           not a Rust symbol at all (plain C math/libm names), so crate source cannot speak
                       for it and the caller-graph tools have to

Exit code: 0 when every row came out RUNTIME-GATED, POINTER-DISPATCH or BASELINE-OK; 1 when any row is
COMPILE-TIME-ONLY, TEST-ONLY-EVIDENCE, NO-EVIDENCE, NO-CRATE or C-SYMBOL; 2 on a usage error.  A
RUNTIME-GATED verdict is a statement about the *source*; the binary still has to be the one built from
it, which is what the map and the attribution join in the other tools are for.

Usage:
    python -I tools/source-gate.py work/fb-argus-strict.json --registry F:/s2c/legacy/cargo/registry/src
    python -I tools/source-gate.py work/fb-arke.json --registry DIR --json work/sg-arke.json
"""
import argparse
import json
import os
import re
import sys

# AMD Phenom II X4 955 ("Deneb", K10 family 16).  Everything else in this list is absent, and that is
# the whole argument: SSE4.1/4.2, SSSE3, AVX/AVX2, AVX-512, PCLMULQDQ, AES-NI, BMI1/2, FMA, F16C,
# RDRAND are all missing on this socket.
K10_HAS = {'mmx', 'sse', 'sse2', 'sse3', 'sse4a', 'popcnt', 'lzcnt', 'abm', 'cx16', 'rdtscp', 'nx',
           '3dnow', '3dnowext'}

# What a crate writes in a path segment versus what it passes to the detector.
ALIAS = {'sse42': 'sse4.2', 'sse41': 'sse4.1', 'sse4': 'sse4.1', 'ssse3': 'ssse3', 'avx2': 'avx2',
         'avx': 'avx', 'avx512': 'avx512f', 'avx512f': 'avx512f', 'avx512bw': 'avx512bw',
         'pclmulqdq': 'pclmulqdq', 'vpclmulqdq': 'vpclmulqdq', 'vaes': 'vaes', 'aes': 'aes',
         'bmi': 'bmi1', 'bmi2': 'bmi2', 'fma': 'fma', 'f16c': 'f16c', 'rdrand': 'rdrand',
         'neon': 'neon', 'sse4a': 'sse4a', 'xsave': 'xsave'}
BACKEND_TOKEN = re.compile(r'^(avx512bw|avx512f|avx512|avx2|sse4a|sse42|sse41|sse4|ssse3|vpclmulqdq|'
                           r'pclmulqdq|vaes|aes|f16c|fma|bmi2|bmi|rdrand|xsave|sha)$', re.I)

# isa-check.py's own fault categories, which is the only place some of these can come from: a kernel
# such as aho_corasick::packed::teddy::builder::x86_64 says nothing about which extension it uses.
# The two rows mapped to None are the ones isa-check does not count as faults at all.
CAT_FEATURE = {'AVX/AVX2': 'avx2', 'AVX-512': 'avx512f', 'SSSE3': 'ssse3', 'SSE4.1': 'sse4.1',
               'SSE4.2': 'sse4.2', 'PCLMULQDQ': 'pclmulqdq', 'AVX+AES': 'vaes', 'AES-NI': 'aes',
               'SHA-NI': 'sha', 'BMI1/BMI2': 'bmi1', 'BMI2': 'bmi2', 'F16C': 'f16c', 'FMA': 'fma',
               'RDRAND': 'rdrand', 'MOVBE': 'movbe', 'TZCNT->BSF alias': None, 'XSAVE family': None}

DETECT = re.compile(r'is_x86_feature_detected!\s*\(\s*"(?P<ext>[A-Za-z0-9_.]+)"')
# sha2 0.11 gates SHA-NI with Google's cpufeatures crate instead of the std macro, and rand_chacha
# reaches its AVX2 refill through ppv-lite86's dispatch! macro, so the text that decides the question
# is not always `is_x86_feature_detected!` and not always in the crate that owns the kernel.
CPUFEAT = re.compile(r'cpufeatures::new!\s*\(\s*\w+\s*,\s*(?P<rest>[^)]*)\)')
DISPATCH = re.compile(r'\bdispatch(?:_light\d+)?!\s*\(|#\[cpufactory|cpufactory::detect|'
                      r'cpufeatures::new!')
TARGET_FEAT = re.compile(r'target_feature\s*=\s*"(?P<ext>[A-Za-z0-9_.]+)"')
# Two shapes, and the second is the one that matters: `rand_chacha` declares ppv-lite86 and sha2
# declares cpufeatures as `[dependencies.ppv-lite86]` / `[target.'cfg(..)'.dependencies.cpufeatures]`
# section headers, not `key = value` lines.  Names here are intersected with the registry, so the
# keys under [package] and [features] simply never match.
DEP_KEY = re.compile(r"(?m)^([a-zA-Z][a-zA-Z0-9_-]*)\s*=|"
                    r"^\[[^\]]*[Dd]ependencies\.([A-Za-z0-9_.-]+)\]")
PORTABLE = re.compile(r'(generic|baseline|soft|scalar|platform_independent|no_simd|portable)', re.I)
# A gate that only exists in a test build proves nothing about the shipped binary, and the first hit in
# walk order is very often one: aho-corasick's `src/packed/tests.rs:445` and the `is_runnable()` helper
# in `src/packed/vector.rs` both ask for ssse3/avx2 from inside `#[cfg(all(test, ..))] mod ..`, while
# the code that really decides the question is `src/packed/teddy/builder.rs:679/705`
# (`is_available_ssse3` / `is_available_avx2`).  So every detector site is tagged test-or-not and only
# the non-test ones can carry a RUNTIME-GATED verdict.
TEST_PATH = re.compile(r'(^|/)(tests?)(\.rs|/)', re.I)
TEST_ATTR = re.compile(r'^#\[(!?cfg\([^]]*\btest\b[^]]*\)|test|should_panic.*)\]')
BLOCK_HDR = re.compile(r'(?:(?:pub|crate|super|unsafe|async|default)\s+)*'
                       r'(?:mod|fn|impl|struct|enum|union|trait|type|const|static|use|extern|macro|macro_rules)\b')
# The dependency shape that matters for zune-jpeg: the detector is not in the crate that owns the kernel
# but inside `zune-core`'s `DecoderOptions::use_avx2()`, which `zune-jpeg/src/idct.rs:64` calls.  So the
# name of the function holding a detector is recorded, and a crate that names that function in shipped
# code is shown to consult the answer.
FN_HDR = re.compile(r'^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+|async\s+|const\s+|extern\s*"[^"]*"\s+)*'
                    r'fn\s+([A-Za-z0-9_]+)')
CALL = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(')
# A kernel is entered when *every* condition guarding it holds, so one detector is enough to make it
# unreachable on a CPU that lacks that one feature: if `sha` is asked and the K10 says no, it does not
# matter that nothing separately asks about ssse3.  These are the architectural/hardware implications on
# x86-64 parts - no CPU shipped AVX2 without SSE4.1, and no SHA-NI part lacks SSE4.1 - which is why the
# table may excuse an extension but never claims one is present.
IMPLIES = {'avx512f': {'avx2', 'avx', 'sse4.2', 'sse4.1', 'ssse3', 'sse3', 'sse2', 'f16c'},
           'avx512bw': {'avx512f'}, 'avx2': {'avx', 'sse4.2', 'sse4.1', 'ssse3', 'sse3', 'sse2', 'f16c'},
           'avx': {'sse4.2', 'sse4.1', 'ssse3', 'sse3', 'sse2', 'f16c'},
           'sse4.2': {'sse4.1', 'ssse3', 'sse3', 'sse2', 'popcnt'},
           'sse4.1': {'ssse3', 'sse3', 'sse2'}, 'ssse3': {'sse3', 'sse2'},
           'sha': {'sse4.1', 'ssse3', 'sse3'}, 'vaes': {'aes', 'avx2'}, 'vpclmulqdq': {'pclmulqdq'},
           'aes': {'sse4.1', 'ssse3', 'sse3'}, 'pclmulqdq': {'sse4.1', 'ssse3', 'sse3'},
           'bmi2': {'bmi1'}, 'fma': {'avx', 'sse4.1', 'ssse3'}, 'f16c': {'avx', 'sse3'},
           'bmi1': {'sse4.2', 'sse4.1', 'ssse3'}}

CACHE = {}


def test_mask(lines, rel=''):
    """Per line: True when that line only exists in a test build.

    Brace depth is counted on raw text, so a `{` inside a string literal could shift a boundary; the
    mistakes that allows are conservative in the good direction - a real gate misread as test-only loses
    a row, while a test-only gate counted as production would invent a safety argument.
    """
    if TEST_PATH.search(rel.replace('\\', '/')):
        return [True] * len(lines)
    out = [False] * len(lines)
    depth, stack, annot = 0, [], False
    for i, ln in enumerate(lines):
        s = ln.strip()
        if TEST_ATTR.match(s):
            annot = True
            out[i] = False
            continue
        if annot and (BLOCK_HDR.match(s) or '{' in s):
            stack.append(depth)
            annot = False
            out[i] = True
        elif annot and s:
            annot = False
            out[i] = bool(stack)
        else:
            out[i] = bool(stack)
        depth += ln.count('{') - ln.count('}')
        while stack and depth <= stack[-1]:
            stack.pop()
    return out


def registry_crates(registry):
    """crate name -> [(version, source root)], for every unpacked crate under a cargo registry.

    The layout is `src/index.crates.io-<hash>/<crate>-<version>`; some setups add one more directory
    level, so both depths are accepted rather than guessing which cargo version produced the tree.
    """
    out = {}
    index_dirs = []
    for a in sorted(os.listdir(registry)):
        pa = os.path.join(registry, a)
        if not os.path.isdir(pa):
            continue
        if a.startswith('index.crates.io'):
            index_dirs.append(pa)
        else:
            index_dirs.extend(os.path.join(pa, b) for b in sorted(os.listdir(pa))
                              if b.startswith('index.crates.io')
                              and os.path.isdir(os.path.join(pa, b)))
    for root in index_dirs:
        for entry in os.listdir(root):
            m = re.match(r'^(.*)-(\d+\.\d+\.\d+[^-]*)$', entry)
            if m and os.path.isdir(os.path.join(root, entry)):
                out.setdefault(m.group(1).replace('-', '_'), []).append(
                    (tuple(int(x) for x in re.findall(r'\d+', m.group(2))[:3]), m.group(2),
                     os.path.join(root, entry)))
    for k in out:
        out[k].sort()
    return out


def lock_versions(path):
    """{crate: version} from a Cargo.lock, so the evidence comes from the crate actually linked."""
    if not path:
        return {}
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            txt = fh.read()
    except OSError:
        # Worth a warning rather than a crash, but also rather than silence: without the lock the crate
        # read is the newest *unpacked* one, which can be a different version from the one linked.
        sys.stderr.write('warning: cannot read --lock %s - using the newest unpacked version of each '
                         'crate, which may not be the one linked\n' % path)
        return {}
    out = {}
    for m in re.finditer(r'\[\[package\]\]\s*name\s*=\s*"([^"]+)"\s*version\s*=\s*"([^"]+)"', txt):
        out[m.group(1).replace('-', '_')] = m.group(2)
    return out


IDENT = re.compile(r'(?=(\d{1,3})([A-Za-z_][A-Za-z0-9_]*))')
# The crate that owns a v0 symbol is the name right after its `Cs<disambiguator>_` production, and that
# is the only trustworthy way to pick one: a generic instantiation also mentions the crates of its type
# arguments, so `aes::backends::x86_vaes::Aes::decrypt<u8, U4>` also contains a `Cs.._7typenum`, and
# picking the longest registry-named token would attribute that kernel to typenum.
CRATE_AT = re.compile(r'Cs[0-9A-Za-z]{1,40}_([0-9]{1,3})([A-Za-z_][A-Za-z0-9_]*)')
RUST_SYM = re.compile(r'_R[ABINQRVWYZ]')


def crate_of_symbol(sym, crates):
    """(crate, how) for the crate that defines this symbol, or (None, first name mentioned).

    MSVC destructor thunks (`?dtor$20@?0?_RNv...aho_corasick...`) embed the Rust name inside a C++ one,
    so the mangled part is searched for rather than assumed to be at the start.
    """
    m = RUST_SYM.search(sym)
    body = sym[m.start():] if m else sym
    names = []
    for g in CRATE_AT.finditer(body):
        n = g.group(2)[:int(g.group(1))].replace('-', '_')
        names.append(n)
    for n in names:
        if n in crates:
            return n, ('embedded' if m and m.start() else 'prefix'), names
    return None, ('embedded' if m and m.start() else 'prefix'), names


def prefixed_tokens(sym):
    """Every length-prefixed identifier in a mangled symbol, tried at every offset.

    backend-fallback.py parses these sequentially and that is right for *comparing two symbols*, but
    wrong here: a legacy hash such as `CseiEbMkqEa31_` contains digits, so a walk that consumes its
    match takes `31` as a length, swallows 31 real characters, and loses the `12aho_corasick` behind
    it.  Matching zero-width at every position finds both - the true token and a junk one - and a junk
    token is harmless for the extension question because BACKEND_TOKEN is anchored, and harmless for
    attribution because crate_of_symbol() ignores the scan entirely.  A run of digits is not skipped
    just because a digit precedes it: in `...3x865sse4220validate_utf8_compat` the `5` belongs to
    `sse42` and follows the identifier `x86`, and demanding a non-digit before it loses the only
    SSE4.2 clue the symbol carries.
    """
    out = set()
    for m in IDENT.finditer(sym):
        ln = int(m.group(1))
        if 0 < ln <= 64 and len(m.group(2)) >= ln:
            out.add(m.group(2)[:ln])
    return out


def crate_evidence(src_root):
    """What this crate's own source says about CPU features.

    Returns (gates, cfgs, portable, dispatch_sites, deps, calls).  `gates` and `cfgs` map an extension to
    every site that asks for it, as (file, line, how, test_only, enclosing_fn), in walk order.  `calls`
    is the set of callee names appearing outside `#[cfg(test)]` code, which is how a dependency's
    `use_avx2()` accessor gets tied back to this crate.  `deps` is the manifest's dependency list,
    resolved against the registry by find_gate() because that is where sha2's cpufeatures,
    rand_chacha's ppv-lite86 and zune-jpeg's zune-core live.  `dispatch` counts non-test
    dispatch!/cpufactory/cpufeatures references.
    """
    if src_root in CACHE:
        return CACHE[src_root]
    gates, cfgs, portable, dispatch, calls = {}, {}, [], 0, set()
    for dirpath, _dirs, files in os.walk(os.path.join(src_root, 'src')):
        for fn in files:
            if not fn.endswith('.rs'):
                continue
            p = os.path.join(dirpath, fn)
            try:
                text = open(p, encoding='utf-8', errors='replace').read()
            except OSError:
                continue
            rel = os.path.relpath(p, src_root).replace('\\', '/')
            lines = text.split('\n')
            tm = test_mask(lines, rel)
            cur_fn = None
            for i, line in enumerate(lines, 1):
                t = tm[i - 1]
                m = FN_HDR.match(line)
                if m:
                    cur_fn = m.group(1)
                st = line.strip()
                # `///` examples are text, not code: simdutf8's only `avx2` mention in basic.rs:83 is a
                # doc snippet, while the gate that ships is implementation/x86/mod.rs:41.
                if st.startswith('//') or st.startswith('*'):
                    continue
                for m in DETECT.finditer(line):
                    gates.setdefault(m.group('ext').lower(), []).append(
                        (rel, i, 'is_x86_feature_detected!', t, cur_fn))
                for m in CPUFEAT.finditer(line):
                    for q in re.findall(r'"([^"]+)"', m.group('rest')):
                        gates.setdefault(q.lower(), []).append((rel, i, 'cpufeatures::new!', t, cur_fn))
                for m in TARGET_FEAT.finditer(line):
                    cfgs.setdefault(m.group('ext').lower(), []).append(
                        (rel, i, 'target_feature cfg', t, cur_fn))
                if t:
                    continue
                if DISPATCH.search(line):
                    dispatch += 1
                calls.update(CALL.findall(line))
            if PORTABLE.search(rel) and not TEST_PATH.search(rel):
                portable.append(rel)
    deps = set()
    try:
        txt = open(os.path.join(src_root, 'Cargo.toml'), encoding='utf-8',
                   errors='replace').read()
    except OSError:
        txt = ''
    for m in DEP_KEY.finditer(txt):
        deps.add((m.group(1) or m.group(2)).replace('-', '_'))
    deps -= {os.path.basename(src_root).split('-')[0].replace('-', '_'), 'std', 'core', 'alloc'}
    out = (gates, cfgs, portable, dispatch, sorted(deps), calls)
    CACHE[src_root] = out
    return out


def best_gate(entries):
    """The site to quote: a detector in shipped code outranks one inside `#[cfg(test)]`."""
    if not entries:
        return None
    return next((e for e in entries if not e[3]), entries[0])


def find_gate(ext, crate, crates, lock):
    """Where `ext` is asked of the CPU, best evidence first, as [text, test_only, kind].

    kinds: `own` the crate's own shipped code asks; `dep-call` a dependency asks inside a function this
    crate calls by name outside tests (zune-jpeg -> zune-core's `use_avx2()`); `dep-dispatch` a
    dependency asks and this crate drives selection through a dispatch!/cpufactory/cpufeatures site
    (rand_chacha -> ppv-lite86); `dep-only` a dependency asks and nothing here shows this crate ever
    consults that answer, which is why it must not carry a verdict.

    One dependency level only.  A second level would let any transitive `is_x86_feature_detected!` in the
    whole tree excuse a kernel, which is exactly the false confidence this tool exists to avoid.
    """
    cands = crates[crate]
    src = pick_src(cands, lock.get(crate))
    ver = next((v for _t, v, p in cands if p == src), src.rsplit('-', 1)[-1])
    gates, _cfgs, _port, dispatch, deps, calls = crate_evidence(src)
    out = []
    g = best_gate(gates.get(ext))
    if g:
        rel, ln, how, test_only, _fn = g
        out.append(['%s-%s %s:%d %s("%s")' % (crate, ver, rel, ln, how, ext), test_only, 'own'])
        if not test_only:
            return out[:1]
    for dep in deps:
        if dep not in crates:
            continue
        dcands = crates[dep]
        dsrc = pick_src(dcands, lock.get(dep))
        dver = next((v for _t, v, p in dcands if p == dsrc), dsrc.rsplit('-', 1)[-1])
        d = best_gate(crate_evidence(dsrc)[0].get(ext))
        if not d or d[3]:
            continue                      # a dependency's test-only detector is not a shipped gate
        drel, dln, dhow, _dt, dfn = d
        text = 'via %s-%s %s:%d %s("%s")' % (dep, dver, drel, dln, dhow, ext)
        if dfn and dfn in calls:
            out.append(['%s [this crate calls %s()]' % (text, dfn), False, 'dep-call'])
        elif dispatch:
            out.append(['%s [through %d dispatch/cpufactory site(s) in %s]'
                        % (text, dispatch, crate), False, 'dep-dispatch'])
        else:
            out.append(['%s [%s never asks it and has no dispatch site]' % (text, crate), False,
                        'dep-only'])
    rank = {'own': 0, 'dep-call': 1, 'dep-dispatch': 2, 'dep-only': 3}
    out.sort(key=lambda e: (e[1], rank[e[2]]))
    return out


def pick_src(cands, want):
    """The unpacked crate directory to read: the locked version if present, else the newest."""
    return next((p for _t, v, p in cands if v == want), cands[-1][2]) if want else cands[-1][2]


def main(argv):
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument('fallback_json')
    ap.add_argument('--registry', required=True)
    ap.add_argument('--lock', help='Cargo.lock, so the crate version read is the one linked')
    ap.add_argument('--verdicts', default='FAULT-ONLY,FAULT-ONLY-UNKNOWN')
    ap.add_argument('--limit', type=int, default=24)
    ap.add_argument('--json')
    ap.add_argument('--all', action='store_true', help='include BACKUP-NEARBY rows too')
    ns = ap.parse_args(argv)
    if not os.path.isdir(ns.registry):
        print('%s is not a directory - point --registry at cargo/registry/src' % ns.registry)
        return 2
    crates = registry_crates(ns.registry)
    if not crates:
        print('no unpacked crates found under %s' % ns.registry)
        return 2
    try:
        with open(ns.fallback_json, encoding='utf-8-sig') as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        print('%s cannot be read as JSON: %s' % (ns.fallback_json, exc))
        return 2
    if isinstance(doc, list) and doc and isinstance(doc[0], dict) and 'rows' in doc[0]:
        doc = doc[0]
    if not isinstance(doc, dict):
        print('%s is neither a document with a "rows" key nor a list of rows' % ns.fallback_json)
        return 2
    want = set(ns.verdicts.split(','))
    if ns.all:
        want = {'FAULT-ONLY', 'FAULT-ONLY-UNKNOWN', 'BACKUP-NEARBY'}
    rows = [r for r in (doc.get('rows') or []) if isinstance(r, dict) and r.get('verdict') in want]
    lock = lock_versions(ns.lock)
    if not rows:
        print('%s lists no row with a verdict in %s' % (ns.fallback_json, sorted(want)))
        return 2

    tally, detail = {}, []
    for r in rows:
        name = r['name']
        if not RUST_SYM.search(name):
            tally['C-SYMBOL'] = tally.get('C-SYMBOL', 0) + 1
            detail.append(('C-SYMBOL', name, '(not a Rust symbol)',
                           ['faults: %s; this is a C ABI function, so no crate source is consulted - its '
                            'instruction set comes from the C/C++ object that built it (or from a thunk '
                            'around it), which is what the caller-graph tools have to answer'
                            % (', '.join(sorted((r.get('cats') or {}).keys())) or 'unclassified')]))
            continue
        toks = prefixed_tokens(name)
        ckey, whence, mentioned = crate_of_symbol(name, crates)
        if ckey is None:
            tally['NO-CRATE'] = tally.get('NO-CRATE', 0) + 1
            detail.append(('NO-CRATE', name, '(crate not in registry)',
                           ['the symbol names %s, which is not an unpacked crate directory - workspace '
                            'member, vendored copy, or a generated name'
                            % (', '.join(mentioned[:3]) or 'no crate')]))
            continue
        src = pick_src(crates[ckey], lock.get(ckey))
        ver = next((v for _t, v, p in crates[ckey] if p == src), '?')
        crate = '%s-%s' % (ckey, ver)
        gates, cfgs, portable, dispatch, _deps, _calls = crate_evidence(src)
        asked = sorted({ALIAS.get(t.lower(), t.lower()) for t in toks if BACKEND_TOKEN.match(t)} |
                       {CAT_FEATURE[k] for k in (r.get('cats') or {})
                        if k in CAT_FEATURE and CAT_FEATURE[k]})
        missing = [e for e in asked if e not in K10_HAS]
        if not asked:
            verdict = 'NO-EVIDENCE'
            why = ['neither the symbol nor the fault category names an extension to look for']
        elif not missing:
            verdict = 'BASELINE-OK'
            why = ['claims %s, which this CPU has' % ','.join(asked)]
        else:
            gate = {e: find_gate(e, ckey, crates, lock) for e in missing}
            found = {e: h for e, h in gate.items() if h}
            # find_gate() already ordered the evidence, so entry 0 is the best claim for that extension.
            # `dep-only` evidence is kept out of the verdict: a dependency that happens to detect the
            # feature says nothing about whether this crate consults the answer.
            usable = {e: h for e, h in found.items() if h[0][2] != 'dep-only'}
            real = {e: h for e, h in usable.items() if not h[0][1]}
            test_only = sorted(set(usable) - set(real))
            no_indirect = sorted(set(found) - set(usable))
            # Entering a kernel needs *every* condition guarding it, so one extension the K10 lacks is
            # enough: ssse3 does not need its own gate once the SHA-NI gate has to say no first.
            excused = {u: next(c for c in real if u in IMPLIES.get(c, ()))
                       for u in set(missing) - set(real)
                       if any(u in IMPLIES.get(c, ()) for c in real)}
            unresolved = sorted(set(missing) - set(real) - set(excused))
            why = ['%s: %s' % (e, real[e][0][0]) for e in sorted(real)]
            why += ['%s: no gate of its own, but the kernel is reached only through %s, which needs it '
                    'too (%s)' % (u, excused[u], real[excused[u]][0][0]) for u in sorted(excused)]
            if not unresolved:
                verdict = 'RUNTIME-GATED'
                via = [real[e][0][0] for e in sorted(real) if real[e][0][2] != 'own']
                if via:
                    why.append('%d of these detectors live in a dependency and are reached from %s code '
                               '(%d non-test dispatch site(s)); the entry text names the link'
                               % (len(via), ckey, dispatch))
            elif unresolved == test_only:
                verdict = 'TEST-ONLY-EVIDENCE'
                why = ['the only detector for %s is inside #[cfg(test)] code, which is not in the '
                       'binary: %s' % (e, usable[e][0][0]) for e in unresolved] + why
            elif no_indirect:
                verdict = 'NO-EVIDENCE'
                why = ['%s is detected only inside a dependency that neither exposes a detector this '
                       'crate calls by name nor is reached from a dispatch site here: %s'
                       % (', '.join(no_indirect),
                          '; '.join(gate[e][0][0] for e in no_indirect))[:230]]
            elif any(k in ('cpufactory', 'cpufeatures') for k in _deps):
                verdict = 'POINTER-DISPATCH'
                why = ['depends on %s; uncovered: %s; portable module: %s'
                       % ('/'.join(k for k in _deps if k in ('cpufactory', 'cpufeatures')),
                          ', '.join(unresolved) or 'none',
                          ', '.join(portable[:2]) or 'none named')]
            elif any(best_gate(cfgs.get(e)) for e in missing):
                e = next(x for x in missing if best_gate(cfgs.get(x)))
                verdict = 'COMPILE-TIME-ONLY'
                why = ['only target_feature cfg for %s (%s:%d) - compiled in means executed'
                       % (e, best_gate(cfgs[e])[0], best_gate(cfgs[e])[1])]
            else:
                verdict = 'NO-EVIDENCE'
                why = ['%d gate(s) in src/ covering %s, nothing for %s'
                       % (len(gates), ','.join(sorted(real)) or 'nothing', ','.join(unresolved))]
        if whence == 'embedded':
            why.append('the Rust name is embedded in an MSVC thunk (`?dtor$..@?0?_RNv..`); the crate and '
                       'the extensions come from the part inside it')
        tally[verdict] = tally.get(verdict, 0) + 1
        detail.append((verdict, r['name'], crate, why))

    print('== %s: %d function(s) matched against %d crate(s) from %s'
          % (ns.fallback_json, len(rows), len(crates), ns.registry))
    for v in ('RUNTIME-GATED', 'POINTER-DISPATCH', 'BASELINE-OK', 'COMPILE-TIME-ONLY',
              'TEST-ONLY-EVIDENCE', 'NO-EVIDENCE', 'NO-CRATE', 'C-SYMBOL'):
        if tally.get(v):
            print('   %-19s %d' % (v, tally[v]))
    # One evidence line per crate: the tally says how much was explained, this says what explains it.
    shown = {}
    for verdict, name, crate, why in detail:
        if verdict == 'RUNTIME-GATED' and crate not in shown:
            shown[crate] = why[0] if why else ''
    for crate in sorted(shown)[:ns.limit]:
        print('   gated  %-24s %s' % (crate, shown[crate][:104]))
    bad_rows = [d for d in detail if d[0] in ('COMPILE-TIME-ONLY', 'TEST-ONLY-EVIDENCE',
                                              'NO-EVIDENCE', 'NO-CRATE', 'C-SYMBOL')]
    for verdict, name, crate, why in bad_rows[:ns.limit]:
        print('   %-19s %-20s %s' % (verdict, crate, name[:78]))
        for w in why[:2]:
            print('       %s' % w[:100])
    bad = sum(tally.get(v, 0) for v in ('COMPILE-TIME-ONLY', 'TEST-ONLY-EVIDENCE', 'NO-EVIDENCE',
                                        'NO-CRATE', 'C-SYMBOL'))
    print('   K10 reference: has %s; everything else this tool looks for is absent on a Deneb.'
          % ' '.join(sorted(K10_HAS - {'abm', '3dnow', '3dnowext', 'nx', 'rdtscp', 'cx16'})))
    print('   A RUNTIME-GATED row is a claim about the crate source, not about this binary: it says the '
          'kernel cannot be entered on this CPU because the detector answers no. Only the board proves '
          'the binary was built from that source.')
    if ns.json:
        json.dump([{'verdict': v, 'name': n, 'crate': c, 'why': w} for v, n, c, w in detail],
                  open(ns.json, 'w', encoding='utf-8'), indent=1)
        print('   json -> %s' % ns.json)
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
