#!/usr/bin/env python3
"""api-resolve.py - does every import of this PE exist in the *target* image?

imports-diff.py compares two builds of the same program against each other.  That cannot answer
the question that decides whether a rebuilt binary runs: build 29716 was linked against a Windows
11 SDK, and the legacy media is Windows 10 19044, so a name our rebuild imports may simply not be
exported there (STATUS_ENTRYPOINT_NOT_FOUND at process start, before any of our code runs).  The
released binary is no reference for that either - it was audited against a 19043 export list, but
our rebuild imports names the released one does not.

So the reference has to be the image itself.  Point `--refdir` at a directory holding the DLLs
extracted from install.wim index 1 (7-Zip reads a WIM without applying it):

    7z x 'F:\\s2c\\p6\\wim\\sources\\install.wim' -y '-owork\\p6\\19044' ^
         'Windows\\System32\\kernel32.dll' 'Windows\\System32\\ucrtbase.dll' ...
    python -I tools/api-resolve.py work/argus.exe --refdir work/p6/19044/Windows/System32

Three statuses matter and are kept apart on purpose:

  file    - the imported DLL is in refdir and exports the name.  Solid.
  mapped  - the import is an API set (api-ms-win-*), which is a *virtual* DLL: Windows 10 ships
            no such file, the loader rewrites it to a host DLL.  That host is assumed here from
            IMPL_PREFIXES below, so every mapped hit prints which file answered for it.  It is
            evidence, not proof, and it is never merged into the "file" count.
  forward - the name is exported but as a forwarder (`api-ms->kernelbase` style).  Importable, so
            it counts, and the forwarded target is shown rather than hidden.

Everything else is reported instead of passed over: names absent from a reference file that IS
present (miss), imports with no reference file at all (no-reference, unless --allow-skip), and
ordinal imports, which carry no name to look up and are therefore counted, not verified.

Usage:
    python -I tools/api-resolve.py CAND --refdir DIR [--json out.json] [--allow-skip]
                                        [--impl PREFIX=FILE] [--verbose]
Exit code: 0 when nothing is missing, 1 on any miss / unresolved DLL / unreadable reference,
2 on a usage error.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from importlib.machinery import SourceFileLoader          # noqa: E402
_imp = SourceFileLoader('imports_diff', os.path.join(
    os.path.dirname(os.path.abspath(__file__)), 'imports-diff.py')).load_module()
_exp = SourceFileLoader('pe_exports', os.path.join(
    os.path.dirname(os.path.abspath(__file__)), 'pe-exports.py')).load_module()

# API-set prefix -> the DLL that implements it on Windows 10.  Deliberately short: a prefix with no
# entry here is reported as "no reference" rather than guessed at, because a wrong guess turns a
# real entrypoint failure into a clean report.
IMPL_PREFIXES = [
    ('api-ms-win-crt-', 'ucrtbase.dll'),
    ('ext-ms-win-crt-', 'ucrtbase.dll'),
    ('api-ms-win-core-', 'kernelbase.dll'),
    ('api-ms-win-service-', 'kernelbase.dll'),
    ('api-ms-win-security-', 'kernelbase.dll'),
    ('api-ms-win-eventing-', 'ntdll.dll'),
    ('api-ms-win-shcore-', 'shcore.dll'),
    ('api-ms-win-ro-tyresupport', 'runtimeobject.dll'),
]
VIRTUAL = ('api-ms-win-', 'ext-ms-win-')


def index_refdir(refdir):
    """basename (lowercase) -> path, searching recursively so a plain `7z x` tree works."""
    idx = {}
    for root, _dirs, files in os.walk(refdir):
        for f in files:
            if f.lower().endswith('.dll') or f.lower().endswith('.exe'):
                idx.setdefault(f.lower(), os.path.join(root, f))
    return idx


def provider_for(dll, idx, extra):
    low = dll.lower()
    for prefix, host in extra + IMPL_PREFIXES:
        if low.startswith(prefix.lower()):
            return idx.get(host.lower()), host
    return idx.get(low), dll


def resolve(cand, idx, extra):
    imp = _imp.imports(cand)
    cache = {}
    rows = []
    unresolved_dlls = []
    for dll in sorted(set(imp['dlls']) | set(imp['ordinals']) | set(imp.get('delay_dlls', {}))):
        names = imp['dlls'].get(dll, [])
        dnames = imp.get('delay_dlls', {}).get(dll, [])
        ords = imp['ordinals'].get(dll, [])
        dords = imp.get('delay_ordinals', {}).get(dll, [])
        path, host = provider_for(dll, idx, extra)
        if path is None:
            n = len(names) + len(dnames) + len(ords) + len(dords)
            unresolved_dlls.append((dll, n, dll.lower() in VIRTUAL))
            continue
        if path not in cache:
            e = _exp.exports(path)
            cache[path] = ({x['name'].lower(): x for x in e['exports']}, e)
        table, meta = cache[path]
        miss = [nm for nm in names + dnames if table.get(nm.lower()) is None]
        via_forward = sum(1 for nm in names + dnames
                          if (table.get(nm.lower()) or {}).get('forward'))
        rows.append({'dll': dll, 'file': os.path.basename(path), 'host': host,
                     'requested': len(names) + len(dnames) + len(ords) + len(dords),
                     'named': len(names) + len(dnames), 'delay_named': len(dnames),
                     'resolved': len(names) + len(dnames) - len(miss), 'forwarded': via_forward,
                     'ordinals': len(ords) + len(dords), 'miss': sorted(miss),
                     'virtual': dll.lower().startswith(VIRTUAL),
                     'ref_exports': meta.get('named', 0)})
    return imp, rows, unresolved_dlls


def report(cand, rows, unresolved, allow_skip, warnings):
    print('== %s' % cand)
    print('   %-40s %-24s %7s %7s %7s %7s %7s' % ('imported DLL', 'reference', 'names', 'delay',
                                                 'resolved', 'fwd', 'ordinal'))
    for r in sorted(rows, key=lambda r: r['dll'].lower()):
        tag = 'mapped' if r['virtual'] and r['host'] != r['dll'] else 'file'
        line = '   %-40s %-24s %7d %7d %7d %7d %7d  %s' % (
            r['dll'], '%s(%s)' % (r['file'], tag), r['named'], r.get('delay_named', 0),
            r['resolved'], r['forwarded'], r['ordinals'], '')
        if r['miss']:
            line = line.rstrip() + '  MISSING: %s' % ', '.join(r['miss'][:6])
            if len(r['miss']) > 6:
                line += ' +%d' % (len(r['miss']) - 6)
        print(line.rstrip())
    unref = sum(n for _d, n, _v in unresolved)
    for dll, n, virtual in sorted(unresolved, key=lambda x: x[0].lower()):
        print('   %-40s %-24s %7d  %s' % (
            dll, 'NO REFERENCE', n,
            'skipped (--allow-skip)' if allow_skip else
            'not counted as resolved - extract this DLL from the image'))
    total_names = sum(r['named'] for r in rows)
    total_delay = sum(r.get('delay_named', 0) for r in rows)
    total_res = sum(r['resolved'] for r in rows)
    total_ord = sum(r['ordinals'] for r in rows)
    mapped = sum(r['resolved'] for r in rows if r['virtual'] and r['host'] != r['dll'])
    missed = sum(len(r['miss']) for r in rows)
    print('   %d named imports (%d of them delay-loaded): %d resolved (%d via an API-set host '
          'assumption), %d missed, %d in DLLs with no reference%s; %d ordinal imports counted but '
          'not verified'
          % (total_names + unref, total_delay, total_res, mapped, missed, unref,
             ' (skipped)' if allow_skip else '', total_ord))
    for w in warnings:
        print('   warning: %s' % w)
    return missed + (0 if allow_skip else unref)


def main(argv):
    args = list(argv)
    if not args or '--refdir' not in args:
        print(__doc__)
        return 2
    refdir = args[args.index('--refdir') + 1]
    if not os.path.isdir(refdir):
        print('no such reference directory: %s' % refdir)
        return 2
    json_out = args[args.index('--json') + 1] if '--json' in args else None
    allow_skip = '--allow-skip' in args
    extra, rest, skip = [], [], False
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a in ('--refdir', '--json'):
            skip = True
        elif a == '--impl' and i + 1 < len(args):
            prefix, _, host = args[i + 1].partition('=')
            skip = True
            if host:
                extra.insert(0, (prefix, host))   # --impl wins over the built-in table
        elif not a.startswith('--'):
            rest.append(a)
    if not rest:
        print('need a candidate PE')
        return 2
    idx = index_refdir(refdir)
    if not idx:
        print('%s contains no DLLs' % refdir)
        return 2
    bad = 0
    per_file = {}
    for cand in rest:
        if not os.path.exists(cand):
            print('%s: no such file' % cand)
            bad += 1
            continue
        imp, rows, unresolved = resolve(cand, idx, extra)
        bad += report(cand, rows, unresolved, allow_skip, imp['warnings'])
        per_file[cand] = {'refdir_dlls': len(idx), 'imports': rows,
                          'no_reference': [[d, n] for d, n, _v in unresolved],
                          'warnings': imp['warnings']}
    if json_out:
        json.dump(per_file, open(json_out, 'w', encoding='utf-8'), indent=1)
        print('json -> %s' % json_out)
    print('   reference files seen: %d' % len(idx))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
