#!/usr/bin/env python3
"""pe-exports.py - list the export directory of a PE, including forwarded exports.

The LTSC plan needs to answer "does the file that is actually going on the media export this
name, at this ordinal?" for names like comctl32!TaskDialogIndirect and dcomp!
DCompositionCreateDevice3.  Earlier that was answered from a third-party dump of 19043; this tool
answers it from the binary itself, so the image under test is its own witness.  No dumpbin, no
external packages - the data directory is parsed the same way tools/imports-diff.py parses the
import directory, and exports keep the same RVAs-vs-offsets distinction.

Usage:
    python -I tools/pe-exports.py FILE [FILE ...]
    python -I tools/pe-exports.py FILE --match TaskDialog --json work/x.json
Output: one line per export  "ordinal  name  [-> forwarded.dll!Name]"
Exit code: 0 always (it reports; the caller decides), 2 on a usage or parse error.
"""
import json
import struct
import sys

DIR_EXPORT = 0


def rva_to_off(secs, rva):
    for s in secs:
        if s['va'] <= rva < s['va'] + max(s['vsz'], s['rsz']):
            return s['ro'] + (rva - s['va'])
    return None


def headers(data):
    if len(data) < 0x40 or data[:2] != b'MZ':
        raise ValueError('no MZ header')
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    if data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        raise ValueError('no PE signature at 0x%x' % e_lfanew)
    # IMAGE_FILE_HEADER starts after the 4-byte signature: Machine +2, NumberOfSections +4,
    # TimeDateStamp +8, PointerToSymbolTable +12, NumberOfSymbols +16, SizeOfOptionalHeader +18,
    # Characteristics +20.  Reading optsz as the third u16 gets TimeDateStamp's low half instead.
    machine, nsec = struct.unpack_from('<HH', data, e_lfanew + 4)
    optsz = struct.unpack_from('<H', data, e_lfanew + 4 + 16)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic == 0x20b:
        dir_off = opt + 112
    elif magic == 0x10b:
        dir_off = opt + 96
    else:
        raise ValueError('unknown optional header magic 0x%x' % magic)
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
        secs.append({'name': name, 'va': va, 'ro': ro, 'vsz': vsz, 'rsz': rsz})
    return machine, dirs, secs


def exports(path):
    data = open(path, 'rb').read()
    machine, dirs, secs = headers(data)
    if DIR_EXPORT not in dirs:
        return {'file': path, 'machine': hex(machine), 'exports': [], 'missing': True}
    off = rva_to_off(secs, dirs[DIR_EXPORT][0])
    if off is None:
        return {'file': path, 'machine': hex(machine), 'exports': [], 'badrva': True}
    # IMAGE_EXPORT_DIRECTORY: +0 Characteristics, +4 TimeDateStamp, +8 MajorVersion/MinorVersion,
    # +12 Name, +16 Base, +20 NumberOfFunctions, +24 NumberOfNames, +28 AddressOfFunctions,
    # +32 AddressOfNames, +36 AddressOfNameOrdinals.
    (name_rva, export_base, nfuncs, nnames) = struct.unpack_from('<IIII', data, off + 12)
    # The three array pointers are RVAs, not file offsets.  Unpacking them at off+28 gives the
    # bytes of the directory itself and every name below becomes mojibake.
    funcs_rva, names_rva, ords_rva = struct.unpack_from('<III', data, off + 28)
    fo, no, oo = (rva_to_off(secs, r) for r in (funcs_rva, names_rva, ords_rva))
    if None in (fo, no, oo):
        return {'file': path, 'machine': hex(machine), 'exports': [], 'badrva': True}
    funcs = struct.unpack_from('<%dI' % nfuncs, data, fo)
    names = struct.unpack_from('<%dI' % nnames, data, no)
    ordinals = struct.unpack_from('<%dH' % nnames, data, oo)
    def cstr(rva):
        o = rva_to_off(secs, rva)
        if o is None:
            return '?badrva%x' % rva
        end = data.find(b'\x00', o)
        return data[o:end if end >= 0 else o + 64].decode('latin1')

    dll = cstr(name_rva)

    out = []
    for i, nrva in enumerate(names):
        nm = cstr(nrva)
        idx = ordinals[i]
        rva = funcs[idx] if idx < nfuncs else 0
        fwd = ''
        # A name whose RVA lands inside the export directory is a forwarder, not code.
        if dirs[DIR_EXPORT][0] <= rva < dirs[DIR_EXPORT][0] + dirs[DIR_EXPORT][1]:
            fwd = cstr(rva)
        out.append({'ordinal': export_base + idx, 'name': nm, 'rva': hex(rva), 'forward': fwd})
    by_ordinal = {}
    for k in range(nfuncs):
        o = export_base + k
        if not any(e['ordinal'] == o for e in out):
            by_ordinal[o] = hex(funcs[k])
    return {'file': path, 'machine': hex(machine), 'dll': dll, 'count': nfuncs,
            'named': len(out), 'exports': out, 'unnamed_ordinals': by_ordinal}


def asc(s):
    # A real export name is ASCII.  Anything else means the parse walked into non-name bytes, so
    # show it as a marker rather than crash on a GBK console.
    return ''.join(c if 32 <= ord(c) < 127 else '?' for c in s)


def main(argv):
    # Collect positional args while stepping over option *values*; a bare startswith('--') filter
    # would keep "TaskDialog" from "--match TaskDialog" and try to open it as a PE.
    args = []
    match = None
    out_json = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--match':
            match = argv[i + 1].lower()
            i += 2
        elif a == '--json':
            out_json = argv[i + 1]
            i += 2
        elif a.startswith('--'):
            print('unknown option %s' % a)
            return 2
        else:
            args.append(a)
            i += 1
    if not args:
        print(__doc__)
        return 2
    results = []
    for path in args:
        try:
            r = exports(path)
        except (ValueError, OSError, struct.error) as exc:
            print('%s: %s' % (path, exc))
            return 2
        results.append(r)
        print('== %s  %s  %d exports, %d named' % (r['file'], asc(r.get('dll', '')), r.get('count', 0),
                                                   r.get('named', 0)))
        shown = 0
        for e in r['exports']:
            if match and match not in e['name'].lower():
                continue
            shown += 1
            print('   %5d  %-58s %s%s' % (e['ordinal'], asc(e['name']), hex(int(e['rva'], 16)),
                                          '  -> ' + asc(e['forward']) if e['forward'] else ''))
        if match and shown == 0:
            print('   no export name contains %r' % match)
        if match and match.isdigit() and r.get('unnamed_ordinals'):
            o = int(match)
            if o in r['unnamed_ordinals']:
                print('   %5d  <by ordinal only>  %s' % (o, r['unnamed_ordinals'][o]))
        print()
    if out_json:
        with open(out_json, 'w', encoding='utf-8') as fh:
            json.dump(results, fh, indent=1)
        print('json -> %s' % out_json)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
