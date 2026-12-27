#!/usr/bin/env python3
"""imports-diff.py - compare the Win32 import surface of two PE files.

Stage P5 of docs/LEGACY-BUILD-PLAN.md: after rebuilding Arke/Argus for a K10 CPU with
-C target-cpu=x86-64, the binary must still be the same *program*.  An instruction-count
gate cannot see a feature that was compiled out; the import table can.  If a whole DLL
disappears from the legacy build (d3d11, dcomp, dwrite, ...), a code path - not a
codegen detail - is gone, and the binary must not ship.

Which Win32 functions a program calls is decided by its source, not by -C target-cpu,
so a per-DLL function-count change is worth reading but is not automatically a failure.
A DLL going to zero is.

Delay imports (data directory 13) ARE parsed, into `delay_dlls` / `delay_ordinals`, and a base DLL
that survives only as a delay import is reported as `MOVED TO DELAY` instead of `LOST DLL`: the
code path is still there, but its failure mode moves from "process will not start" to "this call
fails when first reached", which is a different thing to know.

Usage:
    python -I tools/imports-diff.py FILE                 # dump one import table
    python -I tools/imports-diff.py BASE CAND [CAND ...]  # diff against BASE
    python -I tools/imports-diff.py --json out.json ...   # machine readable record
Exit code: 0 when every candidate imports (statically or by delay) every DLL that BASE imports,
1 otherwise.
"""
import json
import struct
import sys

OPT_MAGIC_PE32 = 0x10b
OPT_MAGIC_PE64 = 0x20b
DIR_IMPORT = 1
DIR_DELAY = 13


def headers(data):
    """(is64, sections, data_dirs) from the DOS/PE headers, no external libs."""
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    if data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        raise ValueError('missing PE signature')
    machine = struct.unpack_from('<H', data, e_lfanew + 4)[0]
    nsec = struct.unpack_from('<H', data, e_lfanew + 6)[0]
    optsz = struct.unpack_from('<H', data, e_lfanew + 20)[0]
    if machine not in (0x8664, 0x14c):
        raise ValueError('not an x86/x64 image (machine 0x%x)' % machine)
    opt = e_lfanew + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic not in (OPT_MAGIC_PE32, OPT_MAGIC_PE64):
        raise ValueError('unrecognized optional-header magic 0x%x' % magic)
    is64 = magic == OPT_MAGIC_PE64
    dirs = {}
    dir_off = opt + (112 if magic == 0x20b else 96)
    for i in range(16):
        rva, size = struct.unpack_from('<II', data, dir_off + i * 8)
        if rva:
            dirs[i] = (rva, size)
    sec_off = opt + optsz
    secs = []
    for i in range(nsec):
        base = sec_off + i * 40
        name = data[base:base + 8].rstrip(b'\x00').decode('latin1')
        vsz, va, rsz, ro = struct.unpack_from('<IIII', data, base + 8)
        secs.append({'name': name, 'va': va, 'ro': ro, 'rsz': rsz, 'vsz': vsz})
    return is64, secs, dirs


def at(secs, rva):
    for s in secs:
        if s['va'] <= rva < s['va'] + max(s['vsz'], s['rsz']):
            return s['ro'] + (rva - s['va'])
    return None


def cstr(data, off):
    end = data.find(b'\x00', off)
    return data[off:end].decode('latin1', 'replace')


def find_z(data, off):
    end = data.find(b'\x00', off)
    return len(data) if end < 0 else end


def is_ascii_name(raw):
    """A DLL name is printable ASCII and usually ends in .dll/.ocx/.drv; this is what tells the
    32-byte and 16-byte descriptor layouts apart when both would parse as integers."""
    if not raw or len(raw) > 260 or any(c < 0x20 or c > 0x7e for c in raw):
        return False
    return raw.lower().endswith((b'.dll', b'.ocx', b'.drv', b'.exe'))


def imports(path):
    data = open(path, 'rb').read()
    is64, secs, dirs = headers(data)
    # Windows resolves DLL names case-insensitively and the two shipped binaries really
    # do disagree (explorer.exe imports kernel32.dll, Taskmgr.exe KERNEL32.dll), so the
    # comparison key is lowercased.  Without this, a rebuild that only changes casing
    # reports a lost DLL.
    out = {'file': path, 'arch': 'x64' if is64 else 'x86', 'size': len(data),
           'dlls': {}, 'ordinals': {}, 'display': {}, 'warnings': [],
           'delay_dlls': {}, 'delay_ordinals': {}, 'delay_display': {}, 'delay_stride': None}
    if DIR_DELAY in dirs:
        delay_imports(data, secs, dirs, out)
    if DIR_IMPORT not in dirs:
        out['warnings'].append('no import directory at all')
        return out
    off = at(secs, dirs[DIR_IMPORT][0])
    if off is None:
        out['warnings'].append('import directory RVA outside every section')
        return out
    fmt = '<Q' if is64 else '<I'
    ordinal_bit = 1 << (63 if is64 else 31)
    for i in range(4096):
        d = off + i * 20
        oft, _ts, _fc, name_rva, ft = struct.unpack_from('<IIIII', data, d)
        if not any((oft, name_rva, ft)):
            break
        no = at(secs, name_rva)
        if no is None:
            out['warnings'].append('descriptor %d has an unmappable name RVA' % i)
            continue
        dll = cstr(data, no)
        key = dll.lower()
        out['display'].setdefault(key, dll)
        thunk_rva = oft or ft
        to = at(secs, thunk_rva)
        if to is None:
            out['warnings'].append('%s: thunk table RVA unmappable' % dll)
            continue
        names, ords = [], []
        for j in range(65536):
            val = struct.unpack_from(fmt, data, to + j * (8 if is64 else 4))[0]
            if val == 0:
                break
            if val & ordinal_bit:
                ords.append(val & 0xFFFF)
                continue
            ibn = at(secs, val)
            if ibn is None:
                out['warnings'].append('%s: import-by-name RVA unmappable at slot %d' % (dll, j))
                continue
            names.append(cstr(data, ibn + 2))
        out['dlls'][key] = sorted(set(out['dlls'].get(key, [])) | set(names))
        if ords:
            out['ordinals'][key] = sorted(set(out['ordinals'].get(key, [])) | set(ords))
    return out


def dump(imp):
    total = sum(len(v) for v in imp['dlls'].values()) + sum(len(v) for v in imp['ordinals'].values())
    print('== %s  (%s, %d bytes)  %d DLLs, %d entries' % (imp['file'], imp['arch'],
                                                          imp['size'], len(imp['dlls']), total))
    for dll in sorted(imp['dlls']):
        entries = imp['dlls'][dll] + ['ordinal#%d' % o for o in imp['ordinals'].get(dll, [])]
        print('   %-38s %4d  %s' % (imp['display'].get(dll, dll), len(entries),
                                    ', '.join(entries[:12]) + (' ...' if len(entries) > 12 else '')))
    dt = sum(len(v) for v in imp['delay_dlls'].values()) + sum(len(v) for v in imp['delay_ordinals'].values())
    if imp['delay_dlls'] or dt:
        print('   -- delay-loaded (%d DLLs, %d entries, %d-byte descriptors):'
              % (len(imp['delay_dlls']), dt, imp['delay_stride'] or 0))
        for dll in sorted(imp['delay_dlls']):
            entries = imp['delay_dlls'][dll] + ['ordinal#%d' % o
                                                for o in imp['delay_ordinals'].get(dll, [])]
            print('   %-38s %4d  %s' % (imp['delay_display'].get(dll, dll), len(entries),
                                        ', '.join(entries[:12]) + (' ...' if len(entries) > 12 else '')))
    for w in imp['warnings']:
        print('   note: %s' % w)
    print()


def delay_imports(data, secs, dirs, out):
    """Parse data directory 13 (IMAGE_DELAYLOAD_DESCRIPTOR).  This matters because a delay-loaded
    DLL is invisible to the static import table: it looks exactly like a compiled-out feature in a
    diff, but at runtime it means LoadLibrary at first call instead of a hard failure at process
    start.  MSVC writes the 8-field (32-byte) descriptor since VC7; the pre-VC7 16-byte form is
    tried only if the modern layout does not validate, and the INT slots stay 32-bit RVAs on x64."""
    rva, size = dirs[DIR_DELAY]
    off = at(secs, rva)
    if off is None:
        out['warnings'].append('delay-import directory RVA outside every section')
        return
    for stride in (32, 16):
        fields = 8 if stride == 32 else 4
        end = off + size + stride          # tolerate a missing terminator entry
        pos, ok, n = off, True, 0
        dlls, ords = {}, {}
        while pos + stride <= min(end, off + max(size, stride) + 2 * stride):
            f = struct.unpack_from('<%dI' % fields, data, pos)
            attrs, name_rva = f[0], f[1]
            int_rva = f[3] if stride == 16 else f[4]
            if name_rva == 0 and int_rva == 0:
                break
            no = at(secs, name_rva)
            raw = b'' if no is None else data[no:find_z(data, no)]
            if attrs > 1 or no is None or not raw or not is_ascii_name(raw):
                ok = False
                break
            dll = raw.decode('latin1')
            key = dll.lower()
            out['delay_display'].setdefault(key, dll)
            names, olist = [], []
            io_ = at(secs, int_rva)
            if io_ is None:
                out['warnings'].append('%s (delay): INT table RVA unmappable' % dll)
            else:
                for j in range(65536):
                    val = struct.unpack_from('<I', data, io_ + j * 4)[0]
                    if val == 0:
                        break
                    if val & (1 << 31):
                        olist.append(val & 0xFFFF)
                        continue
                    ibn = at(secs, val)
                    if ibn is None:
                        out['warnings'].append('%s (delay): name RVA unmappable at slot %d'
                                               % (dll, j))
                        continue
                    names.append(cstr(data, ibn + 2))
            dlls[key] = sorted(set(dlls.get(key, [])) | set(names))
            if olist:
                ords[key] = sorted(set(ords.get(key, [])) | set(olist))
            n += 1
            pos += stride
        if ok and n:
            out['delay_dlls'], out['delay_ordinals'] = dlls, ords
            out['delay_stride'] = stride
            return
    out['warnings'].append('delay-import directory present (size %d) but neither the 32-byte nor '
                          'the 16-byte ImgDelayDescr layout validated - its %d bytes are NOT '
                          'counted anywhere below' % (size, size))


def diff(base, cand):
    """Print what the candidate lost relative to base; return list of hard failures."""
    lines, fails = [], []
    b, c = base['dlls'], cand['dlls']
    cd = cand.get('delay_dlls', {})
    for dll in sorted(b):
        bo = set(b[dll]) | {'ordinal#%d' % o for o in base['ordinals'].get(dll, [])}
        co = set(c.get(dll, [])) | {'ordinal#%d' % o for o in cand['ordinals'].get(dll, [])}
        if dll not in c:
            if dll in cd:
                # Not a removed feature: the same DLL is now loaded on first use.  Reported loudly
                # because it changes when a failure surfaces, but it is not a missing code path.
                lines.append('  MOVED TO DELAYo %-27s %3d ->   0 static, %3d delay'
                             % (dll, len(bo), len(cd[dll])))
                continue
            fails.append('%s: imported by base (%d entries), absent from candidate' % (dll, len(bo)))
            lines.append('  LOST DLL    %-36s %3d ->   0' % (dll, len(bo)))
            continue
        gone = sorted(bo - co)
        added = sorted(co - bo)
        tag = '' if not gone else '   <- %d gone: %s' % (len(gone), ', '.join(gone[:6]))
        lines.append('  %-13s %-36s %3d -> %3d%s'
                     % ('same' if not gone and not added else 'changed', dll, len(bo), len(co), tag))
    for dll in sorted(set(c) - set(b)):
        lines.append('  NEW IN BUILDo %-36s   0 -> %3d' % (dll, len(c[dll])))
    print('-- %s  vs  %s' % (base['file'], cand['file']))
    if cand.get('delay_dlls'):
        nd = sum(len(v) for v in cand['delay_dlls'].values())
        print('  candidate delay-loads %d DLLs (%d named entries, %d-byte descriptors): %s'
              % (len(cand['delay_dlls']), nd, cand.get('delay_stride') or 0,
                 ', '.join(sorted(cand['delay_dlls']))))
    for ln in lines:
        print(ln)
    for w in cand['warnings']:
        print('  note: %s' % w)
    if fails:
        print('  FAILURES:')
        for f in fails:
            print('    ' + f)
    print()
    return fails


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
    if not args:
        print(__doc__)
        return 2
    try:
        parsed = [imports(p) for p in args]
    except (ValueError, OSError) as exc:
        print('error: %s' % exc, file=sys.stderr)
        return 2
    if out_json:
        with open(out_json, 'w', encoding='utf-8') as fh:
            json.dump(parsed, fh, indent=1)
    if len(parsed) == 1:
        dump(parsed[0])
        return 0
    base, cands = parsed[0], parsed[1:]
    rc = 0
    for cand in cands:
        if diff(base, cand):
            rc = 1
    if out_json:
        print('json -> %s' % out_json)
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
