#!/usr/bin/env python3
"""tools/ref-diff.py - explain every byte that differs between two builds of the same binary.

Rust through MSVC link.exe is not byte-reproducible: each link rewrites the file-header TimeDateStamp, the
TimeDateStamp of every IMAGE_DEBUG_DIRECTORY entry, the RSDS code-view GUID, and the PE checksum that covers
them.  A packaging gate that only compares SHA-256 therefore rejects work whose code is identical, while a
gate that skips the comparison also skips a real code change.  This draws the line by field name: it walks
both headers, marks exactly the bytes a relink is allowed to move, and exits nonzero on anything else.

usage: python -I tools/ref-diff.py NEW.exe REF.exe [--quiet] [--verbose]
"""
import hashlib
import os
import struct
import sys

MACHINE = {0x8664: 'AMD64', 0x14c: 'I386', 0xAA64: 'ARM64'}


class Bad(Exception):
    pass


def _u16(b, o):
    return struct.unpack_from('<H', b, o)[0]


def _u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def layout(data):
    """Return the PE offsets this tool needs, or raise Bad for anything it must not guess about."""
    if len(data) < 0x40:
        raise Bad('file too small to be a PE')
    pe = _u32(data, 0x3c)
    if pe <= 0 or pe + 24 + 2 > len(data):
        raise Bad('e_lfanew %d points outside the file' % pe)
    if data[pe:pe + 4] != b'PE\x00\x00':
        raise Bad('no PE signature at e_lfanew')
    machine = _u16(data, pe + 4)
    nsec = _u16(data, pe + 6)
    size_opt = _u16(data, pe + 20)
    opt = pe + 24
    if opt + size_opt > len(data) or size_opt < 112:
        raise Bad('optional header size %d does not fit' % size_opt)
    magic = _u16(data, opt)
    if magic == 0x20b:
        dd_off = opt + 112          # PE32+
    elif magic == 0x10b:
        dd_off = opt + 96           # PE32
    else:
        raise Bad('unknown optional header magic 0x%x' % magic)
    ndd = _u32(data, dd_off - 4)
    secs_off = dd_off + max(ndd, 1) * 8
    if secs_off + nsec * 40 > len(data):
        raise Bad('section table does not fit')
    secs = []
    for i in range(nsec):
        e = secs_off + i * 40
        name = data[e:e + 8].rstrip(b'\x00').decode('latin-1')
        secs.append({
            'name': name,
            'vsize': _u32(data, e + 8),
            'vaddr': _u32(data, e + 12),
            'rsize': _u32(data, e + 16),
            'rptr': _u32(data, e + 20),
        })
    if dd_off + 6 * 8 + 8 > len(data):
        raise Bad('data directory truncated')
    return {
        'pe': pe, 'machine': machine, 'opt': opt, 'dd': dd_off, 'secs': secs,
        'debug_rva': _u32(data, dd_off + 6 * 8), 'debug_size': _u32(data, dd_off + 6 * 8 + 4),
        'cert_rva': _u32(data, dd_off + 4 * 8), 'cert_size': _u32(data, dd_off + 4 * 8 + 4),
    }


def rva_to_off(secs, rva):
    for s in secs:
        if s['vaddr'] <= rva < s['vaddr'] + max(s['vsize'], s['rsize']):
            return s['rptr'] + (rva - s['vaddr'])
    return None


def section_at(secs, off):
    for s in secs:
        if s['rptr'] <= off < s['rptr'] + s['rsize']:
            return s['name']
    return 'headers'


LAYOUTS = (
    # (stride, ts, type, size, rva, ptr) - field offsets inside one debug directory entry.  The first is
    # the documented IMAGE_DEBUG_DIRECTORY (24 B, no type field); the second is what link.exe actually
    # writes for these binaries (28 B, with a Type dword).  Picking by validation rather than by
    # assumption matters: read with the wrong stride the code-view entry vanishes and the gate goes blind.
    {'stride': 24, 'ts': 4, 'type': None, 'size': 12, 'rva': 16, 'ptr': 20},
    {'stride': 28, 'ts': 4, 'type': 12, 'size': 16, 'rva': 20, 'ptr': 24},
)


def codeview_guid(data, off, size):
    """File offset of the 16-byte build GUID inside a code-view record, or None.

    Two spellings exist: the documented record starts with a 4-byte link-time offset and the signature
    follows it, while the one link.exe writes for these binaries points straight at "RSDS".  SizeOfData
    tells them apart (37 vs 41 for the same path), but matching the signature is both cheaper and harder
    to get wrong.
    """
    if off is None or size < 20:
        return None
    for delta in (4, 8):
        if data[off + delta - 4:off + delta] == b'RSDS' and off + delta + 16 <= len(data):
            return off + delta
    return None


def _plausible(data, info, lay):
    """Return the entry list if this layout decodes cleanly, else None."""
    dptr = rva_to_off(info['secs'], info['debug_rva'])
    if dptr is None or info['debug_size'] % lay['stride'] or info['debug_size'] == 0:
        return None
    n = info['debug_size'] // lay['stride']
    if dptr + n * lay['stride'] > len(data):
        return None
    base = _u32(data, dptr + lay['ts'])
    rows = []
    for i in range(n):
        e = dptr + i * lay['stride']
        ts = _u32(data, e + lay['ts'])
        size = _u32(data, e + lay['size'])
        rva = _u32(data, e + lay['rva'])
        ptr = _u32(data, e + lay['ptr'])
        dtype = _u32(data, e + lay['type']) if lay['type'] is not None else None
        if _u32(data, e) != 0 or size == 0 or size > 0x100000:
            return None
        if ts and base and abs(ts - base) > 86400:                  # entries are stamped together
            return None
        off = ptr if 0 < ptr < len(data) else rva_to_off(info['secs'], rva)
        top = info['secs'][-1]['vaddr'] + info['secs'][-1]['rsize'] + 0x10000
        if off is None or not 0 <= rva <= top:
            return None
        if dtype is not None and dtype > 32:
            return None
        rows.append({'ent': e, 'ts': ts, 'size': size, 'off': off, 'guid': codeview_guid(data, off, size)})
    if not any(r['guid'] for r in rows):
        return None                                                 # must find the code-view record
    return rows


def debug_entries(data, info):
    for lay in LAYOUTS:
        rows = _plausible(data, info, lay)
        if rows is not None:
            return rows, lay
    return [], None


def mutable_fields(data, info):
    """offset -> reason, for the bytes a relink of the same code legitimately changes."""
    pe, out = info['pe'], {}
    out[pe + 8] = ('link timestamp (COFF header TimeDateStamp)', 4)
    out[info['opt'] + 64] = ('PE checksum (covers the timestamps above)', 4)
    rows, lay = debug_entries(data, info)
    if lay is None:
        # fail closed: without a decodable debug directory the GUID is not excusable, so a relink of a
        # freshly built binary would be reported as a difference rather than waved through unseen
        return out
    for i, r in enumerate(rows):
        out[r['ent'] + lay['ts']] = ('debug entry %d TimeDateStamp' % i, 4)
        if r['guid']:
            out[r['guid']] = ('RSDS code-view GUID (entry %d)' % i, 16)
    if info['cert_size']:
        coff = rva_to_off(info['secs'], info['cert_rva'])
        if coff is not None:
            out[coff] = ('authenticode certificate (%d bytes)' % info['cert_size'], info['cert_size'])
    return out


def covered(fields):
    hit = {}
    for off, (reason, size) in fields.items():
        for i in range(size):
            hit[off + i] = reason
    return hit


def main(argv):
    quiet = '--quiet' in argv
    verbose = '--verbose' in argv
    paths = [a for a in argv if not a.startswith('--')]
    if len(paths) != 2:
        print(__doc__.strip().splitlines()[0])
        print('usage: tools/ref-diff.py NEW.exe REF.exe [--quiet] [--verbose]')
        return 2
    new, ref = paths
    a = open(new, 'rb').read()
    b = open(ref, 'rb').read()
    ia, ib = layout(a), layout(b)
    if ia['machine'] != ib['machine']:
        print('MACHINE differs: 0x%x vs 0x%x' % (ia['machine'], ib['machine']))
        return 1
    diffs = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
    if len(a) != len(b):
        print('SIZE differs: %d vs %d (%d bytes differ before the shorter file ends)'
              % (len(a), len(b), len(diffs)))
        print('a relink moves metadata inside a file of this size; a size change is not that')
        return 1
    allowed = covered(mutable_fields(a, ia)) | covered(mutable_fields(b, ib))
    reasons, unexplained = {}, []
    for i in diffs:
        r = allowed.get(i)
        if r:
            reasons[r] = reasons.get(r, 0) + 1
        else:
            unexplained.append(i)
    sec_rows = []
    for s in sorted(ia['secs'], key=lambda x: x['rptr']):
        if s['rsize'] == 0:
            continue
        ha = hashlib.sha256(a[s['rptr']:s['rptr'] + s['rsize']]).hexdigest()
        hb = hashlib.sha256(b[s['rptr']:s['rptr'] + s['rsize']]).hexdigest()
        sec_rows.append((s['name'], s['rsize'], ha == hb, ha[:12]))
    code = [r for r in sec_rows if r[0].lower().startswith('.text')]
    if not quiet:
        print('ref-diff %s (%d B) vs %s' % (os.path.basename(new), len(a), os.path.basename(ref)))
        print('  machine %s, sections %d' % (MACHINE.get(ia['machine'], hex(ia['machine'])), len(ia['secs'])))
        for name, size, same, h in sec_rows:
            if verbose or not same:
                print('  %-8s %10d B  %s  %s' % (name, size, 'identical' if same else 'DIFFERS', h))
        if code:
            print('  code: %s' % ('; '.join('%s identical' % c[0] for c in code if c[2]) or 'DIFFERS'))
    if reasons and not quiet:
        for r in sorted(reasons, key=lambda k: -reasons[k]):
            print('  %-52s %d bytes' % (r, reasons[r]))
    print('%s: %d bytes differ, %d of them outside the fields a relink moves'
          % ('OK' if not unexplained else 'DIFF', len(diffs), len(unexplained)))
    for i in unexplained[:10]:
        print('  unexplained  0x%06x (%s) %02x -> %02x'
              % (i, section_at(ia['secs'], i), a[i], b[i]))
    if len(unexplained) > 10:
        print('  ... %d more' % (len(unexplained) - 10))
    return 0 if not unexplained else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
