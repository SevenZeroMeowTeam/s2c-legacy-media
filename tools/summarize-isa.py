# -*- coding: utf-8 -*-
"""Turn an isa-check --json dump into a provenance-headed evidence file.

The point of this file is that a claim in docs/LEGACY-BUILD-PLAN.md about what Windows requires can be
re-read without mounting a WIM again, and that the number in it is tied to the exact binary and the exact
scanner that produced it.  Suite section 23 greps these files and checks the recorded scanner hash.
"""
import hashlib
import json
import os
import sys

label, jsonp, outp = sys.argv[1], sys.argv[2], sys.argv[3]
rows = json.load(open(jsonp, encoding='utf-8'))
tool = 'tools/isa-check.py'
tool_sha = hashlib.sha256(open(tool, 'rb').read()).hexdigest()

o = []
o.append('# isa-check evidence: %s' % label)
if len(sys.argv) > 4:
    o.append('# source %s' % sys.argv[4])
o.append('# scanner tools/isa-check.py sha256 %s' % tool_sha)
o.append('# command python -I tools/isa-check.py --json <this file> <the files listed below>')
o.append('# each row below is one scanned binary; sizes and hashes identify it on the media')
for r in rows:
    if r.get('error'):
        o.append('## %s ERROR %s' % (r['file'], r['error']))
        continue
    p = r['file'].replace('\\', '/')
    try:
        raw = open(p, 'rb').read()
        h = hashlib.sha256(raw).hexdigest()
    except OSError as e:
        h = 'unreadable (%s)' % e
    o.append('## %s' % r['file'])
    o.append('#   size %d sha256 %s' % (os.path.getsize(p), h))
    o.append('#   arch %s functions %d cpuid_sites %d cpuid_functions %d reachable %d '
             'resyncs %d truncated %s outside_table %d'
             % (r['arch'], r['functions'], r['cpuid_sites'], r['cpuid_functions'],
                r['reachable_functions'], r['resyncs'], r['scan_truncated'],
                r['faults_outside_function_table']))
    for cat in sorted(r['counts'], key=lambda c: -r['counts'][c]):
        o.append('#   %-18s %6d  reachable_from_cpuid %6d' % (cat, r['counts'][cat],
                                                              r['reachable_from_cpuid'].get(cat, 0)))
    o.append('#   fault_total %d ungated_total %d' % (r['fault_total'], r['ungated_total']))
o.append('')
open(outp, 'w', encoding='utf-8', newline='\n').write('\n'.join(o))
print('wrote %s (%d binaries, %d lines)' % (outp, len(rows), len(o)))
