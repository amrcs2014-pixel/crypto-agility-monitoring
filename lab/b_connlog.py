"""Review r3, M4b: summarise the server's per-handshake log (conn.log, written by `tlslab server -connlog`) per cell:
handshakes, share with ECH accepted, inner server names, negotiated groups, resumed share.
usage: python3 b_connlog.py DIR [DIR ...] > OUT.json
DIR is a capture directory (<cell>/conn.log) or a published log directory (<cell>.log.gz, data/b_connlog_*).
"""
import collections, gzip, json, os, sys

out = {}
for cap in sys.argv[1:]:
    for name in sorted(os.listdir(cap)):
        if name.endswith('.log.gz'):
            cell, f = name[:-7], os.path.join(cap, name)
        else:
            cell, f = name, os.path.join(cap, name, 'conn.log')
        if not os.path.exists(f):
            continue
        n, ech, res, sni, curve = 0, 0, 0, collections.Counter(), collections.Counter()
        for line in (gzip.open(f, 'rt') if f.endswith('.gz') else open(f)):
            kv = dict(x.split('=', 1) for x in line.split()[1:] if '=' in x)
            n += 1
            ech += kv.get('ech') == 'true'
            res += kv.get('resumed') == 'true'
            sni[kv.get('sni', '')] += 1
            curve[kv.get('curve', '')] += 1
        out[f'{os.path.basename(os.path.normpath(cap))}/{cell}'] = dict(
            handshakes=n, ech_accepted=ech, resumed=res, sni=dict(sni), curve=dict(curve))
json.dump(out, sys.stdout, indent=1)
