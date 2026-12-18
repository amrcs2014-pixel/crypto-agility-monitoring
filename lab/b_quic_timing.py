"""Review r3, M3c: why does the ML-DSA certificate halve the post-handshake duration of benign QUIC flows?

Hypothesis: R1's QUIC post-handshake span runs from the first short-header (1-RTT) packet in either direction
to the last packet. With an ECDSA certificate the server's whole first flight fits under QUIC's 3x
anti-amplification limit, so the server can send 1-RTT packets right after its handshake flight, one RTT before
the client's request. With ML-DSA the flight exceeds the limit, the server must wait for the client's next packet,
and its first 1-RTT packet moves later, so the span loses about one RTT (40 ms here). The script measures this
rather than assuming it.

For each benign QUIC flow (v1 captures, repetitions 0-9) this reports, relative to the flow's first packet:
  t_srv_short, t_cli_short: time of the first short-header packet from server / client,
  n_srv_long_before_cli2: server long-header datagrams before the client's second datagram (amplification),
  srv_bytes_before_cli2: server UDP payload bytes before the client's second datagram,
  post_dur: last packet - first short-header packet (R1's definition), and the same span measured from the
  client's first short-header packet (a definition that does not depend on server 0.5-RTT packets).
usage (WSL): python3 b_quic_timing.py CAPDIR OUT.csv [cells...]
"""
import json, os, socket, sys
import dpkt
import numpy as np
import pandas as pd

SRV = '10.0.0.1'


def flows(pcap):
    F = {}
    with open(pcap, 'rb') as fh:
        for ts, raw in dpkt.pcap.Reader(fh):
            try:
                ip = dpkt.ethernet.Ethernet(raw).data
                if not isinstance(ip, dpkt.ip.IP) or ip.p != 17:
                    continue
                u = ip.data; pay = bytes(u.data)
                if not pay:
                    continue
                src, dst = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
                if dst == SRV:
                    key, d = (src, u.sport), 1
                elif src == SRV:
                    key, d = (dst, u.dport), -1
                else:
                    continue
                long_ = bool(pay[0] & 0x80)
                ptype = (pay[0] & 0x30) >> 4 if long_ else -1   # 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry
                F.setdefault(key, []).append((ts, d, len(pay), long_, ptype))
            except Exception:
                continue
    return F


def summarise(pk):
    t0 = pk[0][0]
    cli = [p for p in pk if p[1] > 0]
    cli2 = cli[1][0] if len(cli) > 1 else np.inf
    srv_short = [p[0] for p in pk if p[1] < 0 and not p[3]]
    cli_short = [p[0] for p in pk if p[1] > 0 and not p[3]]
    short = [p[0] for p in pk if not p[3]]
    last = pk[-1][0]
    return dict(t_srv_short=(srv_short[0] - t0) if srv_short else np.nan,
                t_cli_short=(cli_short[0] - t0) if cli_short else np.nan,
                n_srv_long_before_cli2=sum(1 for p in pk if p[1] < 0 and p[3] and p[0] < cli2),
                srv_bytes_before_cli2=sum(p[2] for p in pk if p[1] < 0 and p[0] < cli2),
                cli_bytes_before_cli2=sum(p[2] for p in pk if p[1] > 0 and p[0] < cli2),
                n_0rtt=sum(1 for p in pk if p[4] == 1),
                srv_short_before_cli_short=sum(1 for p in pk if p[1] < 0 and not p[3]
                                               and (not cli_short or p[0] < cli_short[0])),
                post_dur=(last - short[0]) if short else 0.0,
                post_dur_from_client=(last - cli_short[0]) if cli_short else 0.0,
                flow_dur=last - t0, n_pkts=len(pk))


def main():
    cap, out = sys.argv[1], sys.argv[2]
    cells = sys.argv[3:] or sorted(c for c in os.listdir(cap) if '-quic-' in c)
    rows = []
    for cell in cells:
        d = os.path.join(cap, cell)
        runs = json.load(open(os.path.join(d, 'runs.json')))['runs']
        for (ip, port), pk in flows(os.path.join(d, 'capture.pcap')).items():
            t = pk[0][0]
            r = next((x for x in runs if x['client'] == ip and x['t_start'] - 0.5 <= t <= x['t_end'] + 0.5), None)
            if r is None:
                continue
            rows.append(dict(cell=cell, profile=r['profile'], rep=r['rep'], malicious=r['malicious'], **summarise(pk)))
        print(cell, 'done', flush=True)
    df = pd.DataFrame(rows)
    df.to_csv(out, index=False)
    print(df[~df.malicious].groupby(['cell'])[['t_srv_short', 't_cli_short', 'n_srv_long_before_cli2',
                                               'srv_bytes_before_cli2', 'srv_short_before_cli_short', 'post_dur',
                                               'post_dur_from_client']].median().round(4).to_string())


if __name__ == '__main__':
    main()
