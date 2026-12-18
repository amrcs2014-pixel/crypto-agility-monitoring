"""Paper B, review r3 M4d: do the migration effects survive more realistic TLS deployments?

Sensitivity grid (lab/b_twin.py, Go stack, TCP and QUIC, cells baseline / KX / CERT / ECH / KX+CERT+ECH, 20 reps):
  chain   the server presents a leaf + intermediate chain (ECDSA P-256 or ML-DSA-65 throughout)
  resume  each new client connection offers a cached session with probability 0.5 (TLS 1.3 resumption; resumed
          handshakes carry no certificate)
  loss    1 % random packet loss on every client link
Flows: data/b_flows_sens/<cond>/<cell>.csv.gz. Folds as b_detect.py (fold 0: train reps 0-3, test 6-9, calibration
reps 4-5 and 10-19). Reported per condition, group and cell:
  wire     medians of the handshake (server bytes, packets, duration), share of ClientHellos offering a pre-shared key
  within   detectors trained on the condition's own baseline cell (as in the main grid): recall / FPR at 1 % FPR for
           none, R1, R1c
  transfer detectors trained on the main grid's baseline (std condition) and scored on the condition's cells, i.e. a
           deployment whose chain, resumption share or loss differs from the training data
Usage: python b_sensitivity.py -> results/b_sensitivity.json
"""
import json, sys
from pathlib import Path
import numpy as np

sys.argv = [sys.argv[0], '0']
import b_detect as bd  # noqa: E402

SENS = Path(bd.W) / 'data' / 'b_flows_sens'


def metrics(g, s, t):
    y = g.y.values
    r = dict(recall=float((s[y == 1] > t).mean()), fpr=float((s[y == 0] > t).mean()))
    for p in bd.MALPROF:
        m = (g.profile == p).values
        r[f'recall_{p}'] = float((s[m] > t).mean()) if m.any() else None
    return r


def main():
    std, _, _ = bd.load()
    fs = bd.feature_sets(std)
    pipes = {'none': fs['nfs'], 'R1': fs['post'], 'R1c': fs['postc']}
    out = {}
    for cond in ('chain', 'resume', 'loss'):
        bd.FL = SENS / cond
        if not bd.FL.exists():
            continue
        df, _, _ = bd.load()
        for (grp, cell), g in df.groupby(['group', 'cell']):
            c = g[g.hs_complete == 1]
            out[f'wire|{cond}|{cell}'] = dict(
                n=int(len(g)), hs_s2c_bytes=float(c.hs_s2c_bytes.median()), hs_pkts=float(c.hs_pkts.median()),
                hs_dur_ms=float(1000 * c.hs_dur.median()), psk_share=float(c.ch_psk.fillna(0).mean()) if 'ch_psk' in c else None)
        for grp, gd in df.groupby('group'):
            sd = std[std.group == grp]
            for regime, src in (('within', gd), ('transfer', sd)):
                base = src[src.baseline]
                tr = base[base.rep.isin(bd.TRAIN)]
                cal = (gd if regime == 'within' else sd)
                cal = cal[cal.baseline & cal.rep.isin(bd.CAL) & (cal.y == 0)]
                te = gd[gd.rep.isin(bd.TEST)]
                for pk, cols in pipes.items():
                    for mn in bd.models():
                        clf, _ = bd.fit(mn, tr[cols].fillna(0).values, tr.y.values)
                        t1 = bd.thr_at(bd.score(mn, clf, cal[cols].fillna(0).values), 0.01)
                        s = bd.score(mn, clf, te[cols].fillna(0).values)
                        for cell in sorted(te.cell.unique()):
                            m = (te.cell == cell).values
                            out[f'{regime}|{cond}|{pk}|{mn}|{cell}'] = metrics(te[m], s[m], t1)
            print(cond, grp, flush=True)
    bd.FL = Path(bd.W) / 'data' / 'b_flows_v2'
    json.dump(out, open(bd.R / 'b_sensitivity.json', 'w'), indent=1)
    print('saved b_sensitivity.json')


if __name__ == '__main__':
    main()
