"""Paper B, review r3 M3a: can an attacker blind the post-handshake repair (R1) by moving its request into the handshake?

beacon_coal (Go stack only): TCP - the HTTP request leaves in the same segment as the client Finished, so R1's
boundary (the segment that carries the client's first encrypted record) counts it as handshake; QUIC - the request
is sent as 0-RTT data on a resumed session, in long-header packets that R1 strips.
Detectors are trained exactly as in b_detect.py (main profile mix, baseline training repetitions, threshold on the
baseline's benign calibration flows) and scored on the beacon_coal flows of the test repetitions of every Go cell,
next to the ordinary beacon flows of the same cells. Pipelines: none (NFStream features), R1, R1c, and R1 plus a
handshake-feature detector run side by side (alert if either alerts; the layered deployment the paper recommends).
Also reported: how often benign flows show the evasion markers (fin_coalesced, 0-RTT packets).
Usage: python b_evasion.py [fold] -> results/b_evasion[_f<k>].json
"""
import json, sys
import numpy as np
import pandas as pd

FOLD = int(sys.argv[1]) if len(sys.argv) > 1 else 0
sys.argv = [sys.argv[0], str(FOLD)]
import b_detect as bd  # noqa: E402


def main():
    df, _, _ = bd.load()
    ev, _, _ = bd.load(profiles=['beacon_coal'])
    fs = bd.feature_sets(df)
    out = dict(fold=FOLD, n_coal=ev.groupby('cell').size().to_dict())
    allf, _, _ = bd.load(profiles=bd.BENIGN + bd.MALPROF + ['beacon_coal', 'telemetry', 'login'])
    ben = allf[allf.y == 0]
    out['benign_markers'] = {g: dict(n=int(len(d)), fin_coalesced=float(d.fin_coalesced.fillna(0).mean()),
                                     zero_rtt=float((d.n_0rtt.fillna(0) > 0).mean()))
                             for g, d in ben.groupby('group')}
    out['coal_markers'] = {g: dict(n=int(len(d)), fin_coalesced=float(d.fin_coalesced.fillna(0).mean()),
                                   zero_rtt=float((d.n_0rtt.fillna(0) > 0).mean()))
                           for g, d in ev.groupby('group')}
    pipes = {'none': fs['nfs'], 'R1': fs['post'], 'R1c': fs['postc']}
    for grp in ('go-tcp', 'go-quic'):
        gd = df[df.group == grp]
        ge = ev[(ev.group == grp) & ev.rep.isin(bd.TEST)]
        base = gd[gd.baseline]
        tr = base[base.rep.isin(bd.TRAIN)]
        cal = base[base.rep.isin(bd.CAL) & (base.y == 0)]
        for mn in bd.models():
            alerts = {}
            for pk, cols in pipes.items():
                clf, _ = bd.fit(mn, tr[cols].fillna(0).values, tr.y.values)
                t1 = bd.thr_at(bd.score(mn, clf, cal[cols].fillna(0).values), 0.01)
                te = gd[gd.rep.isin(bd.TEST)]
                a_te = pd.Series(bd.score(mn, clf, te[cols].fillna(0).values) > t1, index=te.index)
                a_ev = pd.Series(bd.score(mn, clf, ge[cols].fillna(0).values) > t1, index=ge.index)
                alerts[pk] = (a_te, a_ev)
            # layered: R1 and the unrepaired (handshake-feature) detector side by side
            alerts['R1|none'] = (alerts['R1'][0] | alerts['none'][0], alerts['R1'][1] | alerts['none'][1])
            for pk, (a_te, a_ev) in alerts.items():
                te = gd[gd.rep.isin(bd.TEST)]
                for cell in sorted(gd.cell.unique()):
                    m_te, m_ev = (te.cell == cell).values, (ge.cell == cell).values
                    yb = te.y.values == 0
                    out[f'{pk}|{mn}|{cell}'] = dict(
                        recall_coal=float(a_ev.values[m_ev].mean()) if m_ev.any() else None,
                        recall_beacon=float(a_te.values[m_te & (te.profile == 'beacon').values].mean()),
                        recall=float(a_te.values[m_te & ~yb].mean()), fpr=float(a_te.values[m_te & yb].mean()))
        print('evasion', grp, flush=True)
    name = 'b_evasion.json' if FOLD == 0 else f'b_evasion_f{FOLD}.json'
    json.dump(out, open(bd.R / name, 'w'), indent=1)
    print('saved', name)


if __name__ == '__main__':
    main()
