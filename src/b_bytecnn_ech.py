"""Paper B, review r3 M2b: why does ECH raise the byte-level CNN's recall over TCP?

For each TCP stack the byte CNN of b_detect.py is trained on the baseline cell (training repetitions) and scored on
the test repetitions of the baseline cell and of the ECH-only cell, three model seeds. Reported per profile:
  fixed   recall / FPR at the baseline's 1 % FPR threshold (the published operating point)
  own     recall / FPR at the ECH cell's own 1 % FPR threshold (benign calibration flows of that cell)
  swap    the ECH cell scored after replacing its first payload slot (the ClientHello packet) with the ClientHello
          packet of a random baseline flow of the same profile and client stack (causal test: if the gain vanishes,
          the ClientHello bytes cause it)
plus AUROC, and the mean score of benign and malicious flows (does ECH move every score, or only malicious ones?).
Usage: python b_bytecnn_ech.py -> results/b_bytecnn_ech.json
"""
import json, sys
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import roc_auc_score

sys.argv = [sys.argv[0], '0']
import b_detect as bd  # noqa: E402


def train(tr_x, tr_y, seed, dev):
    import torch.nn as nn
    torch.manual_seed(seed)

    class Net(nn.Module):
        def __init__(s):
            super().__init__()
            s.emb = nn.Embedding(256, 16)
            s.conv = nn.Sequential(nn.Conv1d(16, 64, 5, padding=2), nn.ReLU(), nn.MaxPool1d(4),
                                   nn.Conv1d(64, 64, 5, padding=2), nn.ReLU(), nn.AdaptiveMaxPool1d(1))
            s.fc = nn.Linear(64, 1)

        def forward(s, x):
            return s.fc(s.conv(s.emb(x).transpose(1, 2)).squeeze(-1)).squeeze(-1)
    return bd._train_torch(Net().to(dev), torch.tensor(tr_x.reshape(len(tr_x), -1), dtype=torch.long),
                           torch.tensor(tr_y, dtype=torch.float32), 15, dev)


def sc(net, x, dev):
    return bd._predict(net, torch.tensor(x.reshape(len(x), -1), dtype=torch.long), dev)


def metrics(s, d, t):
    y = d.y.values
    r = dict(recall=float((s[y == 1] > t).mean()), fpr=float((s[y == 0] > t).mean()),
             auroc=float(roc_auc_score(y, s)), mean_benign=float(s[y == 0].mean()), mean_mal=float(s[y == 1].mean()))
    for p in bd.MALPROF:
        m = (d.profile == p).values
        r[f'recall_{p}'] = float((s[m] > t).mean()) if m.any() else None
    return r


def main():
    df, X8, _ = bd.load()
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    rng = np.random.default_rng(0)
    out = {}
    for grp in ('go-tcp', 'openssl-tcp'):
        g = df[df.group == grp]
        base = g[g.baseline]
        echc = g[(g.kx == 'classical') & (g.cert == 'ecdsa') & (g.ech == 'on')]
        tr = base[base.rep.isin(bd.TRAIN)]
        cal_b = base[base.rep.isin(bd.CAL) & (base.y == 0)]
        cal_e = echc[echc.rep.isin(bd.CAL) & (echc.y == 0)]
        te_b, te_e = base[base.rep.isin(bd.TEST)], echc[echc.rep.isin(bd.TEST)]
        # swap: slot 0 of each ECH flow <- slot 0 of a random baseline flow of the same profile
        xs = X8[te_e.index.values].copy()
        for p in te_e.profile.unique():
            src = X8[base[base.profile == p].index.values]
            m = (te_e.profile == p).values
            xs[m, 0] = src[rng.integers(0, len(src), m.sum()), 0]
        for seed in (19, 119, 219):
            net = train(X8[tr.index.values], tr.y.values, seed, dev)
            t_b = bd.thr_at(sc(net, X8[cal_b.index.values], dev), 0.01)
            t_e = bd.thr_at(sc(net, X8[cal_e.index.values], dev), 0.01)
            s_b, s_e, s_s = sc(net, X8[te_b.index.values], dev), sc(net, X8[te_e.index.values], dev), sc(net, xs, dev)
            out[f'{grp}|{seed}'] = dict(base_fixed=metrics(s_b, te_b, t_b), ech_fixed=metrics(s_e, te_e, t_b),
                                        ech_own=metrics(s_e, te_e, t_e), ech_swap_fixed=metrics(s_s, te_e, t_b))
            print(grp, seed, {k: round(v['recall'], 2) for k, v in out[f'{grp}|{seed}'].items()}, flush=True)
    # what changes in the first 100 bytes of the ClientHello packet: positions whose byte distribution differs
    pos = {}
    for grp in ('go-tcp', 'openssl-tcp'):
        g = df[df.group == grp]
        a = X8[g[g.baseline & (g.y == 1)].index.values, 0]
        b = X8[g[(g.kx == 'classical') & (g.cert == 'ecdsa') & (g.ech == 'on') & (g.y == 1)].index.values, 0]
        def mode(col):
            v, c = np.unique(col, return_counts=True)
            return int(v[c.argmax()]), float(c.max() / len(col))
        diff = []
        for k in range(100):
            (ma, fa), (mb, fb) = mode(a[:, k]), mode(b[:, k])
            if (ma != mb and max(fa, fb) > 0.5) or abs(fa - fb) > 0.5:
                diff.append(dict(pos=k, base=ma, base_share=round(fa, 2), ech=mb, ech_share=round(fb, 2)))
        pos[grp] = diff
    out['_changed_positions'] = pos
    json.dump(out, open(bd.R / 'b_bytecnn_ech.json', 'w'), indent=1)


if __name__ == '__main__':
    main()
