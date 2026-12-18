"""Paper B: how post-quantum TLS and ECH shift network monitoring, and what repairs cost (grid v2, review round 3).

Data: data/b_flows_v2/<cell>.csv.gz (+ _bytes.npy, _seq.npy) from lab/b_extract.py; TCP and UDP flows only.
Profile mix (env BMIX): main = the six benign profiles and beacon / brute / scan (as in grid v1);
  overlap = main + the size-overlapping benign profiles telemetry and login (review M1a).
  Padded and evasive attack profiles are evaluated in b_padding.py / b_evasion.py.
Protocol (seeds and run schedule are identical across cells):
  baseline cells = classical key exchange, ECDSA certificate, ECH off, one per (stack, transport);
  fold 0 (main): train = baseline reps 0-3, test = reps 6-9 of every cell; folds 1-2 rotate train / test;
  calibration = the fold's two calibration reps of grid v1 plus repetitions 10-49 (benign flows only; disjoint from
  training and test; about 1,200-1,800 benign flows per cell; review M1b).
Thresholds at 1 % and 5 % FPR on the baseline's benign calibration flows (R0 / recalibrated variants: on the
migrated cell's own benign calibration flows, no malicious labels). Scores are margins (LightGBM raw score, MLP
logit) so that saturated probabilities cannot tie at the threshold (review M2c; the grid-v1 "MLP training failures"
had AUROC 1.00 and were ties at a probability of exactly 1.0).
Detectors: LightGBM, random forest, MLP (supervised; MLP restarted if its in-sample AUROC < 0.99) on NFStream
features; anomaly detectors trained on benign flows (Isolation Forest, one-class SVM, k-NN distance, autoencoder;
hyperparameters chosen on a validation split of the training repetitions; review M2a); byte-level CNN (first 6
payloads x 100 bytes); packet-sequence models (1D-CNN and BiGRU over the first 32 packets: signed size and gap;
review M2d); JA3/JA4 coverage.
Repairs: R0 threshold recalibration; R1 post-handshake statistics (+ handshake-completed flag; ablation without it);
R1c as R1 with the QUIC post-handshake span anchored at the client's first 1-RTT packet (review M3c); R1b no
first-packet features; R2 few-shot (1/5/10 % of the migrated cells' training repetitions), R2b balanced, R2r
few-shot + recalibrated threshold (calibration flows disjoint from the few-shot pool; review M4a); R3 retraining on
all labelled migrated flows of the training repetitions. Control: own full-flow statistics.
Usage: python b_detect.py [fold] [seed_rep]   -> results/b_eval[_overlap].json (fold 0) or ..._f<k>.json;
  seed_rep > 0 re-runs the fold with model seed 19 + fold + 100 * seed_rep -> ..._f<k>_s<r>.json.
"""
import json, glob, os, sys, warnings
from pathlib import Path
import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPClassifier
from sklearn.svm import OneClassSVM
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler, FunctionTransformer
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_auc_score
from scipy.stats import ks_2samp

warnings.filterwarnings('ignore')
W = Path(__file__).resolve().parents[1]
FL = Path(os.environ.get('BFLOWS', W / 'data' / 'b_flows_v2'))
R = Path(os.environ.get('BRESULTS', W / 'results'))
MIX = os.environ.get('BMIX', 'main')
FACTORS = ['stack', 'transport', 'kx', 'cert', 'ech']
EXTRA_CAL = set(range(10, 50))
FOLDS = [({0, 1, 2, 3}, {4, 5} | EXTRA_CAL, {6, 7, 8, 9}),
         ({6, 7, 8, 9}, {4, 5} | EXTRA_CAL, {0, 1, 2, 3}),
         ({2, 3, 4, 5}, {0, 1} | EXTRA_CAL, {6, 7, 8, 9})]
FOLD = int(sys.argv[1]) if len(sys.argv) > 1 else 0
TRAIN, CAL, TEST = FOLDS[FOLD]
POOL = TRAIN          # few-shot / retraining pool: training repetitions of the migrated cells (disjoint from CAL)
SREP = int(sys.argv[2]) if len(sys.argv) > 2 else 0
SEED = 19 + FOLD + 100 * SREP
BENIGN = ['web_page', 'api_poll', 'download', 'upload', 'video', 'many_short'] + \
         (['telemetry', 'login'] if MIX == 'overlap' else [])
MALPROF = ['beacon', 'brute', 'scan']
ID_COLS = {'id', 'expiration_id', 'src_ip', 'src_mac', 'src_oui', 'src_port', 'dst_ip', 'dst_mac', 'dst_oui', 'dst_port',
           'protocol', 'ip_version', 'vlan_id', 'tunnel_id', 'bidirectional_first_seen_ms', 'bidirectional_last_seen_ms',
           'src2dst_first_seen_ms', 'src2dst_last_seen_ms', 'dst2src_first_seen_ms', 'dst2src_last_seen_ms',
           'application_name', 'application_category_name', 'application_is_guessed', 'application_confidence',
           'requested_server_name', 'client_fingerprint', 'server_fingerprint', 'user_agent', 'content_type',
           'client_ip', 't0', 'profile', 'rep', 'malicious', 'cell', 'cond'} | set(FACTORS)
TAG = '' if MIX == 'main' else f'_{MIX}'


def load(profiles=None):
    """profiles: list of profiles to keep (default: the BMIX mix). Returns flows, byte matrix, sequence tensor."""
    keep_p = set(profiles or (BENIGN + MALPROF))
    dfs, mats, seqs = [], [], []
    for f in sorted(glob.glob(str(FL / '*.csv.gz'))):
        cell = os.path.basename(f)[:-7]
        d = pd.read_csv(f, low_memory=False)
        m = np.load(str(FL / f'{cell}_bytes.npy'))
        sq = np.load(str(FL / f'{cell}_seq.npy'))
        keep = (d.profile.isin(keep_p) & d.protocol.isin([6, 17])).values   # drop ICMP and unlabelled flows
        dfs.append(d[keep].reset_index(drop=True)); mats.append(m[keep]); seqs.append(sq[keep])
    df = pd.concat(dfs, ignore_index=True)
    df['baseline'] = (df.kx == 'classical') & (df.cert == 'ecdsa') & (df.ech == 'off')
    df['group'] = df['stack'] + '-' + df['transport']
    df['y'] = df.malicious.astype(int)
    df['hs_complete'] = df.hs_complete.fillna(0)
    return df, np.concatenate(mats), np.concatenate(seqs)


def feature_sets(df):
    nfs = [c for c in df.columns if c.startswith(('bidirectional_', 'src2dst_', 'dst2src_', 'splt_')) and c not in ID_COLS]
    full = [c for c in df.columns if c.startswith('full_')]
    post_only = [c for c in df.columns if c.startswith('post_')]
    postc = [c for c in df.columns if c.startswith('postc_')]
    return dict(nfs=nfs, full=full, post=post_only + ['hs_complete'], post_nohs=post_only,
                postc=postc + ['hs_complete'], nosplt=[c for c in nfs if not c.startswith('splt_')])


def slog(x):
    """signed log1p: byte and packet counts span six orders of magnitude"""
    return np.sign(x) * np.log1p(np.abs(x))


def models():
    return {
        'lgbm': lambda s: lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31, subsample=0.8,
                                             colsample_bytree=0.8, random_state=s, verbose=-1),
        'rf': lambda s: RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=int(os.environ.get('BJOBS', -1)),
                                               random_state=s),
        'mlp': lambda s: make_pipeline(FunctionTransformer(slog), StandardScaler(),
                                       MLPClassifier((128, 64), max_iter=300, early_stopping=False, random_state=s)),
    }


def score(name, clf, X):
    """margin scores: LightGBM raw score, MLP output logit, random-forest vote share"""
    if name == 'lgbm':
        return clf.predict(X, raw_score=True)
    if name == 'mlp':
        a = clf[:-1].transform(X); net = clf[-1]
        for i, (Wt, b) in enumerate(zip(net.coefs_, net.intercepts_)):
            a = a @ Wt + b
            if i < len(net.coefs_) - 1:
                a = np.maximum(a, 0)
        return a[:, 0]
    return clf.predict_proba(X)[:, 1]


def fit(name, X, y):
    """fit with a convergence check: the MLP is restarted (new seed) while its in-sample AUROC is below 0.99"""
    restarts = 0
    for k in range(6):
        clf = models()[name](SEED + 1000 * k).fit(X, y)
        if name != 'mlp' or len(set(y)) < 2 or roc_auc_score(y, score(name, clf, X)) >= 0.99:
            break
        restarts += 1
    return clf, restarts


def thr_at(scores_benign, fpr):
    return float(np.quantile(scores_benign, 1 - fpr)) if len(scores_benign) else 0.5


PRED = []  # per-flow test alerts (fold 0) for paired statistics (b_stats.py)


def per_cell(gd, score_, thr1, thr5, tag=None):
    """thr1/thr5: dict cell -> threshold at 1 % / 5 % FPR. Metrics on test reps only."""
    out = {}
    te = gd[gd.rep.isin(TEST)]
    if tag and FOLD == 0 and SREP == 0:
        PRED.append(pd.DataFrame(dict(tag=tag, cell=te.cell.values, group=te.group.values, profile=te.profile.values,
                                      rep=te.rep.values, y=te.y.values,
                                      alert=(score_[te.index].values > te.cell.map(thr1).values).astype(np.int8))))
    for cell, g in te.groupby('cell'):
        s = score_[g.index].values; y = g.y.values; t1, t5 = thr1[cell], thr5[cell]
        r = dict(n=len(g), n_benign=int((y == 0).sum()),
                 fpr=float((s[y == 0] > t1).mean()) if (y == 0).any() else None,
                 recall=float((s[y == 1] > t1).mean()) if (y == 1).any() else None,
                 fpr5=float((s[y == 0] > t5).mean()) if (y == 0).any() else None,
                 recall5=float((s[y == 1] > t5).mean()) if (y == 1).any() else None,
                 auroc=float(roc_auc_score(y, s)) if len(set(y)) > 1 else None)
        for suf, t in (('', t1), ('5', t5)):
            rec, fp = [], []
            for p in MALPROF:
                m = (g.profile == p).values
                r[f'recall{suf}_{p}'] = float((s[m] > t).mean()) if m.any() else None
                if m.any():
                    rec.append(r[f'recall{suf}_{p}'])
            for p in BENIGN:
                m = (g.profile == p).values
                r[f'fpr{suf}_{p}'] = float((s[m] > t).mean()) if m.any() else None
                if m.any():
                    fp.append(r[f'fpr{suf}_{p}'])
            r[f'recall{suf}_macro'] = float(np.mean(rec)) if rec else None    # review M5a: per-profile averages
            r[f'fpr{suf}_macro'] = float(np.mean(fp)) if fp else None
        m = (y == 1) & (g.hs_complete.values == 1)
        r['recall_tls'] = float((s[m] > t1).mean()) if m.any() else None
        out[cell] = r
    return out


def thresholds(gd, s, recal):
    base_cal = gd[gd.baseline & gd.rep.isin(CAL) & (gd.y == 0)]
    b1, b5 = thr_at(s[base_cal.index].values, 0.01), thr_at(s[base_cal.index].values, 0.05)
    t1, t5 = {}, {}
    for cell, g in gd.groupby('cell'):
        if recal:
            c = g[g.rep.isin(CAL) & (g.y == 0)]
            t1[cell], t5[cell] = thr_at(s[c.index].values, 0.01), thr_at(s[c.index].values, 0.05)
        else:
            t1[cell], t5[cell] = b1, b5
    return t1, t5


def supervised(df, cols, name, extra_train=None, recal=False, models_=None):
    res = {}
    for grp, gd in df.groupby('group'):
        base = gd[gd.baseline]
        tr = base[base.rep.isin(TRAIN)]
        if extra_train is not None:
            tr = pd.concat([tr, extra_train(gd)])
        X = gd[cols].fillna(0).values
        for mn in models():
            if models_ and mn not in models_:
                continue
            clf, nre = fit(mn, tr[cols].fillna(0).values, tr.y.values)
            s = pd.Series(score(mn, clf, X), index=gd.index)
            t1, t5 = thresholds(gd, s, recal)
            res[f'{mn}|{grp}'] = per_cell(gd, s, t1, t5, tag=f'{name}|{mn}')
            res[f'{mn}|{grp}']['_n_train'] = int(len(tr))
            res[f'{mn}|{grp}']['_restarts'] = nre
            res[f'{mn}|{grp}']['_n_cal'] = int((gd.baseline & gd.rep.isin(CAL) & (gd.y == 0)).sum())
    return res


# ------------------------------------------------------------------ anomaly detectors (review M2a)
def _ae_scores(Xtr, Xs, bott, seed):
    import torch, torch.nn as nn
    torch.manual_seed(seed)
    d = Xtr.shape[1]
    net = nn.Sequential(nn.Linear(d, 32), nn.ReLU(), nn.Linear(32, bott), nn.ReLU(), nn.Linear(bott, 32), nn.ReLU(),
                        nn.Linear(32, d))
    opt = torch.optim.Adam(net.parameters(), 1e-3, weight_decay=1e-5)
    xt = torch.tensor(Xtr, dtype=torch.float32)
    for ep in range(300):
        perm = torch.randperm(len(xt))
        for k in range(0, len(xt), 64):
            i = perm[k:k + 64]
            opt.zero_grad(); l = ((net(xt[i]) - xt[i]) ** 2).mean(); l.backward(); opt.step()
    with torch.no_grad():
        return [((net(torch.tensor(X, dtype=torch.float32)) - torch.tensor(X, dtype=torch.float32)) ** 2).mean(1).numpy()
                for X in Xs]


def _anomaly_score(kind, hp, Xtr, Xs):
    if kind == 'iforest':
        m = IsolationForest(n_estimators=300, max_samples=hp[0], max_features=hp[1], random_state=SEED).fit(Xtr)
        return [-m.score_samples(X) for X in Xs]
    if kind == 'ocsvm':
        m = OneClassSVM(nu=hp[0], gamma=hp[1]).fit(Xtr)
        return [-m.score_samples(X) for X in Xs]
    if kind == 'knn':
        nn_ = NearestNeighbors(n_neighbors=hp).fit(Xtr)
        return [nn_.kneighbors(X)[0].mean(1) for X in Xs]
    return _ae_scores(Xtr, Xs, hp, SEED)


GRID = {'iforest': [(ms, mf) for ms in (64, 256, 1.0) for mf in (0.5, 1.0)],
        'ocsvm': [(nu, g) for nu in (0.01, 0.05, 0.1) for g in ('scale', 0.01, 0.1)],
        'knn': [1, 5, 10],
        'ae': [4, 8]}


def anomaly(df, cols, name):
    """Benign-only training. Hyperparameters: best validation AUROC (benign + malicious flows of the last training
    repetition, model fitted on the benign flows of the other training repetitions), then refit on all benign
    training flows. The validation uses labels, so the tuned detectors are a best case for this paradigm."""
    res = {}
    for grp, gd in df.groupby('group'):
        base = gd[gd.baseline]
        tr = base[base.rep.isin(TRAIN) & (base.y == 0)]
        vrep = max(TRAIN)
        fit_v = base[base.rep.isin(TRAIN - {vrep}) & (base.y == 0)]
        val = base[base.rep == vrep]
        pipe = make_pipeline(FunctionTransformer(slog), StandardScaler()).fit(tr[cols].fillna(0).values)
        T = lambda d_: np.nan_to_num(pipe.transform(d_[cols].fillna(0).values))
        Xall = T(gd)
        for kind, grid in GRID.items():
            best, best_auc = grid[0], -1
            for hp in grid:
                sv = _anomaly_score(kind, hp, T(fit_v), [T(val)])[0]
                auc = roc_auc_score(val.y.values, sv) if val.y.nunique() > 1 else 0
                if auc > best_auc:
                    best, best_auc = hp, auc
            s = pd.Series(_anomaly_score(kind, best, T(tr), [Xall])[0], index=gd.index)
            t1, t5 = thresholds(gd, s, False)
            res[f'{kind}|{grp}'] = per_cell(gd, s, t1, t5, tag=f'{name}|{kind}')
            res[f'{kind}|{grp}']['_hp'] = str(best)
            res[f'{kind}|{grp}']['_val_auroc'] = float(best_auc)
    return res


# ------------------------------------------------------------------ deep models
def _train_torch(net, xt, yt, epochs, dev, lr=1e-3, bs=256):
    import torch, torch.nn as nn
    opt = torch.optim.Adam(net.parameters(), lr)
    lossf = nn.BCEWithLogitsLoss()
    for ep in range(epochs):
        net.train()
        perm = torch.randperm(len(xt))
        for k in range(0, len(xt), bs):
            i = perm[k:k + bs]
            opt.zero_grad(); l = lossf(net(xt[i].to(dev)), yt[i].to(dev)); l.backward(); opt.step()
    net.eval()
    return net


def _predict(net, xa, dev):
    import torch
    with torch.no_grad():
        return torch.cat([net(xa[k:k + 2048].to(dev)).cpu() for k in range(0, len(xa), 2048)]).numpy()


def byte_cnn(df, X8, epochs=15):
    import torch, torch.nn as nn
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    torch.manual_seed(SEED)
    res = {}
    for grp, gd in df.groupby('group'):
        base = gd[gd.baseline]
        tr = base[base.rep.isin(TRAIN)]

        class Net(nn.Module):
            def __init__(s):
                super().__init__()
                s.emb = nn.Embedding(256, 16)
                s.conv = nn.Sequential(nn.Conv1d(16, 64, 5, padding=2), nn.ReLU(), nn.MaxPool1d(4),
                                       nn.Conv1d(64, 64, 5, padding=2), nn.ReLU(), nn.AdaptiveMaxPool1d(1))
                s.fc = nn.Linear(64, 1)

            def forward(s, x):  # x: (B, 600)
                return s.fc(s.conv(s.emb(x).transpose(1, 2)).squeeze(-1)).squeeze(-1)
        sub = X8[gd.index.values]
        idx = gd.index.get_indexer(tr.index)
        xt = torch.tensor(sub[idx].reshape(len(tr), -1), dtype=torch.long)
        net = _train_torch(Net().to(dev), xt, torch.tensor(tr.y.values, dtype=torch.float32), epochs, dev)
        s = pd.Series(_predict(net, torch.tensor(sub.reshape(len(gd), -1), dtype=torch.long), dev), index=gd.index)
        t1, t5 = thresholds(gd, s, False)
        res[f'bytecnn|{grp}'] = per_cell(gd, s, t1, t5, tag='bytecnn')
    return res


def seq_input(S):
    """(n, 32, 2) signed IP length and gap (ms) -> scaled tensor (n, 32, 3): signed log size, log gap, presence"""
    size, gap = S[..., 0], S[..., 1]
    return np.stack([slog(size) / 8.0, np.log1p(np.maximum(gap, 0)) / 8.0, (size != 0).astype(np.float32)], -1)


def seq_models(df, XS, epochs=80):
    """review M2d: packet-length / direction / timing sequence models over the first 32 packets"""
    import torch, torch.nn as nn
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'

    class CNN(nn.Module):
        def __init__(s):
            super().__init__()
            s.c = nn.Sequential(nn.Conv1d(3, 64, 3, padding=1), nn.ReLU(), nn.Conv1d(64, 64, 3, padding=1), nn.ReLU(),
                                nn.Conv1d(64, 64, 3, padding=1), nn.ReLU(), nn.AdaptiveMaxPool1d(1))
            s.fc = nn.Linear(64, 1)

        def forward(s, x):
            return s.fc(s.c(x.transpose(1, 2)).squeeze(-1)).squeeze(-1)

    class GRU(nn.Module):
        def __init__(s):
            super().__init__()
            s.g = nn.GRU(3, 64, batch_first=True, bidirectional=True)
            s.fc = nn.Linear(128, 1)

        def forward(s, x):
            o, _ = s.g(x)
            return s.fc(o.max(1).values).squeeze(-1)
    res = {}
    for name, cls in (('seqcnn', CNN), ('bigru', GRU)):
        torch.manual_seed(SEED)
        for grp, gd in df.groupby('group'):
            base = gd[gd.baseline]
            tr = base[base.rep.isin(TRAIN)]
            sub = seq_input(XS[gd.index.values]).astype(np.float32)
            idx = gd.index.get_indexer(tr.index)
            net = _train_torch(cls().to(dev), torch.tensor(sub[idx]), torch.tensor(tr.y.values, dtype=torch.float32),
                               epochs, dev, bs=64)
            s = pd.Series(_predict(net, torch.tensor(sub), dev), index=gd.index)
            t1, t5 = thresholds(gd, s, False)
            res[f'{name}|{grp}'] = per_cell(gd, s, t1, t5, tag=name)
    return res


def fingerprints(df):
    out = {}
    for grp, gd in df.groupby('group'):
        base = gd[gd.baseline]
        for fp in ('ja3', 'client_fingerprint'):
            if fp not in gd or gd[fp].isna().all():
                continue
            known = set(base[fp].dropna())
            for cell, g in gd.groupby('cell'):
                v = g[fp].dropna()
                out[f'{fp}|{cell}'] = dict(n=int(len(v)), coverage=float(v.isin(known).mean()) if len(v) else None,
                                           distinct=int(v.nunique()), value=v.mode().iloc[0] if len(v) else None)
        for cell, g in gd.groupby('cell'):
            out[f'sni|{cell}'] = dict(sni=g.requested_server_name.dropna().mode().iloc[0]
                                      if g.requested_server_name.notna().any() else None)
    return out


def psi(a, b, bins=10, eps=1e-3):
    """Population stability index. Low-cardinality features (<= 12 distinct values in the union) are treated
    as categorical; otherwise baseline-quantile bins with open outer edges."""
    vals = np.union1d(np.unique(a), np.unique(b))
    if len(vals) <= 12:
        ea = np.array([(a == v).mean() for v in vals]) + eps
        eb = np.array([(b == v).mean() for v in vals]) + eps
    else:
        q = np.unique(np.quantile(a, np.linspace(0, 1, bins + 1))[1:-1])
        edges = np.concatenate([[-np.inf], q, [np.inf]])
        ea = np.histogram(a, edges)[0] / len(a) + eps
        eb = np.histogram(b, edges)[0] / len(b) + eps
    ea, eb = ea / ea.sum(), eb / eb.sum()
    return float(((eb - ea) * np.log(eb / ea)).sum())


def shift(df, cols):
    """PSI/KS per feature between each group's baseline and each single-factor migration (benign flows)."""
    out = {}
    for grp, gd in df.groupby('group'):
        b = gd[gd.baseline & (gd.y == 0)]
        for fac, val in (('kx', 'hybrid'), ('cert', 'mldsa'), ('ech', 'on')):
            m = gd[(gd[fac] == val) & (gd.y == 0)]
            for f2, v2 in (('kx', 'classical'), ('cert', 'ecdsa'), ('ech', 'off')):
                if f2 != fac:
                    m = m[m[f2] == v2]
            if not len(m):
                continue
            rows = {}
            for c in cols:
                a, z = b[c].fillna(0).values.astype(float), m[c].fillna(0).values.astype(float)
                rows[c] = dict(psi=psi(a, z), ks=float(ks_2samp(a, z).statistic))
            out[f'{grp}|{fac}'] = rows
    return out


def main():
    df, X8, XS = load()
    fs = feature_sets(df)
    print('fold', FOLD, 'mix', MIX, 'flows', len(df), 'cells', df.cell.nunique(),
          'features', {k: len(v) for k, v in fs.items()}, flush=True)
    comp = df[df.hs_complete == 1]
    ev = dict(fold=FOLD, mix=MIX, n_flows=len(df), cells=sorted(df.cell.unique()),
              features={k: len(v) for k, v in fs.items()},
              flows_per_cell=df.groupby('cell').size().to_dict(),
              flows_profile=df.groupby(['cell', 'profile']).size().unstack(fill_value=0).to_dict(orient='index'),
              n_cal=df[df.rep.isin(CAL) & (df.y == 0)].groupby('cell').size().to_dict(),
              hs=comp.groupby('cell')[['ch_len', 'ks_bytes', 'hs_c2s_bytes', 'hs_s2c_bytes', 'hs_pkts', 'hs_dur']]
                  .median().to_dict(orient='index'))
    light = os.environ.get('BLIGHT')  # seed re-runs: the pipelines the robustness analysis uses
    ev['sup_nfs'] = supervised(df, fs['nfs'], 'nfs')
    ev['recal_nfs'] = supervised(df, fs['nfs'], 'recal', recal=True)                    # R0
    ev['sup_post'] = supervised(df, fs['post'], 'post')                                 # R1
    ev['sup_postc'] = supervised(df, fs['postc'], 'postc')                              # R1c
    print('core pipelines done', flush=True)
    if not light:
        ev['sup_post_nohs'] = supervised(df, fs['post_nohs'], 'post_nohs')              # R1 ablation
        ev['sup_full'] = supervised(df, fs['full'], 'full')                             # control: own extractor
        ev['sup_nosplt'] = supervised(df, fs['nosplt'], 'nosplt')                       # R1b
    for k in (0.01, 0.05, 0.10):
        def extra(gd, k=k):
            pool = gd[~gd.baseline & gd.rep.isin(POOL)]
            return pool.sample(frac=k, random_state=SEED) if len(pool) else pool

        def extra_bal(gd, k=k):
            pool = gd[~gd.baseline & gd.rep.isin(POOL)]
            ben = pool[pool.y == 0].sample(frac=k, random_state=SEED)
            mal = pool[pool.y == 1]
            return pd.concat([ben, mal.sample(n=min(len(ben), len(mal)), random_state=SEED)])
        ev[f'fewshot_{int(k * 100)}'] = supervised(df, fs['nfs'], f'fewshot{int(k * 100)}', extra)           # R2
        ev[f'fewshotbal_{int(k * 100)}'] = supervised(df, fs['nfs'], f'fewshotbal{int(k * 100)}', extra_bal)  # R2b
        ev[f'fewshotrecal_{int(k * 100)}'] = supervised(df, fs['nfs'], f'fewshotrecal{int(k * 100)}', extra,  # R2r
                                                        recal=True)
    ev['retrain_all'] = supervised(df, fs['nfs'], 'retrain', lambda gd: gd[~gd.baseline & gd.rep.isin(POOL)])  # R3
    print('repairs done', flush=True)
    if not light or os.environ.get('BDEEP'):
        ev['anomaly_nfs'] = anomaly(df, fs['nfs'], 'anomaly|nfs')
        print('anomaly done', flush=True)
        ev['bytecnn'] = byte_cnn(df, X8)
        ev['seq'] = seq_models(df, XS)
    if FOLD == 0 and SREP == 0:
        ev['fingerprints'] = fingerprints(df)
        ev['shift'] = shift(df, fs['nfs'])
        pd.concat(PRED, ignore_index=True).to_csv(R / f'b_pred{TAG}.csv.gz', index=False, compression='gzip')
    out = R / (f'b_eval{TAG}.json' if FOLD == 0 else f'b_eval{TAG}_f{FOLD}.json')
    if SREP:
        out = R / f'b_eval{TAG}_f{FOLD}_s{SREP}.json'
    json.dump(ev, open(out, 'w'), indent=1, default=float)
    print('saved', out.name)


if __name__ == '__main__':
    main()
