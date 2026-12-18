"""Paper B, review round 3: macros (appended to numbers_B.tex by b_report.py) and Supplementary Section S12 tables for
the analyses added in the revision:
  anomaly detectors (b_eval*.json 'anomaly_nfs'), sequence models ('seq'), benign-overlap mix (b_eval_overlap*.json),
  R1c (sup_postc), evasion by coalescing / 0-RTT (b_evasion*.json), byte CNN under ECH (b_bytecnn_ech.json),
  sensitivity grid (b_sensitivity.json), QUIC post-handshake timing (flows), ECH acceptance (b_connlog.json),
  logistic AMEs with Holm correction (b_stats.json), chronological shift alarm (b_robust.json).
Every function tolerates a missing input (returns no macros / no table), so the paper builds at every stage.
"""
import json, re
from pathlib import Path
import numpy as np
import pandas as pd

W = Path(__file__).resolve().parents[1]
R, D = W / 'results', W / 'data'
GROUPS = ('go-tcp', 'openssl-tcp', 'go-quic')
GK = {'go-tcp': 'Go', 'openssl-tcp': 'Ossl', 'go-quic': 'Quic'}
GN = {'go-tcp': 'Go / TCP', 'openssl-tcp': 'OpenSSL / TCP', 'go-quic': 'Go / QUIC'}
MK = {'lgbm': 'Lgbm', 'rf': 'Rf', 'mlp': 'Mlp'}
MN = {'lgbm': 'LightGBM', 'rf': 'Random forest', 'mlp': 'MLP'}
AN = {'iforest': 'Isolation Forest', 'ocsvm': 'One-class SVM', 'knn': 'kNN distance', 'ae': 'Autoencoder'}
AK = {'iforest': 'Iforest', 'ocsvm': 'Ocsvm', 'knn': 'Knn', 'ae': 'Ae'}
SN = {'seqcnn': 'Sequence CNN', 'bigru': 'BiGRU'}
SK = {'seqcnn': 'Seqcnn', 'bigru': 'Bigru'}
SINGLE = {'Kx': 'hybrid-ecdsa-echoff', 'Cert': 'classical-mldsa-echoff', 'Ech': 'classical-ecdsa-echon'}
NL = '\n'


def mac(n, v):
    assert re.fullmatch('[A-Za-z]+', n), n
    return f'\\newcommand{{\\{n}}}{{{v}}}\n'


def f2(x, d=2):
    return '--' if x is None or (isinstance(x, float) and np.isnan(x)) else f'{x:.{d}f}'


def pct(x):
    return '--' if x is None or (isinstance(x, float) and np.isnan(x)) else f'{100 * x:.0f}'


def js(name):
    p = R / name
    return json.load(open(p)) if p.exists() else None


def folds(stem):
    out = []
    for k in (0, 1, 2):
        e = js(f'{stem}.json' if k == 0 else f'{stem}_f{k}.json')
        if e is not None:
            out.append(e)
    return out


def is_base(c):
    return c.endswith('classical-ecdsa-echoff')


def summ(block, model, metric, base=False, groups=GROUPS):
    """mean of a metric over the migrated (or baseline) cells of a {model|group: {cell: {...}}} block"""
    v = [r.get(metric) for g in groups for c, r in block.get(f'{model}|{g}', {}).items()
         if not c.startswith('_') and isinstance(r, dict) and is_base(c) == base]
    v = [x for x in v if x is not None]
    return float(np.mean(v)) if v else None


def rng(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return '--'
    lo, hi = min(vals), max(vals)
    if f2(lo) == f2(hi):
        return f2(lo)
    if lo < 0:  # avoid "-2.54---1.46"
        return f'${f2(lo)}$ to ${f2(hi)}$'
    return f'{f2(lo)}--{f2(hi)}'


# ------------------------------------------------------------------ anomaly + sequence models (M2a, M2d)
def detector_macros(evs):
    out = []
    ev = evs[0]
    for blk, names, keys in (('anomaly_nfs', AN, AK), ('seq', SN, SK)):
        if blk not in ev:
            continue
        for m in names:
            k = keys[m]
            for part, pk in ((True, 'Base'), (False, 'Mig')):
                for met, mk in (('recall', 'Rec'), ('fpr', 'Fpr'), ('auroc', 'Auc'), ('recall_macro', 'Macro')):
                    out.append(mac(f'Det{k}{pk}{mk}', f2(summ(ev[blk], m, met, part))))
                    out.append(mac(f'Det{k}{pk}{mk}Rng', rng([summ(e.get(blk, {}), m, met, part) for e in evs])))
            for g in GROUPS:
                b = ev[blk].get(f'{m}|{g}', {})
                for c, r in b.items():
                    if is_base(c):
                        for p in ('beacon', 'brute', 'scan'):
                            out.append(mac(f'Det{k}{GK[g]}Base{p.capitalize()}', f2(r.get(f'recall_{p}'))))
                if blk == 'anomaly_nfs':
                    out.append(mac(f'Det{k}{GK[g]}Hp', str(b.get('_hp', '--')).replace('_', '\\_')))
    return out


def detector_si(evs, longtab):
    ev = evs[0]
    rows = []
    for blk, names in (('anomaly_nfs', AN), ('seq', SN)):
        for m in names:
            for g in GROUPS:
                b = ev.get(blk, {}).get(f'{m}|{g}')
                if not b:
                    continue
                for c, r in sorted(b.items()):
                    if c.startswith('_'):
                        continue
                    mig = '+'.join(x for x, on in (('KX', 'hybrid' in c), ('CERT', 'mldsa' in c), ('ECH', 'echon' in c)) if on) or 'baseline'
                    rows.append(f"{names[m]} & {GN[g]} & {mig} & {f2(r['recall'])} & {f2(r.get('recall_macro'))} & {f2(r['fpr'])} & "
                                f"{f2(r['auroc'])} & {f2(r.get('recall_beacon'))} & {f2(r.get('recall_brute'))} & {f2(r.get('recall_scan'))}\\\\")
    if not rows:
        return ''
    return longtab('lllrrrrrrr', 'Detector & Stack & Migration & Rec. & Macro & FPR & AUC & Beacon & Brute & Scan', rows,
                   'Anomaly detectors (trained on benign baseline flows of the training repetitions; hyper-parameters chosen on a '
                   'validation repetition by AUROC) and sequence models (packet-length and gap sequences of the first 32 packets, '
                   'supervised), main fold, thresholds at 1\\,\\% FPR on the baseline calibration flows.')


# ------------------------------------------------------------------ benign-overlap mix (M1)
def overlap_macros(evs):
    out = []
    if not evs:
        return out
    ev = evs[0]
    for key, pk in (('sup_nfs', 'None'), ('recal_nfs', 'Rzero'), ('sup_post', 'Rone'), ('sup_postc', 'Ronec'),
                    ('fewshotrecal_5', 'Rtworb'), ('retrain_all', 'Rthree')):
        for m in MK:
            for part, bk in ((False, 'Mig'), (True, 'Base')):
                for met, mk in (('recall', 'Rec'), ('fpr', 'Fpr'), ('recall_macro', 'Macro'), ('fpr_macro', 'FprMacro'),
                                ('fpr_telemetry', 'FprTel'), ('fpr_login', 'FprLogin')):
                    out.append(mac(f'Ov{pk}{MK[m]}{bk}{mk}', f2(summ(ev.get(key, {}), m, met, part))))
                out.append(mac(f'Ov{pk}{MK[m]}{bk}RecRng', rng([summ(e.get(key, {}), m, 'recall', part) for e in evs])))
    return out


# ------------------------------------------------------------------ R1c and QUIC timing (M3c)
def quic_timing():
    """medians per QUIC cell: R1 post-handshake span vs the client-anchored span, server-first short-header lead"""
    rows = {}
    for f in sorted((D / 'b_flows_v2').glob('go-quic-*.csv.gz')):
        cell = f.name[:-7]
        d = pd.read_csv(f, usecols=lambda c: c in ('profile', 'q_t_srv_short', 'q_t_cli_short', 'post_dur', 'postc_dur',
                                                     'hs_complete'))
        d = d[d.hs_complete == 1]
        r = {}                                    # pcap times are in seconds
        for a, b in (('post', 'post_dur'), ('postc', 'postc_dur')):
            if b in d:
                r[a] = float(1000 * d[b].median())
        if 'post_dur' in d and 'postc_dur' in d:
            r['diff_ms'] = float(1000 * (d.post_dur - d.postc_dur).median())
        if 'q_t_srv_short' in d and 'q_t_cli_short' in d:
            ok = (d.q_t_srv_short >= 0) & (d.q_t_cli_short >= 0)
            r['srv_lead_ms'] = float(1000 * (d.q_t_cli_short - d.q_t_srv_short)[ok].median())
            r['srv_first'] = float((d.q_t_srv_short < d.q_t_cli_short)[ok].mean())
        rows[cell] = r
    return rows


def timing_macros():
    T = quic_timing()
    out = []
    for c, ck in (('go-quic-classical-ecdsa-echoff', 'Base'), ('go-quic-classical-mldsa-echoff', 'Cert'),
                  ('go-quic-hybrid-mldsa-echon', 'All')):
        r = T.get(c, {})
        for k, kk in (('srv_lead_ms', 'Lead'), ('srv_first', 'SrvFirst'), ('post', 'Post'), ('postc', 'Postc'), ('diff_ms', 'Diff')):
            out.append(mac(f'Qt{ck}{kk}', f2(r.get(k), 2 if k == 'srv_first' else 0)))
    json.dump(T, open(R / 'b_quic_timing_v2.json', 'w'), indent=1)
    return out


# ------------------------------------------------------------------ evasion (M3a)
def evasion_macros():
    out = []
    evs = folds('b_evasion')
    if not evs:
        return out
    e0 = evs[0]
    for g in ('go-tcp', 'go-quic'):
        cm = e0['coal_markers'].get(g, {})
        bm = e0['benign_markers'].get(g, {})
        out += [mac(f'Ev{GK[g]}CoalFin', pct(cm.get('fin_coalesced'))), mac(f'Ev{GK[g]}CoalZrtt', pct(cm.get('zero_rtt'))),
                mac(f'Ev{GK[g]}BenFin', pct(bm.get('fin_coalesced'))), mac(f'Ev{GK[g]}BenZrtt', pct(bm.get('zero_rtt')))]
        for pk, pkk in (('none', 'None'), ('R1', 'Rone'), ('R1c', 'Ronec'), ('R1|none', 'Layer')):
            for m in MK:
                for met, mk in (('recall_coal', 'Coal'), ('recall_beacon', 'Beacon'), ('fpr', 'Fpr')):
                    def mean_of(e, base):
                        v = [r[met] for k, r in e.items() if k.startswith(f'{pk}|{m}|{g}-') and isinstance(r, dict)
                             and r.get(met) is not None and is_base(k) == base]
                        return float(np.mean(v)) if v else None
                    out.append(mac(f'Ev{GK[g]}{pkk}{MK[m]}{mk}', f2(mean_of(e0, False))))
                    out.append(mac(f'Ev{GK[g]}{pkk}{MK[m]}{mk}Base', f2(mean_of(e0, True))))
                    out.append(mac(f'Ev{GK[g]}{pkk}{MK[m]}{mk}Rng', rng([mean_of(e, False) for e in evs])))
    return out


def evasion_si(longtab):
    evs = folds('b_evasion')
    if not evs:
        return ''
    rows = []
    for g in ('go-tcp', 'go-quic'):
        for pk, pn in (('none', 'No repair'), ('R1', 'R1'), ('R1c', 'R1c'), ('R1|none', 'R1 + unrepaired')):
            for m in MK:
                cells = sorted({k.split('|')[-1] for k in evs[0] if k.startswith(f'{pk}|{m}|{g}-')})
                for c in cells:
                    vals = [e.get(f'{pk}|{m}|{c}', {}) for e in evs]
                    mig = '+'.join(x for x, on in (('KX', 'hybrid' in c), ('CERT', 'mldsa' in c), ('ECH', 'echon' in c)) if on) or 'baseline'
                    rows.append(f"{GN[g]} & {pn} & {MN[m]} & {mig} & " + ' & '.join(
                        ' / '.join(f2(v.get(x)) for v in vals) for x in ('recall_coal', 'recall_beacon', 'fpr')) + '\\\\')
    return longtab('llllccc', 'Stack & Pipeline & Model & Migration & Coalesced / 0-RTT beacon recall & Beacon recall & FPR', rows,
                   'Evasion of the post-handshake repair: a beacon whose request travels with the client Finished (TCP) or as '
                   '0-RTT data on a resumed session (QUIC), scored by detectors trained on the published behaviours; values per '
                   'fold (0 / 1 / 2), test repetitions, thresholds at 1\\,\\% FPR. R1 + unrepaired: alert if either detector alerts.')


# ------------------------------------------------------------------ byte CNN under ECH (M2b)
def bytecnn_macros():
    B = js('b_bytecnn_ech.json')
    out = []
    if not B:
        return out
    for g in ('go-tcp', 'openssl-tcp'):
        for reg, rk in (('base_fixed', 'Base'), ('ech_fixed', 'Fixed'), ('ech_own', 'Own'), ('ech_swap_fixed', 'Swap')):
            for met, mk in (('recall', 'Rec'), ('fpr', 'Fpr'), ('auroc', 'Auc'), ('recall_beacon', 'Beacon'),
                            ('recall_brute', 'Brute'), ('mean_benign', 'MeanBen'), ('mean_mal', 'MeanMal')):
                v = [B[k][reg][met] for k in B if k.startswith(g + '|')]
                out.append(mac(f'Bc{GK[g]}{rk}{mk}', f2(float(np.mean(v)) if v else None)))
                out.append(mac(f'Bc{GK[g]}{rk}{mk}Rng', rng(v)))
    return out


def bytecnn_si(longtab):
    B = js('b_bytecnn_ech.json')
    if not B:
        return ''
    rows = []
    for k in sorted(B):
        if k.startswith('_'):
            continue
        g, seed = k.split('|')
        for reg, rn in (('base_fixed', 'baseline, baseline threshold'), ('ech_fixed', 'ECH, baseline threshold'),
                        ('ech_own', 'ECH, own threshold'), ('ech_swap_fixed', 'ECH, ClientHello swapped')):
            r = B[k][reg]
            rows.append(f"{GN[g]} & {seed} & {rn} & {f2(r['recall'])} & {f2(r['fpr'])} & {f2(r['auroc'])} & "
                        f"{f2(r['recall_beacon'])} & {f2(r['recall_brute'])} & {f2(r['mean_benign'])} & {f2(r['mean_mal'])}\\\\")
    return longtab('lllrrrrrrr', 'Stack & Seed & Test set & Rec. & FPR & AUC & Beacon & Brute & Mean benign & Mean malicious', rows,
                   'Byte-level CNN under ECH (main fold, three model seeds). ECH changes only the first payload packet (the '
                   'ClientHello, longer by the ECH extension). Swapped: the ClientHello packet of each ECH test flow replaced by '
                   'that of a random baseline flow of the same profile. Mean: mean logit.')


# ------------------------------------------------------------------ sensitivity (M4d)
def sensitivity_macros():
    S = js('b_sensitivity.json')
    out = []
    if not S:
        return out
    for cond, ck in (('chain', 'Chain'), ('resume', 'Resume'), ('loss', 'Loss')):
        for g in ('go-tcp', 'go-quic'):
            for cell, cc in (('classical-ecdsa-echoff', 'Base'), ('classical-mldsa-echoff', 'Cert'), ('hybrid-mldsa-echon', 'All')):
                w = S.get(f'wire|{cond}|{g}-{cell}', {})
                out.append(mac(f'Sn{ck}{GK[g]}{cc}Srv', '--' if not w else f"{w['hs_s2c_bytes']:,.0f}"))
                out.append(mac(f'Sn{ck}{GK[g]}{cc}Ms', '--' if not w else f"{w['hs_dur_ms']:.0f}"))
                out.append(mac(f'Sn{ck}{GK[g]}{cc}Psk', f2(w.get('psk_share')) if w else '--'))
            for reg, rk in (('within', 'Within'), ('transfer', 'Transfer')):
                for pk, pkk in (('none', 'None'), ('R1', 'Rone'), ('R1c', 'Ronec')):
                    for m in MK:
                        for part, bk in ((False, 'Mig'), (True, 'Base')):
                            for met, mk in (('recall', 'Rec'), ('fpr', 'Fpr')):
                                v = [r[met] for k, r in S.items() if k.startswith(f'{reg}|{cond}|{pk}|{m}|{g}-')
                                     and is_base(k) == part and r.get(met) is not None]
                                out.append(mac(f'Sn{ck}{GK[g]}{rk}{pkk}{MK[m]}{bk}{mk}', f2(float(np.mean(v)) if v else None)))
    # main-grid comparator: the same four migrated Go cells (ECH, KX, CERT, KX+CERT+ECH), main fold
    E = js('b_eval.json') or {}
    cells = ('classical-ecdsa-echon', 'classical-mldsa-echoff', 'hybrid-ecdsa-echoff', 'hybrid-mldsa-echon')
    for g in ('go-tcp', 'go-quic'):
        for pipe, pk in (('sup_nfs', 'None'), ('sup_post', 'Rone'), ('sup_postc', 'Ronec')):
            v = E.get(pipe, {}).get(f'lgbm|{g}', {})
            r = [v[f'{g}-{c}']['recall'] for c in cells if f'{g}-{c}' in v]
            out.append(mac(f'SnMain{GK[g]}{pk}LgbmMigRec', f2(float(np.mean(r)) if r else None)))
    return out


def sensitivity_si(longtab):
    S = js('b_sensitivity.json')
    if not S:
        return ''
    rows = []
    for k in sorted(S):
        if not k.startswith(('within|', 'transfer|')):
            continue
        reg, cond, pk, m, cell = k.split('|')
        r = S[k]
        mig = '+'.join(x for x, on in (('KX', 'hybrid' in cell), ('CERT', 'mldsa' in cell), ('ECH', 'echon' in cell)) if on) or 'baseline'
        g = 'go-quic' if 'quic' in cell else 'go-tcp'
        rows.append(f"{cond} & {reg} & {pk} & {MN[m]} & {GN[g]} & {mig} & {f2(r['recall'])} & {f2(r['fpr'])}\\\\")
    wrows = []
    CS = js('b_connlog_sens.json') or {}
    for k in sorted(S):
        if k.startswith('wire|'):
            _, cond, cell = k.split('|')
            w = S[k]
            c = CS.get(f'{cond}/{cell}')
            res = f"{c['resumed'] / c['handshakes']:.2f}" if c and c['handshakes'] else '--'
            wrows.append(f"{cond} & {cell} & {w['n']:,} & {w['hs_s2c_bytes']:,.0f} & {w['hs_pkts']:.0f} & {w['hs_dur_ms']:.0f} & "
                         f"{f2(w.get('psk_share'))} & {res}\\\\")
    return (longtab('llrrrrrr', 'Condition & Cell & Flows & Server B & Pkts & ms & PSK seen & Resumed', wrows,
                    'Sensitivity grid, handshake medians. chain: leaf + intermediate certificate; resume: half of the client '
                    'connections offer a cached session; loss: 1\\,\\% random loss on every client link. PSK seen: share of '
                    'flows whose visible ClientHello offers a pre-shared key (zero over QUIC, whose ClientHello is in the '
                    'encrypted Initial, and under ECH, where the offer is in the encrypted inner ClientHello). Resumed: share '
                    "of handshakes the server's log records as resumed.") + NL +
            longtab('llllllrr', 'Condition & Training & Pipeline & Model & Stack & Migration & Rec. & FPR', rows,
                    'Sensitivity grid, detection (fold 0, thresholds at 1\\,\\% FPR). within: trained and calibrated on the '
                    "condition's own baseline cell; transfer: trained and calibrated on the main grid's baseline (no chain, "
                    'no resumption, no loss) and tested on the condition.'))


# ------------------------------------------------------------------ ECH acceptance (M4b)
def connlog_macros():
    C = js('b_connlog.json')
    out = []
    if not C:
        return out
    for grp, gk in (('go-tcp', 'Go'), ('openssl-tcp', 'Ossl'), ('go-quic', 'Quic')):
        ech_cells = [v for k, v in C.items() if f'/{grp}-' in k and k.endswith('echon')]
        off_cells = [v for k, v in C.items() if f'/{grp}-' in k and k.endswith('echoff')]
        n = sum(v['handshakes'] for v in ech_cells); a = sum(v['ech_accepted'] for v in ech_cells)
        n0 = sum(v['handshakes'] for v in off_cells); a0 = sum(v['ech_accepted'] for v in off_cells)
        out += [mac(f'Cl{gk}EchN', f'{n:,}'), mac(f'Cl{gk}EchAcc', f'{a:,}'),
                mac(f'Cl{gk}EchShare', f'{100 * a / n:.2f}' if n else '--'), mac(f'Cl{gk}OffAcc', f'{a0:,}'),
                mac(f'Cl{gk}OffN', f'{n0:,}')]
    # test-set composition (main fold test repetitions 6-9): malicious share per cell, main and overlap mix (M1a);
    # flows of the recaptured OpenSSL baseline cell
    try:
        import pandas as pd
        FL = Path(__file__).resolve().parents[1] / 'data' / 'b_flows_v2'
        BEN = {'web_page', 'api_poll', 'download', 'upload', 'video', 'many_short'}
        MAL = {'beacon', 'brute', 'scan'}
        sh, sho = [], []
        for f in sorted(FL.glob('*.csv.gz')):
            d = pd.read_csv(f, usecols=['profile', 'rep', 'protocol'])
            if f.name.startswith('openssl-tcp-classical-ecdsa-echoff'):
                out.append(mac('OsslRecapFlows', f'{len(d):,}'))
            t = d[d.rep.between(6, 9) & d.protocol.isin([6, 17])]   # as b_detect.load: no ICMP
            nb, nm = t.profile.isin(BEN).sum(), t.profile.isin(MAL).sum()
            no = t.profile.isin({'telemetry', 'login'}).sum()
            sh.append(nm / (nb + nm)); sho.append(nm / (nb + no + nm))
        if sh:
            out += [mac('MalShareMin', f'{100 * min(sh):.0f}'), mac('MalShareMax', f'{100 * max(sh):.0f}'),
                    mac('MalShareOvMin', f'{100 * min(sho):.0f}'), mac('MalShareOvMax', f'{100 * max(sho):.0f}')]
    except Exception as e:  # noqa: BLE001
        print('test-set composition skipped:', e)
    # sensitivity grid: resumed share from the server log (the wire cannot show it under ECH or QUIC: the PSK offer is
    # in the encrypted inner ClientHello or in the encrypted QUIC Initial)
    S = js('b_connlog_sens.json') or {}
    for grp, gk in (('go-tcp', 'Go'), ('go-quic', 'Quic')):
        for cond, ck in (('resume', 'Resume'), ('chain', 'Chain'), ('loss', 'Loss')):
            cs = [v for k, v in S.items() if k.startswith(f'{cond}/{grp}-')]
            n = sum(v['handshakes'] for v in cs); r = sum(v['resumed'] for v in cs)
            out.append(mac(f'Cl{ck}{gk}ResPct', f'{100 * r / n:.0f}' if n else '--'))
        cs = [v for k, v in S.items() if k.startswith(f'resume/{grp}-') and k.endswith('echon')]
        n = sum(v['handshakes'] for v in cs); r = sum(v['resumed'] for v in cs)
        out.append(mac(f'ClResume{gk}EchResPct', f'{100 * r / n:.0f}' if n else '--'))
    return out


# ------------------------------------------------------------------ logistic AMEs + Holm (M5c), chronological alarm (M5b)
def stats_macros():
    st = js('b_stats.json')
    out = []
    if not st:
        return out
    for tag, tk in (('nfs|lgbm', 'Lgbm'), ('nfs|rf', 'Rf'), ('nfs|mlp', 'Mlp'), ('post|lgbm', 'PostLgbm'),
                    ('postc|lgbm', 'PostcLgbm'), ('bytecnn', 'Cnn')):
        for met, mk in (('recall', 'Rec'), ('fpr', 'Fpr')):
            v = st['factors'].get(f'{tag}|{met}|logit_main', {})
            for t in ('kx', 'cert', 'ech'):
                x = v.get(t)
                if isinstance(x, dict):
                    out.append(mac(f'Ame{tk}{mk}{t.capitalize()}', f"{100 * x['ame']:.1f}".replace('-', '$-$')))
                    out.append(mac(f'Ame{tk}{mk}{t.capitalize()}Ci',
                                   f"[{100 * x['lo']:.1f}, {100 * x['hi']:.1f}]".replace('-', '$-$')))
                    out.append(mac(f'Ame{tk}{mk}{t.capitalize()}Holm', '$<$0.001' if x['p_holm'] < 0.001 else f"{x['p_holm']:.3f}"))
                else:
                    out.append(mac(f'Ame{tk}{mk}{t.capitalize()}', 'n/a'))
    sig = [v for k, v in st['paired'].items() if 'p_holm' in v]
    out.append(mac('PairedNTests', f'{len(sig):,}'))
    out.append(mac('PairedNHolm', f"{sum(v['p_holm'] < 0.05 for v in sig):,}"))
    return out


def ame_si(longtab):
    st = js('b_stats.json')
    if not st:
        return ''
    rows = []
    PN = {'nfs': 'none', 'post': 'R1', 'postc': 'R1c', 'post_nohs': 'R1$^-$', 'nosplt': 'R1b', 'full': 'control'}
    MN_ = {'lgbm': 'LightGBM', 'rf': 'RF', 'mlp': 'MLP'}

    def tagname(tag):
        parts = tag.split('|')
        return ' / '.join(PN.get(x, MN_.get(x, x.replace('_', '\\_'))) for x in parts)

    for k, v in sorted(st['factors'].items()):
        if '|logit_' not in k:
            continue
        tag, met, nm = k.rsplit('|', 2)
        tag = tagname(tag).replace(' / ', '|')
        if 'error' in v:
            rows.append(f"{tag.replace('|', ' / ')} & {met} & {nm[6:].replace('_', ' ')} & \\multicolumn{{4}}{{l}}{{not estimable (separation)}}\\\\")
            continue
        for t, x in v.items():
            rows.append(f"{tag.replace('|', ' / ')} & {met} & {nm[6:].replace('_', ' ')} & {t.upper()} & {100 * x['ame']:.1f} & "
                        f"[{100 * x['lo']:.1f}, {100 * x['hi']:.1f}] & {x['p_holm']:.3g}\\\\")
    return longtab('lllrrrr', 'Detector & Metric & Model & Factor & AME (pp) & 95\\,\\% CI & $p$ (Holm)', rows,
                   'Logistic regressions of the alert indicator on the three migration factors (stack-transport fixed effects; '
                   'standard errors clustered by run), reported as average marginal effects in percentage points; $p$-values '
                   'Holm-adjusted over the three factors of each model. Not estimable: perfect separation (e.g. a group in which '
                   'every flow alerts or none does).')


def chrono_macros():
    B = js('b_robust.json')
    out = []
    if not B or 'chrono_alarm' not in B:
        return out
    C = B['chrono_alarm']
    for n in (20, 50, 100, 200):
        fa = [v['false_alarm'] for k, v in C.items() if k.endswith(f'|{n}') and v['false_alarm'] is not None]
        de = [v['detect'] for k, v in C.items() if k.endswith(f'|{n}') and v['detect'] is not None]
        dl = [v['delay_flows'] for k, v in C.items() if k.endswith(f'|{n}') and v['delay_flows'] is not None]
        nk = {20: 'Twenty', 50: 'Fifty', 100: 'Hundred', 200: 'Twohundred'}[n]
        out += [mac(f'Ch{nk}FalseMax', f2(max(fa) if fa else None)), mac(f'Ch{nk}FalseMean', f2(np.mean(fa) if fa else None)),
                mac(f'Ch{nk}DetMin', f2(min(de) if de else None)), mac(f'Ch{nk}DetMean', f2(np.mean(de) if de else None)),
                mac(f'Ch{nk}DelayMed', f'{np.median(dl):.0f}' if dl else '--'),
                mac(f'Ch{nk}Never', str(sum(v['delay_flows'] is None for k, v in C.items() if k.endswith(f'|{n}'))))]
    return out


def chrono_si(longtab):
    B = js('b_robust.json')
    if not B or 'chrono_alarm' not in B:
        return ''
    rows = []
    for k, v in sorted(B['chrono_alarm'].items(), key=lambda kv: (kv[0].rsplit('|', 1)[0], int(kv[0].rsplit('|', 1)[1]))):
        g, cell, n = k.split('|')
        mig = '+'.join(x for x, on in (('KX', 'hybrid' in cell), ('CERT', 'mldsa' in cell), ('ECH', 'echon' in cell)) if on)
        rows.append(f"{GN[g]} & {mig} & {n} & {f2(v['false_alarm'])} & {f2(v['detect'])} & "
                    f"{'never' if v['delay_flows'] is None else v['delay_flows']}\\\\")
    return longtab('llrrrr', 'Stack & Migration & Window & False alarm (baseline) & Alarming windows (migrated) & Flows to first alarm', rows,
                   'Shift alarm on contiguous windows in capture order (exact two-sample KS test on any NFStream feature, '
                   'Bonferroni $\\alpha=0.01$): share of the baseline test stream\'s windows that alarm, share of the migrated '
                   'stream\'s windows that alarm, and the number of migrated flows seen when the first alarm fires.')


# ------------------------------------------------------------------ entry points
def macros():
    out = []
    evs = folds('b_eval')
    if evs:
        out += detector_macros(evs)
        for m in MK:   # R1c on the main mix
            for part, bk in ((False, 'Mig'), (True, 'Base')):
                for met, mk in (('recall', 'Rec'), ('fpr', 'Fpr'), ('recall_macro', 'Macro')):
                    out.append(mac(f'Ronec{MK[m]}{bk}{mk}', f2(summ(evs[0].get('sup_postc', {}), m, met, part))))
                out.append(mac(f'Ronec{MK[m]}{bk}RecRng', rng([summ(e.get('sup_postc', {}), m, 'recall', part) for e in evs])))
        out.append(mac('NCalMin', f"{min(evs[0].get('n_cal', {0: 0}).values()):,}"))
        out.append(mac('NCalMax', f"{max(evs[0].get('n_cal', {0: 0}).values()):,}"))
    out += overlap_macros(folds('b_eval_overlap'))
    out += timing_macros() + evasion_macros() + bytecnn_macros() + sensitivity_macros() + connlog_macros()
    out += stats_macros() + chrono_macros()
    return out


def si_section(t, longtab):
    evs = folds('b_eval')
    parts = [detector_si(evs, longtab) if evs else '', evasion_si(longtab), bytecnn_si(longtab), sensitivity_si(longtab),
             ame_si(longtab), chrono_si(longtab)]
    parts = [p for p in parts if p]
    if not parts:
        return ''
    return '\\section*{S12 Analyses added in revision: anomaly and sequence detectors, evasion, byte CNN under ECH, ' \
           'sensitivity grid, logistic effects and chronological shift alarm}' + NL + NL.join(parts)
