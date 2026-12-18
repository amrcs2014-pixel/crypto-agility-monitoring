# Post-quantum TLS and ECH as a step shift for network security monitoring

Testbed, derived flow tables, server logs, per-flow predictions and evaluation code accompanying the manuscript *Crypto-agility breaks the baseline: post-quantum TLS and Encrypted Client Hello as a step shift for network security monitoring*. The manuscript itself is not included in this repository.

The study asks what happens to flow-based monitoring when TLS migrates. It trains detectors on pre-migration traffic and tests them after each migration:
- hybrid post-quantum key exchange (X25519MLKEM768);
- ML-DSA-65 server certificates;
- Encrypted Client Hello (ECH).

It then measures what the repairs cost.

**Version 2.0 (December 2026)** accompanies the revised manuscript. It replaces the October data (grid v1, 10 repetitions, 8 clients) with grid v2 and adds a sensitivity grid, server logs, overlap profiles, evasion profiles, sequence models and further analyses. Version 1.0 remains available in the history (tag `v1.0`).

## Testbed

**Main grid (v2).** A factorial grid of 24 cells:
- **Stack and transport:** Go/TCP, OpenSSL/TCP and Go/QUIC.
- **Key exchange:** classical or hybrid.
- **Certificate:** ECDSA P-256 or ML-DSA-65.
- **ECH:** off or on.

**Network.** Each cell runs in a Mininet network with one server (Go `net/http` and `quic-go`) and 16 clients. Each client sits on a 50 Mbit/s link with 20 ms one-way delay. Capture is at the server's interface. The server writes one log line per completed handshake (ECH accepted, inner server name, group, resumption).

**Workload.** Fifteen traffic profiles, each repeated 50 times, 20 s per run; all profiles run in every repetition, so attacks are captured together with the benign traffic:
- main mix (nine profiles): web page, API polling, download, upload, video and many short connections (benign); beaconing, credential guessing and a TLS handshake scan (malicious);
- overlap mix: the benign `telemetry` and `login` profiles, which resemble the attacks in size;
- padded and benign-sized attacks: `beacon_rand`, `brute_rand`, `beacon_mimic`;
- evasion: `beacon_coal` (Go only; request coalesced with the client Finished over TCP, 0-RTT over QUIC).

Repetitions 0–9 carry the train / calibration / test roles of the folds; repetitions 10–49 form an extra pool of benign calibration flows. Seeds depend only on (profile, repetition), so every cell replays the same workload. Every behaviour targets only the lab's own server inside the emulated network.

**Sensitivity grid.** Ten Go cells (TCP and QUIC), 20 repetitions each, under three conditions:
- `chain`: the server presents leaf + intermediate certificate;
- `resume`: about half of the new connections offer session resumption;
- `loss`: 1 % random loss on every client link.

Cell names follow `<stack>-<transport>-<kx>-<cert>-ech<on|off>`, e.g. `openssl-tcp-hybrid-mldsa-echon`.

## Layout

| Path | Contents |
|---|---|
| `lab/setup_tls.sh` | Builds Go 1.27.1, OpenSSL 4.0.3 and curl 8.16.0 under `$LAB` (default `/opt/p1920b`) |
| `lab/test_tls.sh` | Generates the test PKI (ECDSA and ML-DSA CAs and server certificates) and the ECH key, and checks every OpenSSL handshake combination |
| `lab/b_pki_chain.sh` | Root → intermediate → leaf chains for the `chain` condition |
| `lab/gotls/tlslab.go` (+ `go.mod`, `go.sum`) | Go server (HTTP/1.1 over TCP, HTTP/3 over QUIC, per-handshake log) and Go client with all profiles |
| `lab/test_go.sh` | Converts the keys for Go and checks every Go and OpenSSL client against the Go server |
| `lab/b_osslclient.py` | OpenSSL-stack client: the same profiles driven through `openssl s_client` |
| `lab/b_twin.py`, `lab/run_grid.sh` | Mininet orchestration of one cell or of both grids (resumable) → `$LAB/caps_v2/<cell>/` and `$LAB/caps_sens/<cond>/<cell>/` (`capture.pcap`, `runs.json`, `conn.log`) |
| `lab/b_extract.py` | Per-cell flow extraction. NFStream features and nDPI JA4, plus an own dpkt pass for JA3, ClientHello metadata, the handshake boundary, whole-flow and post-handshake statistics (anchored at the first short-header packet in either direction, and at the client's), the first 6 × 100 payload bytes and the first 32 packet sizes and gaps |
| `lab/b_connlog.py` | Summary of the server logs per cell → `results/b_connlog*.json` |
| `lab/b_quic_timing.py` | QUIC timing of the post-handshake segment from the captures → `results/b_quic_timing_v2.json` |
| `lab/b_realworld.sh`, `lab/b_realworld_parse.py` | External check: ClientHello and handshake sizes against eight public servers, classical vs hybrid group list |
| `data/b_flows_v2/<cell>.csv.gz` | Main grid: one row per flow (326,224 flows over all fifteen profiles; the main mix keeps 216,511 TCP and UDP flows) with labels, NFStream and own features |
| `data/b_flows_v2/<cell>_bytes.npy` | First 6 payload packets × 100 bytes per flow (uint8), input of the byte-level CNN |
| `data/b_flows_v2/<cell>_seq.npy` | First 32 packet sizes (signed by direction) and gaps per flow, input of the sequence models |
| `data/b_flows_sens/<cond>/` | The same three files for the sensitivity grid (162,490 flows) |
| `data/b_runs_v2/<cell>.json`, `data/b_runs_sens/<cond>/<cell>.json` | Run schedule of every cell: client, profile, repetition, seed, label, start and end times |
| `data/b_connlog_v2/<cell>.log.gz`, `data/b_connlog_sens/<cond>/<cell>.log.gz` | Server per-handshake logs |
| `data/b_realworld.csv` | Public-server handshake measurements |
| `src/b_detect.py` | Detectors and repairs on one fold and model seed → `results/b_eval*.json`; fold 0 also writes `results/b_pred.csv.gz`; `BMIX=overlap` uses the overlap mix |
| `src/b_stats.py` | Paired run-level bootstrap, exact KS windows and logistic factor models (average marginal effects, Holm) → `results/b_stats.json` |
| `src/b_mixed.py`, `src/b_mixed_report.py` | Uneven migration (benign clients first, attackers first, staggered retraining) → `results/b_mixed*.json` |
| `src/b_robust.py`, `src/b_robust_report.py` | Precision at realistic base rates, the 5 % operating point, per-cell intervals, model seeds, stability of the effects, label-free shift alarms on random and contiguous windows → `results/b_robust.json` |
| `src/b_padding.py`, `src/b_padding_report.py` | Padded and benign-sized attacks, matched and evasion regimes → `results/b_padding*.json` |
| `src/b_evasion.py` | Evasion profile `beacon_coal` → `results/b_evasion*.json` |
| `src/b_bytecnn_ech.py` | Byte CNN under ECH: fixed vs own threshold, ClientHello swap test → `results/b_bytecnn_ech.json` |
| `src/b_sensitivity.py` | Sensitivity grid (chain, resumption, loss) → `results/b_sensitivity.json` |
| `src/b_report.py`, `src/b_r3_report.py`, `src/b_fig1.py` | Number macros, tables and figures → `outputs/` (not committed); also writes `results/b_handshake.csv` |
| `src/run_all.sh` | Every analysis in order, from the committed flow tables |
| `results/` | All evaluation results used in the manuscript (three folds; `b_eval_f<k>_s<r>.json` are the reruns with model seeds 1–4) |

**Detectors.** All are trained on the pre-migration baseline (classical key exchange, ECDSA, ECH off). Thresholds are set at 1 % and 5 % FPR on its benign calibration flows (1,099–1,715 flows per group):
- supervised: LightGBM, random forest and MLP on NFStream features;
- benign-only: Isolation Forest, one-class SVM, kNN distance and an autoencoder;
- a byte-level CNN, and sequence models (1-D CNN and BiGRU) on the first 32 packets;
- JA3/JA4 fingerprint coverage.

**Repairs:**
- **R0:** threshold recalibrated on clean post-migration benign flows.
- **R1:** post-handshake statistics plus a handshake-completed flag. **R1⁻** is R1 without the flag; **R1b** drops the first-packet features; **R1c** anchors the QUIC post-handshake segment at the client's first short-header packet (identical to R1 over TCP).
- **R2:** few-shot retraining (1/5/10 %). **R2b** uses a class-balanced sample; **R2r** adds R0's threshold, calibrated on flows disjoint from the few-shot pool.
- **R3:** full retraining.
- **Control:** the cell's own whole-flow statistics.

**Folds.** Fold 0 (main) trains on repetitions 0–3, calibrates on 4–5 and 10–49, and tests on 6–9. Folds 1 and 2 rotate repetitions 0–9.

## Reproduce

```bash
pip install -r requirements.txt
```

**From the committed flow tables (no testbed needed).**

```bash
bash src/run_all.sh        # every analysis in order; skips results that already exist
python src/b_report.py     # only the macros, tables and figures, from the committed results/
```

Delete a file in `results/` to recompute it. The byte-level CNN and the sequence models use a GPU when PyTorch finds one and run on the CPU otherwise.

**Full rebuild of the testbed (Linux or WSL2, as root, with Mininet and Open vSwitch).**

```bash
export LAB=/opt/p1920b                              # no spaces in this path
bash lab/setup_tls.sh                               # Go, OpenSSL 4.0.3, curl
bash lab/test_tls.sh                                # test PKI + ECH key in $LAB/pki
bash lab/b_pki_chain.sh                             # certificate chains for the chain condition
mkdir -p $LAB/gotls && cp lab/gotls/* $LAB/gotls/ && (cd $LAB/gotls && $LAB/go/bin/go build -o tlslab .)
bash lab/test_go.sh                                 # key conversion + handshake checks
bash lab/run_grid.sh                                # both grids + flow extraction (about 12 h, about 26 GB of captures)
python3 lab/b_connlog.py $LAB/caps_v2 > results/b_connlog.json
bash lab/b_realworld.sh && python3 lab/b_realworld_parse.py   # -> data/b_realworld.csv
```

Python packages on the lab side: `mininet` 3.0, `nfstream` 6.6.0, `dpkt` 1.9.8 (Ubuntu 22.04).

## Notes

- **What is not included:**
  - The raw packet captures (about 26 GB) are too large for GitHub. They can be regenerated with the steps above; the derived flow tables in `data/` are what every analysis reads.
  - The public-server captures are left out because they contain the capturing machine's address. Their measurements are in `data/b_realworld.csv`.
  - Private keys are never committed. `lab/test_tls.sh` creates a fresh test PKI and ECH key for every rebuild.
- **The OpenSSL baseline cell was captured twice.** The first capture of `openssl-tcp-classical-ecdsa-echoff` ran while the capture host was short of resources (about 15 % fewer flows than its sibling cells). It was repeated before the analysis, and only the repeat is published and used.
- **Regenerated captures differ in detail.** A rebuilt testbed produces new keys and new timing, so its flows differ in detail from the committed ones. Expect the same effects, not identical numbers.
- **Determinism.** From the committed `results/`, `b_report.py` reproduces every number in the manuscript. Retraining from the flow tables reproduces the tree-based, MLP, anomaly-detector, fingerprint and uneven-migration results; the GPU-trained byte CNN and sequence models are not bit-for-bit deterministic.
- **Lab addresses.** Clients are 10.0.0.11–26 and the server is 10.0.0.1 (`www.example.test`, ECH public name `public.example.test`). The MAC addresses in the flow tables are Mininet's random ones.

## Licence

- **Code:** MIT (see `LICENSE`).
- **Data:** the flow tables, run schedules, server logs and results were generated in the authors' own testbed and are released under CC BY 4.0.

## Citation

See `CITATION.cff`.
