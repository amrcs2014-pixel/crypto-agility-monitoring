#!/bin/bash
# Every analysis of the manuscript, in order, from the committed flow tables (no testbed needed).
# Each step is skipped when its output already exists; delete results/<file> to recompute it.
# BJOBS / OMP_NUM_THREADS limit the parallelism. Total run time on a 16-core desktop: about one day.
set -u
cd "$(dirname "$0")" || exit 1
R=../results; mkdir -p "$R"
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-4} BJOBS=${BJOBS:-4} PYTHONUNBUFFERED=1
step() {  # step <output> <command...>
  local out="$1"; shift
  [ -e "$R/$out" ] && { echo "skip $out"; return; }
  echo "[$(date '+%F %T')] $out: $*"; "$@" || echo "FAILED $out"
}
step b_eval.json        python b_detect.py 0          # main fold (also writes b_pred.csv.gz)
step b_eval_f1.json     python b_detect.py 1
step b_eval_f2.json     python b_detect.py 2
for k in 0 1 2; do for s in 1 2 3 4; do               # model seeds 1-4 of each fold
  step b_eval_f${k}_s${s}.json env BLIGHT=1 python b_detect.py $k $s
done; done
step b_eval_overlap.json    env BMIX=overlap python b_detect.py 0   # overlap mix (telemetry / login profiles)
step b_eval_overlap_f1.json env BMIX=overlap python b_detect.py 1
step b_eval_overlap_f2.json env BMIX=overlap python b_detect.py 2
for k in 0 1 2; do sfx=$([ $k = 0 ] && echo "" || echo "_f$k")
  step b_padding$sfx.json python b_padding.py $k
  step b_mixed$sfx.json   python b_mixed.py $k
  step b_evasion$sfx.json python b_evasion.py $k
done
step b_mixed_summary.json python b_mixed_report.py
step b_bytecnn_ech.json   python b_bytecnn_ech.py
step b_stats.json         python b_stats.py
step b_robust.json        python b_robust.py
step b_sensitivity.json   python b_sensitivity.py
python ../lab/b_connlog.py ../data/b_connlog_v2 > "$R/b_connlog.json"
python ../lab/b_connlog.py ../data/b_connlog_sens/chain ../data/b_connlog_sens/resume ../data/b_connlog_sens/loss > "$R/b_connlog_sens.json"
python b_report.py                                     # macros, tables and figures -> ../outputs
