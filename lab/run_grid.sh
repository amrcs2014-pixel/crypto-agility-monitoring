#!/bin/bash
# Resumable launcher for all captures (run as root in WSL/Linux; finished cells are skipped, extracted cells too).
# Main grid v2: 24 cells x 50 repetitions; sensitivity grid: certificate chain / session resumption / 1 % loss,
# 10 Go cells (TCP + QUIC) x 20 repetitions each. Flow tables go to data/b_flows_v2 and data/b_flows_sens/<cond>.
LOCK=/tmp/p1920b.lock
LP=$(cat "$LOCK" 2>/dev/null)
if [ -n "$LP" ] && [ "$LP" != "$$" ] && grep -qa run_grid.sh /proc/$LP/cmdline 2>/dev/null; then exit 0; fi
echo $$ > "$LOCK"; trap 'rm -f "$LOCK"' EXIT
SRC="$(cd "$(dirname "$0")" && pwd)"
DATA="$SRC/../data"; LOG="$SRC/../logs/b_twin.log"; mkdir -p "$SRC/../logs"
B=${LAB:-/opt/p1920b}
for f in b_twin.py b_osslclient.py b_extract.py; do sed 's/\r$//' "$SRC/$f" > "$B/$f"; done
service openvswitch-switch start >/dev/null 2>&1
cd $B
LAB=$B CAP=$B/caps_v2 COND=std REPS=50 python3 b_twin.py all 2>&1 | grep --line-buffered -v sch_htb >> "$LOG"
CAP=$B/caps_v2 OUT="$DATA/b_flows_v2" python3 b_extract.py >> "$LOG" 2>&1
SENS="go-tcp-classical-ecdsa-echoff go-tcp-hybrid-ecdsa-echoff go-tcp-classical-mldsa-echoff go-tcp-classical-ecdsa-echon go-tcp-hybrid-mldsa-echon go-quic-classical-ecdsa-echoff go-quic-hybrid-ecdsa-echoff go-quic-classical-mldsa-echoff go-quic-classical-ecdsa-echon go-quic-hybrid-mldsa-echon"
for cond in chain resume loss; do
  LAB=$B CAP=$B/caps_sens/$cond COND=$cond REPS=20 python3 b_twin.py $SENS 2>&1 | grep --line-buffered -v sch_htb >> "$LOG"
  CAP=$B/caps_sens/$cond OUT="$DATA/b_flows_sens/$cond" python3 b_extract.py >> "$LOG" 2>&1
done
echo "ALL DONE $(date '+%F %T')" >> "$LOG"
