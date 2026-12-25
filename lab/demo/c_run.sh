#!/bin/bash
# LAB ONLY. Demo scenario 3 end to end on the Ubuntu lab VM (docs/DEMO_PLAN.md, scenario 3):
#   1. build the image and its ground truth (lab/demo/c_build.py, sudo for loop devices),
#   2. Sleuth Kit as the oracle (lab/tsk_compare.py: mmls, fsstat, fls, icat; never inside forensicsre/),
#   3. ForensicsRE: case, evidence, disk analysis with carving and raised limits, scoring, custody check, report.
# Usage (from the project folder): bash lab/demo/c_run.sh OUTDIR CASEID     (OUTDIR must not exist)
# Everything printed goes to OUTDIR/run.log as well.
set -euo pipefail
OUT=$1; CASE=$2
test ! -e "$OUT"
mkdir -p "$(dirname "$OUT")"
python3 lab/demo/c_build.py --out "$OUT"
exec > >(tee -a "$OUT/run.log") 2>&1
echo "== commit: $(cat COMMIT 2>/dev/null || echo unknown); $(python3 --version); $(fls -V)"
echo "== build log"; cat "$OUT/build.log"
echo "== Sleuth Kit"
python3 lab/tsk_compare.py --image "$OUT/compare.img" --out "$OUT/tsk_found.json" --log "$OUT/tsk_raw.txt"
grep "left out" "$OUT/tsk_raw.txt"
echo "== ForensicsRE"
python3 run.py init --case-id "$CASE" --examiner "Lab run (Claude Code)" --title "Demo scenario 3: tool comparison" --authorized
python3 run.py evidence add "$OUT/compare.img" --case "$CASE" --note "scenario 3 image built by lab/demo/c_build.py"
time python3 run.py analyze --case "$CASE" --evidence E001 --addon disk --carve --max-read-mib 8192 --max-seconds 1800 --ntfs-records 100000
python3 run.py score --case "$CASE" --evidence E001 --truth "$OUT/ground_truth_c.json" --compare "Sleuth Kit=$OUT/tsk_found.json"
python3 run.py timeline --case "$CASE" | tail -3
python3 lab/timeline_oracle.py --image "$OUT/compare.img" --timeline "cases/$CASE/work/timeline-001.csv" --out "$OUT/timeline_oracle.txt" --work "$OUT/tsk-timeline"
python3 run.py evidence verify --case "$CASE"
python3 run.py custody verify --case "$CASE"
python3 run.py report --case "$CASE" --share
sha256sum "$OUT/compare.img"
