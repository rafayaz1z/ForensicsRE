#!/bin/bash
# LAB ONLY. Demo scenarios 1 and 2 end to end on the Ubuntu lab VM (docs/DEMO_PLAN.md):
#   1. build the image, ground truth and planted-action list (lab/demo/a_build.py or b_build.py; sudo for loop devices),
#   2. Sleuth Kit as the oracle (lab/tsk_compare.py, lab/timeline_oracle.py; never inside forensicsre/),
#   3. ForensicsRE with the DEMO_PLAN commands only: init, evidence add, analyze (disk, carving, encrypted-files check
#      inside the disk add-on), finding list, ask, timeline, score, evidence verify, custody verify, report.
# Usage (from the project folder): bash lab/demo/ab_run.sh 1|2 OUTDIR CASEID     (OUTDIR must not exist)
set -euo pipefail
SC=$1; OUT=$2; CASE=$3
test ! -e "$OUT"
case "$SC" in
  1) python3 lab/demo/a_build.py --out "$OUT"; IMG=scenario1.img; GT=ground_truth_a.json; TITLE="Demo scenario 1: insider cover-up";;
  2) python3 lab/demo/b_build.py --out "$OUT"; IMG=scenario2.img; GT=ground_truth_b.json; TITLE="Demo scenario 2: ransomware with double extortion";;
  *) echo "scenario must be 1 or 2"; exit 2;;
esac
exec > >(tee -a "$OUT/run.log") 2>&1
echo "== commit: $(cat COMMIT 2>/dev/null || echo unknown); $(python3 --version); $(fls -V); $(openssl version)"
echo "== build log"; cat "$OUT/build.log"
echo "== Sleuth Kit"
python3 lab/tsk_compare.py --image "$OUT/$IMG" --out "$OUT/tsk_found.json" --log "$OUT/tsk_raw.txt"
grep "left out" "$OUT/tsk_raw.txt" || true
echo "== ForensicsRE"
python3 run.py init --case-id "$CASE" --examiner "Lab run (Claude Code)" --title "$TITLE" --authorized
python3 run.py evidence add "$OUT/$IMG" --case "$CASE" --note "scenario $SC image built by lab/demo, synthetic"
time python3 run.py analyze --case "$CASE" --evidence E001 --addon disk --carve --max-read-mib 8192 --max-seconds 1800 --ntfs-records 100000
if [ "$SC" = 1 ]; then
  echo "== the photo extracted from the data disk, checked as its own evidence"
  PHOTO=cases/$CASE/work/$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(next(e['stored_as'] for v in d['ntfs_volumes'] for e in v['extracted'] if e['path'] == '/Pictures/site_photo.jpg'))" "cases/$CASE/work/E001-disk-001.json")
  echo "photo: $PHOTO"
  python3 run.py evidence add "$PHOTO" --case "$CASE" --note "site_photo.jpg extracted by the disk analysis of E001"
  python3 run.py analyze --case "$CASE" --evidence E002        # no --addon: chosen by content (a JPEG stored as .bin)
fi
python3 run.py finding list --case "$CASE" --min-severity low
python3 run.py ask --case "$CASE" "what should I do next?"
python3 run.py timeline --case "$CASE" | tail -3
python3 lab/timeline_oracle.py --image "$OUT/$IMG" --timeline "cases/$CASE/work/timeline-001.csv" --out "$OUT/timeline_oracle.txt" --work "$OUT/tsk-timeline"
tail -15 "$OUT/timeline_oracle.txt"
python3 run.py score --case "$CASE" --evidence E001 --truth "$OUT/$GT" --compare "Sleuth Kit=$OUT/tsk_found.json"
python3 run.py evidence verify --case "$CASE"
python3 run.py custody verify --case "$CASE"
python3 run.py report --case "$CASE" --share
sha256sum "$OUT/$IMG"
