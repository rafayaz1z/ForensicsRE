# Demo scenario 2: ransomware with double extortion (2026-12-14, branch demo-evidence)

Built and run on the Ubuntu 26.04.1 lab VM by `lab/demo/ab_run.sh 2` from the zip of commit `10fb72c`
(Python 3.14.4, Sleuth Kit 4.12.1, OpenSSL 3.5.5). No real malware: `lab/demo/ransom_sim.py` (tested in
`tests/test_ransom_sim.py`) acts only in folders with the lab marker file, makes no network connection and encrypts
with `openssl enc -aes-256-cbc -pbkdf2`; the passphrase is in `planted_actions_b.json`.

**Image:** `scenario2.img`, 2,147,483,648 bytes (2 GiB), SHA-256
`20a8f72a14df1cfbde33ec3b5839ee0843f3b640e4bde555620ed8be5983c635`, not committed (in the VM,
`~/forensicsre-6e3/demo-b-10fb72c/`). MBR: p1 ext4 1,400 MiB (the share), p2 FAT32 600 MiB (staging).
Planted (`lab/demo/b_build.py`): 60 documents; the simulator packed them into `x.zip` on the staging volume,
wrote one "upload" line to `/logs/transfer.log`, encrypted each document to `NAME.locked`, deleted the originals,
wrote 3 `README_RESTORE.txt` notes and deleted `x.zip`.

**Commands** (DEMO_PLAN scenario 2, `run.log`): init, evidence add, `analyze --addon disk --carve` with raised
limits (the encrypted-files check runs inside it), finding list, ask, timeline, score, evidence verify, custody
verify, report `--share`.

## Score against the ground truth (`E001-accuracy-001.md`)

| Kind | ForensicsRE | Sleuth Kit |
|---|---|---|
| files (.locked, notes, log; path and SHA-256) | 64 of 64 found, 64 hashes equal | 64 of 64, 64 equal |
| deleted files | 1 of 61 found (`/x.zip`, by path; no hash: deleted FAT content is not extracted) | 1 of 61 (1 hash equal) |
| carved files (the deleted archive) | **1 of 1, hash equal** | carving not attempted |
| planted actions | **2 of 3 found, 1 missed, 0 wrong** | not compared |
| ForensicsRE against Sleuth Kit | 67 of 67 files same path, 67 of 67 hashes equal; folders 6/6; deleted 1/1 | |

Encrypted-files finding (F0005, medium): "60 high-entropy files without a known header, 60 ending in .locked,
3 possible ransom notes" (I-ENC and I-NOTE found).

**Missed:**
- the 60 deleted originals on ext4 (O01 to O60), by both tools: the kernel zeroes a deleted ext4 folder entry
  (gap G51, point 4); the names survive only in journal copies, which neither tool reads (G47).
- I-EXFIL, the upload line in `/logs/transfer.log`: no check looks for exfiltration traces in log files yet. The log
  file itself is found and hashed, and its time is in the timeline. The upload in a network recording needs the
  Network add-on (demo build item 6).

## Timeline (`timeline-001.csv`, 298 lines; `timeline_oracle.txt`)

294 times equal with Sleuth Kit; 4 differences, all the root folder (not listed by `fls -m`).

## Build fixes found by this run

The first build at `e87e367` had no archive bytes on the disk: the simulator deleted `x.zip` before the kernel
wrote it, so there was nothing to carve (the build log said "zip header at byte 1469054975", which is 1 byte
before the partition, so the search had failed). Fixed in `d3663bf`/`10fb72c`: the simulator flushes the archive to
disk (an upload reads the whole file), and the builder stops if the bytes are missing. The PNG documents were under
512 bytes, so 10 `.locked` files were too small to judge; they were made larger.

## Files

As in scenario 1, with `ground_truth_b.json` and `planted_actions_b.json`. The VM home folder was replaced by `~`
in:
- `run.log`: original SHA-256 `827e5ccb3693b561edbf55b91ae7fdbe2416114b61359ca796666034953c6315`
- `planted_actions_b.json`: original SHA-256 `bed53aaf709cc2649942e55d9a9e6947298930c08c2f17a5f050d206f93e22cc`
- `E001-accuracy-001.json`: original SHA-256 `873205dd0feb9383e8fb9385722d07fd9ee1d331126804443f0519272ec7f355`
