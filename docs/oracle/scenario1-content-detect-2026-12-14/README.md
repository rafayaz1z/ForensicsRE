# Demo scenario 1 rerun with content-based add-on choice (2026-12-14, branch content-detect)

`lab/demo/ab_run.sh 1` from the zip of commit `a510c48` on Ubuntu 26.04.1 (Python 3.14.4, Sleuth Kit 4.12.1).
Same builder as `../scenario1-2026-12-14/` (new build, so new image times): `scenario1.img`, 2,147,483,648 bytes,
SHA-256 `1f1324a45084d9564d2c3292053a2aa769437489fa72721e850212f81f511584`.

Change tested: the photo extracted from the data disk (stored as `V1-0048.bin`) is analyzed with
`run.py analyze --case DEMO-A --evidence E002` and **no `--addon`**. Output:
`Add-on chosen by content (first bytes, not the file name): pictures (the content is a picture). Content type: jpeg.`
Before (`e87e367`) the same command ran Programs and Malware, and the examiner had to add `--addon pictures`.

Score (unchanged from the first run): files 69/69 with hashes, deleted 10/12 (Sleuth Kit also 10/12), planted
actions 11/11 (GIMP found through the content-chosen Pictures add-on); against Sleuth Kit 78/78 files and hashes;
timeline 573 equal, 28 explained differences. Custody chain intact (13 entries).
Files: as in the first run; `HOME_REPLACED.txt` lists the original hashes of the changed copies.
