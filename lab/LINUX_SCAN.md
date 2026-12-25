# Linux run for checkpoint 6e (Part C): tests, readelf check, false-alarm scan

## Re-scan after 6e-6 (ELF parser odd-name check; rule pack 0.5.0 unchanged)

Same steps as the 6e-5 re-scan, in new folders `~/forensicsre-6e3/src-6e6` and `out-6e6`. Differences: expected
`Ran 327 tests`; self-check 18 passed; output `falsealarm-linux-0.5.0.jsonl` again (same pack), copied back to
`lab/out/falsealarm-linux-0.5.0-6e6.jsonl`; results to `docs/oracle/linux-6e6/`. Expected from the replay: HIGH 0,
MEDIUM 67, LOW 257, NONE FOUND 3,909 for the same 4,233 files.

## Re-scan after 6e-5 (rule pack 0.5.0), run 2026-12-12 (results in `docs/oracle/linux-6e5/`)

Since the 6e-3 re-scan, Claude runs these steps over `ssh forensicsre-vm` (key login, owner's request) inside
`~/forensicsre-6e3` only (zip, source in `src`, outputs in `out`, temporary files in `tmp`), no sudo. Differences from
the 6e-3 re-scan: expected `Ran 316 tests`; self-check 18 passed; output `falsealarm-linux-0.5.0.jsonl` and
`FALSE_ALARMS_linux-0.5.0.md`; results to `docs/oracle/linux-6e5/`. Expected from the replay: HIGH 0, MEDIUM 67,
LOW 597, NONE FOUND 3,569 for the same 4,233 files.

## Re-scan after 6e-3 (rule pack 0.4.0): what is different

Prepared and run 2026-12-12 (over ssh; results in `docs/oracle/linux-6e3/`). Same steps 1 to 9 below, with these changes:

* zip `ForensicsRE-6e3.zip` (made only when the owner asks; its comment holds the commit), folders
  `~/ForensicsRE-6e3` and `~/out6e3`, and `6e3` instead of `6e` in every output file name;
* step 3: expected `Ran 291 tests` and `OK`;
* step 5: expected `SELF-CHECK: 18 passed, 0 failed` (13 file-picker checks plus 5 checks that a record keeps
  exports, sections, indicator values and the ELF facts);
* step 7: output `falsealarm-linux-0.4.0.jsonl` and `FALSE_ALARMS_linux-0.4.0.md`. The file is larger than last time
  (all exported names, sections and up to 20 addresses per kind per file); a few tens of MB is expected.

What it is for: confirm on the real files that rule pack 0.4.0 gives HIGH 0 and MEDIUM 146 as simulated (up to 4 fewer if
the 4 files whose shell path was unknown have none: `Xwayland`, `sudo.ws`, `watchgnupg`, `libnetsnmpagent`), and collect
the exports, section names and indicator values needed for proposals L1b, N1 and I1 and for the structure notes.

LAB ONLY. Run these commands **in the Ubuntu VM**, in a terminal, as your **normal user** (no `sudo`,
except to install a missing package). Every step only **reads** system files. Nothing from `/usr` is run,
copied or changed. The results go to `~/out6e` and are copied back to the shared folder at the end.

Think of it like a field trip with a checklist: unpack the tool, check that it still works (tests), check
it against the answer key (readelf), test the new file picker on a toy folder (self-check), then let it
read every program in `/usr/bin`, `/usr/sbin` and `/usr/lib` and count the false alarms.

**Stop rule:** if a step does not give the expected output, stop there and copy back what you have
(step 9). Do not "fix" anything in the VM.

## 1. Find the shared folder

```bash
SHARE=/mnt/hgfs/VM-Share
ls -l "$SHARE"
```

Expected: the list includes `ForensicsRE-6e.zip` and `ForensicsRE-6e.zip.sha256`.

If you get "No such file or directory" or an empty list, mount the VMware shared folders, then repeat the `ls`:

```bash
sudo mkdir -p /mnt/hgfs
sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other -o subtype=vmhgfs-fuse
ls -l /mnt/hgfs/VM-Share
```

## 2. Check the zip and unpack it

The `.sha256` file holds the zip's fingerprint, made on Windows. The zip comment holds the git commit it was made from.

```bash
cd "$SHARE" && sha256sum -c ForensicsRE-6e.zip.sha256
python3 -c "import sys, zipfile; print(zipfile.ZipFile(sys.argv[1]).comment.decode())" "$SHARE/ForensicsRE-6e.zip"
```

Expected: `ForensicsRE-6e.zip: OK`, then a 40-character commit id that is the same as the one Claude gave you.

```bash
rm -rf ~/ForensicsRE-6e ~/out6e
mkdir -p ~/ForensicsRE-6e ~/out6e
python3 -m zipfile -e "$SHARE/ForensicsRE-6e.zip" ~/ForensicsRE-6e
cd ~/ForensicsRE-6e && ls
```

Expected: `CLAUDE.md  README.md  addons  connectors  docs  forensicsre  lab  packs  plugins  run.py  tests ...` (no error).

Record the versions:

```bash
{ python3 --version; readelf --version | head -n 1; uname -r; lsb_release -ds; } | tee ~/out6e/env-6e.txt
```

Expected: `Python 3.14.4` and `GNU readelf (GNU Binutils for Ubuntu) 2.46` (as on 2026-12-11), the kernel version
and `Ubuntu 26.04.1 LTS` (or similar). If `readelf` is missing: `sudo apt install binutils`, then repeat.

## 3. Run all tests

```bash
cd ~/ForensicsRE-6e
python3 -m unittest discover -s tests > ~/out6e/tests-ubuntu-6e.txt 2>&1; echo "exit $?"
tail -n 3 ~/out6e/tests-ubuntu-6e.txt
```

Expected: `exit 0`, then `Ran 267 tests in ...s` and `OK`.

## 4. readelf check (answer key) on the same three files as before

```bash
python3 lab/oracle_elf_check.py /bin/ls /usr/bin/ssh /lib/x86_64-linux-gnu/libc.so.6 > ~/out6e/elf-oracle-6e.txt 2>&1; echo "exit $?"
grep -E "^### |SHA-256|^Result|TOTAL" ~/out6e/elf-oracle-6e.txt
```

Expected: `exit 0`, three `Result: 21/21 fields match.` lines and `TOTAL MISMATCHES: 0`.
The earlier SHA-256 values were `f84e76ea...` (`/bin/ls`), `af809334...` (`ssh`) and `84039e50...` (`libc.so.6`).
If an Ubuntu update changed a file, its SHA-256 differs. That is fine, but note it.

## 5. Self-check of the new file picker (symbolic links)

Windows does not let a normal user create symbolic links, so the link handling of the ELF scan was **not tested
on Windows**. This builds a small toy folder in `/tmp` (hand-built test programs, a hard link, a FIFO and links),
runs the scan's file picker on it, and deletes the toy folder again.

```bash
python3 lab/elf_scan_selfcheck.py | tee ~/out6e/elf-selfcheck-6e.txt; echo "exit ${PIPESTATUS[0]}"
```

Expected: 13 lines starting with `PASS`, no `FAIL` and no `SKIPPED`, then `SELF-CHECK: 13 passed, 0 failed` and `exit 0`.
**If any line says FAIL, stop here** (do not run steps 6 and 7) and go to step 9.

## 6. Count the candidate files (fast, reads only the first 4 bytes of each file)

```bash
python3 lab/falsealarm_scan.py count --format elf | tee ~/out6e/count-linux-6e.txt
```

Expected (the numbers depend on your VM):

```
Folders: /usr/bin; /usr/sbin; /usr/lib
Excluded: /home/<you>/ForensicsRE-6e
Candidate files: <N>  (ELF magic, any name)
Total size: <x.xx> GiB
Size bands: under 1 MiB ..., 1-20 MiB ..., 20-64 MiB ..., 64-256 MiB ..., over 256 MiB ...
Folders that could not be listed: <a small number, maybe 0>
Selection: hard_link_already_counted ..., link_to_counted_file ..., links_seen ..., not_elf ..., ...
  /usr/bin: ... files
  /usr/sbin: ... files
  /usr/lib: ... files
```

If `/usr/sbin` is a link to `/usr/bin` on this release, the selection shows `top_folder_already_covered 1` and
`/usr/sbin: 0 files`. That is correct (the same files are not counted twice).

## 7. The false-alarm scan, then the report

The VM has 2 CPUs, so 2 workers. This can take from several minutes to about an hour. Progress is printed every 1,000 files.

```bash
python3 lab/falsealarm_scan.py scan --format elf --workers 2 --out ~/out6e/falsealarm-linux-0.3.0.jsonl 2>&1 | tee ~/out6e/scan-log-6e.txt
```

Expected: `Scanning <N> files with 2 workers -> /home/<you>/out6e/falsealarm-linux-0.3.0.jsonl`, progress lines,
then `Done in <x> min.` (`<N>` is the same as in step 6).

```bash
python3 lab/falsealarm_scan.py report --out ~/out6e/falsealarm-linux-0.3.0.jsonl --md ~/out6e/FALSE_ALARMS_linux-0.3.0.md | tee ~/out6e/report-log-6e.txt
```

Expected: `Wrote /home/<you>/out6e/FALSE_ALARMS_linux-0.3.0.md`, then
`Analyzed <n> of <N>; could not open ...; too large ...; crashed 0; not parsed ...`, an `Attention:` line and a
`Most frequent rules:` line. **`crashed` should be 0.** If not, still copy everything back. A crash is a finding.

## 8. Quick look (optional)

```bash
head -n 40 ~/out6e/FALSE_ALARMS_linux-0.3.0.md
```

## 9. Copy the results back to Windows

```bash
mkdir -p "$SHARE/6e-results"
cp ~/out6e/* "$SHARE/6e-results/"
ls -l "$SHARE/6e-results"
```

Expected (all that exist from the steps you ran): `env-6e.txt`, `tests-ubuntu-6e.txt`, `elf-oracle-6e.txt`,
`elf-selfcheck-6e.txt`, `count-linux-6e.txt`, `falsealarm-linux-0.3.0.jsonl`, `scan-log-6e.txt`,
`FALSE_ALARMS_linux-0.3.0.md`, `report-log-6e.txt`.

On Windows they appear in `D:\VM-Share\6e-results\`. The review and any rule changes (the Linux part of P6)
happen on Windows, after you say so.

## What this run does not show

* Only one Ubuntu release, one VM. Debian is still not tested (G13).
* Harmless system files only, so this measures noise, not detection (G7).
* `/usr/lib` holds many libraries and plug-ins, but not everything an attacker might drop (for example `/tmp`,
  `/opt`, home folders).
