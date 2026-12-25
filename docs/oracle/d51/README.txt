D-51 replay, 2026-12-14 (owner item 3), Ubuntu 26.04.1, e2fsprogs 1.47.2, Python 3.14.4.
Product code: commit a948516 (ext4.py unchanged since f6d7911, where the first runs were made).

The real first version of lab/ext4_oracle.py was never committed, and its first-run output on the VM was overwritten
by the final run. So the first version is RECONSTRUCTED: lab/d51/ext4_oracle_first.py is the final script with the
two D-51 adjustments taken out (argument "none") or with only the inline cut kept ("inline"). It is not the original
file byte for byte.

Results (fresh images in new folders):
  none   (both adjustments out)    20819/21236, 417 differ   ext4-oracle-none.txt
  inline (inline cut kept)         21226/21236,  10 differ   ext4-oracle-inline.txt
  final  (lab/ext4_oracle.py)      21236/21236,   0 differ   ext4-oracle-final.txt
Recorded on the night (run log 03:36): 20809/21226, then 21226/21236, then 21236/21236. The difference counts match
(417, 10, 0). The first total differs by 10 checks (21226 then, 21236 now), so the original first version had 10
fewer checks than the reconstruction (probably one check per image added between the first and second run; not
known which, because that file is lost).

Differences, grouped:
  407  "<path> sha256 vs debugfs cat"   all in layout ext4-2k-inline (inline_data), one per inline file
   10  "paths only in debugfs: ['/lost+found/']"   one per layout (all 10 layouts)
  ---
  417
In the same run, "<path> sha256 vs lab folder" differed 0 times: for every one of the 407 files our SHA-256 equals
the SHA-256 of the original file in the lab folder.

Why each was the checker's fault, not the reader's:
  1. Inline cut (407): debugfs 1.47.2 `cat` prints the whole inline-data area of the inode (60 bytes or more) whatever
     the file size, so its bytes are longer than the file; our reader's bytes equal the lab folder's file (0
     differences against the lab folder), so only the comparison side was wrong.
  2. Inode-0 skip (10): `debugfs ls -p` prints unused folder slots (inode 0) as a line with an empty name, which the
     checker turned into the path "/lost+found/"; an inode-0 slot is not a file (ext4 marks unused entries with inode
     0), mke2fs leaves such slots in lost+found, and e2fsck -fn passed on every image.
