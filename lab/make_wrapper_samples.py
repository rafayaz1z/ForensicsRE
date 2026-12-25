"""LAB ONLY (release 1.0): tests/data/packages/tool.gzexe and mk-gzip.run with wrapper lines of our own.

Until 1.0 the two files were made by gzexe and makeself, whose wrapper scripts are GPL text. The reader (engines/binary/packages.py) only looks
at a few marks: the words that name the kind, the number of lines before the data, and the data. Those are written here by hand; the packed
data (our own small program) is taken over byte for byte. The check against the real tools stays in docs/oracle/packages-2026-12-19.txt.
    py -3.14 lab/make_wrapper_samples.py OLD-tool.gzexe OLD-mk-gzip.run OUTFOLDER"""
import sys
from pathlib import Path

old_gz, old_run, out = Path(sys.argv[1]).read_bytes(), Path(sys.argv[2]).read_bytes(), Path(sys.argv[3])
MARK = b"\x1f\x8b\x08"
head = ["#!/bin/sh", "skip=6", "# test file of ForensicsRE, never run; own text, not the script of gzexe", "gztmp=/nonexistent",
        "echo 'a test file: nothing is unpacked'; exit 1  # a real one would call: gzip -cd"]
(out / "tool.gzexe").write_bytes("\n".join(head).encode() + b"\n" + old_gz[old_gz.index(MARK):])
head = ["#!/bin/sh", "# Test file of ForensicsRE, never run; own text. A real one says here: This script was generated using Makeself 2.5.0", 'skip="4"',
        "echo 'a test file: nothing is unpacked'; exit 1"]
(out / "mk-gzip.run").write_bytes("\n".join(head).encode() + b"\n" + old_run[old_run.index(MARK):])
