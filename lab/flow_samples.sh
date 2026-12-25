# LAB ONLY (re-16, in the VM): the test files of tests/data/flow: our own lab/pseudo_shapes.c, 64 and 32 bit, with and without names, a Windows program.
#   bash lab/flow_samples.sh OUTFOLDER
mkdir -p "$1"
C="-std=gnu17 -w -no-pie -fno-tree-vectorize"
gcc -O2 $C -o "$1/shapes64" lab/pseudo_shapes.c
gcc -m32 -DSMALL -O1 $C -fno-pic -o "$1/shapes32" lab/pseudo_shapes.c
strip -o "$1/shapes64-stripped" "$1/shapes64"
python3 - "$1" <<'P'
import sys
from pathlib import Path
sys.path.insert(0, ".")
from forensicsre.engines.binary import elf, native
for n in ("shapes64", "shapes32"):
    d = (Path(sys.argv[1]) / n).read_bytes()
    p = native.Program(d, elf.parse(d)); list(p.listing())
    text = "\n".join(p.pseudo())
    parts = [x for x in text.split("\n// ") if "\nu64 f_" in x or "\nu32 f_" in x]
    (Path(sys.argv[1]) / f"{n}.c.txt").write_text("\n".join("// " + x for x in parts), encoding="utf-8")
P
