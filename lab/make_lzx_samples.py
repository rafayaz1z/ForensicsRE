"""LAB ONLY (re-34): LZX cabinets made with Windows' own makecab.exe from harmless files.    py -3.14 lab/make_lzx_samples.py   (writes to lab/out/re34)"""
import random
import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent / "out" / "re34"
SRC = BASE / "src"
SRC.mkdir(parents=True, exist_ok=True)
rng = random.Random(34)
(SRC / "text.txt").write_bytes(b"".join(b"line %d of a harmless text %d\r\n" % (i, rng.randrange(99)) for i in range(60000)))
(SRC / "noise.bin").write_bytes(rng.randbytes(100001))
(SRC / "zero.bin").write_bytes(bytes(300000))
(SRC / "one.txt").write_bytes(b"x")
for name in ("notepad.exe", "where.exe", "winver.exe", "msvcrt.dll"):
    (SRC / name).write_bytes((Path("C:/Windows/System32") / name).read_bytes())
for window in range(15, 22):
    plan = BASE / f"l{window}.ddf"
    plan.write_text("\n".join([f".Set CabinetNameTemplate=lzx{window}.cab", f".Set DiskDirectoryTemplate={BASE}", ".Set Cabinet=on", ".Set Compress=on", ".Set CompressionType=LZX",
                               f".Set CompressionMemory={window}", ".Set MaxDiskSize=0"] + [f'"{p}"' for p in sorted(SRC.iterdir())]) + "\n")
    done = subprocess.run(["C:/Windows/System32/makecab.exe", "/F", str(plan)], capture_output=True, text=True, cwd=BASE)
    print(window, "exit", done.returncode, (BASE / f"lzx{window}.cab").stat().st_size if (BASE / f"lzx{window}.cab").exists() else done.stdout[-300:])
