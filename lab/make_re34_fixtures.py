"""LAB ONLY (re-34): the small files in tests/data/packed, from our own text and from the raw output of lab/oldzip_variants.c.   py -3.14 lab/make_re34_fixtures.py   (Windows: makecab)"""
import random
import struct
import subprocess
import zlib
from pathlib import Path

BASE = Path(__file__).resolve().parent / "out" / "re34"
OUT = Path(__file__).resolve().parent.parent / "tests" / "data" / "packed"


def old_zip(source: Path, raws: Path, shrunk: Path) -> bytes:
    plain, rows = source.read_bytes(), []
    d = shrunk.read_bytes()
    size, = struct.unpack_from("<I", d, 18)
    n, m = struct.unpack_from("<HH", d, 26)
    rows.append(("shrink.txt", 1, 0, d[30 + n + m:30 + n + m + size]))
    for k in range(4):
        rows.append((f"reduce{k + 1}.txt", k + 2, 0, (raws / f"{k}.raw").read_bytes()))
    for k in range(4):
        rows.append((f"implode{k}.txt", 6, 2 * (k & 1) | 4 * (k >> 1), (raws / f"{4 + k}.raw").read_bytes()))
    body = index = b""
    for name, method, flags, raw in rows:
        info = \
            struct.pack("<HHHHHIIIHH", 20, flags, method, 0, 0x21, zlib.crc32(plain), len(raw), len(plain), len(name), 0)
        index += b"PK\x01\x02" + struct.pack("<H", 20) + info + struct.pack("<HHHII", 0, 0, 0, 0, len(body)) + name.encode()
        body += b"PK\x03\x04" + info + name.encode() + raw
    return body + index + b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, len(rows), len(rows), len(index), len(body), 0)


if __name__ == "__main__":
    (OUT / "old-methods.zip").write_bytes(old_zip(BASE / "own.txt", BASE / "v3", BASE / "own-shrink.zip"))
    (OUT / "swap4.7z").write_bytes((BASE / "own-swap4.7z").read_bytes())
    (OUT / "swap2.7z").write_bytes((BASE / "own-swap2.7z").read_bytes())
    rng = random.Random(34)
    fx = BASE / "fx"
    fx.mkdir(exist_ok=True)
    text = (BASE / "own.txt").read_bytes()
    (fx / "a.txt").write_bytes(text * 5)
    (fx / "calls.bin").write_bytes(b"".join(b"\x55\x90\xe8" + struct.pack("<i", 70000 - i) + b"\xc3\x90" for i in range(0, 40000, 9)))
    (fx / "noise.bin").write_bytes(rng.randbytes(1500))
    plan = fx / "x.ddf"
    plan.write_text("\n".join([".Set CabinetNameTemplate=lzx.cab", f".Set DiskDirectoryTemplate={fx}", ".Set Cabinet=on", ".Set Compress=on", ".Set CompressionType=LZX",
                               ".Set CompressionMemory=16", ".Set MaxDiskSize=0"] + [f'"{fx / n}"' for n in ("a.txt", "calls.bin", "noise.bin")]) + "\n")
    print(subprocess.run(["C:/Windows/System32/makecab.exe", "/F", str(plan)], capture_output=True, text=True, cwd=fx).stdout[-120:])
    (OUT / "lzx.cab").write_bytes((fx / "lzx.cab").read_bytes())
    for name in ("old-methods.zip", "swap4.7z", "swap2.7z", "lzx.cab"):
        print(name, (OUT / name).stat().st_size)
