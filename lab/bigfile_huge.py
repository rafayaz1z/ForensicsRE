"""LAB ONLY (rx-11, G9): time and own memory for files over 16 GiB and for split archives over 512 MiB. Harmless content.
    py -3.14 lab/bigfile_huge.py make PROGRAM OUT GIB           a program with a tail; the middle is a hole (the file system keeps no bytes for it)
                                                                with one address at half the size (rx-30)
    py -3.14 lab/bigfile_huge.py split FOLDER MIB               x.7z.001 .. (stored and packed files), x.part1.zip-like cuts of one ZIP
    py -3.14 lab/bigfile_huge.py run FILE [FILE ...]            registers all, analyzes the first one"""
import ctypes
import random
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parents[1] / "tests")]


def own_memory() -> int:
    """The most memory of this process that is not shared with files, in MiB."""
    if sys.platform == "win32":
        class Counters(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_ulong), ("faults", ctypes.c_ulong)] + [(n, ctypes.c_size_t) for n in ("peak_ws", "ws", "a", "b", "c", "d", "pagefile", "peak_pagefile", "private")]
        c = Counters()
        c.cb = ctypes.sizeof(c)
        ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(-1), ctypes.byref(c), c.cb)
        return c.private >> 20
    return int(next(x.split()[1] for x in open("/proc/self/status") if x.startswith("RssAnon"))) >> 10


def make(program, out, gib):
    block = random.Random(20).randbytes(8 << 20)
    with open(out, "xb") as f:
        f.write(Path(program).read_bytes())
        if sys.platform == "win32":
            f.flush()
            subprocess.run(["fsutil", "sparse", "setflag", str(out)], check=True)
        for _ in range(16):
            f.write(block)
        f.seek((int(gib) << 30) // 2)                    # rx-30: an address in the middle, which rx-11 to rx-29 left out over 16 GiB
        f.write(b"\0" * 100 + b"http://middle.example.com/in-the-middle" + b"\0" * 100)
        f.seek((int(gib) << 30) - (128 << 20))
        for _ in range(16):
            f.write(block)
        f.write(b"\0" * 100 + b"http://late.example.com/after-16-GiB https://api.telegram.org/bot" + b"\0" * 100)


def split(folder, mib):
    box = Path(folder)
    box.mkdir()
    rng = random.Random(21)
    whole = box / "whole.zip"
    with zipfile.ZipFile(whole, "x", zipfile.ZIP_STORED) as z:
        z.writestr("first.txt", b"first http://first.example.com/ " * 9)
        with z.open("big.bin", "w", force_zip64=True) as f:
            for _ in range(int(mib) // 8):
                f.write(rng.randbytes(8 << 20))
        z.write(sys.executable, "late/program.exe", zipfile.ZIP_DEFLATED)
    size, piece, n = whole.stat().st_size, (int(mib) << 20) // 3 + 12345, 0
    with open(whole, "rb") as f:
        while data := f.read(piece):
            n += 1
            (box / f"cut.zip.{n:03d}").write_bytes(data)
    print(n, "parts of", size, "bytes")


def run(files):
    import cases
    import tempfile
    box = Path(tempfile.mkdtemp(dir=Path(__file__).resolve().parent / "out"))
    case, top, stop = cases.new_case(box), [0], threading.Event()

    def watch():
        while not stop.wait(0.2):
            top[0] = max(top[0], own_memory())
    threading.Thread(target=watch, daemon=True).start()
    start = time.time()
    ids = [case.evidence.add(Path(f))["id"] for f in files]
    print(f"registered {len(ids)} files, {sum(Path(f).stat().st_size for f in files) / (1 << 30):.2f} GiB, in {time.time() - start:.0f} s", flush=True)
    start = time.time()
    cases.analyze(case, ids[0])
    stop.set()
    print(f"analyzed in {time.time() - start:.0f} s, most own memory {top[0]} MiB")
    for f in case.findings.all():
        print(" ", f.severity, "|", f.title)
        if "summary" in f.tags:
            print("     not checked:", *[n for n in f.not_checked if "byte" in n or "large" in n], sep="\n       ")


if __name__ == "__main__":
    {"make": lambda a: make(*a), "split": lambda a: split(*a), "run": run}[sys.argv[1]](sys.argv[2:])
