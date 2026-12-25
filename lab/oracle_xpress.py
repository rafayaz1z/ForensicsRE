"""Lab only (Windows): Windows' own compressor and decompressor (ntdll) against forensicsre/engines/windows/xpress.py.

    py -3.14 lab/oracle_xpress.py [folder with .pf files]        compare
    py -3.14 lab/oracle_xpress.py --vectors                      print small test vectors made by Windows
"""
import base64
import ctypes
import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
NT, FORMAT = ctypes.WinDLL("ntdll"), 4                     # 4: COMPRESSION_FORMAT_XPRESS_HUFF


def workspace():
    a, b = ctypes.c_ulong(), ctypes.c_ulong()
    assert NT.RtlGetCompressionWorkSpaceSize(FORMAT, ctypes.byref(a), ctypes.byref(b)) == 0
    return ctypes.create_string_buffer(max(a.value, b.value))


def compress(data):
    out, size = ctypes.create_string_buffer(len(data) * 2 + 4096), ctypes.c_ulong()
    status = NT.RtlCompressBuffer(FORMAT, data, len(data), out, len(out), 4096, ctypes.byref(size), workspace())
    assert status == 0, hex(status & 0xFFFFFFFF)
    return out.raw[:size.value]


def decompress(data, size):
    out, got = ctypes.create_string_buffer(size), ctypes.c_ulong()
    status = NT.RtlDecompressBufferEx(FORMAT, out, size, data, len(data), ctypes.byref(got), workspace())
    assert status == 0, hex(status & 0xFFFFFFFF)
    return out.raw[:got.value]


def samples():
    r = random.Random(1)
    words = [bytes(r.choices(range(97, 123), k=r.randint(2, 9))) for _ in range(300)]
    for n in (300, 1000, 5000, 65535, 65536, 65537, 70000, 140000, 400000):
        yield f"words {n}", b" ".join(r.choices(words, k=n // 3))[:n]
        yield f"random {n}", r.randbytes(n)
        yield f"zeros {n}", bytes(n)
        yield f"utf16 {n}", ("\\VOLUME{01dd8e87}\\WINDOWS\\SYSTEM32\\" * (n // 60 + 1)).encode("utf-16-le")[:n]
    for i in range(300):
        n = r.randint(300, 9000)
        yield f"mix {i}", b"".join(r.choice((r.randbytes(5), b"\0" * r.randint(1, 600), r.choice(words))) for _ in range(n))[:n]


def main():
    if "--vectors" in sys.argv:
        for data in (bytes(range(97, 123)) * 12, b"abc" * 30000, b"\0" * 70000 + bytes(range(256))):
            print(len(data), base64.b64encode(compress(data)).decode())
        return
    from forensicsre.engines.windows import xpress
    good = bad = 0
    for name, data in samples():
        ok = xpress.decompress(compress(data), len(data)) == data
        good, bad = good + ok, bad + (not ok)
        if not ok:
            print("DIFFERENT", name)
    print(f"buffers compressed by Windows: {good} equal, {bad} different")
    for p in sorted(Path(sys.argv[1]).glob("*.pf")) if len(sys.argv) > 1 else []:
        raw = p.read_bytes()
        size = struct.unpack_from("<I", raw, 4)[0]
        print(p.name, size, "equal" if xpress.decompress(raw[8:], size) == decompress(raw[8:], size) else "DIFFERENT")


if __name__ == "__main__":
    main()
