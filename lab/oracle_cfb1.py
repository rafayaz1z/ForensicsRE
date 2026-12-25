"""LAB ONLY (rx-15): AES-CFB1 (with CFB8 and CFB beside it) against OpenSSL, byte for byte and in the hidden-text search.

Cases: lab/cfb1_cases.sh (Git bash or the Ubuntu VM) lets OpenSSL encrypt random readable texts with random keys and start
values: one line per case: mode bits key iv plain_hex cipher_hex.
1. Our encrypt gives OpenSSL's bytes, our decrypt gives the text back.
2. Search: each case written into a small data area the way programs hold it (base64 of the start value and the cipher text,
   the key as hex text), and once with the start value as its own base64 text nearby (rx-15): the search must find the text.
    py -3.14 lab/oracle_cfb1.py CASES [--search N]
"""
import base64
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines import ciphers as c  # noqa: E402
from forensicsre.engines.binary import hidden_deep as deep, strings  # noqa: E402

FUN = {"cfb1": (c.cfb1_encrypt, c.cfb1_decrypt), "cfb8": (c.cfb8_encrypt, c.cfb8_decrypt), "cfb": (c.cfb_encrypt, c.cfb_decrypt)}


def area(*items):
    return b"\0\0\0\0".join([b"Usage: tool [options]", *items, b"Error: cannot open file %s", b"done"]) + bytes(8)


def found(data, text):
    got = deep.decode(data, {"ok": False}, strings.extract(data))
    return [x for x in got["texts"] if x["decoded"] == text]


def main():
    cases = [line.split() for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
    search = int(sys.argv[sys.argv.index("--search") + 1]) if "--search" in sys.argv else 0
    bytes_ok, counts, seen = {}, {}, {}
    for mode, bits, key, iv, plain, cipher in cases:
        key, iv, plain, cipher = (bytes.fromhex(x) for x in (key, iv, plain, cipher))
        enc, dec = FUN[mode]
        aes = c.AES(key)
        ok = enc(aes, iv, plain) == cipher and dec(aes, iv, cipher) == plain
        name = f"AES-{bits}-{mode.upper()}"
        counts[name] = counts.get(name, 0) + 1
        bytes_ok[name] = bytes_ok.get(name, 0) + ok
        if search and seen.get(mode, 0) < search and len(plain) >= 24:
            seen[mode] = seen.get(mode, 0) + 1
            t0 = time.perf_counter()
            front = found(area(base64.b64encode(iv + cipher), key.hex().encode()), plain.decode())
            near = found(area(base64.b64encode(cipher), key.hex().encode(), base64.b64encode(iv)), plain.decode())
            took = time.perf_counter() - t0
            want = "AES-" + bits + "-" + mode.upper()
            r = (any(want in x["method"] for x in front), any(want in x["method"] for x in near))
            print(f"search {want:15} start value in front: {'found' if r[0] else 'NOT found'}; start value nearby: {'found' if r[1] else 'NOT found'} ({took:.2f} s)")
    for name in sorted(counts):
        print(f"{name}: our bytes equal to OpenSSL and back to the text {bytes_ok[name]}/{counts[name]}")
    print(f"all: {sum(bytes_ok.values())}/{sum(counts.values())}")


if __name__ == "__main__":
    main()
