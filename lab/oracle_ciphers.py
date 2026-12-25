"""LAB ONLY: our ciphers (forensicsre/engines/ciphers.py) against NIST's validation files and against OpenSSL.

    py -3.14 lab/oracle_ciphers.py nist FOLDER       FOLDER holds the unpacked KAT_AES, aesmmt, gcmtestvectors, KAT_TDES, tdesmmt (.rsp files)
    python3 lab/oracle_ciphers.py openssl            random data against the cryptography package and the openssl program (Ubuntu VM)
"""
import os
import random
import re
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines import ciphers as c  # noqa: E402

H = bytes.fromhex


def cases(path):
    group, row, way = {}, {}, ""
    for line in path.read_text().splitlines() + [""]:
        line = line.strip()
        if m := re.fullmatch(r"\[(\w+)(?: = (\d+))?\]", line):
            if m[2]:
                group[m[1]] = int(m[2])
            else:
                way = m[1]
        elif line == "FAIL":
            row["FAIL"] = ""
        elif " =" in line:
            k, _, v = line.partition(" =")
            row[k.strip()] = v.strip()
        elif not line and len(row) > 1:
            yield way, row
            row = {}


def one(job):
    path, part, parts = job
    good = bad = 0
    mode = re.search(r"CBC(?!I)|ECB|CFB128|CFB8|CFB1(?!\d)|OFB(?!I)", path.name)
    for i, (way, r) in enumerate(cases(path)):
        if i % parts != part:
            continue
        if path.name.startswith("gcm"):
            out = c.gcm_decrypt(c.AES(H(r["Key"])), H(r["IV"]), H(r["CT"]), H(r["Tag"]), H(r["AAD"]))
            ok = out is None if "FAIL" in r else out == H(r["PT"])
            if "Enc" in path.name:
                e, t = c.gcm_encrypt(c.AES(H(r["Key"])), H(r["IV"]), H(r["PT"]), H(r["AAD"]))
                ok = ok and e == H(r["CT"]) and t.hex().startswith(r["Tag"])
        else:
            des = path.name.startswith("T")
            key = r.get("KEY") or (r["KEYs"] * 3 if "KEYs" in r else r["KEY1"] + r["KEY2"] + r["KEY3"])
            x, iv = (c.DES if des else c.AES)(H(key)), H(r.get("IV", ""))
            if mode[0] == "CFB1":                                           # rx-13: these files give bits as the letters 0 and 1
                ok = c.cfb1_bits(x, iv, r["PLAINTEXT"]) == r["CIPHERTEXT"] and c.cfb1_bits(x, iv, r["CIPHERTEXT"], True) == r["PLAINTEXT"]
                good, bad = good + ok, bad + (not ok)
                continue
            p, e = H(r["PLAINTEXT"]), H(r["CIPHERTEXT"])
            enc, dec = {"CFB8": (lambda: c.cfb8_encrypt(x, iv, p), lambda: c.cfb8_decrypt(x, iv, e)),"ECB": (lambda: x.encrypt(p), lambda: x.decrypt(e)), "CBC": (lambda: c.cbc_encrypt(x, iv, p), lambda: c.cbc_decrypt(x, iv, e)),
                        "CFB128": (lambda: c.cfb_encrypt(x, iv, p), lambda: c.cfb_decrypt(x, iv, e)), "OFB": (lambda: c.ofb(x, iv, p), lambda: c.ofb(x, iv, e))}[mode[0]]
            ok = enc() == e and dec() == p
        good, bad = good + ok, bad + (not ok)
    return path.name, good, bad


def nist(folder):
    want = re.compile(r"(ECB|CBC|CFB128|CFB8|CFB1|OFB)[A-Z].*\.rsp|T(ECB|CBC|OFB|CFB8|CFB1)(?!I)[a-zA-Z].*\.rsp|gcm.*\.rsp")
    files = sorted((p for p in Path(folder).rglob("*.rsp") if want.fullmatch(p.name)), key=lambda p: -p.stat().st_size)
    total = {}
    jobs = [(p, i, n) for p in files for n in [4 if p.stat().st_size > 1 << 20 else 1] for i in range(n)]
    with ProcessPoolExecutor(12) as ex:
        for (_, part, _), (name, good, bad) in zip(jobs, ex.map(one, jobs)):
            kind = "AES-GCM" if name.startswith("gcm") else "3DES/DES" if name.startswith("T") else "AES"
            t = total.setdefault(kind, [0, 0, 0])
            t[0], t[1], t[2] = t[0] + (part == 0), t[1] + good, t[2] + bad
            if bad:
                print("DIFFERENT", name, bad)
    for kind, (n, good, bad) in sorted(total.items()):
        print(f"{kind}: {n} files, {good} cases equal, {bad} different")


def openssl():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms as a, modes as m
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    rnd, score = random.Random(20261220), {}

    def count(name, ok):
        s = score.setdefault(name, [0, 0])
        s[not ok] += 1

    def enc(alg, mode, data):
        e = Cipher(alg, mode).encryptor()
        return e.update(data) + e.finalize()
    for i in range(400):
        key, iv, n = os.urandom(rnd.choice((16, 24, 32))), os.urandom(16), rnd.randrange(0, 3000)
        data, full = os.urandom(n), os.urandom(n & ~15)
        x = c.AES(key)
        count("AES-ECB", x.decrypt(enc(a.AES(key), m.ECB(), full)) == full)
        count("AES-CBC", c.cbc_decrypt(x, iv, enc(a.AES(key), m.CBC(iv), full)) == full)
        count("AES-CTR", c.ctr(x, iv, enc(a.AES(key), m.CTR(iv), data)) == data)
        g = AESGCM(key).encrypt(iv[:12], data, iv)
        count("AES-GCM", c.gcm_decrypt(x, iv[:12], g[:-16], g[-16:], iv) == data)
        k32 = os.urandom(32)
        count("ChaCha20", c.chacha20(k32, iv[4:], data, int.from_bytes(iv[:4], "little") & 0xFFFF) ==
              enc(a.ChaCha20(k32, (int.from_bytes(iv[:4], "little") & 0xFFFF).to_bytes(4, "little") + iv[4:]), None, data))
        g = ChaCha20Poly1305(k32).encrypt(iv[:12], data, iv)
        count("ChaCha20-Poly1305", c.chacha20_poly1305_decrypt(k32, iv[:12], g[:-16], g[-16:], iv) == data)
        k3 = os.urandom(24)
        count("3DES-CBC", c.cbc_decrypt(c.DES(k3), iv[:8], enc(TripleDES(k3), m.CBC(iv[:8]), full)) == full)
    for i in range(60):
        data, iv = os.urandom(8 * rnd.randrange(1, 200)), os.urandom(8)
        for name, key, ours in (("rc2-cbc", os.urandom(16), lambda k: c.RC2(k)), ("rc2-40-cbc", os.urandom(5), lambda k: c.RC2(k, 40)),
                                ("rc2-64-cbc", os.urandom(8), lambda k: c.RC2(k, 64)), ("des-cbc", os.urandom(8), lambda k: c.DES(k))):
            p = subprocess.run(["openssl", "enc", "-" + name, "-provider", "legacy", "-provider", "default", "-K", key.hex(), "-iv", iv.hex(), "-nopad"],
                               input=data, capture_output=True)
            if p.returncode:
                print(name, p.stderr.decode()[:300])
            count(name, c.cbc_decrypt(ours(key), iv, p.stdout) == data)
    for name, (good, bad) in score.items():
        print(f"{name}: {good} equal, {bad} different")


if __name__ == "__main__":
    nist(sys.argv[2]) if sys.argv[1] == "nist" else openssl()
