"""LAB ONLY (rx-02): plants texts in compiled C programs, encrypted by the cryptography package (OpenSSL), and counts what hidden_deep.py finds.
   python3 lab/oracle_hidden_deep.py NEWFOLDER [PER_KIND]        (Ubuntu VM; needs gcc, libcrypto, python3-cryptography)"""
import base64
import hashlib
import os
import random
import subprocess
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4, TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms as a, modes as m  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402
from forensicsre.engines.binary import elf, hidden, hidden_deep, hidden_more, strings  # noqa: E402

rnd = random.Random(41)
WORDS = """account after again answer because before behind bridge bring brother carry change clean close coffee country delete document door early
evening every file folder friday garden green house inside island key kitchen letter list machine market meeting message money morning mountain
never nobody number office open other paper password people picture please quiet report river school send server shadow silver sister small
station street summer system table tell ticket tomorrow train travel under update upload village wait water window winter word yellow""".split()
KINDS = ["b64 AES-128-CBC, key as text, start value in front", "b64 AES-256-CBC, key as text, start value as text", "hex AES-256-ECB, key in hex", "b64 AES-256-CBC, SHA-256 of a password",
         "b64 AES-GCM", "b64 ChaCha20-Poly1305", "b64 AES-CTR", "b64 3DES-CBC", "b64 RC4", "raw AES-128-CBC", "raw AES-256-CBC", "raw AES-128-ECB", "raw AES-256-CBC on the stack",
         "b64 XOR 1", "b64 XOR 5", "b64 b64", "b64 XOR b64 AES", "gzip b64", "raw XOR 1", "raw XOR 4", "raw XOR 1 UTF-16"]


def text():
    s = " ".join(rnd.choice(WORDS) for _ in range(rnd.randrange(5, 14)))
    return rnd.choice([s, s.capitalize() + ".", "http://" + rnd.choice(WORDS) + ".example/" + "/".join(s.split()[:4]), s + " " + str(rnd.randrange(1000))])


def enc(alg, mode, data):
    e = Cipher(alg, mode).encryptor()
    return e.update(data) + e.finalize()


def make(kind, t):
    raw = t.encode()
    size = 8 if "3DES" in kind else 16
    full = raw + bytes([size - len(raw) % size]) * (size - len(raw) % size)
    iv, word = os.urandom(16), "".join(rnd.choice("abcdefghijkmnpqrstuvwxyzABCDEFGH23456789!_") for _ in range(32))
    b = lambda x: base64.b64encode(x).decode()                                            # noqa: E731
    key = os.urandom(32 if "256" in kind else 16)
    xor = lambda x, k: bytes(c ^ k[i % len(k)] for i, c in enumerate(x))                  # noqa: E731
    if kind.startswith("raw AES"):
        e = enc(a.AES(key), m.ECB() if "ECB" in kind else m.CBC(iv), full)
        return [], [("key", key), ("iv", iv), ("secret", e)] if "ECB" not in kind else [("key", key), ("secret", e)]
    if kind.startswith("raw XOR"):
        k = os.urandom(4 if "4" in kind else 1)
        k = k if all(k) else b"\x91\x42\x87\xe3"[:len(k)]                                  # a zero in the key hides nothing
        return [], [("secret", xor((t + " " + text()).encode() if "4" in kind else t.encode("utf-16-le") if "16" in kind else raw, k))]
    return {"b64 AES-128-CBC, key as text, start value in front": lambda: [b(iv + enc(a.AES(word[:16].encode()), m.CBC(iv), full)), word[:16]],
            "b64 AES-256-CBC, key as text, start value as text": lambda: [b(enc(a.AES(word.encode()), m.CBC(word[::-1][:16].encode()), full)), word, word[::-1][:16]],
            "hex AES-256-ECB, key in hex": lambda: [enc(a.AES(key), m.ECB(), full).hex(), key.hex()],
            "b64 AES-256-CBC, SHA-256 of a password": lambda: [b(iv + enc(a.AES(hashlib.sha256(word[:11].encode()).digest()), m.CBC(iv), full)), word[:11]],
            "b64 AES-GCM": lambda: [b(iv[:12] + AESGCM(word.encode()).encrypt(iv[:12], raw, None)), word],
            "b64 ChaCha20-Poly1305": lambda: [b(iv[:12] + ChaCha20Poly1305(word.encode()).encrypt(iv[:12], raw, None)), word],
            "b64 AES-CTR": lambda: [b(iv + enc(a.AES(word[:16].encode()), m.CTR(iv), raw)), word[:16]],
            "b64 3DES-CBC": lambda: [b(enc(TripleDES(word[:24].encode()), m.CBC(word[24:].encode()), full)), word[:24], word[24:]],
            "b64 RC4": lambda: [b(enc(ARC4(word[:16].encode()), None, raw)), word[:16]],
            "b64 XOR 1": lambda: [b(xor(raw, iv[:1]))], "b64 XOR 5": lambda: [b(xor((t + " " + text()).encode(), iv[:5]))], "b64 b64": lambda: [b(b(raw).encode())],
            "b64 XOR b64 AES": lambda: [b(xor(b(enc(a.AES(word[:16].encode()), m.CBC(bytes(16)), full)).encode(), iv[:1])), word[:16]],
            "gzip b64": lambda: [b(__import__("gzip").compress(b(raw).encode()))]}[kind](), []


def build(job):
    folder, n, kind, t, texts, arrays = job
    stack = "stack" in kind
    lines = ["#include <stdio.h>", "#include <string.h>", "#include <openssl/evp.h>"]
    lines += [f"static const char *s{i} = \"{x}\";" for i, x in enumerate(texts)] + ["static const char *more[] = {\"usage: %s file\", \"cannot open %s\", \"finished after %d seconds\"};"]
    decl = [f"{'' if stack else 'static const '}unsigned char {name}[{len(x)}] = {{{','.join(map(str, x))}}};" for name, x in arrays]
    lines += [] if stack else decl
    lines += ["int main(int c, char **v) {", *(decl if stack else []), "unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();"]
    lines += [f"puts(s{i});" for i in range(len(texts))] + [f"fwrite({name}, 1, sizeof {name}, stdout);" for name, _ in arrays]
    lines += ["if (c > 5) EVP_DecryptUpdate(x, out, &n, (unsigned char *)v[1], c);", "printf(more[c % 3], v[0]); return out[c] + n; }"]
    src = Path(folder) / f"p{n}.c"
    src.write_text("\n".join(lines))
    p = subprocess.run(["gcc", "-O2" if n % 2 else "-O0", "-s", "-o", str(src)[:-2], str(src), "-lcrypto"], capture_output=True, text=True)
    if p.returncode:
        return kind, "not built", p.stderr[:300]
    data = Path(str(src)[:-2]).read_bytes()
    res = hidden_deep.decode(data, elf.parse(data), strings.extract(data))
    got = [x["decoded"] for x in res["texts"]]
    older = [x["decoded"] for x in hidden.decode(data, strings.extract(data))["xor"] + hidden_more.decode(data, elf.parse(data))["texts"]]
    state = "found" if any(t in g or g in t and len(g) > 0.95 * len(t) for g in got) else "found by the older search" if any(t in g for g in older) else "part" if any(g in t or t[16:40] in g for g in got) else "missed"
    wrong = [g for g in got if not (t in g or g in t or t[16:30] in g)]
    return kind, state, wrong


if __name__ == "__main__":
    folder, per = Path(sys.argv[1]), int((sys.argv[2:] or [20])[0])
    folder.mkdir()
    jobs = []
    for kind in KINDS:
        for _ in range(per):
            t = text()
            jobs.append((str(folder), len(jobs), kind, t, *make(kind, t)))
    table, wrong = {k: Counter() for k in KINDS}, []
    with ProcessPoolExecutor(os.cpu_count()) as ex:
        for kind, state, more in ex.map(build, jobs):
            table[kind][state] += 1
            if more:
                wrong.append((kind, more))
    for kind, c in table.items():
        print(f"{kind}: {c['found']} of {sum(c.values())} found" + "".join(f", {v} {k}" for k, v in c.items() if k != "found"))
    print("texts that were not planted:", len(wrong), wrong[:5])
