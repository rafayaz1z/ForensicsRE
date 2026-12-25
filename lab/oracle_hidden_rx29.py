"""LAB ONLY (rx-29): plants hidden texts whose KEY IS BUILT BY CODE, and SHORT XOR texts, in compiled C programs, and counts what the
hidden-text search finds. Encryption by the cryptography package (OpenSSL), not by our own ciphers. Nothing that is built is run.
   python3 lab/oracle_hidden_rx29.py NEWFOLDER [PER_KIND]        (Ubuntu VM; needs gcc, libcrypto, python3-cryptography)
Half of each kind is built with -O2, half with -O0; all stripped (-s)."""
import os
import random
import subprocess
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms as a, modes as m  # noqa: E402
from forensicsre.engines.binary import elf, hidden, hidden_deep, hidden_more, strings  # noqa: E402

rnd = random.Random(29)
WORDS = """account after again answer because before behind bridge bring brother carry change clean close coffee country delete document door early
evening every file folder friday garden green house inside island key kitchen letter list machine market meeting message money morning mountain
never nobody number office open other paper password people picture please quiet report river school send server shadow silver sister small""".split()
SHORT = ["VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "LoadLibraryA", "GetProcAddress", "WinExec", "ShellExecuteW",
         "RegSetValueExA", "InternetOpenA", "InternetReadFile", "URLDownloadToFileA", "kernel32.dll", "advapi32.dll", "wininet.dll", "ntdll.dll",
         "cmd.exe /c whoami", "powershell -nop", "rundll32.exe", "schtasks /create", "http://10.0.0.5/a", "IsDebuggerPresent", "OpenProcess"]
KINDS = ["AES-128-CBC, key written by code, start value and text in the data", "AES-256-ECB, key written by code, text in the data",
         "AES-128-CBC, key and start value written by code, text in the data",
         "short XOR 1, key in the decoding loop", "short XOR 4, key written by code", "short XOR 1, key from outside the program"]


def text():
    s = " ".join(rnd.choice(WORDS) for _ in range(rnd.randrange(5, 14)))
    return rnd.choice([s, s.capitalize() + ".", "http://" + rnd.choice(WORDS) + ".example/" + "/".join(s.split()[:4])])


def enc(alg, mode, data):
    e = Cipher(alg, mode).encryptor()
    return e.update(data) + e.finalize()


def make(kind):
    """(texts that must be found, C lines before main, C lines inside main)"""
    arr = lambda name, x, static=True: f"{'static const ' if static else ''}unsigned char {name}[{len(x)}] = {{{','.join(map(str, x))}}};"  # noqa: E731
    if kind.startswith("AES"):
        t = text()
        raw = t.encode()
        full = raw + bytes([16 - len(raw) % 16]) * (16 - len(raw) % 16)
        key, iv = os.urandom(32 if "256" in kind else 16), os.urandom(16)
        secret = enc(a.AES(key), m.ECB() if "ECB" in kind else m.CBC(iv), full)
        outside = [arr("secret", secret)] + ([arr("iv", iv)] if "CBC" in kind and "start value written" not in kind else [])
        inside = [arr("key", key, False)] + ([arr("iv", iv, False)] if "start value written" in kind else [])
        cipher = "EVP_aes_256_ecb()" if "ECB" in kind else "EVP_aes_128_cbc()"
        inside += [f"if (c > 5) {{ EVP_DecryptInit_ex(x, {cipher}, NULL, key, {'NULL' if 'ECB' in kind else 'iv'});"
                   " EVP_DecryptUpdate(x, out, &n, secret, sizeof secret); }"]
        return [t], outside, inside
    texts = rnd.sample(SHORT, 2)
    if "XOR 4" in kind:
        k = bytes(rnd.randrange(1, 256) for _ in range(4))
        outside = [arr(f"t{i}", bytes(b ^ k[j % 4] for j, b in enumerate(s.encode() + b"\0"))) for i, s in enumerate(texts)]
        outside.append("__attribute__((noinline)) static void dec(const unsigned char *s, int n, const unsigned char *k, char *o)"
                       " { for (int i = 0; i < n; i++) o[i] = s[i] ^ k[i % 4]; }")
        inside = [arr("k", k, False)] + [f"dec(t{i}, sizeof t{i}, k, out); puts((char *)out);" for i in range(2)]
        return texts, outside, inside
    k = rnd.randrange(1, 256)
    outside = [arr(f"t{i}", bytes(b ^ k for b in s.encode() + b"\0")) for i, s in enumerate(texts)]
    if "loop" in kind:
        outside.append("__attribute__((noinline)) static void dec(const unsigned char *s, int n, char *o)"
                       f" {{ for (int i = 0; i < n; i++) o[i] = s[i] ^ {k}; }}")
        inside = [f"dec(t{i}, sizeof t{i}, (char *)out); puts((char *)out);" for i in range(2)]
    else:
        outside.append("__attribute__((noinline)) static void dec(const unsigned char *s, int n, int k, char *o)"
                       " { for (int i = 0; i < n; i++) o[i] = s[i] ^ k; }")
        inside = [f"dec(t{i}, sizeof t{i}, atoi(v[1]), (char *)out); puts((char *)out);" for i in range(2)]
    return texts, outside, inside


def build(job):
    folder, n, kind, texts, outside, inside = job
    lines = ["#include <stdio.h>", "#include <stdlib.h>", "#include <string.h>", "#include <openssl/evp.h>", *outside,
             "static const char *more[] = {\"usage: %s file\", \"cannot open %s\", \"finished after %d seconds\"};",
             "int main(int c, char **v) {", "unsigned char out[4096]; int n = 0; EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();", *inside,
             "printf(more[c % 3], v[0]); return out[c] + n; }"]
    src = Path(folder) / f"p{n}.c"
    src.write_text("\n".join(lines))
    p = subprocess.run(["gcc", "-O2" if (n // len(KINDS) + n) % 2 else "-O0", "-s", "-o", str(src)[:-2], str(src), "-lcrypto"], capture_output=True, text=True)
    if p.returncode:
        return kind, [("not built", p.stderr[:300])], []
    data = Path(str(src)[:-2]).read_bytes()
    found = strings.extract(data)
    res = hidden_deep.decode(data, elf.parse(data), found)
    got = [x["decoded"] for x in res["texts"]]
    older = [x["decoded"] for x in hidden.decode(data, found)["xor"] + hidden_more.decode(data, elf.parse(data))["texts"]]
    states = []
    for t in texts:
        states.append(("found" if any(t == g.rstrip("\0") or t in g and len(g) < 2 * len(t) + 8 for g in got)
                       else "found by the older search" if any(t in g for g in older) else "missed", t))
    wrong = [g for g in got if not any(t in g or g in t for t in texts)]
    return kind, states, wrong


if __name__ == "__main__":
    folder, per = Path(sys.argv[1]), int((sys.argv[2:] or [20])[0])
    folder.mkdir()
    jobs = [(str(folder), i * len(KINDS) + j, kind, *make(kind)) for i in range(per) for j, kind in enumerate(KINDS)]
    table, wrong = {k: Counter() for k in KINDS}, []
    with ProcessPoolExecutor(os.cpu_count()) as ex:
        for kind, states, more in ex.map(build, jobs):
            for state, _t in states:
                table[kind][state] += 1
            if more:
                wrong.append((kind, more))
    for kind, c in table.items():
        print(f"{kind}: {c['found']} of {sum(c.values())} texts found" + "".join(f", {v} {k}" for k, v in c.items() if k != "found"))
    print("texts that were not planted:", len(wrong), wrong[:5])
