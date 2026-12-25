"""LAB ONLY (reva-final-10, G5, Ubuntu VM): texts locked by openssl with DES, 3DES and AES in the ways without whole blocks, put into small C programs; does our search find them?
   python3 lab/oracle_hidden_des.py OUT-FOLDER"""
import base64
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, hidden_deep, strings  # noqa: E402

R = random.Random(5)
TEXTS = ("http://update.example.com/gate/check.php?id=1001", "powershell.exe -NoProfile -WindowStyle Hidden -Command Get-Date", "connect to the control server and wait for orders",
         "Software\\Microsoft\\Windows\\CurrentVersion\\Run")
WAYS = [(f"{c}-{m}", n, iv) for c, n, iv in (("des", 8, 8), ("des-ede3", 24, 8), ("aes-256", 32, 16)) for m in ("cfb", "cfb8", "ofb")] + [("aes-128-ctr", 16, 16)]
out = Path(sys.argv[1])
out.mkdir(exist_ok=True)
found, wrong = Counter(), 0
total = Counter()
for way, size, ivs in WAYS:
    for t, text in enumerate(TEXTS):
        for place in ("in front", "nearby"):
            key = "".join(R.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghkmnpqrstuvwxyz23456789") for _ in range(size))
            iv = "".join(R.choice("0123456789abcdefghijklmnopqrstuvwxyz") for _ in range(ivs))
            name = {"des-ede3-cfb8": "des-ede3-cfb8", "des-ede3-cfb": "des-ede3-cfb"}.get(way, way)
            run = subprocess.run(["openssl", "enc", f"-{name}", "-K", key.encode().hex(), "-iv", iv.encode().hex(), "-provider", "legacy", "-provider", "default"], input=text.encode(), capture_output=True)
            if run.returncode:
                print(way, run.stderr.decode()[:200])
                continue
            blob = base64.b64encode((iv.encode() if place == "in front" else b"") + run.stdout).decode()
            c = out / "p.c"
            c.write_text('#include <stdio.h>\nint main(int n,char**v){puts("%s");puts("%s");%sputs("Usage: tool [options] file");return n;}\n' % (key, blob, f'puts("{iv}");' if place == "nearby" else ""))
            exe = out / f"{way}-{t}-{place.replace(' ', '')}"
            subprocess.run(["gcc", "-O2", "-s", "-o", str(exe), str(c)], check=True)
            data = exe.read_bytes()
            got = hidden_deep.decode(data, elf.parse(data), strings.extract(data))
            texts = [x["text"] for x in got["found"]] if "found" in got else [x.get("decoded", x.get("text")) for x in got["texts"]]
            total[way, place] += 1
            found[way, place] += text in texts
            odd = [x for x in got["texts"] if x.get("decoded", x.get("text")) != text]
            wrong += len(odd)
            for x in odd[:1]:
                print("other", way, place, {k: str(v)[:70] for k, v in x.items()}) if wrong < 9 else None
            if text not in texts and t == 0:
                print("missed", way, place, texts[:2])
print({f"{w}, start value {p}": f"{found[w, p]} of {n}" for (w, p), n in total.items()})
print("found", sum(found.values()), "of", sum(total.values()), "| other texts:", wrong)
