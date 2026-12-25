"""LAB ONLY (Windows): compare our certificate chain (certchain.py) with Windows' own signature check.

Step 1 (this script, "ours"): pick random signed programs (embedded signature) and write our result per file.
Step 2 (lab/oracle_signer_chain.ps1): Windows: Get-AuthenticodeSignature (status, signer thumbprint) and an X509Chain
         built from the signer certificate (revocation off, downloads off).
Step 3 (this script, "compare"): signer thumbprint, chain thumbprints (ours as far as the file goes), and our
         link results against Windows' status. Read only.
    py -3.14 lab/oracle_signer_chain.py ours OUT.jsonl [--limit N] [--seed S]
    powershell -File lab/oracle_signer_chain.ps1 OUT.jsonl WIN.jsonl
    py -3.14 lab/oracle_signer_chain.py compare OUT.jsonl WIN.jsonl REPORT.txt
"""
import json
import os
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import certchain, pe  # noqa: E402

DIRS = [r"C:\Program Files", r"C:\Program Files (x86)", r"C:\Windows\System32", r"C:\Windows\SysWOW64"]


def ours(out, limit, seed):
    files = [os.path.join(r, f) for d in DIRS for r, _d, fs in os.walk(d) for f in fs
             if f.lower().endswith((".exe", ".dll", ".sys", ".ocx"))]
    random.Random(seed).shuffle(files)
    n = 0
    with open(out, "x", encoding="utf-8") as fh:
        for path in files:
            if n >= limit:
                break
            try:
                if os.path.getsize(path) > 64 << 20:
                    continue
                data = Path(path).read_bytes()
            except OSError:
                continue
            parsed = pe.parse(data)
            if not (parsed.get("ok") and (parsed.get("certificate") or {}).get("present")):
                continue
            r = certchain.read(data, parsed)
            n += 1
            fh.write(json.dumps({"path": path, "ok": r["ok"], "error": r["error"],
                                 "signer": r["signer"] and r["signer"]["thumbprint_sha1"],
                                 "chain": [c["thumbprint_sha1"] for c in r["chain"]],
                                 "links": [c["link"] for c in r["chain"]], "signer_signature": r["signer_signature"],
                                 "self_signed_end": r["ends_at_self_signed"]}) + "\n")
    print(f"signed files written: {n}")


def compare(ours_file, win_file, report):
    a = {j["path"]: j for j in map(json.loads, open(ours_file, encoding="utf-8"))}
    b = {j["path"]: j for j in map(json.loads, open(win_file, encoding="utf-8-sig"))}
    c, lines = Counter(), []
    for path, o in a.items():
        w = b.get(path)
        if not w:
            continue
        c["files"] += 1
        c[f"windows status {w['status']}"] += 1
        if not o["ok"]:
            c["ours could not parse"] += 1
            lines.append(f"OURS NOT READ {path}: {o['error']} | Windows {w['status']}")
            continue
        if not w.get("signer"):
            c["windows gave no signer"] += 1
            continue
        c["signer compared"] += 1
        if o["signer"] == w["signer"].lower():
            c["signer thumbprint equal"] += 1
        else:
            lines.append(f"SIGNER {path}: ours {o['signer']} Windows {w['signer']}")
        wc = [t.lower() for t in w.get("chain") or []]
        if wc:
            c["chain compared"] += 1
            same = o["chain"] == wc[:len(o["chain"])]
            c["chain equal as far as the file goes" if same else "chain different"] += 1
            if not same:
                lines.append(f"CHAIN {path}: ours {o['chain']} Windows {wc}")
            if len(o["chain"]) < len(wc):
                c["file stops before Windows' root (Windows took the rest from its store)"] += 1
        c[f"our signer signature: {o['signer_signature']}"] += 1
        for link in o["links"]:
            c[f"our link: {link}"] += 1
        if w["status"] == "Valid" and any(l.startswith(("signature does not", "self-signed, sig")) for l in o["links"]):
            lines.append(f"LINK FAILS BUT WINDOWS VALID {path}: {o['links']}")
            c["our link failed where Windows says Valid"] += 1
    text = "\n".join(f"{k}: {v}" for k, v in sorted(c.items())) + "\n\nDetails:\n" + "\n".join(lines[:200]) + "\n"
    Path(report).write_text(text, encoding="utf-8")
    print(text[:3000])


if __name__ == "__main__":
    if sys.argv[1] == "ours":
        lim = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else 600
        sd = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 4
        ours(sys.argv[2], lim, sd)
    else:
        compare(sys.argv[2], sys.argv[3], sys.argv[4])
