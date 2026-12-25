"""LAB ONLY (Ubuntu VM, rx-10): v4 signatures and split packages compared with apksigner, aapt2 and aapt.   python3 lab/oracle_android_set.py FOLDER_OF_make_split_app [CHANGES]"""
import io
import random
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forensicsre.engines.binary import android, android_set, apksig, elf  # noqa: E402

BOX = Path(sys.argv[1])
CHANGES = int(sys.argv[2]) if len(sys.argv) > 2 else 120


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace")


def ours(data, side):
    """Does everything fit, and which schemes were read?"""
    r = apksig.read(data, side)
    flags = [x["fits"] for s in r["signers"] for x in s["content"] + s["signature"]] + [s["key_fits"] for s in r["signers"]] + [s["history"]["fits"] for s in r["signers"] if s.get("history")]
    return bool(r["ok"] and flags and all(f is True for f in flags) and any(s["scheme"] == "v4" for s in r["signers"])), r


def theirs(apk, side):
    out = run("apksigner", "verify", "-v", "--min-sdk-version", "24", "--v4-signature-file", str(side), str(apk))
    return out.returncode == 0 and "v4 scheme (APK Signature Scheme v4): true" in out.stdout, out.stdout + out.stderr


same = differ = 0
files = [p for p in sorted(BOX.glob("*.apk")) if Path(str(p) + ".idsig").exists()]
for p in files:
    a, b = ours(p.read_bytes(), Path(str(p) + ".idsig").read_bytes())[0], theirs(p, str(p) + ".idsig")[0]
    same, differ = same + (a == b), differ + (a != b)
    print(f"{p.name}: ours {a}, apksigner {b}")
print(f"signed packages: {same} the same, {differ} different")
rng, counts = random.Random(10), {}
with tempfile.TemporaryDirectory() as t:
    for i in range(CHANGES):
        p = files[i % len(files)]
        data, side = bytearray(p.read_bytes()), bytearray(Path(str(p) + ".idsig").read_bytes())
        if i % 3 == 0:
            what, at = "package", rng.randrange(len(data))
            data[at] ^= 1 << rng.randrange(8)
        elif i % 3 == 1:                                                  # the hashing and signing information in front
            what, at = "signature file", rng.randrange(min(len(side), 1500))
            side[at] ^= 1 << rng.randrange(8)
        else:
            what, side, at = "signature file of another package", bytearray(Path(str(files[(i + 5) % len(files)]) + ".idsig").read_bytes()), 0
        apk, sig = Path(t) / "x.apk", Path(t) / "x.apk.idsig"
        apk.write_bytes(data)
        sig.write_bytes(side)
        a, b = ours(bytes(data), bytes(side))[0], theirs(apk, sig)
        key = (what, a, b[0])
        counts[key] = counts.get(key, 0) + 1
        if a != b[0]:
            print("DIFFERENT", p.name, what, at, "ours", a, "apksigner", b[0], b[1][:200].replace("\n", " | "))
for (what, a, b), n in sorted(counts.items()):
    print(f"changed {what}: ours fits={a}, apksigner fits={b}: {n}")
good = bad = 0
for p in sorted(BOX.glob("*.apk")):
    if p.name in ("proto.apk",):
        continue
    text = run("aapt", "dump", "badging", str(p)).stdout + run("aapt2", "dump", "badging", str(p)).stdout
    tree = run("aapt2", "dump", "xmltree", "--file", "AndroidManifest.xml", str(p)).stdout
    piece = android_set.read(p.read_bytes())["pieces"][0]
    f = piece["facts"]
    want = (re.search(r"package: name='([^']*)'", text), re.search(r"versionCode='([^']*)'", text), re.search(r'A: split="([^"]*)"', tree))
    want = tuple(m[1] if m else None for m in want)
    abis = re.search(r"native-code: (.*)", text)
    check = [(f["package"], want[0]), (f["code"], want[1]), (f["split"], want[2]), (sorted({x["abi"] for x in piece["libraries"]}), sorted(set(re.findall(r"'([^']+)'", abis[1]))) if abis else [])]
    for a, b in check:
        good, bad = good + (a == b), bad + (a != b)
        if a != b:
            print("DIFFERENT", p.name, a, b)
print(f"package, version code, split name and processors as aapt: {good} the same, {bad} different")
with zipfile.ZipFile(BOX / "app.aab") as z, zipfile.ZipFile(BOX / "whole-u.apk") as w:
    plain = lambda rows: [(d, n, {k: v for k, v in r.items()}) for d, n, r, _ in rows if n != "#text"]
    a, b = plain(android_set.xml(z.read("base/manifest/AndroidManifest.xml"))), plain(android.xml(w.read("AndroidManifest.xml")))
    print("manifest of the bundle against the binary form:", "the same" if a == b else [(x, y) for x, y in zip(a, b) if x != y][:5])
good = bad = 0
for so in sorted(BOX.glob("lib/*/*.so")):
    data = so.read_bytes()
    e = elf.parse(data)
    syms = {m[1] for m in re.finditer(r"\sFUNC\s.*\s(\w+)$", run("readelf", "-W", "--dyn-syms", str(so)).stdout, re.M)}
    ok = {x["name"] for x in e["exports"]} == syms
    good, bad = good + ok, bad + (not ok)
heads = run("bash", "-c", f"cd {BOX} && mkdir -p heads && javac -source 8 -target 8 -h heads -d heads java/org/lab/lantern/Calc.java")
names = set(re.findall(r"JNICALL (Java_\w+)", "".join(p.read_text() for p in (BOX / "heads").glob("*.h"))))
made = {n for owner, m, proto in (("Lorg/lab/lantern/Calc;", "add", "(II)I"), ("Lorg/lab/lantern/Calc;", "mixUp", "(Ljava/lang/String;[I)I"), ("Lorg/lab/lantern/Calc;", "twice", "(I)I"),
                                  ("Lorg/lab/lantern/Calc;", "twice", "(II)I"), ("Lorg/lab/lantern/Calc;", "later", "(I)I")) for n in android_set.entry_names(owner, m, proto)}
print(f"exported names as readelf: {good} libraries the same, {bad} different; names that javac -h makes: {len(names)}, all among ours: {names <= made}")
