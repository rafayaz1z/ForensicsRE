"""LAB ONLY (reva-final-07, G67), in the Ubuntu VM: source stamps against apksigner, bundle signatures against jarsigner.
    python3 lab/oracle_source_stamp.py NEWFOLDER APP.apk APP.aab KEYS.jks ALIAS PASS STAMP.jks ALIAS PASS [CHANGES]"""
import random
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import apksig  # noqa: E402

out, apk, aab, ks, al, pw, ks2, al2, pw2 = sys.argv[1:10]
out, changes = Path(out), int(sys.argv[10]) if len(sys.argv) > 10 else 40
out.mkdir()
run = lambda *c: subprocess.run(c, capture_output=True, text=True, errors="replace")  # noqa: E731
rnd = random.Random(7)


def theirs(p):
    r = run("apksigner", "verify", "-v", "--min-sdk-version", "24", str(p))
    m = re.search(r"Verified for SourceStamp: (\w+)", r.stdout)
    return m and m[1] == "true", "Verified using v1 scheme (JAR signing): true" in r.stdout, r


def ours(data):
    s = apksig.read(data).get("stamp")
    if not s:
        return False
    return all(x["fits"] for x in s["schemes"]) and s["named"] is True and (s["history"] is None or s["history"]["fits"] is True)


same = total = 0
for v1, v2, v3 in ((0, 1, 0), (0, 0, 1), (0, 1, 1), (1, 1, 0), (1, 1, 1)):
    p = out / f"s-{v1}{v2}{v3}.apk"
    r = run("apksigner", "sign", "--ks", ks, "--ks-key-alias", al, "--ks-pass", "pass:" + pw, "--v1-signing-enabled", str(bool(v1)).lower(), "--v2-signing-enabled", str(bool(v2)).lower(), "--v3-signing-enabled", str(bool(v3)).lower(),
            "--v4-signing-enabled", "false", "--min-sdk-version", "24", "--stamp-signer", "--ks", ks2, "--ks-key-alias", al2, "--ks-pass", "pass:" + pw2, "--out", str(p), apk)
    if r.returncode:
        print("apksigner could not sign:", r.stderr[:300])
        continue
    data = p.read_bytes()
    t = theirs(p)
    stamp = apksig.read(data)["stamp"]
    print(p.name, "apksigner", t[0], "ours", ours(data), stamp and stamp["schemes"], stamp and stamp["time"])
    same, total = same + (bool(t[0]) == ours(data)), total + 1
    at = data.rfind(b"APK Sig Block 42") - 2600
    for i in range(changes):
        d = bytearray(data)
        k = rnd.randrange(max(0, at), data.rfind(b"APK Sig Block 42") - 8)
        d[k] ^= 1 << rnd.randrange(8)
        q = out / "changed.apk"
        q.write_bytes(d)
        t = theirs(q)
        total += 1
        good = bool(t[0]) == ours(bytes(d))
        same += good
        if not good:
            print("  DIFFERENT at", k - at, "apksigner", t[0], (t[2].stdout + t[2].stderr)[:160].replace("\n", " "), "| ours", {k: v for k, v in (apksig.read(bytes(d))["stamp"] or {}).items() if k != "certificate"}, apksig.read(bytes(d))["notes"])
print(f"{same} of {total} answers about the source stamp the same as apksigner")
b = out / "signed.aab"
r = run("jarsigner", "-keystore", ks, "-storepass", pw, "-signedjar", str(b), aab, al)
say = lambda p: "jar verified." in run("jarsigner", "-verify", str(p)).stdout  # noqa: E731
fits = lambda d: (lambda r: r["ok"] and bool(r["signers"]) and all(x["fits"] is True for s in r["signers"] for x in s["content"] + s["signature"]))(apksig.bundle(d))  # noqa: E731
data = b.read_bytes()
print("bundle: jarsigner", say(b), "ours", fits(data), apksig.bundle_finding(apksig.bundle(data))["title"], "| unsigned:", say(aab), fits(Path(aab).read_bytes()))
