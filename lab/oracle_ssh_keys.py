"""LAB ONLY (vx-08, in the Ubuntu VM): host keys of our own SSH servers on 127.0.0.1 against ssh-keygen -l, every way of exchanging keys one by one.
python3 -B lab/oracle_ssh_keys.py NEWFOLDER     The servers are started by this script and end with it."""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import sshkeys, sshlists  # noqa: E402

box = Path(sys.argv[1]).resolve()
box.mkdir()
run = lambda *a: subprocess.run(a, capture_output=True, text=True)  # noqa: E731
kinds = [("rsa", 1024), ("rsa", 2048), ("rsa", 3072), ("rsa", 4096), ("rsa", 8192), ("ecdsa", 256), ("ecdsa", 384), ("ecdsa", 521), ("ed25519", 256)]
files = {}
run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(box / "ca"))
for kind, bits in kinds:
    f = box / f"{kind}{bits}"
    run("ssh-keygen", "-q", "-t", kind, "-b", str(bits), "-N", "", "-f", str(f))
    files[f.name] = f
    run("ssh-keygen", "-q", "-s", str(box / "ca"), "-I", f"lab {f.name}", "-h", "-n", "localhost", "-V", "20260101:20270101", str(f) + ".pub")
port, good, total = 24000, 0, 0


def server(keys, options=(), cert=False):
    global port
    port += 1
    conf = box / f"c{port}"
    conf.write_text("\n".join([f"Port {port}", "ListenAddress 127.0.0.1", "UsePAM no", "PidFile none", "PerSourcePenalties no", "RequiredRSASize 1024", *(f"HostKey {k}" for k in keys),
                               *(f"HostCertificate {k}-cert.pub" for k in keys if cert), *options]) + "\n")
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(conf)], stderr=open(box / f"log{port}", "w"))
    time.sleep(0.4)
    return p, port


def line(what, ok, more=""):
    global good, total
    total, good = total + 1, good + bool(ok)
    print("equal    " if ok else "DIFFERENT", what, more)


for name, f in files.items():
    for cert in (False, True):
        p, n = server([f], cert=cert)
        try:
            lists = sshlists.read("127.0.0.1", n)["lists"]
            got = sshkeys.read("127.0.0.1", n, lists, pause=0)
            want = run("ssh-keygen", "-l", "-f", str(f) + ".pub").stdout.split()
            plain = [k for k in got["keys"] if "certificate" not in k]
            line(name + (" with certificate" if cert else ""), len(plain) == 1 and [str(plain[0]["bits"]), plain[0]["fingerprint"]] == want[:2] and not got["problems"], got["problems"] or "")
            if cert:
                told = run("ssh-keygen", "-L", "-f", str(f) + "-cert.pub").stdout
                c = [k["certificate"] for k in got["keys"] if "certificate" in k]
                line(name + " certificate", len(c) == 1 and c[0]["name"] in told and c[0]["signer"]["fingerprint"] in told and c[0]["for"] == "a host" and c[0]["from"][:4] in ("2025", "2026"), c)
        finally:
            p.terminate()
            p.wait()
ways = run("ssh", "-Q", "kex").stdout.split()
for way in ways:
    p, n = server([files["ed25519256"]], [f"KexAlgorithms {way}"])
    try:
        lists = sshlists.read("127.0.0.1", n)["lists"]
        got = sshkeys.read("127.0.0.1", n, lists, pause=0)
        line("exchange " + way, len(got["keys"]) == 1 and got["keys"][0]["bits"] == 256, (got["problems"] or "") if not got["groups"] else f"groups {got['groups']}")
    finally:
        p.terminate()
        p.wait()
for size in (1024, 1536, 2048):
    moduli = box / f"moduli{size}"
    moduli.write_text("\n".join(x for x in Path("/etc/ssh/moduli").read_text().splitlines() if x.startswith("#") or int(x.split()[4]) + 1 >= size) + "\n")
p, n = server([files["rsa2048"]], ["KexAlgorithms diffie-hellman-group-exchange-sha256", f"ModuliFile {box / 'moduli2048'}"])
try:
    got = sshkeys.smallest_group("127.0.0.1", n, "diffie-hellman-group-exchange-sha256", (1024, 2048), 3)
    line("smallest group", got["bits"] == 2048 and got["asked"] == [1024, 2048], got)
finally:
    p.terminate()
    p.wait()
print(f"{good} of {total} equal; OpenSSH {run('ssh', '-V').stderr.strip()}")
