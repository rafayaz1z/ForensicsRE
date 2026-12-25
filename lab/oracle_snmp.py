"""LAB ONLY (va-20): our SNMP reader against net-snmp's snmpget, on our own snmpd (lab/snmp_server.sh).   python3 lab/oracle_snmp.py"""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import snmpask  # noqa: E402

PORT, same, total = 47161, 0, 0


def theirs(*args):
    out = {}
    for label, oid in snmpask.SYSTEM.items():
        if label == "uptime":
            continue
        got = subprocess.run(["snmpget", "-t", "1", "-r", "0", "-Oqvn", *args, f"127.0.0.1:{PORT}", ".".join(map(str, oid))], capture_output=True, text=True)
        if got.returncode or "No Such" in got.stdout:
            return (got.stderr.strip().splitlines() or ["?"])[0][:80] if not out else out
        out[label] = got.stdout.strip().strip('"').lstrip(".")
    return out


def show(what, ours, other):
    global same, total
    total += 1
    ours = {k: v for k, v in ours.items() if k != "uptime"} if isinstance(ours, dict) else ours
    fits = ours == other if isinstance(ours, dict) else not isinstance(other, dict)
    same += fits
    print(what, "EQUAL" if fits else "DIFFERENT", ours, "" if ours == other else f"| snmpget: {other}")


for name in ("public", "labtest", "private"):
    for version, flag in ((1, "-v1"), (2, "-v2c")):
        show(f"version {version} {name}", snmpask.community("127.0.0.1", PORT, name, version, 1.0), theirs(flag, "-c", name))
for name, kind, word in (("labnone", "SHA", ""), ("labmd5", "MD5", "labpassword1"), ("labsha", "SHA", "labpassword1"), ("labsha256", "SHA-256", "labpassword1"), ("labsha", "SHA", "wrongpassword"), ("labsha", "SHA", ""), ("nobody", "SHA", ""), ("nobody", "SHA", "labpassword1")):
    got = snmpask.user("127.0.0.1", PORT, name, word, kind, 1.0)
    show(f"version 3 {name} {kind} {'with' if word else 'without'} password", got.get("system") or got["state"], theirs("-v3", "-u", name, "-l", "authNoPriv" if word else "noAuthNoPriv", *(["-a", kind, "-A", word] if word else [])))
print(f"{same} of {total} equal")
