"""LAB ONLY (va-10, in the VM): our reading of an SSH server's lists against ssh-audit -j and sshd -T.   python3 lab/oracle_ssh_lists.py ADDRESS PORT AUDIT.json [SSHD_T.txt]"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import sshlists  # noqa: E402

got = sshlists.read(sys.argv[1], int(sys.argv[2]))
theirs = json.loads(Path(sys.argv[3]).read_text())
print("banner", got["banner"], "| theirs", theirs["banner"]["raw"])
for ours, key in (("kexalgorithms", "kex"), ("hostkeyalgorithms", "key"), ("ciphers", "enc"), ("macs", "mac")):
    a, b = got["lists"][ours], list(dict.fromkeys(x["algorithm"] for x in theirs[key]))
    bad = {x["algorithm"] for x in theirs[key] if any(w for w in x["notes"].get("fail", []) + x["notes"].get("warn", []))}
    mine = {n for n, _w, _s in sshlists.judge(ours, a)}
    print(f"{ours}: {len(a)} names, {'equal to ssh-audit' if a == b else ('DIFFERENT', set(a) ^ set(b))}; ours weak: {sorted(mine)}; only ssh-audit complains about: {sorted(bad - mine)}; only we: {sorted(mine - bad)}")
if len(sys.argv) > 4:
    real = sshlists.from_sshd_t(Path(sys.argv[4]).read_text())
    for k in ("ciphers", "macs"):
        print("sshd -T", k, "equal" if real[k] == got["lists"][k] else "DIFFERENT")
    print("sshd -T kexalgorithms", "equal" if real["kexalgorithms"] == [x for x in got["lists"]["kexalgorithms"] if x not in ("ext-info-s", "kex-strict-s-v00@openssh.com")] else "DIFFERENT")
    print(*(f"{r['source'][-6:]} {r['state']}: {r['seen']}" for r in sshlists.rows(real)), sep="\n")
