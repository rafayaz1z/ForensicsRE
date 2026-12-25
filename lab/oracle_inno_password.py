"""LAB ONLY (rx-20, in the VM): Inno Setup installers with their own password against innoextract 1.9.
python3 lab/oracle_inno_password.py PASSWORD FILE...   Equal means: the same bytes as innoextract wrote. With a wrong password both must open nothing."""
import hashlib
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import installers, locked  # noqa: E402

password, total = sys.argv[1], Counter()
for path in map(Path, sys.argv[2:]):
    data = path.read_bytes()
    for given in (password, password + "-wrong"):
        folder = Path(tempfile.mkdtemp(prefix="rx20-inno-"))
        done = subprocess.run(["innoextract", "-s", "-e", "--password", given, "-d", str(folder), str(path)], capture_output=True, text=True)
        theirs = Counter(hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob("*") if p.is_file())
        secrets = locked.Secrets([given])
        res = installers.inno(data, secrets=secrets)
        ours = Counter(hashlib.sha256(b).hexdigest() for _, b in res["members"])
        both = sum((ours & theirs).values())
        label = "right" if given == password else "wrong"
        total.update({f"{label} equal": both, f"{label} only ours": sum((ours - theirs).values()), f"{label} only theirs": sum((theirs - ours).values())})
        print(f"{path.name} [{label} password]: innoextract exit {done.returncode}, its files {sum(theirs.values())}, ours {sum(ours.values())}, equal {both}",
              (res["notes"][-1][:110] if res["notes"] else ""))
print("total:", dict(total))
